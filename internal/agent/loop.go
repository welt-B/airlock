package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/airlock-dev/airlock/internal/llm"
	"github.com/airlock-dev/airlock/internal/trace"
)

// Investigator executes Airlock's bounded, read-only issue triage loop using
// tools discovered dynamically from a Read-Tier MCP session.
type Investigator struct {
	chat     llm.ChatClient
	traceSvc *trace.Service
	budgets  BudgetConfig
}

// NewInvestigator constructs an Investigator with the given LLM client,
// optional trace persistence service (may be nil in unit tests), and budgets
// normalized with safe defaults.
func NewInvestigator(chat llm.ChatClient, traceSvc *trace.Service, budgets BudgetConfig) *Investigator {
	return &Investigator{
		chat:     chat,
		traceSvc: traceSvc,
		budgets:  budgets.withDefaults(),
	}
}

// Run investigates an issue over readSession, enforcing prompt fencing,
// context budgeting, observation-grounded citation checks, and bounded
// auto-repair. Exhausting MaxSteps, MaxTotalTokens, or MaxAutoRepairs returns
// NeedsManualTriage=true with a safe maintainer summary rather than panicking
// or discarding observed findings.
func (inv *Investigator) Run(ctx context.Context, readSession *sdkmcp.ClientSession, in InvestigationInput) (*InvestigationResult, error) {
	if inv == nil || inv.chat == nil {
		return nil, fmt.Errorf("agent: chat client must not be nil")
	}
	if readSession == nil {
		return nil, fmt.Errorf("agent: read MCP session must not be nil")
	}

	tools, err := discoverReadTools(ctx, readSession)
	if err != nil {
		return nil, err
	}

	// Seed the current issue so needs_info reports with no matching KB docs
	// can legitimately cite the issue itself; all file:/doc:/other issue:# refs
	// must be returned by a successful Read-Tier tool call during this run.
	observedCitations := make(map[string]bool)
	if in.Issue.Number > 0 {
		observedCitations[fmt.Sprintf("issue:#%d", in.Issue.Number)] = true
	}

	messages := []llm.Message{
		{Role: llm.RoleSystem, Content: buildSystemPrompt()},
		{Role: llm.RoleUser, Content: buildUserPrompt(in)},
	}

	var (
		stepsUsed        int
		promptTokens     int
		completionTokens int
		totalTokens      int
		repairsUsed      int
		traceStep        = in.InitialStepIndex
		inRepair         bool
	)
	if inv.traceSvc != nil && strings.TrimSpace(in.WorkflowID) != "" {
		if existing, err := inv.traceSvc.ListEvents(ctx, in.WorkflowID); err == nil {
			for _, ev := range existing {
				if ev.StepIndex > traceStep {
					traceStep = ev.StepIndex
				}
			}
		}
	}

	nextTraceStep := func() int {
		traceStep++
		return traceStep
	}

	escalate := func(reason string) *InvestigationResult {
		return &InvestigationResult{
			Proposal:          buildManualTriageProposal(in, observedCitations, reason),
			NeedsManualTriage: true,
			StepsUsed:         stepsUsed,
			PromptTokens:      promptTokens,
			CompletionTokens:  completionTokens,
			TotalTokens:       totalTokens,
			SchemaRepairs:     repairsUsed,
		}
	}

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if totalTokens >= inv.budgets.MaxTotalTokens {
			return escalate(fmt.Sprintf("investigation reached MaxTotalTokens budget (%d >= %d)", totalTokens, inv.budgets.MaxTotalTokens)), nil
		}

		beforeCompaction := estimateHistoryTokens(messages)
		if compacted, didCompact := CompactHistoryIfNeeded(messages, inv.budgets.MaxContextTokens, observedCitations); didCompact {
			messages = compacted
			afterCompaction := estimateHistoryTokens(messages)
			if err := inv.recordEvent(ctx, in.WorkflowID, trace.Event{
				StepIndex:  nextTraceStep(),
				Stage:      "investigate",
				EventType:  "context_compaction",
				InputJSON:  mustJSON(map[string]any{"tokens_before": beforeCompaction, "max_context_tokens": inv.budgets.MaxContextTokens}),
				OutputJSON: mustJSON(map[string]any{"tokens_after": afterCompaction, "observed_citations": sortedKeys(observedCitations)}),
			}); err != nil {
				return nil, err
			}
		}

		// Disable tool calling during schema repair or once MaxSteps is reached
		// so the model focuses on returning a grounded JSON proposal.
		var reqTools []llm.ToolDef
		jsonMode := true
		if !inRepair && stepsUsed < inv.budgets.MaxSteps {
			reqTools = tools
			jsonMode = false
		}

		start := time.Now()
		resp, err := inv.chat.Chat(ctx, llm.ChatRequest{
			Messages: messages,
			Tools:    reqTools,
			JSONMode: jsonMode,
		})
		latencyMs := time.Since(start).Milliseconds()

		llmReqSummary := mustJSON(map[string]any{
			"message_count": len(messages),
			"tool_count":    len(reqTools),
			"json_mode":     jsonMode,
			"in_repair":     inRepair,
		})
		if err != nil {
			_ = inv.recordEvent(ctx, in.WorkflowID, trace.Event{
				StepIndex: nextTraceStep(),
				Stage:     "investigate",
				EventType: "llm_call",
				InputJSON: llmReqSummary,
				LatencyMs: latencyMs,
				ErrorText: err.Error(),
			})
			return nil, fmt.Errorf("agent: llm chat failed: %w", err)
		}

		u := resp.Usage
		if u.TotalTokens == 0 {
			u.TotalTokens = u.PromptTokens + u.CompletionTokens
		}
		promptTokens += u.PromptTokens
		completionTokens += u.CompletionTokens
		totalTokens += u.TotalTokens

		assistantMsg := resp.Message
		if assistantMsg.Role == "" {
			assistantMsg.Role = llm.RoleAssistant
		}
		if err := inv.recordEvent(ctx, in.WorkflowID, trace.Event{
			StepIndex:        nextTraceStep(),
			Stage:            "investigate",
			EventType:        "llm_call",
			Model:            resp.Model,
			InputJSON:        llmReqSummary,
			OutputJSON:       mustJSON(assistantMsg),
			PromptTokens:     u.PromptTokens,
			CompletionTokens: u.CompletionTokens,
			LatencyMs:        latencyMs,
		}); err != nil {
			return nil, err
		}

		if totalTokens > inv.budgets.MaxTotalTokens {
			return escalate(fmt.Sprintf("investigation exceeded MaxTotalTokens budget (%d > %d)", totalTokens, inv.budgets.MaxTotalTokens)), nil
		}

		var errs []string
		historyMsg := assistantMsg
		if len(assistantMsg.ToolCalls) > 0 {
			if inRepair {
				// Never execute tool calls emitted during schema repair; strip
				// ToolCalls from history so OpenAI-compatible APIs do not reject
				// an unanswered tool_calls turn on the next retry.
				errs = []string{"tool calls are forbidden during schema repair; return ONLY a valid JSON object matching TriageProposal"}
				historyMsg = llm.Message{
					Role:    llm.RoleAssistant,
					Content: assistantMsg.Content,
				}
				if strings.TrimSpace(historyMsg.Content) == "" {
					historyMsg.Content = "(rejected unexpected tool call response during schema repair)"
				}
			} else {
				if stepsUsed >= inv.budgets.MaxSteps {
					return escalate(fmt.Sprintf("investigation reached MaxSteps budget (%d) without producing a final proposal", inv.budgets.MaxSteps)), nil
				}
				stepsUsed++
				messages = append(messages, assistantMsg)

				for _, tc := range assistantMsg.ToolCalls {
					toolContent, err := inv.executeReadTool(ctx, readSession, in.WorkflowID, nextTraceStep(), tc, observedCitations)
					if err != nil {
						return nil, err
					}
					messages = append(messages, llm.Message{
						Role:       llm.RoleTool,
						Name:       tc.Name,
						ToolCallID: tc.ID,
						Content:    toolContent,
					})
				}
				continue
			}
		} else {
			proposal, validateErrs := ValidateProposal(assistantMsg.Content, in.RepoPath, in.AllowedLabels, observedCitations)
			if len(validateErrs) == 0 {
				return &InvestigationResult{
					Proposal:          *proposal,
					NeedsManualTriage: false,
					StepsUsed:         stepsUsed,
					PromptTokens:      promptTokens,
					CompletionTokens:  completionTokens,
					TotalTokens:       totalTokens,
					SchemaRepairs:     repairsUsed,
				}, nil
			}
			errs = validateErrs
		}

		messages = append(messages, historyMsg)
		if repairsUsed >= inv.budgets.MaxAutoRepairs {
			reason := fmt.Sprintf("exhausted MaxAutoRepairs (%d) due to validation errors: %s", inv.budgets.MaxAutoRepairs, strings.Join(errs, "; "))
			if err := inv.recordEvent(ctx, in.WorkflowID, trace.Event{
				StepIndex: nextTraceStep(),
				Stage:     "investigate",
				EventType: "schema_repair",
				InputJSON: mustJSON(map[string]any{"errors": errs, "attempt": repairsUsed, "exhausted": true}),
				ErrorText: reason,
			}); err != nil {
				return nil, err
			}
			return escalate(reason), nil
		}

		repairsUsed++
		inRepair = true
		repairPrompt := buildRepairPrompt(errs, in.AllowedLabels, observedCitations)
		if err := inv.recordEvent(ctx, in.WorkflowID, trace.Event{
			StepIndex:  nextTraceStep(),
			Stage:      "investigate",
			EventType:  "schema_repair",
			InputJSON:  mustJSON(map[string]any{"errors": errs, "attempt": repairsUsed}),
			OutputJSON: mustJSON(map[string]any{"repair_prompt": repairPrompt}),
		}); err != nil {
			return nil, err
		}
		messages = append(messages, llm.Message{
			Role:    llm.RoleUser,
			Content: repairPrompt,
		})
	}
}

func discoverReadTools(ctx context.Context, readSession *sdkmcp.ClientSession) ([]llm.ToolDef, error) {
	res, err := readSession.ListTools(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("agent: list read MCP tools: %w", err)
	}
	defs := make([]llm.ToolDef, 0, len(res.Tools))
	for _, t := range res.Tools {
		defs = append(defs, llm.ToolDef{
			Name:        t.Name,
			Description: t.Description,
			InputSchema: schemaToMap(t.InputSchema),
		})
	}
	return defs, nil
}

func schemaToMap(schema any) map[string]any {
	if schema == nil {
		return nil
	}
	if m, ok := schema.(map[string]any); ok {
		return m
	}
	raw, err := json.Marshal(schema)
	if err != nil {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

func (inv *Investigator) executeReadTool(
	ctx context.Context,
	readSession *sdkmcp.ClientSession,
	workflowID string,
	stepIndex int,
	tc llm.ToolCall,
	observedCitations map[string]bool,
) (string, error) {
	var args map[string]any
	argText := strings.TrimSpace(tc.ArgumentsJSON)
	if argText != "" {
		if err := json.Unmarshal([]byte(argText), &args); err != nil {
			errMsg := fmt.Sprintf("error: invalid tool arguments JSON for %s: %v", tc.Name, err)
			if recErr := inv.recordEvent(ctx, workflowID, trace.Event{
				StepIndex: stepIndex,
				Stage:     "investigate",
				EventType: "tool_call",
				ToolName:  tc.Name,
				InputJSON: argText,
				ErrorText: errMsg,
			}); recErr != nil {
				return "", recErr
			}
			return errMsg, nil
		}
	}

	start := time.Now()
	callRes, callErr := readSession.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      tc.Name,
		Arguments: args,
	})
	latencyMs := time.Since(start).Milliseconds()

	rawText := extractToolText(callRes)
	if callErr != nil || callRes == nil || callRes.IsError {
		errMsg := rawText
		if callErr != nil {
			errMsg = callErr.Error()
		} else if errMsg == "" {
			errMsg = "tool execution failed"
		}
		formattedErr := "error: " + errMsg
		if recErr := inv.recordEvent(ctx, workflowID, trace.Event{
			StepIndex: stepIndex,
			Stage:     "investigate",
			EventType: "tool_call",
			ToolName:  tc.Name,
			InputJSON: argText,
			LatencyMs: latencyMs,
			ErrorText: errMsg,
		}); recErr != nil {
			return "", recErr
		}
		return formattedErr, nil
	}

	// Parse observed citations from the full successful JSON payload before
	// truncation so large diffs or match lists do not break JSON decoding.
	recordObservedCitations(tc.Name, rawText, observedCitations)
	truncated := TruncateToolOutput(rawText, inv.budgets.MaxToolOutputBytes)

	if recErr := inv.recordEvent(ctx, workflowID, trace.Event{
		StepIndex:  stepIndex,
		Stage:      "investigate",
		EventType:  "tool_call",
		ToolName:   tc.Name,
		InputJSON:  argText,
		OutputJSON: truncated,
		LatencyMs:  latencyMs,
	}); recErr != nil {
		return "", recErr
	}
	return truncated, nil
}

func extractToolText(res *sdkmcp.CallToolResult) string {
	if res == nil {
		return ""
	}
	var parts []string
	for _, c := range res.Content {
		if tc, ok := c.(*sdkmcp.TextContent); ok {
			parts = append(parts, tc.Text)
		}
	}
	return strings.Join(parts, "\n")
}

// recordObservedCitations indexes canonical base resource identifiers returned
// by Read-Tier MCP tools so ValidateProposal can enforce observation grounding.
func recordObservedCitations(toolName, rawJSON string, observed map[string]bool) {
	if observed == nil || strings.TrimSpace(rawJSON) == "" {
		return
	}
	addCite := func(cit string) {
		if base, _, _, ok := parseCanonicalCitation(strings.TrimSpace(cit)); ok {
			observed[base] = true
		}
	}
	addFilePath := func(rel string) {
		rel = strings.TrimSpace(rel)
		if isSafeCitationRelPath(rel) {
			observed["file:"+rel] = true
		}
	}

	switch toolName {
	case "search_knowledge_base":
		var out struct {
			Results []struct {
				CitationID string `json:"citation_id"`
			} `json:"results"`
		}
		if json.Unmarshal([]byte(rawJSON), &out) == nil {
			for _, r := range out.Results {
				addCite(r.CitationID)
			}
		}
	case "search_code":
		var out struct {
			Matches []struct {
				Path       string `json:"path"`
				CitationID string `json:"citation_id"`
			} `json:"matches"`
		}
		if json.Unmarshal([]byte(rawJSON), &out) == nil {
			for _, m := range out.Matches {
				addFilePath(m.Path)
				addCite(m.CitationID)
			}
		}
	case "read_file":
		var out struct {
			Path       string `json:"path"`
			CitationID string `json:"citation_id"`
		}
		if json.Unmarshal([]byte(rawJSON), &out) == nil {
			addFilePath(out.Path)
			addCite(out.CitationID)
		}
	case "git_show":
		var out struct {
			Files     []string `json:"files"`
			Citations []string `json:"citations"`
		}
		if json.Unmarshal([]byte(rawJSON), &out) == nil {
			for _, f := range out.Files {
				addFilePath(f)
			}
			for _, c := range out.Citations {
				if strings.HasPrefix(c, "file:") {
					addFilePath(strings.TrimPrefix(c, "file:"))
				} else {
					addCite(c)
				}
			}
		}
	}
}

func buildRepairPrompt(errs []string, allowedLabels []string, observedCitations map[string]bool) string {
	var b strings.Builder
	b.WriteString("Your previous TriageProposal JSON failed validation. Fix every error listed below and return ONLY a valid JSON object:\n")
	for _, err := range errs {
		fmt.Fprintf(&b, "- %s\n", err)
	}
	if len(allowedLabels) > 0 {
		fmt.Fprintf(&b, "\nAllowed labels: %s\n", strings.Join(allowedLabels, ", "))
	}
	citations := sortedKeys(observedCitations)
	if len(citations) > 0 {
		fmt.Fprintf(&b, "Observed citation bases: %s\n", strings.Join(citations, ", "))
	}
	return b.String()
}

func buildManualTriageProposal(in InvestigationInput, observedCitations map[string]bool, reason string) TriageProposal {
	citations := sortedKeys(observedCitations)
	var suggested []string
	for _, l := range in.AllowedLabels {
		if l == "needs-info" {
			suggested = []string{"needs-info"}
			break
		}
	}
	summary := fmt.Sprintf("Automated investigation escalated to manual maintainer triage (%s). Observed %d grounded citation(s).", reason, len(citations))
	draft := "This issue has been routed for manual maintainer triage because automated investigation hit a safety or budget limit. Please review the recorded trace and observed references before responding."
	if len(citations) > 0 {
		draft = fmt.Sprintf("%s References observed: %s.", draft, strings.Join(citations, ", "))
	}
	return TriageProposal{
		Category:           "needs_info",
		Summary:            summary,
		Citations:          citations,
		SuggestedLabels:    suggested,
		DraftComment:       draft,
		NeedsCodeFix:       false,
		ManualTriageReason: reason,
	}
}

func (inv *Investigator) recordEvent(ctx context.Context, workflowID string, ev trace.Event) error {
	if inv.traceSvc == nil || strings.TrimSpace(workflowID) == "" {
		return nil
	}
	ev.WorkflowID = workflowID
	return inv.traceSvc.RecordEvent(ctx, ev)
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}
