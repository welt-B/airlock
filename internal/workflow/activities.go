package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/airlock-dev/airlock/internal/agent"
	"github.com/airlock-dev/airlock/internal/mcp"
	"github.com/airlock-dev/airlock/internal/sandbox"
	"github.com/airlock-dev/airlock/internal/trace"
)

// Activities encapsulates all non-deterministic I/O performed outside
// IssueResolutionWorkflow: provider fetches, Hybrid RAG indexing, Read-Tier
// investigation, SQLite trace updates, HMAC token minting, and Write-Tier MCP
// execution.
type Activities struct {
	deps ActivityDeps
}

// NewActivities constructs an Activities bundle with safe defaults for optional
// settings such as WriteTokenTTL.
func NewActivities(deps ActivityDeps) *Activities {
	if deps.WriteTokenTTL <= 0 {
		deps.WriteTokenTTL = defaultWriteTokenTTL
	}
	return &Activities{deps: deps}
}

// PrepareContextActivity implements Stage 1: fetches the issue, comments,
// closed issues, and allowed repository labels; resolves the local checkout;
// records the initial workflow_runs row once via UpsertRun; and incrementally
// indexes the Hybrid RAG store.
func (a *Activities) PrepareContextActivity(ctx context.Context, in PrepareContextInput) (*PrepareContextOutput, error) {
	if a == nil || a.deps.Provider == nil {
		return nil, fmt.Errorf("workflow: github provider is not configured")
	}
	if a.deps.RAG == nil {
		return nil, fmt.Errorf("workflow: rag engine is not configured")
	}
	if strings.TrimSpace(in.WorkflowID) == "" {
		return nil, fmt.Errorf("workflow: workflow_id must not be empty")
	}
	if strings.TrimSpace(in.Repo) == "" || in.IssueNumber <= 0 {
		return nil, fmt.Errorf("workflow: invalid repo %q or issue_number %d", in.Repo, in.IssueNumber)
	}

	issue, err := a.deps.Provider.GetIssue(ctx, in.Repo, in.IssueNumber)
	if err != nil {
		return nil, fmt.Errorf("prepare context: get issue %s#%d: %w", in.Repo, in.IssueNumber, err)
	}

	// UpsertRun is called solely in Stage 1 so later stages using SaveProposal,
	// SaveDecision, and UpdateRunStatus never risk wiping previously stored fields.
	if a.deps.Trace != nil {
		if err := a.deps.Trace.UpsertRun(ctx, trace.RunRecord{
			WorkflowID:  in.WorkflowID,
			Repo:        in.Repo,
			IssueNumber: in.IssueNumber,
			IssueTitle:  issue.Title,
			Status:      trace.StatusInvestigating,
		}); err != nil {
			return nil, fmt.Errorf("prepare context: upsert run: %w", err)
		}
	}

	comments, err := a.deps.Provider.ListIssueComments(ctx, in.Repo, in.IssueNumber)
	if err != nil {
		return nil, fmt.Errorf("prepare context: list comments %s#%d: %w", in.Repo, in.IssueNumber, err)
	}
	closedIssues, err := a.deps.Provider.ListClosedIssues(ctx, in.Repo, 0)
	if err != nil {
		return nil, fmt.Errorf("prepare context: list closed issues %s: %w", in.Repo, err)
	}
	allowedLabels, err := a.deps.Provider.ListRepoLabels(ctx, in.Repo)
	if err != nil {
		return nil, fmt.Errorf("prepare context: list labels %s: %w", in.Repo, err)
	}
	repoPath, err := a.deps.Provider.ResolveRepoPath(ctx, in.Repo)
	if err != nil {
		return nil, fmt.Errorf("prepare context: resolve repo path %s: %w", in.Repo, err)
	}
	indexed, err := a.deps.RAG.IndexRepo(ctx, in.Repo, repoPath, closedIssues)
	if err != nil {
		return nil, fmt.Errorf("prepare context: index repo %s: %w", in.Repo, err)
	}

	if a.deps.Trace != nil {
		stepIdx := nextTraceStepIndex(ctx, a.deps.Trace, in.WorkflowID)
		if err := a.deps.Trace.RecordEvent(ctx, trace.Event{
			WorkflowID: in.WorkflowID,
			StepIndex:  stepIdx,
			Stage:      "prepare",
			EventType:  "context_prepared",
			InputJSON: mustJSON(map[string]any{
				"repo":         in.Repo,
				"issue_number": in.IssueNumber,
			}),
			OutputJSON: mustJSON(map[string]any{
				"repo_path":       repoPath,
				"comment_count":   len(comments),
				"closed_issues":   len(closedIssues),
				"allowed_labels":  allowedLabels,
				"indexed_chunks":  indexed,
			}),
		}); err != nil {
			return nil, fmt.Errorf("prepare context: record event: %w", err)
		}
	}

	issueCopy := *issue
	issueCopy.Comments = nil // Comments are carried once in PrepareContextOutput.Comments.
	return &PrepareContextOutput{
		Repo:          in.Repo,
		RepoPath:      repoPath,
		Issue:         issueCopy,
		Comments:      comments,
		AllowedLabels: allowedLabels,
		IndexedChunks: indexed,
	}, nil
}

// RunInvestigationActivity implements Stage 2: connects in-memory strictly to
// the Read-Tier MCP server (zero write tools registered), runs the bounded
// Investigator loop, and persists the resulting TriageProposal snapshot.
func (a *Activities) RunInvestigationActivity(ctx context.Context, in RunInvestigationInput) (*agent.InvestigationResult, error) {
	if a == nil || a.deps.Investigator == nil {
		return nil, fmt.Errorf("workflow: investigator is not configured")
	}
	if a.deps.RAG == nil {
		return nil, fmt.Errorf("workflow: rag engine is not configured")
	}

	readSrv := mcp.NewReadServer(in.Repo, in.RepoPath, a.deps.RAG)
	readSession, err := mcp.ConnectInMemory(ctx, readSrv)
	if err != nil {
		return nil, fmt.Errorf("investigate: connect read MCP: %w", err)
	}
	defer func() { _ = readSession.Close() }()

	res, err := a.deps.Investigator.Run(ctx, readSession, agent.InvestigationInput{
		WorkflowID:       in.WorkflowID,
		Repo:             in.Repo,
		RepoPath:         in.RepoPath,
		Issue:            in.Issue,
		Comments:         in.Comments,
		AllowedLabels:    in.AllowedLabels,
		RevisionRound:    in.RevisionRound,
		PriorSummary:     in.PriorSummary,
		ReviewerFeedback: in.ReviewerFeedback,
	})
	if err != nil {
		return nil, fmt.Errorf("investigate: %w", err)
	}

	if a.deps.Trace != nil {
		proposalJSON := mustJSON(res.Proposal)
		if err := a.deps.Trace.SaveProposal(
			ctx,
			in.WorkflowID,
			proposalJSON,
			in.RevisionRound,
			in.PriorTotalTokens+res.TotalTokens,
		); err != nil {
			return nil, fmt.Errorf("investigate: save proposal: %w", err)
		}
	}
	return res, nil
}

// RunSandboxFixActivity implements Stage 3: transitions the run to TESTING_FIX,
// runs the bounded agent.Fixer loop inside an isolated git workspace, and
// persists the resulting PatchProposal via SavePatch. Non-cancellation failures
// degrade gracefully into PatchStatusFailed so Stage 4 HITL review always runs.
func (a *Activities) RunSandboxFixActivity(ctx context.Context, in RunSandboxFixInput) (*agent.FixResult, error) {
	if a != nil && a.deps.Trace != nil {
		if err := a.deps.Trace.UpdateRunStatus(ctx, in.WorkflowID, trace.StatusTestingFix, ""); err != nil {
			return nil, fmt.Errorf("sandbox fix: update status TESTING_FIX: %w", err)
		}
	}

	savePatch := func(res *agent.FixResult) error {
		if a == nil || a.deps.Trace == nil || res == nil {
			return nil
		}
		if err := a.deps.Trace.SavePatch(
			ctx,
			in.WorkflowID,
			mustJSON(res.Patch),
			in.PriorTotalTokens+res.TotalTokens,
		); err != nil {
			return fmt.Errorf("sandbox fix: save patch: %w", err)
		}
		return nil
	}

	if a == nil || a.deps.Fixer == nil {
		res := &agent.FixResult{
			Patch: sandbox.PatchProposal{
				Status:        sandbox.PatchStatusFailed,
				FailureReason: "sandbox fixer is not configured",
			},
		}
		if err := savePatch(res); err != nil {
			return nil, err
		}
		return res, nil
	}

	maxAttempts := in.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = a.deps.MaxFixAttempts
	}

	res, err := a.deps.Fixer.Run(ctx, agent.FixInput{
		WorkflowID:         in.WorkflowID,
		Repo:               in.Repo,
		RepoPath:           in.RepoPath,
		Issue:              in.Issue,
		Proposal:           in.Proposal,
		MaxAttempts:        maxAttempts,
		MaxToolOutputBytes: a.deps.MaxToolOutputBytes,
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		res = &agent.FixResult{
			Patch: sandbox.PatchProposal{
				Status:        sandbox.PatchStatusFailed,
				FailureReason: err.Error(),
			},
		}
		if a.deps.Trace != nil {
			stepIdx := nextTraceStepIndex(ctx, a.deps.Trace, in.WorkflowID)
			_ = a.deps.Trace.RecordEvent(ctx, trace.Event{
				WorkflowID: in.WorkflowID,
				StepIndex:  stepIdx,
				Stage:      "stage3_sandbox",
				EventType:  "sandbox_test",
				ErrorText:  err.Error(),
			})
		}
	}

	if res == nil {
		res = &agent.FixResult{
			Patch: sandbox.PatchProposal{
				Status:        sandbox.PatchStatusFailed,
				FailureReason: "sandbox fixer returned empty result",
			},
		}
	}
	if res.Patch.Status == "" {
		res.Patch.Status = sandbox.PatchStatusFailed
	}

	if err := savePatch(res); err != nil {
		return nil, err
	}
	return res, nil
}

// RecordHITLGateActivity marks the run as AWAITING_APPROVAL and logs a
// hitl_gate event immediately before the workflow blocks on the signal gate.
func (a *Activities) RecordHITLGateActivity(ctx context.Context, in RecordHITLGateInput) error {
	if a == nil || a.deps.Trace == nil {
		return nil
	}
	if in.ClearPatch {
		if err := a.deps.Trace.SavePatch(ctx, in.WorkflowID, "", in.TotalTokens); err != nil {
			return fmt.Errorf("hitl gate: clear stale patch: %w", err)
		}
	} else if in.PersistFailedPatch && in.Patch != nil {
		if err := a.deps.Trace.SavePatch(ctx, in.WorkflowID, mustJSON(*in.Patch), in.TotalTokens); err != nil {
			return fmt.Errorf("hitl gate: persist degraded patch: %w", err)
		}
	}
	if err := a.deps.Trace.UpdateRunStatus(ctx, in.WorkflowID, trace.StatusAwaitingApproval, ""); err != nil {
		return fmt.Errorf("hitl gate: update status: %w", err)
	}
	stepIdx := nextTraceStepIndex(ctx, a.deps.Trace, in.WorkflowID)
	outPayload := map[string]any{
		"category":            in.Proposal.Category,
		"suggested_labels":    in.Proposal.SuggestedLabels,
		"needs_manual_triage": in.NeedsManualTriage,
	}
	if in.Patch != nil {
		outPayload["patch_status"] = in.Patch.Status
		if in.Patch.RunnerBackend != "" {
			outPayload["runner_backend"] = in.Patch.RunnerBackend
		}
	}
	if err := a.deps.Trace.RecordEvent(ctx, trace.Event{
		WorkflowID: in.WorkflowID,
		StepIndex:  stepIdx,
		Stage:      "hitl_gate",
		EventType:  "hitl_gate",
		InputJSON: mustJSON(map[string]any{
			"revision_round": in.RevisionRound,
		}),
		OutputJSON: mustJSON(outPayload),
	}); err != nil {
		return fmt.Errorf("hitl gate: record event: %w", err)
	}
	return nil
}

// RecordDecisionAndStatusActivity persists the reviewer's decision (or gate
// timeout / max-revision exhaustion) alongside the resulting workflow status.
func (a *Activities) RecordDecisionAndStatusActivity(ctx context.Context, in RecordDecisionInput) error {
	if a == nil || a.deps.Trace == nil {
		return nil
	}
	decisionJSON := mustJSON(in.Decision)
	if err := a.deps.Trace.SaveDecision(ctx, in.WorkflowID, decisionJSON, in.Status); err != nil {
		return fmt.Errorf("record decision: save decision: %w", err)
	}
	stepIdx := nextTraceStepIndex(ctx, a.deps.Trace, in.WorkflowID)
	if err := a.deps.Trace.RecordEvent(ctx, trace.Event{
		WorkflowID: in.WorkflowID,
		StepIndex:  stepIdx,
		Stage:      "hitl_gate",
		EventType:  "hitl_decision",
		InputJSON:  decisionJSON,
		OutputJSON: mustJSON(map[string]any{
			"status":         in.Status,
			"revision_round": in.RevisionRound,
			"note":           in.Note,
		}),
	}); err != nil {
		return fmt.Errorf("record decision: record event: %w", err)
	}
	return nil
}

// UpdateStatusActivity performs a targeted run status update, ignoring
// ErrNotFound when Stage 1 failed before the initial workflow_runs row existed.
func (a *Activities) UpdateStatusActivity(ctx context.Context, in UpdateStatusInput) error {
	if a == nil || a.deps.Trace == nil {
		return nil
	}
	err := a.deps.Trace.UpdateRunStatus(ctx, in.WorkflowID, in.Status, in.ErrorText)
	if errors.Is(err, trace.ErrNotFound) {
		return nil
	}
	return err
}

// ExecuteApprovedWritesActivity implements Stage 5. Even though it runs inside
// the worker process, every external mutation strictly traverses the Write-Tier
// MCP airlock using a fresh, short-lived, single-use HMAC capability token bound
// to the exact canonical payload digest. Raw capability tokens are never logged
// into trace_events.
func (a *Activities) ExecuteApprovedWritesActivity(ctx context.Context, in ExecuteApprovedWritesInput) (*ExecuteApprovedWritesOutput, error) {
	if a == nil || a.deps.Provider == nil {
		return nil, fmt.Errorf("workflow: github provider is not configured")
	}
	if a.deps.TokenManager == nil {
		return nil, fmt.Errorf("workflow: token manager is not configured")
	}

	writeSrv := mcp.NewWriteServer(a.deps.Provider, a.deps.TokenManager)
	writeSession, err := mcp.ConnectInMemory(ctx, writeSrv)
	if err != nil {
		return nil, fmt.Errorf("execute writes: connect write MCP: %w", err)
	}
	defer func() { _ = writeSession.Close() }()

	out := &ExecuteApprovedWritesOutput{}

	if strings.TrimSpace(in.CommentBody) != "" {
		payloadHash := mcp.HashPayload(mcp.PostCommentPayload{
			Repo:        in.Repo,
			IssueNumber: in.IssueNumber,
			Body:        in.CommentBody,
		})
		token, err := a.deps.TokenManager.Mint(ctx, mcp.ActionClaim{
			WorkflowID:    in.WorkflowID,
			Repo:          in.Repo,
			IssueNumber:   in.IssueNumber,
			Action:        mcp.ActionPostIssueComment,
			PayloadSHA256: payloadHash,
		}, a.deps.WriteTokenTTL)
		if err != nil {
			return nil, fmt.Errorf("execute writes: mint comment token: %w", err)
		}

		res, err := writeSession.CallTool(ctx, &sdkmcp.CallToolParams{
			Name: mcp.ActionPostIssueComment,
			Arguments: mcp.PostIssueCommentInput{
				WorkflowID:    in.WorkflowID,
				Repo:          in.Repo,
				IssueNumber:   in.IssueNumber,
				Body:          in.CommentBody,
				ApprovalToken: token,
			},
		})
		if err := checkMCPToolResult(mcp.ActionPostIssueComment, res, err); err != nil {
			return nil, err
		}

		var commentOut mcp.PostIssueCommentOutput
		_ = decodeMCPToolOutput(res, &commentOut)
		out.CommentPosted = true
		out.CommentID = commentOut.CommentID

		if err := a.recordWriteEvent(ctx, in.WorkflowID, mcp.ActionPostIssueComment, map[string]any{
			"workflow_id":    in.WorkflowID,
			"repo":           in.Repo,
			"issue_number":   in.IssueNumber,
			"body":           in.CommentBody,
			"payload_sha256": payloadHash,
		}, commentOut); err != nil {
			return nil, err
		}
	}

	normalizedLabels := mcp.NormalizeLabels(in.Labels)
	if len(normalizedLabels) > 0 {
		payloadHash := mcp.HashPayload(mcp.AddLabelsPayload{
			Repo:        in.Repo,
			IssueNumber: in.IssueNumber,
			Labels:      normalizedLabels,
		})
		token, err := a.deps.TokenManager.Mint(ctx, mcp.ActionClaim{
			WorkflowID:    in.WorkflowID,
			Repo:          in.Repo,
			IssueNumber:   in.IssueNumber,
			Action:        mcp.ActionAddIssueLabels,
			PayloadSHA256: payloadHash,
		}, a.deps.WriteTokenTTL)
		if err != nil {
			return nil, fmt.Errorf("execute writes: mint labels token: %w", err)
		}

		res, err := writeSession.CallTool(ctx, &sdkmcp.CallToolParams{
			Name: mcp.ActionAddIssueLabels,
			Arguments: mcp.AddIssueLabelsInput{
				WorkflowID:    in.WorkflowID,
				Repo:          in.Repo,
				IssueNumber:   in.IssueNumber,
				Labels:        normalizedLabels,
				ApprovalToken: token,
			},
		})
		if err := checkMCPToolResult(mcp.ActionAddIssueLabels, res, err); err != nil {
			return nil, err
		}

		var labelsOut mcp.AddIssueLabelsOutput
		if err := decodeMCPToolOutput(res, &labelsOut); err == nil && len(labelsOut.Labels) > 0 {
			out.AppliedLabels = labelsOut.Labels
		} else {
			out.AppliedLabels = normalizedLabels
		}

		if err := a.recordWriteEvent(ctx, in.WorkflowID, mcp.ActionAddIssueLabels, map[string]any{
			"workflow_id":    in.WorkflowID,
			"repo":           in.Repo,
			"issue_number":   in.IssueNumber,
			"labels":         normalizedLabels,
			"payload_sha256": payloadHash,
		}, mcp.AddIssueLabelsOutput{Labels: out.AppliedLabels}); err != nil {
			return nil, err
		}
	}

	// Draft PR creation is strictly gated behind human approval, a verified
	// Stage 3 patch, and !SkipPR. The 3rd single-use HMAC capability token binds
	// the exact DiffSHA256 so the Write-Tier server rejects any tampered patch.
	if in.Patch != nil && in.Patch.Status == sandbox.PatchStatusVerified && !in.SkipPR {
		if strings.TrimSpace(in.Patch.UnifiedDiff) == "" {
			return nil, fmt.Errorf("execute writes: verified patch has empty unified_diff")
		}
		headBranch := fmt.Sprintf("airlock/issue-%d", in.IssueNumber)
		baseBranch := "main"
		prTitle := buildDraftPRTitle(in.IssueNumber, in.IssueTitle, in.Patch.Explanation)
		prBody := buildDraftPRBody(in.IssueNumber, in.WorkflowID, in.Patch)
		diffSHA := mcp.HashStringSHA256(in.Patch.UnifiedDiff)
		payloadHash := mcp.HashPayload(mcp.CreateDraftPRPayload{
			Repo:        in.Repo,
			IssueNumber: in.IssueNumber,
			Title:       prTitle,
			Body:        prBody,
			HeadBranch:  headBranch,
			BaseBranch:  baseBranch,
			DiffSHA256:  diffSHA,
		})
		token, err := a.deps.TokenManager.Mint(ctx, mcp.ActionClaim{
			WorkflowID:    in.WorkflowID,
			Repo:          in.Repo,
			IssueNumber:   in.IssueNumber,
			Action:        mcp.ActionCreateDraftPR,
			PayloadSHA256: payloadHash,
		}, a.deps.WriteTokenTTL)
		if err != nil {
			return nil, fmt.Errorf("execute writes: mint draft PR token: %w", err)
		}

		res, err := writeSession.CallTool(ctx, &sdkmcp.CallToolParams{
			Name: mcp.ActionCreateDraftPR,
			Arguments: mcp.CreateDraftPRInput{
				WorkflowID:    in.WorkflowID,
				Repo:          in.Repo,
				IssueNumber:   in.IssueNumber,
				Title:         prTitle,
				Body:          prBody,
				HeadBranch:    headBranch,
				BaseBranch:    baseBranch,
				UnifiedDiff:   in.Patch.UnifiedDiff,
				ApprovalToken: token,
			},
		})
		if err := checkMCPToolResult(mcp.ActionCreateDraftPR, res, err); err != nil {
			return nil, err
		}

		prOut, decodeWarning := finalizeDraftPROutput(res, prTitle, headBranch, baseBranch)
		out.DraftPRCreated = true
		out.DraftPRNumber = prOut.Number
		out.DraftPRURL = prOut.HTMLURL

		eventInput := map[string]any{
			"workflow_id":    in.WorkflowID,
			"repo":           in.Repo,
			"issue_number":   in.IssueNumber,
			"title":          prTitle,
			"head_branch":    headBranch,
			"base_branch":    baseBranch,
			"diff_sha256":    diffSHA,
			"payload_sha256": payloadHash,
		}
		if decodeWarning != "" {
			eventInput["decode_warning"] = decodeWarning
		}
		if err := a.recordWriteEvent(ctx, in.WorkflowID, mcp.ActionCreateDraftPR, eventInput, prOut); err != nil {
			return nil, err
		}
	}

	if a.deps.Trace != nil {
		if err := a.deps.Trace.UpdateRunStatus(ctx, in.WorkflowID, trace.StatusCompleted, ""); err != nil {
			return nil, fmt.Errorf("execute writes: update status COMPLETED: %w", err)
		}
	}
	return out, nil
}

func buildDraftPRTitle(issueNumber int, issueTitle, explanation string) string {
	summary := strings.TrimSpace(issueTitle)
	if summary == "" {
		summary = strings.TrimSpace(explanation)
	}
	if summary == "" {
		summary = "Automated sandbox-verified fix"
	}
	if idx := strings.IndexAny(summary, "\r\n"); idx >= 0 {
		summary = strings.TrimSpace(summary[:idx])
	}
	const maxRunes = 100
	runes := []rune(summary)
	if len(runes) > maxRunes {
		summary = string(runes[:maxRunes-3]) + "..."
	}
	return fmt.Sprintf("Fix #%d: %s", issueNumber, summary)
}

func buildDraftPRBody(issueNumber int, workflowID string, patch *sandbox.PatchProposal) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Automated draft PR generated and test-verified by Airlock.\n\n")
	fmt.Fprintf(&b, "Fixes #%d\n\n", issueNumber)
	if patch != nil && strings.TrimSpace(patch.Explanation) != "" {
		fmt.Fprintf(&b, "## Summary\n%s\n\n", strings.TrimSpace(patch.Explanation))
	}
	if patch != nil && len(patch.TouchedFiles) > 0 {
		b.WriteString("## Touched Files\n")
		for _, f := range patch.TouchedFiles {
			fmt.Fprintf(&b, "- `%s`\n", f)
		}
		b.WriteString("\n")
	}
	if patch != nil {
		fmt.Fprintf(&b, "Workflow: `%s` | Runner: `%s` | Attempts: %d\n", workflowID, patch.RunnerBackend, patch.Attempts)
	}
	return strings.TrimSpace(b.String())
}

func (a *Activities) recordWriteEvent(ctx context.Context, workflowID, toolName string, input, output any) error {
	if a.deps.Trace == nil {
		return nil
	}
	stepIdx := nextTraceStepIndex(ctx, a.deps.Trace, workflowID)
	if err := a.deps.Trace.RecordEvent(ctx, trace.Event{
		WorkflowID: workflowID,
		StepIndex:  stepIdx,
		Stage:      "write_action",
		EventType:  "write_action",
		ToolName:   toolName,
		InputJSON:  mustJSON(input),
		OutputJSON: mustJSON(output),
	}); err != nil {
		return fmt.Errorf("execute writes: record %s event: %w", toolName, err)
	}
	return nil
}

func checkMCPToolResult(toolName string, res *sdkmcp.CallToolResult, callErr error) error {
	if callErr != nil {
		return fmt.Errorf("execute writes: call %s: %w", toolName, callErr)
	}
	if res == nil {
		return fmt.Errorf("execute writes: call %s returned nil result", toolName)
	}
	if res.IsError {
		msg := extractMCPText(res)
		if msg == "" {
			msg = "tool reported error"
		}
		return fmt.Errorf("execute writes: %s rejected: %s", toolName, msg)
	}
	return nil
}

func finalizeDraftPROutput(res *sdkmcp.CallToolResult, title, headBranch, baseBranch string) (mcp.CreateDraftPROutput, string) {
	var prOut mcp.CreateDraftPROutput
	decodeWarning := ""
	if err := decodeMCPToolOutput(res, &prOut); err != nil {
		decodeWarning = err.Error()
		if strings.TrimSpace(prOut.Title) == "" {
			prOut.Title = title
		}
		if strings.TrimSpace(prOut.HeadBranch) == "" {
			prOut.HeadBranch = headBranch
		}
		if strings.TrimSpace(prOut.BaseBranch) == "" {
			prOut.BaseBranch = baseBranch
		}
		prOut.Draft = true
	}
	return prOut, decodeWarning
}

func decodeMCPToolOutput(res *sdkmcp.CallToolResult, target any) error {
	if res == nil || target == nil {
		return fmt.Errorf("empty MCP tool result")
	}
	if res.StructuredContent != nil {
		raw, err := json.Marshal(res.StructuredContent)
		if err == nil {
			if err := json.Unmarshal(raw, target); err == nil {
				return nil
			}
		}
	}
	text := extractMCPText(res)
	if strings.TrimSpace(text) == "" {
		return fmt.Errorf("MCP tool result has no text content")
	}
	return json.Unmarshal([]byte(text), target)
}

func extractMCPText(res *sdkmcp.CallToolResult) string {
	if res == nil {
		return ""
	}
	var parts []string
	for _, c := range res.Content {
		if tc, ok := c.(*sdkmcp.TextContent); ok && tc.Text != "" {
			parts = append(parts, tc.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func nextTraceStepIndex(ctx context.Context, traceSvc *trace.Service, workflowID string) int {
	if traceSvc == nil {
		return 1
	}
	events, err := traceSvc.ListEvents(ctx, workflowID)
	if err != nil || len(events) == 0 {
		return 1
	}
	maxStep := 0
	for _, ev := range events {
		if ev.StepIndex > maxStep {
			maxStep = ev.StepIndex
		}
	}
	return maxStep + 1
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}
