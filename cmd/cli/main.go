// Command airlock provides the CLI client for triggering, inspecting, and
// approving Airlock workflows over HTTP, plus the standalone in-process
// eval-case runner backed by Temporal's testsuite.WorkflowTestSuite.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/airlock-dev/airlock/internal/api"
	"github.com/airlock-dev/airlock/internal/config"
	"github.com/airlock-dev/airlock/internal/trace"
	"github.com/airlock-dev/airlock/internal/workflow"
)

const (
	defaultServerURL    = "http://localhost:8080"
	defaultHTTPTimeout  = 30 * time.Second
	maxHTTPResponseBody = 16 << 20
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printRootUsage(stdout)
		return 0
	}

	sub := args[0]
	switch sub {
	case "-h", "--help", "help":
		if len(args) > 1 {
			return printSubcommandHelp(args[1], stdout, stderr)
		}
		printRootUsage(stdout)
		return 0
	case "trigger":
		return runTrigger(args[1:], stdout, stderr)
	case "list":
		return runList(args[1:], stdout, stderr)
	case "inspect":
		return runInspect(args[1:], stdout, stderr)
	case "approve":
		return runApprove(args[1:], stdout, stderr)
	case "reject":
		return runReject(args[1:], stdout, stderr)
	case "cancel":
		return runCancel(args[1:], stdout, stderr)
	case "eval-case":
		return runEvalCaseCmd(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "airlock: unknown subcommand %q\n\n", sub)
		printRootUsage(stderr)
		return 2
	}
}

func defaultServer() string {
	if v := strings.TrimSpace(os.Getenv("AIRLOCK_SERVER_URL")); v != "" {
		return v
	}
	return defaultServerURL
}

func printRootUsage(w io.Writer) {
	fmt.Fprintln(w, "airlock - CLI for Airlock durable HITL issue triage")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  airlock <subcommand> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  trigger    Start a triage workflow for a repository issue")
	fmt.Fprintln(w, "  list       List workflow runs (optionally filtered by status)")
	fmt.Fprintln(w, "  inspect    Show workflow run details, proposal, and optional trace events")
	fmt.Fprintln(w, "  approve    Approve a paused workflow run for Write-Tier execution")
	fmt.Fprintln(w, "  reject     Reject a proposal with feedback to trigger a revision round")
	fmt.Fprintln(w, "  cancel     Cancel a paused workflow run with zero external writes")
	fmt.Fprintln(w, "  eval-case  Run one eval case JSON standalone in-process via Temporal testsuite")
	fmt.Fprintln(w, "  help       Show help for airlock or a specific subcommand")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Run 'airlock <subcommand> --help' for subcommand flags.")
}

func printSubcommandHelp(sub string, stdout, stderr io.Writer) int {
	switch sub {
	case "trigger":
		_ = runTrigger([]string{"--help"}, stdout, stdout)
		return 0
	case "list":
		_ = runList([]string{"--help"}, stdout, stdout)
		return 0
	case "inspect":
		_ = runInspect([]string{"--help"}, stdout, stdout)
		return 0
	case "approve":
		_ = runApprove([]string{"--help"}, stdout, stdout)
		return 0
	case "reject":
		_ = runReject([]string{"--help"}, stdout, stdout)
		return 0
	case "cancel":
		_ = runCancel([]string{"--help"}, stdout, stdout)
		return 0
	case "eval-case":
		_ = runEvalCaseCmd([]string{"--help"}, stdout, stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "airlock help: unknown subcommand %q\n", sub)
		return 2
	}
}

func newFlagSet(name string, out io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("airlock "+name, flag.ContinueOnError)
	fs.SetOutput(out)
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) (exitCode int, done bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, true
		}
		return 2, true
	}
	return 0, false
}

func runTrigger(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("trigger", stderr)
	repo := fs.String("repo", "", "Repository in owner/name format (required)")
	issueNum := fs.Int("issue", 0, "Issue number (required, > 0)")
	enableCodeFix := fs.Bool("enable-code-fix", false, "Enable Stage 3 sandboxed code fix and Draft PR proposal")
	serverURL := fs.String("server", defaultServer(), "Airlock HTTP API base URL")
	if code, done := parseFlags(fs, args); done {
		return code
	}

	repoTrimmed := strings.TrimSpace(*repo)
	if repoTrimmed == "" || *issueNum <= 0 {
		fmt.Fprintln(stderr, "airlock trigger: --repo and positive --issue are required")
		return 2
	}

	endpoint, err := buildAPIURL(*serverURL, "/api/runs", nil)
	if err != nil {
		fmt.Fprintf(stderr, "airlock trigger: %v\n", err)
		return 2
	}

	enableCodeFixSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "enable-code-fix" {
			enableCodeFixSet = true
		}
	})

	var resp struct {
		WorkflowID     string `json:"workflow_id"`
		RunID          string `json:"run_id"`
		AlreadyRunning bool   `json:"already_running"`
	}
	payload := map[string]any{
		"repo":         repoTrimmed,
		"issue_number": *issueNum,
	}
	if enableCodeFixSet {
		payload["enable_code_fix"] = *enableCodeFix
	}
	if err := doJSON(http.MethodPost, endpoint, payload, &resp, http.StatusAccepted, http.StatusOK); err != nil {
		fmt.Fprintf(stderr, "airlock trigger: %v\n", err)
		return 1
	}

	if resp.AlreadyRunning {
		fmt.Fprintf(stdout, "workflow already running: %s\n", resp.WorkflowID)
	} else {
		fmt.Fprintf(stdout, "started workflow: %s (run_id=%s)\n", resp.WorkflowID, resp.RunID)
	}
	return 0
}

func runList(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("list", stderr)
	status := fs.String("status", "", "Filter by run status (e.g. AWAITING_APPROVAL)")
	limit := fs.Int("limit", 50, "Maximum number of runs to return")
	asJSON := fs.Bool("json", false, "Emit raw JSON output")
	serverURL := fs.String("server", defaultServer(), "Airlock HTTP API base URL")
	if code, done := parseFlags(fs, args); done {
		return code
	}
	if *limit < 0 {
		fmt.Fprintln(stderr, "airlock list: --limit must be >= 0")
		return 2
	}

	q := url.Values{}
	if s := strings.TrimSpace(*status); s != "" {
		q.Set("status", s)
	}
	if *limit > 0 {
		q.Set("limit", strconv.Itoa(*limit))
	}

	endpoint, err := buildAPIURL(*serverURL, "/api/runs", q)
	if err != nil {
		fmt.Fprintf(stderr, "airlock list: %v\n", err)
		return 2
	}

	var runs []trace.RunRecord
	if err := doJSON(http.MethodGet, endpoint, nil, &runs, http.StatusOK); err != nil {
		fmt.Fprintf(stderr, "airlock list: %v\n", err)
		return 1
	}

	if *asJSON {
		if err := writeIndentedJSON(stdout, runs); err != nil {
			fmt.Fprintf(stderr, "airlock list: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	if len(runs) == 0 {
		fmt.Fprintln(stdout, "no workflow runs found")
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "WORKFLOW_ID\tREPO\tISSUE\tSTATUS\tROUND\tTOKENS\tTITLE")
	for _, r := range runs {
		fmt.Fprintf(tw, "%s\t%s\t#%d\t%s\t%d\t%d\t%s\n",
			r.WorkflowID, r.Repo, r.IssueNumber, r.Status, r.RevisionRound, r.TotalTokens, r.IssueTitle)
	}
	_ = tw.Flush()
	return 0
}

func runInspect(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("inspect", stderr)
	workflowID := fs.String("workflow-id", "", "Workflow ID to inspect (required)")
	withTraces := fs.Bool("traces", false, "Include ordered execution trace events")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	serverURL := fs.String("server", defaultServer(), "Airlock HTTP API base URL")
	if code, done := parseFlags(fs, args); done {
		return code
	}

	wfID := strings.TrimSpace(*workflowID)
	if wfID == "" {
		fmt.Fprintln(stderr, "airlock inspect: --workflow-id is required")
		return 2
	}

	runPath := "/api/runs/" + url.PathEscape(wfID)
	endpoint, err := buildAPIURL(*serverURL, runPath, nil)
	if err != nil {
		fmt.Fprintf(stderr, "airlock inspect: %v\n", err)
		return 2
	}

	var detail api.RunDetailResponse
	if err := doJSON(http.MethodGet, endpoint, nil, &detail, http.StatusOK); err != nil {
		fmt.Fprintf(stderr, "airlock inspect: %v\n", err)
		return 1
	}

	var traces []trace.Event
	if *withTraces {
		traceEndpoint, err := buildAPIURL(*serverURL, runPath+"/traces", nil)
		if err != nil {
			fmt.Fprintf(stderr, "airlock inspect: %v\n", err)
			return 2
		}
		if err := doJSON(http.MethodGet, traceEndpoint, nil, &traces, http.StatusOK); err != nil {
			fmt.Fprintf(stderr, "airlock inspect traces: %v\n", err)
			return 1
		}
	}

	if *asJSON {
		var out any = detail
		if *withTraces {
			out = struct {
				Detail api.RunDetailResponse `json:"detail"`
				Traces []trace.Event         `json:"traces"`
			}{
				Detail: detail,
				Traces: traces,
			}
		}
		if err := writeIndentedJSON(stdout, out); err != nil {
			fmt.Fprintf(stderr, "airlock inspect: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	if detail.Run != nil {
		r := detail.Run
		fmt.Fprintf(stdout, "Workflow: %s\n", r.WorkflowID)
		fmt.Fprintf(stdout, "Repo:     %s#%d\n", r.Repo, r.IssueNumber)
		if r.IssueTitle != "" {
			fmt.Fprintf(stdout, "Title:    %s\n", r.IssueTitle)
		}
		fmt.Fprintf(stdout, "Status:   %s (round=%d, tokens=%d)\n", r.Status, r.RevisionRound, r.TotalTokens)
		if r.ErrorText != "" {
			fmt.Fprintf(stdout, "Error:    %s\n", r.ErrorText)
		}
	}
	if detail.Proposal != nil {
		p := detail.Proposal
		fmt.Fprintln(stdout)
		fmt.Fprintf(stdout, "Proposal [%s]: %s\n", p.Category, p.Summary)
		if len(p.SuggestedLabels) > 0 {
			fmt.Fprintf(stdout, "Labels:   %s\n", strings.Join(p.SuggestedLabels, ", "))
		}
		if len(p.Citations) > 0 {
			fmt.Fprintf(stdout, "Citations:\n")
			for _, cit := range p.Citations {
				fmt.Fprintf(stdout, "  - %s\n", cit)
			}
		}
		if p.DraftComment != "" {
			fmt.Fprintf(stdout, "Draft Comment:\n%s\n", p.DraftComment)
		}
	}
	if detail.Patch != nil {
		p := detail.Patch
		fmt.Fprintln(stdout)
		fmt.Fprintf(stdout, "Patch:    status=%s", p.Status)
		if p.RunnerBackend != "" {
			fmt.Fprintf(stdout, " backend=%s", p.RunnerBackend)
		}
		if p.Attempts > 0 {
			fmt.Fprintf(stdout, " attempts=%d", p.Attempts)
		}
		fmt.Fprintln(stdout)
		if p.Explanation != "" {
			fmt.Fprintf(stdout, "Summary:  %s\n", p.Explanation)
		}
		if p.FailureReason != "" {
			fmt.Fprintf(stdout, "Reason:   %s\n", p.FailureReason)
		}
		if len(p.TouchedFiles) > 0 {
			fmt.Fprintf(stdout, "Files:    %s\n", strings.Join(p.TouchedFiles, ", "))
		}
		if strings.TrimSpace(p.UnifiedDiff) != "" {
			fmt.Fprintf(stdout, "Diff:\n%s\n", strings.TrimRight(p.UnifiedDiff, "\r\n"))
		}
	}
	if detail.DraftPR != nil {
		pr := detail.DraftPR
		fmt.Fprintln(stdout)
		fmt.Fprintf(stdout, "Draft PR: #%d %s (%s -> %s)\n", pr.Number, pr.Title, pr.HeadBranch, pr.BaseBranch)
		if pr.HTMLURL != "" {
			fmt.Fprintf(stdout, "PR URL:   %s\n", pr.HTMLURL)
		}
	}
	if detail.Decision != nil {
		fmt.Fprintln(stdout)
		fmt.Fprintf(stdout, "Decision: action=%s reviewer=%s\n", detail.Decision.Action, detail.Decision.Reviewer)
		if detail.Decision.SkipPR {
			fmt.Fprintln(stdout, "Skip PR:  true")
		}
		if detail.Decision.Feedback != "" {
			fmt.Fprintf(stdout, "Feedback: %s\n", detail.Decision.Feedback)
		}
	}
	if *withTraces {
		fmt.Fprintln(stdout)
		fmt.Fprintf(stdout, "Traces (%d):\n", len(traces))
		for _, ev := range traces {
			label := ev.EventType
			if ev.ToolName != "" {
				label += " [" + ev.ToolName + "]"
			} else if ev.Model != "" {
				label += " [" + ev.Model + "]"
			}
			fmt.Fprintf(stdout, "  #%d %s %s", ev.StepIndex, ev.Stage, label)
			if ev.PromptTokens > 0 || ev.CompletionTokens > 0 {
				fmt.Fprintf(stdout, " (tokens=%d/%d)", ev.PromptTokens, ev.CompletionTokens)
			}
			if ev.ErrorText != "" {
				fmt.Fprintf(stdout, " err=%s", ev.ErrorText)
			}
			fmt.Fprintln(stdout)
		}
	}
	return 0
}

type decisionRequest struct {
	Action          string    `json:"action"`
	Reviewer        string    `json:"reviewer,omitempty"`
	Feedback        string    `json:"feedback,omitempty"`
	OverrideComment string    `json:"override_comment,omitempty"`
	OverrideLabels  *[]string `json:"override_labels,omitempty"`
	SkipPR          bool      `json:"skip_pr,omitempty"`
}

func runApprove(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("approve", stderr)
	workflowID := fs.String("workflow-id", "", "Workflow ID to approve (required)")
	comment := fs.String("comment", "", "Optional override comment body")
	labelsCSV := fs.String("labels", "", "Optional comma-separated override labels (pass \"\" to clear all labels)")
	skipPR := fs.Bool("skip-pr", false, "Post approved comment/labels only and skip creating a Draft PR")
	reviewer := fs.String("reviewer", "cli", "Reviewer identity recorded in audit trail")
	serverURL := fs.String("server", defaultServer(), "Airlock HTTP API base URL")
	if code, done := parseFlags(fs, args); done {
		return code
	}

	wfID := strings.TrimSpace(*workflowID)
	if wfID == "" {
		fmt.Fprintln(stderr, "airlock approve: --workflow-id is required")
		return 2
	}

	labelsSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "labels" {
			labelsSet = true
		}
	})

	payload := decisionRequest{
		Action:          workflow.ActionApprove,
		Reviewer:        strings.TrimSpace(*reviewer),
		OverrideComment: *comment,
		SkipPR:          *skipPR,
	}
	if labelsSet {
		// Omit override_labels unless --labels was explicitly passed so the server
		// keeps the proposal's suggested labels by default and clears them on "".
		parsed := splitLabelsCSV(*labelsCSV)
		payload.OverrideLabels = &parsed
	}

	return sendDecision("approve", *serverURL, wfID, payload, stdout, stderr)
}

func runReject(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("reject", stderr)
	workflowID := fs.String("workflow-id", "", "Workflow ID to reject (required)")
	feedback := fs.String("feedback", "", "Actionable reviewer feedback for revision round (required)")
	reviewer := fs.String("reviewer", "cli", "Reviewer identity recorded in audit trail")
	serverURL := fs.String("server", defaultServer(), "Airlock HTTP API base URL")
	if code, done := parseFlags(fs, args); done {
		return code
	}

	wfID := strings.TrimSpace(*workflowID)
	fb := strings.TrimSpace(*feedback)
	if wfID == "" || fb == "" {
		fmt.Fprintln(stderr, "airlock reject: --workflow-id and non-empty --feedback are required")
		return 2
	}

	payload := decisionRequest{
		Action:   workflow.ActionRejectWithFeedback,
		Reviewer: strings.TrimSpace(*reviewer),
		Feedback: fb,
	}
	return sendDecision("reject", *serverURL, wfID, payload, stdout, stderr)
}

func runCancel(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("cancel", stderr)
	workflowID := fs.String("workflow-id", "", "Workflow ID to cancel (required)")
	reviewer := fs.String("reviewer", "cli", "Reviewer identity recorded in audit trail")
	serverURL := fs.String("server", defaultServer(), "Airlock HTTP API base URL")
	if code, done := parseFlags(fs, args); done {
		return code
	}

	wfID := strings.TrimSpace(*workflowID)
	if wfID == "" {
		fmt.Fprintln(stderr, "airlock cancel: --workflow-id is required")
		return 2
	}

	payload := decisionRequest{
		Action:   workflow.ActionCancel,
		Reviewer: strings.TrimSpace(*reviewer),
	}
	return sendDecision("cancel", *serverURL, wfID, payload, stdout, stderr)
}

func sendDecision(cmdName, serverURL, wfID string, payload decisionRequest, stdout, stderr io.Writer) int {
	endpoint, err := buildAPIURL(serverURL, "/api/runs/"+url.PathEscape(wfID)+"/decision", nil)
	if err != nil {
		fmt.Fprintf(stderr, "airlock %s: %v\n", cmdName, err)
		return 2
	}

	var resp struct {
		WorkflowID string `json:"workflow_id"`
		Action     string `json:"action"`
		Signaled   bool   `json:"signaled"`
	}
	if err := doJSON(http.MethodPost, endpoint, payload, &resp, http.StatusAccepted, http.StatusOK); err != nil {
		fmt.Fprintf(stderr, "airlock %s: %v\n", cmdName, err)
		return 1
	}

	fmt.Fprintf(stdout, "decision signaled: workflow_id=%s action=%s\n", resp.WorkflowID, resp.Action)
	return 0
}

func runEvalCaseCmd(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("eval-case", stderr)
	caseFile := fs.String("case-file", "", "Path to eval case JSON file (required)")
	outputPath := fs.String("output", "", "Optional output JSON path (defaults to stdout)")
	autoDecision := fs.String("auto-decision", "", "Optional override: approve, cancel, or none")
	llmMode := fs.String("llm-mode", "", "Optional override: mock or live")
	enableCodeFix := fs.Bool("enable-code-fix", false, "Optional override: enable Stage 3 sandboxed code fix")
	sandboxMode := fs.String("sandbox-mode", "", "Optional override: docker, local, or auto")
	if code, done := parseFlags(fs, args); done {
		return code
	}

	if strings.TrimSpace(*caseFile) == "" {
		fmt.Fprintln(stderr, "airlock eval-case: --case-file is required")
		return 2
	}

	raw, err := os.ReadFile(*caseFile)
	if err != nil {
		fmt.Fprintf(stderr, "airlock eval-case: read case file %q: %v\n", *caseFile, err)
		return 1
	}
	var spec EvalCaseSpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		fmt.Fprintf(stderr, "airlock eval-case: decode case file %q: %v\n", *caseFile, err)
		return 1
	}

	cfg, err := config.LoadFromEnv()
	if err != nil {
		fmt.Fprintf(stderr, "airlock eval-case: load config: %v\n", err)
		return 1
	}

	var flagErr error
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "auto-decision":
			spec.AutoDecision = *autoDecision
		case "llm-mode":
			spec.LLMMode = *llmMode
		case "enable-code-fix":
			spec.EnableCodeFix = *enableCodeFix
			cfg.EnableCodeFix = *enableCodeFix
		case "sandbox-mode":
			mode := strings.ToLower(strings.TrimSpace(*sandboxMode))
			switch mode {
			case config.SandboxModeDocker, config.SandboxModeLocal, config.SandboxModeAuto:
				spec.SandboxMode = mode
				cfg.SandboxMode = mode
			default:
				flagErr = fmt.Errorf("invalid --sandbox-mode %q (expected docker, local, or auto)", *sandboxMode)
			}
		}
	})
	if flagErr != nil {
		fmt.Fprintf(stderr, "airlock eval-case: %v\n", flagErr)
		return 2
	}

	out, err := RunEvalCase(context.Background(), spec, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "airlock eval-case: %v\n", err)
		return 1
	}

	var buf bytes.Buffer
	if err := writeIndentedJSON(&buf, out); err != nil {
		fmt.Fprintf(stderr, "airlock eval-case: encode output: %v\n", err)
		return 1
	}

	if target := strings.TrimSpace(*outputPath); target != "" {
		if dir := filepath.Dir(target); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				fmt.Fprintf(stderr, "airlock eval-case: mkdir %q: %v\n", dir, err)
				return 1
			}
		}
		if err := os.WriteFile(target, buf.Bytes(), 0o600); err != nil {
			fmt.Fprintf(stderr, "airlock eval-case: write output %q: %v\n", target, err)
			return 1
		}
		return 0
	}

	_, _ = stdout.Write(buf.Bytes())
	return 0
}

func splitLabelsCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		lbl := strings.TrimSpace(part)
		if lbl != "" {
			out = append(out, lbl)
		}
	}
	return out
}

func buildAPIURL(base, escapedRelPath string, query url.Values) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(base), "/")
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid --server URL %q (expected http:// or https:// URL)", base)
	}
	baseRawPath := strings.TrimRight(u.EscapedPath(), "/")
	rawPath := baseRawPath + escapedRelPath
	unescapedPath, err := url.PathUnescape(rawPath)
	if err != nil {
		return "", fmt.Errorf("build request path %q: %w", rawPath, err)
	}
	u.Path = unescapedPath
	if rawPath != unescapedPath {
		u.RawPath = rawPath
	} else {
		u.RawPath = ""
	}
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	} else {
		u.RawQuery = ""
	}
	return u.String(), nil
}

func doJSON(method, endpoint string, reqBody any, out any, okStatuses ...int) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("encode request body: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequest(method, endpoint, bodyReader)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")

	httpClient := &http.Client{Timeout: defaultHTTPTimeout}
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, endpoint, err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBody))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}

	statusOK := false
	for _, code := range okStatuses {
		if resp.StatusCode == code {
			statusOK = true
			break
		}
	}
	if !statusOK {
		var errPayload struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &errPayload) == nil && strings.TrimSpace(errPayload.Error) != "" {
			return fmt.Errorf("server returned %d: %s", resp.StatusCode, errPayload.Error)
		}
		msg := strings.TrimSpace(string(data))
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return fmt.Errorf("server returned %d: %s", resp.StatusCode, msg)
	}

	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode response JSON: %w", err)
		}
	}
	return nil
}

func writeIndentedJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
