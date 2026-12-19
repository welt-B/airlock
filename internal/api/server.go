// Package api exposes Airlock's HTTP REST API, HMAC-SHA256 GitHub webhook
// receiver, Streamable HTTP MCP endpoints, and embedded vanilla HTML/CSS/JS
// Approval & Trace Console.
package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.temporal.io/api/enums/v1"
	"go.temporal.io/api/serviceerror"
	"go.temporal.io/sdk/client"

	"github.com/airlock-dev/airlock/internal/agent"
	"github.com/airlock-dev/airlock/internal/github"
	"github.com/airlock-dev/airlock/internal/mcp"
	"github.com/airlock-dev/airlock/internal/sandbox"
	"github.com/airlock-dev/airlock/internal/trace"
	"github.com/airlock-dev/airlock/internal/workflow"
)

//go:embed ui/index.html
var embeddedUI embed.FS

const (
	maxAPIBodyBytes        = 1 << 20 // 1 MiB
	maxWebhookBodyBytes    = 2 << 20 // 2 MiB
	signaturePrefix        = "sha256="
	defaultProviderTimeout = 5 * time.Second
	defaultIssueCacheTTL   = 15 * time.Second
	maxIssueCacheEntries   = 256
)

// ErrWorkflowAlreadyRunning indicates that Temporal rejected a start request
// because a workflow with the deterministic ID is already active (or completed
// under ALLOW_DUPLICATE_FAILED_ONLY). Webhook and trigger handlers treat this
// idempotently as HTTP 200 OK with already_running=true.
var ErrWorkflowAlreadyRunning = errors.New("api: workflow execution already running")

// WorkflowStarterSignaler decouples the HTTP layer from the concrete Temporal
// SDK client so handlers remain cleanly testable without a running server.
type WorkflowStarterSignaler interface {
	StartIssueWorkflow(ctx context.Context, workflowID string, in workflow.WorkflowInput) (runID string, err error)
	SignalApproval(ctx context.Context, workflowID string, dec workflow.ApprovalDecision) error
}

// TemporalStarterSignaler adapts a Temporal client.Client to WorkflowStarterSignaler.
type TemporalStarterSignaler struct {
	client    client.Client
	taskQueue string
}

// NewTemporalStarterSignaler wraps c so webhook and API triggers start
// IssueResolutionWorkflow with deterministic duplicate-suppression semantics.
func NewTemporalStarterSignaler(c client.Client, taskQueue string) WorkflowStarterSignaler {
	if strings.TrimSpace(taskQueue) == "" {
		taskQueue = workflow.TaskQueue
	}
	return &TemporalStarterSignaler{
		client:    c,
		taskQueue: taskQueue,
	}
}

// StartIssueWorkflow starts IssueResolutionWorkflow under workflowID. When a
// matching execution is already running or finished non-failed, it wraps and
// returns ErrWorkflowAlreadyRunning for idempotent handling.
func (t *TemporalStarterSignaler) StartIssueWorkflow(ctx context.Context, workflowID string, in workflow.WorkflowInput) (string, error) {
	if t == nil || t.client == nil {
		return "", fmt.Errorf("api: temporal client is not configured")
	}
	opts := client.StartWorkflowOptions{
		ID:                                       workflowID,
		TaskQueue:                                t.taskQueue,
		WorkflowIDReusePolicy:                    enums.WORKFLOW_ID_REUSE_POLICY_ALLOW_DUPLICATE_FAILED_ONLY,
		WorkflowIDConflictPolicy:                 enums.WORKFLOW_ID_CONFLICT_POLICY_FAIL,
		WorkflowExecutionErrorWhenAlreadyStarted: true,
	}
	run, err := t.client.ExecuteWorkflow(ctx, opts, workflow.IssueResolutionWorkflow, in)
	if err != nil {
		var alreadyStarted *serviceerror.WorkflowExecutionAlreadyStarted
		if errors.As(err, &alreadyStarted) {
			return "", fmt.Errorf("%w: %s", ErrWorkflowAlreadyRunning, workflowID)
		}
		return "", err
	}
	return run.GetRunID(), nil
}

// SignalApproval delivers dec to the workflow's HITL approval signal channel.
func (t *TemporalStarterSignaler) SignalApproval(ctx context.Context, workflowID string, dec workflow.ApprovalDecision) error {
	if t == nil || t.client == nil {
		return fmt.Errorf("api: temporal client is not configured")
	}
	err := t.client.SignalWorkflow(ctx, workflowID, "", workflow.SignalApprovalDecision, dec)
	if err != nil {
		var notFound *serviceerror.NotFound
		if errors.As(err, &notFound) {
			return fmt.Errorf("%w: %s", trace.ErrNotFound, workflowID)
		}
		return err
	}
	return nil
}

// DemoIssueSummary advertises selectable demo issues to the embedded Web UI.
type DemoIssueSummary struct {
	Number int      `json:"number"`
	Title  string   `json:"title"`
	Labels []string `json:"labels,omitempty"`
}

// ServerDeps supplies dependencies wired into NewServer.
type ServerDeps struct {
	Mode              string
	Trace             *trace.Service
	Provider          github.Provider
	ProviderTimeout   time.Duration
	IssueCacheTTL     time.Duration
	Workflows         WorkflowStarterSignaler
	WebhookSecret     string
	ApprovalTimeout   time.Duration
	MaxRevisionRounds int
	EnableCodeFix     bool
	MCPReadHandler    http.Handler
	MCPWriteHandler   http.Handler
	DemoIssues        []DemoIssueSummary
}

// RunDetailResponse combines persisted workflow state, parsed proposal, patch,
// decision, and Draft PR payloads, plus best-effort issue context from github.Provider.
type RunDetailResponse struct {
	Run      *trace.RunRecord           `json:"run"`
	Proposal *agent.TriageProposal      `json:"proposal,omitempty"`
	Patch    *sandbox.PatchProposal     `json:"patch,omitempty"`
	Decision *workflow.ApprovalDecision `json:"decision,omitempty"`
	DraftPR  *mcp.CreateDraftPROutput   `json:"draft_pr,omitempty"`
	Issue    *github.Issue              `json:"issue,omitempty"`
	Comments []github.Comment           `json:"comments"`
}

type triggerRunRequest struct {
	Repo          string `json:"repo"`
	IssueNumber   int    `json:"issue_number"`
	EnableCodeFix *bool  `json:"enable_code_fix,omitempty"`
}

type githubWebhookPayload struct {
	Action     string `json:"action"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
	Issue struct {
		Number int `json:"number"`
	} `json:"issue"`
}

type cachedIssue struct {
	issue     *github.Issue
	comments  []github.Comment
	expiresAt time.Time
}

type server struct {
	deps            ServerDeps
	uiHTML          []byte
	providerTimeout time.Duration
	issueCacheTTL   time.Duration
	cacheMu         sync.RWMutex
	issueCache      map[string]cachedIssue
}

// DeterministicWorkflowID maps repo ("owner/name") and issueNumber to the
// canonical Temporal workflow ID "airlock-<owner>__<repo>-<issue>".
func DeterministicWorkflowID(repo string, issueNumber int) string {
	trimmed := strings.ToLower(strings.TrimSpace(repo))
	parts := strings.SplitN(trimmed, "/", 2)
	if len(parts) == 2 {
		return fmt.Sprintf("airlock-%s__%s-%d", sanitizeIDSegment(parts[0]), sanitizeIDSegment(parts[1]), issueNumber)
	}
	return fmt.Sprintf("airlock-%s-%d", sanitizeIDSegment(trimmed), issueNumber)
}

func sanitizeIDSegment(seg string) string {
	var b strings.Builder
	b.Grow(len(seg))
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "unknown"
	}
	return out
}

// NewServer constructs Airlock's HTTP mux with REST API endpoints, HMAC-verified
// GitHub webhook ingestion, embedded Approval UI, and MCP Streamable HTTP routes.
func NewServer(deps ServerDeps) http.Handler {
	uiBytes, err := embeddedUI.ReadFile("ui/index.html")
	if err != nil {
		// Embedded asset is compiled in; panic only if the build itself broke.
		panic(fmt.Sprintf("api: read embedded ui/index.html: %v", err))
	}
	if deps.Mode == "" {
		deps.Mode = "demo"
	}
	providerTimeout := deps.ProviderTimeout
	if providerTimeout <= 0 {
		providerTimeout = defaultProviderTimeout
	}
	issueCacheTTL := deps.IssueCacheTTL
	if issueCacheTTL <= 0 && deps.Mode == "github" {
		issueCacheTTL = defaultIssueCacheTTL
	}
	s := &server{
		deps:            deps,
		uiHTML:          uiBytes,
		providerTimeout: providerTimeout,
		issueCacheTTL:   issueCacheTTL,
		issueCache:      make(map[string]cachedIssue),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleUI)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /api/demo/issues", s.handleDemoIssues)
	mux.HandleFunc("GET /api/runs", s.handleListRuns)
	mux.HandleFunc("POST /api/runs", s.handleTriggerRun)
	mux.HandleFunc("GET /api/runs/{workflow_id}", s.handleGetRun)
	mux.HandleFunc("GET /api/runs/{workflow_id}/traces", s.handleGetRunTraces)
	mux.HandleFunc("POST /api/runs/{workflow_id}/decision", s.handleDecision)
	mux.HandleFunc("POST /webhooks/github", s.handleGitHubWebhook)

	if deps.MCPReadHandler != nil {
		mux.Handle("/mcp/read", deps.MCPReadHandler)
	} else {
		mux.HandleFunc("/mcp/read", s.handleUnavailable("read MCP handler is not configured"))
	}
	if deps.MCPWriteHandler != nil {
		mux.Handle("/mcp/write", deps.MCPWriteHandler)
	} else {
		mux.HandleFunc("/mcp/write", s.handleUnavailable("write MCP handler is not configured"))
	}

	return mux
}

func (s *server) handleUI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.uiHTML)
}

func (s *server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
		"mode":   s.deps.Mode,
	})
}

func (s *server) handleDemoIssues(w http.ResponseWriter, _ *http.Request) {
	issues := s.deps.DemoIssues
	if issues == nil {
		issues = []DemoIssueSummary{}
	}
	repo := ""
	if s.deps.Mode == "demo" {
		repo = github.DemoRepoName
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"repo":            repo,
		"issues":          issues,
		"enable_code_fix": s.deps.EnableCodeFix,
	})
}

func (s *server) handleListRuns(w http.ResponseWriter, r *http.Request) {
	if s.deps.Trace == nil {
		writeError(w, http.StatusServiceUnavailable, "trace service is not configured")
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	limit := 0
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 0 {
			writeError(w, http.StatusBadRequest, "invalid limit query parameter")
			return
		}
		limit = parsed
	}
	runs, err := s.deps.Trace.ListRuns(r.Context(), status, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("list runs: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, runs)
}

func (s *server) handleTriggerRun(w http.ResponseWriter, r *http.Request) {
	body, err := readLimitedBody(r, maxAPIBodyBytes)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	var req triggerRunRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	req.Repo = strings.TrimSpace(req.Repo)
	if !isValidRepoSlug(req.Repo) {
		writeError(w, http.StatusBadRequest, "repo must be in valid owner/name format")
		return
	}
	if req.IssueNumber <= 0 {
		writeError(w, http.StatusBadRequest, "issue_number must be positive")
		return
	}
	enableCodeFix := s.deps.EnableCodeFix
	if req.EnableCodeFix != nil {
		enableCodeFix = *req.EnableCodeFix
	}
	s.startIssueWorkflow(w, r, req.Repo, req.IssueNumber, enableCodeFix)
}

func (s *server) handleGetRun(w http.ResponseWriter, r *http.Request) {
	if s.deps.Trace == nil {
		writeError(w, http.StatusServiceUnavailable, "trace service is not configured")
		return
	}
	wfID := strings.TrimSpace(r.PathValue("workflow_id"))
	if wfID == "" {
		writeError(w, http.StatusBadRequest, "workflow_id must not be empty")
		return
	}
	run, err := s.deps.Trace.GetRun(r.Context(), wfID)
	if err != nil {
		if errors.Is(err, trace.ErrNotFound) {
			writeError(w, http.StatusNotFound, "workflow run not found")
			return
		}
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("get run: %v", err))
		return
	}

	resp := RunDetailResponse{
		Run:      run,
		Comments: []github.Comment{},
	}
	if strings.TrimSpace(run.ProposalJSON) != "" {
		var prop agent.TriageProposal
		if err := json.Unmarshal([]byte(run.ProposalJSON), &prop); err == nil {
			resp.Proposal = &prop
		}
	}
	if strings.TrimSpace(run.PatchJSON) != "" {
		var patch sandbox.PatchProposal
		if err := json.Unmarshal([]byte(run.PatchJSON), &patch); err == nil {
			resp.Patch = &patch
		}
	}
	if strings.TrimSpace(run.DecisionJSON) != "" {
		var dec workflow.ApprovalDecision
		if err := json.Unmarshal([]byte(run.DecisionJSON), &dec); err == nil {
			resp.Decision = &dec
		}
	}
	if run.Status == trace.StatusCompleted {
		if events, err := s.deps.Trace.ListEvents(r.Context(), wfID); err == nil {
			for i := len(events) - 1; i >= 0; i-- {
				ev := events[i]
				if ev.EventType == "write_action" && ev.ToolName == mcp.ActionCreateDraftPR && ev.ErrorText == "" && strings.TrimSpace(ev.OutputJSON) != "" {
					var pr mcp.CreateDraftPROutput
					if json.Unmarshal([]byte(ev.OutputJSON), &pr) == nil {
						resp.DraftPR = &pr
					}
					break
				}
			}
		}
	}

	// Best-effort, timeout-bounded, TTL-cached enrichment from Provider so UI
	// renders full issue context without exhausting GitHub rate limits or hanging
	// goroutines when the remote tracker is slow.
	if s.deps.Provider != nil && run.Repo != "" && run.IssueNumber > 0 {
		iss, comments := s.fetchIssueContext(r.Context(), run.Repo, run.IssueNumber)
		if iss != nil {
			resp.Issue = iss
		}
		if comments != nil {
			resp.Comments = comments
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *server) fetchIssueContext(ctx context.Context, repo string, issueNumber int) (*github.Issue, []github.Comment) {
	cacheKey := fmt.Sprintf("%s#%d", repo, issueNumber)
	if s.issueCacheTTL > 0 {
		if iss, comments, ok := s.getCachedIssue(cacheKey); ok {
			return iss, comments
		}
	}

	pCtx, cancel := context.WithTimeout(ctx, s.providerTimeout)
	defer cancel()

	var (
		iss      *github.Issue
		comments []github.Comment
	)
	if fetched, err := s.deps.Provider.GetIssue(pCtx, repo, issueNumber); err == nil && fetched != nil {
		iss = cloneIssue(fetched)
		if fetched.Comments != nil {
			// Providers like DemoProvider already embed comments; skip the duplicate call.
			comments = append([]github.Comment(nil), fetched.Comments...)
		}
	}
	if comments == nil && pCtx.Err() == nil {
		if fetchedComments, err := s.deps.Provider.ListIssueComments(pCtx, repo, issueNumber); err == nil && fetchedComments != nil {
			comments = append([]github.Comment(nil), fetchedComments...)
		}
	}

	if s.issueCacheTTL > 0 && iss != nil {
		s.putCachedIssue(cacheKey, iss, comments)
	}
	return iss, comments
}

func (s *server) getCachedIssue(key string) (*github.Issue, []github.Comment, bool) {
	now := time.Now()
	s.cacheMu.RLock()
	entry, ok := s.issueCache[key]
	s.cacheMu.RUnlock()
	if !ok || !now.Before(entry.expiresAt) {
		return nil, nil, false
	}
	return cloneIssue(entry.issue), append([]github.Comment(nil), entry.comments...), true
}

func (s *server) putCachedIssue(key string, iss *github.Issue, comments []github.Comment) {
	now := time.Now()
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if len(s.issueCache) >= maxIssueCacheEntries {
		for k, v := range s.issueCache {
			if !now.Before(v.expiresAt) {
				delete(s.issueCache, k)
			}
		}
		if len(s.issueCache) >= maxIssueCacheEntries {
			for k := range s.issueCache {
				delete(s.issueCache, k)
				break
			}
		}
	}
	s.issueCache[key] = cachedIssue{
		issue:     cloneIssue(iss),
		comments:  append([]github.Comment(nil), comments...),
		expiresAt: now.Add(s.issueCacheTTL),
	}
}

func (s *server) invalidateIssueCache(repo string, issueNumber int) {
	if s.issueCacheTTL <= 0 || repo == "" || issueNumber <= 0 {
		return
	}
	key := fmt.Sprintf("%s#%d", repo, issueNumber)
	s.cacheMu.Lock()
	delete(s.issueCache, key)
	s.cacheMu.Unlock()
}

func cloneIssue(iss *github.Issue) *github.Issue {
	if iss == nil {
		return nil
	}
	cp := *iss
	if iss.Labels != nil {
		cp.Labels = append([]string(nil), iss.Labels...)
	}
	if iss.Comments != nil {
		cp.Comments = append([]github.Comment(nil), iss.Comments...)
	}
	return &cp
}

func (s *server) handleGetRunTraces(w http.ResponseWriter, r *http.Request) {
	if s.deps.Trace == nil {
		writeError(w, http.StatusServiceUnavailable, "trace service is not configured")
		return
	}
	wfID := strings.TrimSpace(r.PathValue("workflow_id"))
	if wfID == "" {
		writeError(w, http.StatusBadRequest, "workflow_id must not be empty")
		return
	}
	if _, err := s.deps.Trace.GetRun(r.Context(), wfID); err != nil {
		if errors.Is(err, trace.ErrNotFound) {
			writeError(w, http.StatusNotFound, "workflow run not found")
			return
		}
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("lookup run: %v", err))
		return
	}
	events, err := s.deps.Trace.ListEvents(r.Context(), wfID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("list trace events: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, events)
}

func (s *server) handleDecision(w http.ResponseWriter, r *http.Request) {
	if s.deps.Workflows == nil {
		writeError(w, http.StatusServiceUnavailable, "workflow client is not configured")
		return
	}
	wfID := strings.TrimSpace(r.PathValue("workflow_id"))
	if wfID == "" {
		writeError(w, http.StatusBadRequest, "workflow_id must not be empty")
		return
	}
	body, err := readLimitedBody(r, maxAPIBodyBytes)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	var dec workflow.ApprovalDecision
	if err := json.Unmarshal(body, &dec); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	dec.Action = strings.TrimSpace(dec.Action)
	dec.Reviewer = strings.TrimSpace(dec.Reviewer)
	switch dec.Action {
	case workflow.ActionApprove:
		// Preserve distinction between nil (keep proposal labels) and explicit [] (clear labels).
		if dec.OverrideLabels != nil {
			dec.OverrideLabels = mcp.NormalizeLabels(dec.OverrideLabels)
		}
	case workflow.ActionRejectWithFeedback:
		if strings.TrimSpace(dec.Feedback) == "" {
			writeError(w, http.StatusBadRequest, "feedback is required when action is reject_with_feedback")
			return
		}
	case workflow.ActionCancel:
	default:
		writeError(w, http.StatusBadRequest, "action must be one of: approve, reject_with_feedback, cancel")
		return
	}

	if err := s.deps.Workflows.SignalApproval(r.Context(), wfID, dec); err != nil {
		if errors.Is(err, trace.ErrNotFound) {
			writeError(w, http.StatusNotFound, "workflow run not found")
			return
		}
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("signal workflow: %v", err))
		return
	}
	if s.deps.Trace != nil && s.issueCacheTTL > 0 {
		if run, err := s.deps.Trace.GetRun(r.Context(), wfID); err == nil && run != nil {
			s.invalidateIssueCache(run.Repo, run.IssueNumber)
		}
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"workflow_id": wfID,
		"action":      dec.Action,
		"signaled":    true,
	})
}

func (s *server) handleGitHubWebhook(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(s.deps.WebhookSecret) == "" {
		writeError(w, http.StatusServiceUnavailable, "github webhook secret is not configured")
		return
	}
	body, err := readLimitedBody(r, maxWebhookBodyBytes)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "webhook payload too large")
		return
	}
	sigHeader := r.Header.Get("X-Hub-Signature-256")
	if !verifyGitHubSignature(s.deps.WebhookSecret, body, sigHeader) {
		writeError(w, http.StatusUnauthorized, "invalid webhook signature")
		return
	}

	eventType := strings.ToLower(strings.TrimSpace(r.Header.Get("X-GitHub-Event")))
	if eventType != "issues" {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"ignored": true,
			"reason":  "event",
		})
		return
	}

	var payload githubWebhookPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid webhook JSON payload")
		return
	}
	if strings.TrimSpace(payload.Action) != "opened" {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"ignored": true,
			"reason":  "action",
		})
		return
	}
	repo := strings.TrimSpace(payload.Repository.FullName)
	if !isValidRepoSlug(repo) || payload.Issue.Number <= 0 {
		writeError(w, http.StatusBadRequest, "webhook payload missing valid repository.full_name or issue.number")
		return
	}
	s.startIssueWorkflow(w, r, repo, payload.Issue.Number, s.deps.EnableCodeFix)
}

func (s *server) startIssueWorkflow(w http.ResponseWriter, r *http.Request, repo string, issueNumber int, enableCodeFix bool) {
	if s.deps.Workflows == nil {
		writeError(w, http.StatusServiceUnavailable, "workflow client is not configured")
		return
	}
	wfID := DeterministicWorkflowID(repo, issueNumber)
	in := workflow.WorkflowInput{
		Repo:              repo,
		IssueNumber:       issueNumber,
		ApprovalTimeout:   s.deps.ApprovalTimeout,
		MaxRevisionRounds: s.deps.MaxRevisionRounds,
		EnableCodeFix:     enableCodeFix,
	}
	runID, err := s.deps.Workflows.StartIssueWorkflow(r.Context(), wfID, in)
	if err != nil {
		if errors.Is(err, ErrWorkflowAlreadyRunning) {
			writeJSON(w, http.StatusOK, map[string]any{
				"workflow_id":     wfID,
				"already_running": true,
			})
			return
		}
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("start workflow: %v", err))
		return
	}
	s.invalidateIssueCache(repo, issueNumber)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"workflow_id":     wfID,
		"run_id":          runID,
		"already_running": false,
	})
}

func (s *server) handleUnavailable(msg string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusServiceUnavailable, msg)
	}
}

func verifyGitHubSignature(secret string, body []byte, sigHeader string) bool {
	if !strings.HasPrefix(sigHeader, signaturePrefix) {
		return false
	}
	hexSig := strings.TrimPrefix(sigHeader, signaturePrefix)
	gotMAC, err := hex.DecodeString(hexSig)
	if err != nil || len(gotMAC) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	wantMAC := mac.Sum(nil)
	return hmac.Equal(gotMAC, wantMAC)
}

func isValidRepoSlug(repo string) bool {
	parts := strings.Split(repo, "/")
	if len(parts) != 2 {
		return false
	}
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." || strings.Contains(seg, "..") {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
			if !ok {
				return false
			}
		}
	}
	return true
}

func readLimitedBody(r *http.Request, maxBytes int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("body exceeds %d bytes", maxBytes)
	}
	return data, nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
