package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/airlock-dev/airlock/internal/agent"
	"github.com/airlock-dev/airlock/internal/github"
	"github.com/airlock-dev/airlock/internal/mcp"
	"github.com/airlock-dev/airlock/internal/sandbox"
	"github.com/airlock-dev/airlock/internal/store"
	"github.com/airlock-dev/airlock/internal/trace"
	"github.com/airlock-dev/airlock/internal/workflow"
)

type startCall struct {
	workflowID string
	input      workflow.WorkflowInput
}

type signalCall struct {
	workflowID string
	decision   workflow.ApprovalDecision
}

type fakeWorkflows struct {
	mu      sync.Mutex
	started map[string]string
	starts  []startCall
	signals []signalCall
	sigErr  error
}

func newFakeWorkflows() *fakeWorkflows {
	return &fakeWorkflows{
		started: make(map[string]string),
	}
}

func (f *fakeWorkflows) StartIssueWorkflow(_ context.Context, workflowID string, in workflow.WorkflowInput) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts = append(f.starts, startCall{workflowID: workflowID, input: in})
	if _, exists := f.started[workflowID]; exists {
		return "", fmt.Errorf("duplicate %s: %w", workflowID, ErrWorkflowAlreadyRunning)
	}
	runID := fmt.Sprintf("run-%d", len(f.starts))
	f.started[workflowID] = runID
	return runID, nil
}

func (f *fakeWorkflows) SignalApproval(_ context.Context, workflowID string, dec workflow.ApprovalDecision) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sigErr != nil {
		return f.sigErr
	}
	f.signals = append(f.signals, signalCall{workflowID: workflowID, decision: dec})
	return nil
}

type stubProvider struct {
	mu           sync.Mutex
	issues       map[string]*github.Issue
	comments     map[string][]github.Comment
	getIssueFn   func(ctx context.Context, repo string, number int) (*github.Issue, error)
	getCalls     int
	commentCalls int
}

func (p *stubProvider) GetIssue(ctx context.Context, repo string, number int) (*github.Issue, error) {
	p.mu.Lock()
	p.getCalls++
	fn := p.getIssueFn
	p.mu.Unlock()
	if fn != nil {
		return fn(ctx, repo, number)
	}
	key := fmt.Sprintf("%s#%d", repo, number)
	p.mu.Lock()
	iss, ok := p.issues[key]
	p.mu.Unlock()
	if !ok {
		return nil, github.ErrNotFound
	}
	cp := *iss
	return &cp, nil
}

func (p *stubProvider) ListIssueComments(_ context.Context, repo string, number int) ([]github.Comment, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.commentCalls++
	key := fmt.Sprintf("%s#%d", repo, number)
	return append([]github.Comment(nil), p.comments[key]...), nil
}

func (p *stubProvider) ListClosedIssues(context.Context, string, int) ([]github.Issue, error) {
	return nil, nil
}

func (p *stubProvider) ListRepoLabels(context.Context, string) ([]string, error) {
	return []string{"bug", "cache"}, nil
}

func (p *stubProvider) ResolveRepoPath(context.Context, string) (string, error) {
	return "", errors.New("not implemented")
}

func (p *stubProvider) PostIssueComment(context.Context, string, int, string) (*github.Comment, error) {
	return nil, errors.New("not implemented")
}

func (p *stubProvider) AddIssueLabels(context.Context, string, int, []string) ([]string, error) {
	return nil, errors.New("not implemented")
}

func (p *stubProvider) CreateDraftPR(context.Context, github.CreateDraftPRRequest) (*github.PullRequest, error) {
	return nil, errors.New("not implemented")
}

func newTestTrace(t *testing.T) *trace.Service {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return trace.NewService(st)
}

func signGitHubBody(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestDeterministicWorkflowID(t *testing.T) {
	tests := []struct {
		repo  string
		issue int
		want  string
	}{
		{"acme/api", 42, "airlock-acme__api-42"},
		{"Acme/API", 42, "airlock-acme__api-42"},
		{"demo/ordergate", 1, "airlock-demo__ordergate-1"},
		{"my_org/my.repo-1", 7, "airlock-my_org__my.repo-1-7"},
	}
	for _, tc := range tests {
		if got := DeterministicWorkflowID(tc.repo, tc.issue); got != tc.want {
			t.Errorf("DeterministicWorkflowID(%q, %d) = %q, want %q", tc.repo, tc.issue, got, tc.want)
		}
	}
}

func TestAPI_TriggerInspectTracesAndApproveSignal(t *testing.T) {
	traceSvc := newTestTrace(t)
	fw := newFakeWorkflows()
	prov := &stubProvider{
		issues: map[string]*github.Issue{
			"demo/ordergate#1": {
				Number: 1,
				Title:  "Cache ttl == 0 expires immediately",
				Body:   "Steps to reproduce <script>alert(1)</script>",
				State:  "open",
				Author: "reporter",
				Labels: []string{"bug"},
			},
		},
		comments: map[string][]github.Comment{
			"demo/ordergate#1": {
				{ID: 10, Author: "alice", Body: "Confirmed on v1.2", CreatedAt: time.Now().UTC()},
			},
		},
	}

	mcpReadHit := false
	mcpWriteHit := false
	srv := NewServer(ServerDeps{
		Mode:      "demo",
		Trace:     traceSvc,
		Provider:  prov,
		Workflows: fw,
		DemoIssues: []DemoIssueSummary{
			{Number: 1, Title: "Cache ttl == 0 expires immediately", Labels: []string{"bug"}},
		},
		MCPReadHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			mcpReadHit = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("read-ok"))
		}),
		MCPWriteHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			mcpWriteHit = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("write-ok"))
		}),
	})

	// Health check
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want 200", rec.Code)
	}
	var health map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode /healthz: %v", err)
	}
	if health["status"] != "ok" || health["mode"] != "demo" {
		t.Fatalf("unexpected /healthz body: %+v", health)
	}

	// Embedded Web UI
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("GET / Content-Type = %q, want text/html", ct)
	}
	html := rec.Body.String()
	for _, want := range []string{"Airlock", "Approve &amp; Execute", "Reject with Feedback"} {
		if !strings.Contains(html, want) {
			t.Errorf("GET / HTML missing %q", want)
		}
	}

	// Demo issues endpoint
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/demo/issues", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/demo/issues status = %d, want 200", rec.Code)
	}

	// Trigger run validation error
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/runs", strings.NewReader(`{"repo":"../bad","issue_number":1}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid POST /api/runs status = %d, want 400", rec.Code)
	}

	// Trigger run success + idempotent duplicate
	body := `{"repo":"demo/ordergate","issue_number":1}`
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/runs", strings.NewReader(body)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /api/runs status = %d, want 202 (body: %s)", rec.Code, rec.Body.String())
	}
	var triggerResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &triggerResp); err != nil {
		t.Fatalf("decode trigger response: %v", err)
	}
	wfID := "airlock-demo__ordergate-1"
	if triggerResp["workflow_id"] != wfID || triggerResp["already_running"] != false {
		t.Fatalf("unexpected triggerResp: %+v", triggerResp)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/runs", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("duplicate POST /api/runs status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &triggerResp); err != nil {
		t.Fatalf("decode duplicate trigger response: %v", err)
	}
	if triggerResp["already_running"] != true {
		t.Fatalf("expected already_running=true, got %+v", triggerResp)
	}

	// Seed workflow run and trace events in SQLite
	proposal := agent.TriageProposal{
		Category:        "bug",
		Summary:         "ttl==0 is treated as expired immediately.",
		Citations:       []string{"file:pkg/cache/cache.go:42", "doc:docs/configuration.md"},
		SuggestedLabels: []string{"bug", "cache"},
		DraftComment:    "Confirmed bug in cache.go:42.",
		NeedsCodeFix:    true,
		FixPlan:         "Skip expiry when ttl == 0.",
	}
	propJSON, _ := json.Marshal(proposal)
	ctx := context.Background()
	if err := traceSvc.UpsertRun(ctx, trace.RunRecord{
		WorkflowID:   wfID,
		Repo:         "demo/ordergate",
		IssueNumber:  1,
		IssueTitle:   "Cache ttl == 0 expires immediately",
		Status:       trace.StatusAwaitingApproval,
		ProposalJSON: string(propJSON),
		TotalTokens:  512,
	}); err != nil {
		t.Fatalf("UpsertRun: %v", err)
	}
	if err := traceSvc.RecordEvent(ctx, trace.Event{
		WorkflowID: wfID, StepIndex: 2, Stage: "investigate", EventType: "llm_call", Model: "mock", PromptTokens: 120, CompletionTokens: 80, LatencyMs: 42,
	}); err != nil {
		t.Fatalf("RecordEvent 2: %v", err)
	}
	if err := traceSvc.RecordEvent(ctx, trace.Event{
		WorkflowID: wfID, StepIndex: 1, Stage: "investigate", EventType: "tool_call", ToolName: "search_code", LatencyMs: 7,
	}); err != nil {
		t.Fatalf("RecordEvent 1: %v", err)
	}

	// List runs with status filter
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/runs?status=AWAITING_APPROVAL", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/runs status = %d, want 200", rec.Code)
	}
	var runs []trace.RunRecord
	if err := json.Unmarshal(rec.Body.Bytes(), &runs); err != nil {
		t.Fatalf("decode /api/runs: %v", err)
	}
	if len(runs) != 1 || runs[0].WorkflowID != wfID {
		t.Fatalf("unexpected filtered runs: %+v", runs)
	}

	// Empty status filter miss returns [] not null
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/runs?status=COMPLETED", nil))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("expected 200 [], got %d %q", rec.Code, rec.Body.String())
	}

	// Inspect run detail + 404
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/runs/does-not-exist", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing run status = %d, want 404", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/runs/"+wfID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/runs/{id} status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var detail RunDetailResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode run detail: %v", err)
	}
	if detail.Run == nil || detail.Run.WorkflowID != wfID {
		t.Fatalf("unexpected detail.Run: %+v", detail.Run)
	}
	if detail.Proposal == nil || detail.Proposal.Category != "bug" {
		t.Fatalf("unexpected detail.Proposal: %+v", detail.Proposal)
	}
	if detail.Issue == nil || !strings.Contains(detail.Issue.Body, "<script>") {
		t.Fatalf("unexpected detail.Issue: %+v", detail.Issue)
	}
	if len(detail.Comments) != 1 || detail.Comments[0].Author != "alice" {
		t.Fatalf("unexpected detail.Comments: %+v", detail.Comments)
	}

	// Ordered trace events
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/runs/"+wfID+"/traces", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/runs/{id}/traces status = %d, want 200", rec.Code)
	}
	var events []trace.Event
	if err := json.Unmarshal(rec.Body.Bytes(), &events); err != nil {
		t.Fatalf("decode traces: %v", err)
	}
	if len(events) != 2 || events[0].StepIndex != 1 || events[1].StepIndex != 2 {
		t.Fatalf("expected events ordered by step_index [1,2], got %+v", events)
	}

	// Decision: invalid action -> 400
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/runs/"+wfID+"/decision", strings.NewReader(`{"action":"auto_merge"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid decision status = %d, want 400", rec.Code)
	}

	// Decision: reject_with_feedback missing feedback -> 400
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/runs/"+wfID+"/decision", strings.NewReader(`{"action":"reject_with_feedback","feedback":"   "}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty feedback reject status = %d, want 400", rec.Code)
	}
	if len(fw.signals) != 0 {
		t.Fatalf("invalid decisions must not signal workflow, got %d signals", len(fw.signals))
	}

	// Decision: valid approve with override_comment and explicit empty override_labels: []
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/runs/"+wfID+"/decision",
		strings.NewReader(`{"action":"approve","reviewer":"bob","override_comment":"Approved edit","override_labels":[]}`)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("valid approve status = %d, want 202 (body: %s)", rec.Code, rec.Body.String())
	}
	if len(fw.signals) != 1 {
		t.Fatalf("expected 1 signal, got %d", len(fw.signals))
	}
	sig := fw.signals[0]
	if sig.workflowID != wfID || sig.decision.Action != workflow.ActionApprove ||
		sig.decision.Reviewer != "bob" || sig.decision.OverrideComment != "Approved edit" ||
		sig.decision.OverrideLabels == nil || len(sig.decision.OverrideLabels) != 0 {
		t.Fatalf("unexpected delivered signal: %+v (OverrideLabels nil=%v)", sig, sig.decision.OverrideLabels == nil)
	}

	// Verify /mcp/read and /mcp/write mounts
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp/read", nil))
	if !mcpReadHit || rec.Code != http.StatusOK {
		t.Fatalf("/mcp/read not routed properly: hit=%v code=%d", mcpReadHit, rec.Code)
	}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp/write", nil))
	if !mcpWriteHit || rec.Code != http.StatusOK {
		t.Fatalf("/mcp/write not routed properly: hit=%v code=%d", mcpWriteHit, rec.Code)
	}
}

func TestWebhook_HMACAndIdempotentTrigger(t *testing.T) {
	const secret = "top-secret-hmac-key"
	fw := newFakeWorkflows()

	// Unconfigured WebhookSecret must fail closed (503) rather than skipping HMAC.
	unconfiguredSrv := NewServer(ServerDeps{
		Mode:      "github",
		Trace:     newTestTrace(t),
		Workflows: fw,
	})
	payloadOpened := []byte(`{"action":"opened","repository":{"full_name":"acme/api"},"issue":{"number":42}}`)
	req := httptest.NewRequest(http.MethodPost, "/webhooks/github", bytes.NewReader(payloadOpened))
	req.Header.Set("X-GitHub-Event", "issues")
	rec := httptest.NewRecorder()
	unconfiguredSrv.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unset webhook secret status = %d, want 503", rec.Code)
	}

	srv := NewServer(ServerDeps{
		Mode:          "github",
		Trace:         newTestTrace(t),
		Workflows:     fw,
		WebhookSecret: secret,
	})

	// 1a. Missing signature -> 401
	req = httptest.NewRequest(http.MethodPost, "/webhooks/github", bytes.NewReader(payloadOpened))
	req.Header.Set("X-GitHub-Event", "issues")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing signature status = %d, want 401", rec.Code)
	}

	// 1b. Wrong signature -> 401
	req = httptest.NewRequest(http.MethodPost, "/webhooks/github", bytes.NewReader(payloadOpened))
	req.Header.Set("X-GitHub-Event", "issues")
	req.Header.Set("X-Hub-Signature-256", "sha256="+strings.Repeat("0", 64))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong signature status = %d, want 401", rec.Code)
	}

	// 1c. Malformed signature without sha256= prefix -> 401
	req = httptest.NewRequest(http.MethodPost, "/webhooks/github", bytes.NewReader(payloadOpened))
	req.Header.Set("X-GitHub-Event", "issues")
	req.Header.Set("X-Hub-Signature-256", strings.TrimPrefix(signGitHubBody(secret, payloadOpened), "sha256="))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing sha256= prefix status = %d, want 401", rec.Code)
	}

	// 2a. Non-issues event ignored -> 202
	pingBody := []byte(`{"zen":"Keep it logically awesome."}`)
	req = httptest.NewRequest(http.MethodPost, "/webhooks/github", bytes.NewReader(pingBody))
	req.Header.Set("X-GitHub-Event", "ping")
	req.Header.Set("X-Hub-Signature-256", signGitHubBody(secret, pingBody))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("ping event status = %d, want 202", rec.Code)
	}

	// 2b. issues action=edited ignored -> 202, zero workflows started
	editedBody := []byte(`{"action":"edited","repository":{"full_name":"acme/api"},"issue":{"number":42}}`)
	req = httptest.NewRequest(http.MethodPost, "/webhooks/github", bytes.NewReader(editedBody))
	req.Header.Set("X-GitHub-Event", "issues")
	req.Header.Set("X-Hub-Signature-256", signGitHubBody(secret, editedBody))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("issues.edited status = %d, want 202", rec.Code)
	}
	var ignoredResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &ignoredResp); err != nil {
		t.Fatalf("decode ignored resp: %v", err)
	}
	if ignoredResp["ignored"] != true {
		t.Fatalf("expected ignored=true, got %+v", ignoredResp)
	}
	if len(fw.starts) != 0 {
		t.Fatalf("expected zero workflows started before issues.opened, got %d", len(fw.starts))
	}

	// 2c. Oversized body (>2 MiB) -> 413
	huge := bytes.Repeat([]byte("a"), maxWebhookBodyBytes+1)
	req = httptest.NewRequest(http.MethodPost, "/webhooks/github", io.NopCloser(bytes.NewReader(huge)))
	req.Header.Set("X-GitHub-Event", "issues")
	req.Header.Set("X-Hub-Signature-256", signGitHubBody(secret, huge))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized webhook status = %d, want 413", rec.Code)
	}

	// 3. Valid signed issues.opened delivered twice -> identical WorkflowID, 202 then 200 already_running:true
	sig := signGitHubBody(secret, payloadOpened)
	req = httptest.NewRequest(http.MethodPost, "/webhooks/github", bytes.NewReader(payloadOpened))
	req.Header.Set("X-GitHub-Event", "issues")
	req.Header.Set("X-Hub-Signature-256", sig)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("first issues.opened status = %d, want 202 (body: %s)", rec.Code, rec.Body.String())
	}
	var firstResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &firstResp); err != nil {
		t.Fatalf("decode firstResp: %v", err)
	}
	if firstResp["workflow_id"] != "airlock-acme__api-42" || firstResp["already_running"] != false {
		t.Fatalf("unexpected firstResp: %+v", firstResp)
	}

	req = httptest.NewRequest(http.MethodPost, "/webhooks/github", bytes.NewReader(payloadOpened))
	req.Header.Set("X-GitHub-Event", "issues")
	req.Header.Set("X-Hub-Signature-256", sig)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("duplicate issues.opened status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var secondResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &secondResp); err != nil {
		t.Fatalf("decode secondResp: %v", err)
	}
	if secondResp["workflow_id"] != "airlock-acme__api-42" || secondResp["already_running"] != true {
		t.Fatalf("unexpected secondResp: %+v", secondResp)
	}

	if len(fw.starts) != 2 {
		t.Fatalf("expected 2 start attempts, got %d", len(fw.starts))
	}
	for i, s := range fw.starts {
		if s.workflowID != "airlock-acme__api-42" {
			t.Errorf("start[%d].workflowID = %q, want %q", i, s.workflowID, "airlock-acme__api-42")
		}
		if s.input.Repo != "acme/api" || s.input.IssueNumber != 42 {
			t.Errorf("start[%d].input = %+v, want acme/api#42", i, s.input)
		}
	}
}

func TestAPI_ProviderEnrichmentCacheTimeoutAndNoDuplicateComments(t *testing.T) {
	ctx := context.Background()

	// 1. In github mode, repeated GET /api/runs/{id} hits the TTL cache instead of
	// calling GitHub twice, and POST /decision invalidates that cache entry.
	traceSvc := newTestTrace(t)
	fw := newFakeWorkflows()
	wfID := DeterministicWorkflowID("acme/api", 9)
	if err := traceSvc.UpsertRun(ctx, trace.RunRecord{
		WorkflowID:  wfID,
		Repo:        "acme/api",
		IssueNumber: 9,
		IssueTitle:  "Rate limiter stall",
		Status:      trace.StatusAwaitingApproval,
	}); err != nil {
		t.Fatalf("UpsertRun: %v", err)
	}
	prov := &stubProvider{
		issues: map[string]*github.Issue{
			"acme/api#9": {
				Number: 9,
				Title:  "Rate limiter stall",
				Body:   "Details",
				State:  "open",
			},
		},
		comments: map[string][]github.Comment{
			"acme/api#9": {{ID: 1, Author: "alice", Body: "repro confirmed"}},
		},
	}
	srv := NewServer(ServerDeps{
		Mode:          "github",
		Trace:         traceSvc,
		Provider:      prov,
		Workflows:     fw,
		IssueCacheTTL: 5 * time.Second,
	})

	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/runs/"+wfID, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET #%d status = %d, want 200", i+1, rec.Code)
		}
	}
	if prov.getCalls != 1 || prov.commentCalls != 1 {
		t.Fatalf("expected 1 GetIssue and 1 ListIssueComments (cache hit), got get=%d comments=%d", prov.getCalls, prov.commentCalls)
	}

	// Decision invalidates cache so next GET refreshes issue context.
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/runs/"+wfID+"/decision",
		strings.NewReader(`{"action":"approve","reviewer":"bob"}`)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST decision status = %d, want 202", rec.Code)
	}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/runs/"+wfID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("post-decision GET status = %d, want 200", rec.Code)
	}
	if prov.getCalls != 2 || prov.commentCalls != 2 {
		t.Fatalf("expected cache invalidation after decision (get=2, comments=2), got get=%d comments=%d", prov.getCalls, prov.commentCalls)
	}

	// 2. When GetIssue already embeds Comments (non-nil, e.g. DemoProvider),
	// ListIssueComments must not be called redundantly.
	embeddedProv := &stubProvider{
		issues: map[string]*github.Issue{
			"demo/ordergate#2": {
				Number:   2,
				Title:    "Embedded comments",
				Comments: []github.Comment{{ID: 7, Author: "demo", Body: "embedded"}},
			},
		},
	}
	wfDemo := DeterministicWorkflowID("demo/ordergate", 2)
	if err := traceSvc.UpsertRun(ctx, trace.RunRecord{
		WorkflowID:  wfDemo,
		Repo:        "demo/ordergate",
		IssueNumber: 2,
		Status:      trace.StatusAwaitingApproval,
	}); err != nil {
		t.Fatalf("UpsertRun demo: %v", err)
	}
	demoSrv := NewServer(ServerDeps{
		Mode:     "demo",
		Trace:    traceSvc,
		Provider: embeddedProv,
	})
	rec = httptest.NewRecorder()
	demoSrv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/runs/"+wfDemo, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("demo GET status = %d, want 200", rec.Code)
	}
	var detail RunDetailResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode demo detail: %v", err)
	}
	if len(detail.Comments) != 1 || detail.Comments[0].Author != "demo" {
		t.Fatalf("unexpected embedded comments: %+v", detail.Comments)
	}
	if embeddedProv.commentCalls != 0 {
		t.Fatalf("expected 0 duplicate ListIssueComments calls, got %d", embeddedProv.commentCalls)
	}

	// 3. Slow/hanging provider is bounded by ProviderTimeout and returns 200 with persisted run.
	hangingProv := &stubProvider{
		getIssueFn: func(ctx context.Context, _ string, _ int) (*github.Issue, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	timeoutSrv := NewServer(ServerDeps{
		Mode:            "github",
		Trace:           traceSvc,
		Provider:        hangingProv,
		ProviderTimeout: 40 * time.Millisecond,
	})
	start := time.Now()
	rec = httptest.NewRecorder()
	timeoutSrv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/runs/"+wfID, nil))
	elapsed := time.Since(start)
	if rec.Code != http.StatusOK {
		t.Fatalf("timeout GET status = %d, want 200", rec.Code)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("expected bounded provider enrichment timeout, took %v", elapsed)
	}
	if hangingProv.commentCalls != 0 {
		t.Fatalf("expected ListIssueComments skipped after GetIssue timeout, got %d", hangingProv.commentCalls)
	}
}

func TestAPI_UIIncludesClickableCitationsAndSafePolling(t *testing.T) {
	srv := NewServer(ServerDeps{
		Mode:  "github",
		Trace: newTestTrace(t),
	})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rec.Code)
	}
	html := rec.Body.String()
	for _, want := range []string{
		`<button type="button" class="cite-chip`,
		`data-cite="`,
		`safeGitHubCitationURL`,
		`https://github.com/`,
		`"-L"`,
		`replace(/:\d+(?:-\d+)?$/, "")`,
		`workflow_id === state.selectedID`,
		`preserveGateMsg`,
		`detailLoadError`,
		`TERMINAL_STATUSES`,
		`triggerCodeFix`,
		`draftCreatePR`,
		`skip_pr`,
		`TESTING_FIX`,
		`renderUnifiedDiff`,
		`escapeHtml(line)`,
		`diff-add`,
		`diff-del`,
		`diff-hunk`,
		`safePRURL`,
		`Create Draft PR`,
		`Enable Sandboxed Code Fix`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("GET / HTML missing %q", want)
		}
	}
}

func TestAPI_CodeFixTriggerPatchDraftPRAndSkipPR(t *testing.T) {
	traceSvc := newTestTrace(t)
	fw := newFakeWorkflows()
	srv := NewServer(ServerDeps{
		Mode:          "demo",
		Trace:         traceSvc,
		Workflows:     fw,
		EnableCodeFix: true,
	})

	// /api/demo/issues advertises server default enable_code_fix.
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/demo/issues", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/demo/issues status = %d, want 200", rec.Code)
	}
	var demoResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &demoResp); err != nil {
		t.Fatalf("decode /api/demo/issues: %v", err)
	}
	if demoResp["enable_code_fix"] != true {
		t.Fatalf("expected enable_code_fix=true in /api/demo/issues, got %+v", demoResp)
	}

	// Explicit false overrides server default true; omitted inherits true.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/runs", strings.NewReader(`{"repo":"demo/ordergate","issue_number":1,"enable_code_fix":false}`)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /api/runs false status = %d, want 202", rec.Code)
	}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/runs", strings.NewReader(`{"repo":"demo/ordergate","issue_number":2}`)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /api/runs default status = %d, want 202", rec.Code)
	}
	if fw.starts[0].input.EnableCodeFix != false || fw.starts[1].input.EnableCodeFix != true {
		t.Fatalf("unexpected EnableCodeFix forwarding: start0=%v start1=%v", fw.starts[0].input.EnableCodeFix, fw.starts[1].input.EnableCodeFix)
	}

	// GET /api/runs/{id} decodes PatchJSON and latest create_draft_pr write event.
	wfID := DeterministicWorkflowID("demo/ordergate", 1)
	ctx := context.Background()
	patchJSON, _ := json.Marshal(sandbox.PatchProposal{
		Status:        sandbox.PatchStatusVerified,
		Explanation:   "Skip expiry when ttl <= 0",
		UnifiedDiff:   "--- a/pkg/cache/ttl.go\n+++ b/pkg/cache/ttl.go\n@@ -1 +1 @@\n-if ttl < 0 {\n+if ttl <= 0 {",
		TestOutput:    "ok demo/ordergate/pkg/cache",
		RunnerBackend: sandbox.RunnerBackendLocal,
		TouchedFiles:  []string{"pkg/cache/ttl.go", "pkg/cache/ttl_test.go"},
		Attempts:      1,
	})
	prOutJSON, _ := json.Marshal(mcp.CreateDraftPROutput{
		Number:     7,
		Title:      "Fix #1: cache ttl",
		HeadBranch: "airlock/issue-1",
		BaseBranch: "main",
		HTMLURL:    "demo://demo/ordergate/pull/7",
		Draft:      true,
	})
	if err := traceSvc.UpsertRun(ctx, trace.RunRecord{
		WorkflowID:  wfID,
		Repo:        "demo/ordergate",
		IssueNumber: 1,
		IssueTitle:  "cache ttl",
		Status:      trace.StatusCompleted,
		PatchJSON:   string(patchJSON),
	}); err != nil {
		t.Fatalf("UpsertRun: %v", err)
	}
	if err := traceSvc.RecordEvent(ctx, trace.Event{
		WorkflowID: wfID,
		StepIndex:  5,
		Stage:      "write_action",
		EventType:  "write_action",
		ToolName:   mcp.ActionCreateDraftPR,
		OutputJSON: string(prOutJSON),
	}); err != nil {
		t.Fatalf("RecordEvent create_draft_pr: %v", err)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/runs/"+wfID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/runs/{id} status = %d, want 200", rec.Code)
	}
	var detail RunDetailResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detail.Patch == nil || detail.Patch.Status != sandbox.PatchStatusVerified || detail.Patch.RunnerBackend != sandbox.RunnerBackendLocal {
		t.Fatalf("unexpected detail.Patch: %+v", detail.Patch)
	}
	if detail.DraftPR == nil || detail.DraftPR.Number != 7 || detail.DraftPR.HTMLURL != "demo://demo/ordergate/pull/7" {
		t.Fatalf("unexpected detail.DraftPR: %+v", detail.DraftPR)
	}

	// Decision forwards skip_pr: true.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/runs/"+wfID+"/decision",
		strings.NewReader(`{"action":"approve","reviewer":"alice","skip_pr":true}`)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST decision skip_pr status = %d, want 202", rec.Code)
	}
	if len(fw.signals) != 1 || !fw.signals[0].decision.SkipPR {
		t.Fatalf("expected SkipPR=true delivered in signal, got %+v", fw.signals)
	}
}
