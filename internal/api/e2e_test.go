package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"go.temporal.io/sdk/client"
	temporallog "go.temporal.io/sdk/log"
	"go.temporal.io/sdk/testsuite"

	"github.com/airlock-dev/airlock/internal/agent"
	"github.com/airlock-dev/airlock/internal/github"
	"github.com/airlock-dev/airlock/internal/llm"
	"github.com/airlock-dev/airlock/internal/mcp"
	"github.com/airlock-dev/airlock/internal/rag"
	"github.com/airlock-dev/airlock/internal/sandbox"
	"github.com/airlock-dev/airlock/internal/store"
	"github.com/airlock-dev/airlock/internal/trace"
	"github.com/airlock-dev/airlock/internal/workflow"
)

type inProcessRun struct {
	sigCh    chan workflow.ApprovalDecision
	cancelCh chan struct{}
	doneCh   chan struct{}

	mu         sync.Mutex
	err        error
	gateStatus trace.RunStatus
}

// inProcessTemporalBridge executes the real workflow.IssueResolutionWorkflow and
// workflow.Activities inside Temporal's testsuite.WorkflowTestSuite so HTTP
// endpoints can be exercised end-to-end without an external Temporal server.
type inProcessTemporalBridge struct {
	acts *workflow.Activities

	mu     sync.Mutex
	runs   map[string]*inProcessRun
	closed bool
	wg     sync.WaitGroup
}

func newInProcessTemporalBridge(t *testing.T, acts *workflow.Activities) *inProcessTemporalBridge {
	t.Helper()
	b := &inProcessTemporalBridge{
		acts: acts,
		runs: make(map[string]*inProcessRun),
	}
	t.Cleanup(func() {
		b.mu.Lock()
		b.closed = true
		for _, r := range b.runs {
			select {
			case <-r.cancelCh:
			default:
				close(r.cancelCh)
			}
		}
		b.mu.Unlock()
		b.wg.Wait()
	})
	return b
}

func (b *inProcessTemporalBridge) StartIssueWorkflow(_ context.Context, workflowID string, in workflow.WorkflowInput) (string, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return "", fmt.Errorf("e2e bridge closed")
	}
	if _, exists := b.runs[workflowID]; exists {
		b.mu.Unlock()
		return "", fmt.Errorf("%w: %s", ErrWorkflowAlreadyRunning, workflowID)
	}
	run := &inProcessRun{
		sigCh:    make(chan workflow.ApprovalDecision, 1),
		cancelCh: make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
	b.runs[workflowID] = run
	b.wg.Add(1)
	b.mu.Unlock()

	go func() {
		defer b.wg.Done()
		defer close(run.doneCh)

		var suite testsuite.WorkflowTestSuite
		suite.SetLogger(temporallog.NewStructuredLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))

		env := suite.NewTestWorkflowEnvironment()
		env.SetTestTimeout(2 * time.Minute)
		env.SetStartWorkflowOptions(client.StartWorkflowOptions{
			ID: workflowID,
		})
		env.RegisterWorkflow(workflow.IssueResolutionWorkflow)
		env.RegisterActivity(b.acts)

		// Poll virtual time (2s increments) until Stage 1-3 finish and the
		// workflow pauses at AWAITING_APPROVAL, without blocking the Temporal
		// test loop while long-running sandbox tests are still executing.
		var pollForGate func()
		pollForGate = func() {
			if env.IsWorkflowCompleted() {
				return
			}
			if val, err := env.QueryWorkflow(workflow.QueryWorkflowState); err == nil {
				var snap workflow.WorkflowStateSnapshot
				if err := val.Get(&snap); err == nil {
					if snap.Status == trace.StatusInvestigating || snap.Status == trace.StatusTestingFix {
						env.RegisterDelayedCallback(pollForGate, 2*time.Second)
						return
					}
					run.mu.Lock()
					run.gateStatus = snap.Status
					run.mu.Unlock()
				}
			}
			select {
			case dec := <-run.sigCh:
				env.SignalWorkflow(workflow.SignalApprovalDecision, dec)
			case <-run.cancelCh:
				return
			}
		}
		env.RegisterDelayedCallback(pollForGate, 2*time.Second)

		env.ExecuteWorkflow(workflow.IssueResolutionWorkflow, in)
		if err := env.GetWorkflowError(); err != nil {
			run.mu.Lock()
			run.err = err
			run.mu.Unlock()
		}
	}()

	return "inproc-" + workflowID, nil
}

func (b *inProcessTemporalBridge) SignalApproval(ctx context.Context, workflowID string, dec workflow.ApprovalDecision) error {
	b.mu.Lock()
	run, ok := b.runs[workflowID]
	b.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: %s", trace.ErrNotFound, workflowID)
	}
	select {
	case run.sigCh <- dec:
		return nil
	case <-run.doneCh:
		return fmt.Errorf("workflow %s already finished before receiving signal", workflowID)
	case <-run.cancelCh:
		return fmt.Errorf("e2e bridge shutting down")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *inProcessTemporalBridge) waitCompleted(t *testing.T, workflowID string) {
	t.Helper()
	b.mu.Lock()
	run, ok := b.runs[workflowID]
	b.mu.Unlock()
	if !ok {
		t.Fatalf("unknown workflow %q", workflowID)
	}
	select {
	case <-run.doneCh:
	case <-time.After(60 * time.Second):
		t.Fatalf("timed out waiting for workflow %q goroutine to exit", workflowID)
	}
	run.mu.Lock()
	wfErr := run.err
	gateStatus := run.gateStatus
	run.mu.Unlock()
	if gateStatus != trace.StatusAwaitingApproval {
		t.Fatalf("workflow %q gate status = %q, want %q", workflowID, gateStatus, trace.StatusAwaitingApproval)
	}
	if wfErr != nil {
		t.Fatalf("workflow %q failed: %v", workflowID, wfErr)
	}
}

type e2eStack struct {
	server   *httptest.Server
	store    *store.Store
	provider *github.DemoProvider
	bridge   *inProcessTemporalBridge
}

func newE2EStack(t *testing.T) *e2eStack {
	t.Helper()
	tmpDir := t.TempDir()

	st, err := store.Open(filepath.Join(tmpDir, "airlock.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	traceSvc := trace.NewService(st)
	demoProv, err := github.NewDemoProvider(
		st,
		filepath.Join("..", "..", "demo", "issues", "seed_issues.json"),
		filepath.Join("..", "..", "demo", "repo"),
		filepath.Join(tmpDir, "ordergate"),
	)
	if err != nil {
		t.Fatalf("github.NewDemoProvider: %v", err)
	}

	repoPath, err := demoProv.ResolveRepoPath(context.Background(), github.DemoRepoName)
	if err != nil {
		t.Fatalf("ResolveRepoPath: %v", err)
	}

	mockLLM := llm.NewRuleBasedDemoMock()
	ragEngine := rag.NewEngine(st, mockLLM)
	tokenMgr := mcp.NewTokenManager(st, []byte("e2e-test-approval-token-secret-32"))

	readSrv := mcp.NewReadServer(github.DemoRepoName, repoPath, ragEngine)
	writeSrv := mcp.NewWriteServer(demoProv, tokenMgr)
	readHandler, writeHandler := mcp.NewStreamableHTTPHandlers(readSrv, writeSrv)

	investigator := agent.NewInvestigator(mockLLM, traceSvc, agent.BudgetConfig{
		MaxSteps:           8,
		MaxTotalTokens:     32000,
		MaxToolOutputBytes: 12000,
		MaxContextTokens:   16000,
		MaxAutoRepairs:     2,
	})
	fixer := agent.NewFixer(mockLLM, sandbox.NewLocalProcessRunner(60*time.Second), traceSvc)
	acts := workflow.NewActivities(workflow.ActivityDeps{
		Provider:       demoProv,
		RAG:            ragEngine,
		Investigator:   investigator,
		Fixer:          fixer,
		TokenManager:   tokenMgr,
		Trace:          traceSvc,
		WriteTokenTTL:  5 * time.Minute,
		MaxFixAttempts: 3,
	})

	bridge := newInProcessTemporalBridge(t, acts)
	handler := NewServer(ServerDeps{
		Mode:              "demo",
		Trace:             traceSvc,
		Provider:          demoProv,
		Workflows:         bridge,
		ApprovalTimeout:   72 * time.Hour,
		MaxRevisionRounds: 3,
		MCPReadHandler:    readHandler,
		MCPWriteHandler:   writeHandler,
		DemoIssues: []DemoIssueSummary{
			{Number: 1, Title: "Cache entries with ttl == 0 expire immediately"},
		},
	})

	httpSrv := httptest.NewServer(handler)
	t.Cleanup(httpSrv.Close)

	return &e2eStack{
		server:   httpSrv,
		store:    st,
		provider: demoProv,
		bridge:   bridge,
	}
}

func (s *e2eStack) countConsumedNonces(t *testing.T) int {
	t.Helper()
	var n int
	if err := s.store.DB().QueryRow(`SELECT COUNT(*) FROM used_approval_nonces`).Scan(&n); err != nil {
		t.Fatalf("count used_approval_nonces: %v", err)
	}
	return n
}

func (s *e2eStack) doJSON(t *testing.T, method, path string, body any, wantStatus int, out any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal %s %s body: %v", method, path, err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, s.server.URL+path, reader)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, path, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	httpClient := &http.Client{Timeout: 5 * time.Second}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s response: %v", method, path, err)
	}
	if resp.StatusCode != wantStatus {
		t.Fatalf("%s %s status = %d, want %d (body: %s)", method, path, resp.StatusCode, wantStatus, strings.TrimSpace(string(data)))
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			t.Fatalf("decode %s %s response: %v (body: %s)", method, path, err, strings.TrimSpace(string(data)))
		}
	}
}

func (s *e2eStack) waitForRunStatus(t *testing.T, wfID string, want trace.RunStatus) RunDetailResponse {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	httpClient := &http.Client{Timeout: 5 * time.Second}
	var lastStatus string
	for time.Now().Before(deadline) {
		resp, err := httpClient.Get(s.server.URL + "/api/runs/" + wfID)
		if err == nil {
			data, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var detail RunDetailResponse
				if json.Unmarshal(data, &detail) == nil && detail.Run != nil {
					lastStatus = string(detail.Run.Status)
					if detail.Run.Status == want {
						return detail
					}
					if detail.Run.Status == trace.StatusFailed {
						t.Fatalf("workflow %s entered FAILED status: %s", wfID, detail.Run.ErrorText)
					}
				}
			} else {
				lastStatus = fmt.Sprintf("http %d", resp.StatusCode)
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for workflow %s status %q (last=%q)", wfID, want, lastStatus)
	return RunDetailResponse{}
}

func TestE2E_HTTPTriggerToTemporalHITLApprovalAndDemoWrite(t *testing.T) {
	t.Run("approve_persists_comment_and_labels_after_gate", func(t *testing.T) {
		stack := newE2EStack(t)

		// 1. Trigger workflow over HTTP and verify idempotent duplicate handling.
		var triggerResp struct {
			WorkflowID     string `json:"workflow_id"`
			RunID          string `json:"run_id"`
			AlreadyRunning bool   `json:"already_running"`
		}
		stack.doJSON(t, http.MethodPost, "/api/runs", map[string]any{
			"repo":         github.DemoRepoName,
			"issue_number": 1,
		}, http.StatusAccepted, &triggerResp)

		wfID := DeterministicWorkflowID(github.DemoRepoName, 1)
		if triggerResp.WorkflowID != wfID || triggerResp.AlreadyRunning {
			t.Fatalf("unexpected trigger response: %+v", triggerResp)
		}

		var dupResp struct {
			WorkflowID     string `json:"workflow_id"`
			AlreadyRunning bool   `json:"already_running"`
		}
		stack.doJSON(t, http.MethodPost, "/api/runs", map[string]any{
			"repo":         github.DemoRepoName,
			"issue_number": 1,
		}, http.StatusOK, &dupResp)
		if !dupResp.AlreadyRunning || dupResp.WorkflowID != wfID {
			t.Fatalf("expected duplicate trigger already_running=true for %s, got %+v", wfID, dupResp)
		}

		// 2. Wait strictly via HTTP GET until the workflow pauses at AWAITING_APPROVAL.
		gateDetail := stack.waitForRunStatus(t, wfID, trace.StatusAwaitingApproval)
		if gateDetail.Proposal == nil || gateDetail.Proposal.Category != "bug" {
			t.Fatalf("expected bug proposal at AWAITING_APPROVAL, got %+v", gateDetail.Proposal)
		}
		if len(gateDetail.Proposal.Citations) == 0 || len(gateDetail.Proposal.SuggestedLabels) == 0 {
			t.Fatalf("expected grounded citations and suggested labels at gate, got %+v", gateDetail.Proposal)
		}

		// 3. Verify execution traces are populated and ordered.
		var events []trace.Event
		stack.doJSON(t, http.MethodGet, "/api/runs/"+wfID+"/traces", nil, http.StatusOK, &events)
		if len(events) == 0 {
			t.Fatalf("expected non-empty trace events at AWAITING_APPROVAL")
		}
		seenEventTypes := make(map[string]int, len(events))
		for i, ev := range events {
			if i > 0 && ev.StepIndex <= events[i-1].StepIndex {
				t.Fatalf("non-monotonic pre-approval StepIndex at [%d]: prev=%d curr=%d", i, events[i-1].StepIndex, ev.StepIndex)
			}
			seenEventTypes[ev.EventType]++
		}
		if seenEventTypes["context_prepared"] != 1 || seenEventTypes["hitl_gate"] != 1 {
			t.Fatalf("expected context_prepared=1 and hitl_gate=1 before approval, got %+v", seenEventTypes)
		}
		if seenEventTypes["write_action"] != 0 {
			t.Fatalf("expected zero write_action trace events before approval, got %d", seenEventTypes["write_action"])
		}

		// 4. Verify zero external mutations on DemoProvider and zero consumed nonces before approval.
		ctx := context.Background()
		commentsBefore, err := stack.provider.ListIssueComments(ctx, github.DemoRepoName, 1)
		if err != nil {
			t.Fatalf("ListIssueComments before approval: %v", err)
		}
		issBefore, err := stack.provider.GetIssue(ctx, github.DemoRepoName, 1)
		if err != nil {
			t.Fatalf("GetIssue before approval: %v", err)
		}
		if len(commentsBefore) != 0 || len(issBefore.Labels) != 0 || stack.countConsumedNonces(t) != 0 {
			t.Fatalf("expected zero writes before approval: comments=%d labels=%d nonces=%d",
				len(commentsBefore), len(issBefore.Labels), stack.countConsumedNonces(t))
		}

		// 5. Deliver human approval strictly via HTTP POST /api/runs/{id}/decision.
		var decResp struct {
			WorkflowID string `json:"workflow_id"`
			Action     string `json:"action"`
			Signaled   bool   `json:"signaled"`
		}
		stack.doJSON(t, http.MethodPost, "/api/runs/"+wfID+"/decision", map[string]any{
			"action":   workflow.ActionApprove,
			"reviewer": "e2e-maintainer",
		}, http.StatusAccepted, &decResp)
		if !decResp.Signaled || decResp.Action != workflow.ActionApprove {
			t.Fatalf("unexpected decision response: %+v", decResp)
		}

		// 6. Wait for COMPLETED over HTTP and ensure the Temporal harness exited cleanly.
		doneDetail := stack.waitForRunStatus(t, wfID, trace.StatusCompleted)
		stack.bridge.waitCompleted(t, wfID)

		if doneDetail.Decision == nil || doneDetail.Decision.Action != workflow.ActionApprove || doneDetail.Decision.Reviewer != "e2e-maintainer" {
			t.Fatalf("expected recorded approve decision, got %+v", doneDetail.Decision)
		}

		// 7. Confirm comment, labels, consumed capability nonces, and write traces persisted.
		commentsAfter, err := stack.provider.ListIssueComments(ctx, github.DemoRepoName, 1)
		if err != nil {
			t.Fatalf("ListIssueComments after approval: %v", err)
		}
		issAfter, err := stack.provider.GetIssue(ctx, github.DemoRepoName, 1)
		if err != nil {
			t.Fatalf("GetIssue after approval: %v", err)
		}
		if len(commentsAfter) != 1 {
			t.Fatalf("expected 1 persisted comment after approval, got %d (%+v)", len(commentsAfter), commentsAfter)
		}
		if commentsAfter[0].Body != gateDetail.Proposal.DraftComment {
			t.Fatalf("persisted comment body mismatch: got %q, want %q", commentsAfter[0].Body, gateDetail.Proposal.DraftComment)
		}
		wantLabels := mcp.NormalizeLabels(gateDetail.Proposal.SuggestedLabels)
		if !reflect.DeepEqual(issAfter.Labels, wantLabels) {
			t.Fatalf("persisted labels mismatch after approval: got %v, want %v", issAfter.Labels, wantLabels)
		}
		if got := stack.countConsumedNonces(t); got != 2 {
			t.Fatalf("consumed approval nonces = %d, want 2 (comment + labels)", got)
		}

		var finalEvents []trace.Event
		stack.doJSON(t, http.MethodGet, "/api/runs/"+wfID+"/traces", nil, http.StatusOK, &finalEvents)
		finalTypes := make(map[string]int, len(finalEvents))
		for i, ev := range finalEvents {
			if i > 0 && ev.StepIndex <= finalEvents[i-1].StepIndex {
				t.Fatalf("non-monotonic final StepIndex at [%d]: prev=%d curr=%d", i, finalEvents[i-1].StepIndex, ev.StepIndex)
			}
			finalTypes[ev.EventType]++
		}
		if finalTypes["hitl_decision"] != 1 || finalTypes["write_action"] != 2 {
			t.Fatalf("expected hitl_decision=1 and write_action=2 after approval, got %+v", finalTypes)
		}
	})

	t.Run("cancel_closes_workflow_with_zero_writes", func(t *testing.T) {
		stack := newE2EStack(t)

		var triggerResp struct {
			WorkflowID string `json:"workflow_id"`
		}
		stack.doJSON(t, http.MethodPost, "/api/runs", map[string]any{
			"repo":         github.DemoRepoName,
			"issue_number": 1,
		}, http.StatusAccepted, &triggerResp)
		wfID := triggerResp.WorkflowID

		gateDetail := stack.waitForRunStatus(t, wfID, trace.StatusAwaitingApproval)
		if gateDetail.Proposal == nil {
			t.Fatalf("expected proposal at AWAITING_APPROVAL before cancel")
		}

		var decResp struct {
			Signaled bool   `json:"signaled"`
			Action   string `json:"action"`
		}
		stack.doJSON(t, http.MethodPost, "/api/runs/"+wfID+"/decision", map[string]any{
			"action":   workflow.ActionCancel,
			"reviewer": "e2e-reviewer",
		}, http.StatusAccepted, &decResp)
		if !decResp.Signaled || decResp.Action != workflow.ActionCancel {
			t.Fatalf("unexpected cancel decision response: %+v", decResp)
		}

		doneDetail := stack.waitForRunStatus(t, wfID, trace.StatusCancelled)
		stack.bridge.waitCompleted(t, wfID)

		if doneDetail.Decision == nil || doneDetail.Decision.Action != workflow.ActionCancel {
			t.Fatalf("expected recorded cancel decision, got %+v", doneDetail.Decision)
		}

		ctx := context.Background()
		comments, err := stack.provider.ListIssueComments(ctx, github.DemoRepoName, 1)
		if err != nil {
			t.Fatalf("ListIssueComments after cancel: %v", err)
		}
		iss, err := stack.provider.GetIssue(ctx, github.DemoRepoName, 1)
		if err != nil {
			t.Fatalf("GetIssue after cancel: %v", err)
		}
		if len(comments) != 0 || len(iss.Labels) != 0 || stack.countConsumedNonces(t) != 0 {
			t.Fatalf("expected zero writes after cancel: comments=%d labels=%d nonces=%d",
				len(comments), len(iss.Labels), stack.countConsumedNonces(t))
		}

		var cancelEvents []trace.Event
		stack.doJSON(t, http.MethodGet, "/api/runs/"+wfID+"/traces", nil, http.StatusOK, &cancelEvents)
		cancelTypes := make(map[string]int, len(cancelEvents))
		for i, ev := range cancelEvents {
			if i > 0 && ev.StepIndex <= cancelEvents[i-1].StepIndex {
				t.Fatalf("non-monotonic cancel StepIndex at [%d]: prev=%d curr=%d", i, cancelEvents[i-1].StepIndex, ev.StepIndex)
			}
			cancelTypes[ev.EventType]++
		}
		if cancelTypes["hitl_decision"] != 1 || cancelTypes["write_action"] != 0 {
			t.Fatalf("expected hitl_decision=1 and write_action=0 after cancel, got %+v", cancelTypes)
		}
	})
}

func TestE2E_CodeFixModeProducesVerifiedDiffAndDraftPROverHTTP(t *testing.T) {
	stack := newE2EStack(t)

	var triggerResp struct {
		WorkflowID string `json:"workflow_id"`
	}
	stack.doJSON(t, http.MethodPost, "/api/runs", map[string]any{
		"repo":            github.DemoRepoName,
		"issue_number":    1,
		"enable_code_fix": true,
	}, http.StatusAccepted, &triggerResp)
	wfID := triggerResp.WorkflowID

	gateDetail := stack.waitForRunStatus(t, wfID, trace.StatusAwaitingApproval)
	if gateDetail.Patch == nil || gateDetail.Patch.Status != sandbox.PatchStatusVerified {
		t.Fatalf("expected verified patch at AWAITING_APPROVAL, got %+v", gateDetail.Patch)
	}
	if strings.TrimSpace(gateDetail.Patch.UnifiedDiff) == "" {
		t.Fatalf("expected non-empty unified_diff at AWAITING_APPROVAL, got %+v", gateDetail.Patch)
	}

	// Ensure zero draft PRs exist before approval.
	ctx := context.Background()
	prsBefore, err := stack.provider.ListPullRequests(ctx, github.DemoRepoName)
	if err != nil {
		t.Fatalf("ListPullRequests before approval: %v", err)
	}
	if len(prsBefore) != 0 {
		t.Fatalf("expected 0 draft PRs before approval, got %+v", prsBefore)
	}

	stack.doJSON(t, http.MethodPost, "/api/runs/"+wfID+"/decision", map[string]any{
		"action":   workflow.ActionApprove,
		"reviewer": "e2e-codefix-reviewer",
	}, http.StatusAccepted, nil)

	doneDetail := stack.waitForRunStatus(t, wfID, trace.StatusCompleted)
	stack.bridge.waitCompleted(t, wfID)

	if doneDetail.DraftPR == nil || doneDetail.DraftPR.HTMLURL == "" || !doneDetail.DraftPR.Draft {
		t.Fatalf("expected DraftPR metadata on completed RunDetailResponse, got %+v", doneDetail.DraftPR)
	}

	prsAfter, err := stack.provider.ListPullRequests(ctx, github.DemoRepoName)
	if err != nil {
		t.Fatalf("ListPullRequests after approval: %v", err)
	}
	if len(prsAfter) != 1 || !prsAfter[0].Draft || prsAfter[0].HTMLURL != doneDetail.DraftPR.HTMLURL {
		t.Fatalf("expected 1 persisted draft PR in DemoProvider matching %q, got %+v", doneDetail.DraftPR.HTMLURL, prsAfter)
	}
	if got := stack.countConsumedNonces(t); got != 3 {
		t.Fatalf("consumed approval nonces = %d, want 3 (comment + labels + draft PR)", got)
	}
}
