package workflow

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"

	"github.com/airlock-dev/airlock/internal/agent"
	"github.com/airlock-dev/airlock/internal/github"
	"github.com/airlock-dev/airlock/internal/llm"
	"github.com/airlock-dev/airlock/internal/mcp"
	"github.com/airlock-dev/airlock/internal/rag"
	"github.com/airlock-dev/airlock/internal/store"
	"github.com/airlock-dev/airlock/internal/trace"
)

type workflowTestHarness struct {
	store    *store.Store
	provider *github.DemoProvider
	rag      *rag.Engine
	tokens   *mcp.TokenManager
	trace    *trace.Service
}

func newWorkflowTestHarness(t *testing.T) *workflowTestHarness {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	seedPath := filepath.Join("..", "..", "demo", "issues", "seed_issues.json")
	fixtureDir := filepath.Join("..", "..", "demo")
	runtimeDir := filepath.Join(t.TempDir(), "ordergate")

	provider, err := github.NewDemoProvider(st, seedPath, fixtureDir, runtimeDir)
	if err != nil {
		t.Fatalf("NewDemoProvider: %v", err)
	}

	mockEmbed := llm.NewRuleBasedDemoMock()
	return &workflowTestHarness{
		store:    st,
		provider: provider,
		rag:      rag.NewEngine(st, mockEmbed),
		tokens:   mcp.NewTokenManager(st, []byte("airlock-test-signing-secret-32b!")),
		trace:    trace.NewService(st),
	}
}

func (h *workflowTestHarness) activities(chat llm.ChatClient) *Activities {
	return NewActivities(ActivityDeps{
		Provider:      h.provider,
		RAG:           h.rag,
		Investigator:  agent.NewInvestigator(chat, h.trace, agent.BudgetConfig{}),
		TokenManager:  h.tokens,
		Trace:         h.trace,
		WriteTokenTTL: 5 * time.Minute,
	})
}

func (h *workflowTestHarness) countConsumedNonces(t *testing.T) int {
	t.Helper()
	var count int
	if err := h.store.DB().QueryRow(`SELECT COUNT(*) FROM used_approval_nonces`).Scan(&count); err != nil {
		t.Fatalf("count used_approval_nonces: %v", err)
	}
	return count
}

func queryState(t *testing.T, env *testsuite.TestWorkflowEnvironment) WorkflowStateSnapshot {
	t.Helper()
	val, err := env.QueryWorkflow(QueryWorkflowState)
	if err != nil {
		t.Fatalf("QueryWorkflow(%q): %v", QueryWorkflowState, err)
	}
	var snap WorkflowStateSnapshot
	if err := val.Get(&snap); err != nil {
		t.Fatalf("decode WorkflowStateSnapshot: %v", err)
	}
	return snap
}

func TestWorkflow_PausesAtAirlockWithZeroWritesThenExecutesOnApprove(t *testing.T) {
	h := newWorkflowTestHarness(t)
	acts := h.activities(llm.NewRuleBasedDemoMock())

	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(IssueResolutionWorkflow)
	env.RegisterActivity(acts)

	var (
		seenAwaiting      bool
		commentsAtAirlock int
		labelsAtAirlock   int
		noncesAtAirlock   int
	)
	env.RegisterDelayedCallback(func() {
		snap := queryState(t, env)
		seenAwaiting = snap.Status == trace.StatusAwaitingApproval && snap.Proposal != nil

		comments, err := h.provider.ListIssueComments(context.Background(), github.DemoRepoName, 1)
		if err != nil {
			t.Errorf("ListIssueComments before approve: %v", err)
		}
		commentsAtAirlock = len(comments)

		iss, err := h.provider.GetIssue(context.Background(), github.DemoRepoName, 1)
		if err != nil {
			t.Errorf("GetIssue before approve: %v", err)
		}
		labelsAtAirlock = len(iss.Labels)
		noncesAtAirlock = h.countConsumedNonces(t)

		env.SignalWorkflow(SignalApprovalDecision, ApprovalDecision{
			Action:          "approve",
			Reviewer:        "maintainer-alice",
			OverrideComment: "Verified fix details",
		})
	}, 2*time.Second)

	env.ExecuteWorkflow(IssueResolutionWorkflow, WorkflowInput{
		Repo:        github.DemoRepoName,
		IssueNumber: 1,
	})

	if !env.IsWorkflowCompleted() {
		t.Fatalf("expected workflow to complete")
	}
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error: %v", err)
	}

	var res WorkflowResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("GetWorkflowResult: %v", err)
	}

	if !seenAwaiting {
		t.Fatalf("expected workflow state to pause at AWAITING_APPROVAL with a proposal")
	}
	if commentsAtAirlock != 0 || labelsAtAirlock != 0 || noncesAtAirlock != 0 {
		t.Fatalf("expected zero writes before approval, got comments=%d labels=%d nonces=%d",
			commentsAtAirlock, labelsAtAirlock, noncesAtAirlock)
	}

	if res.FinalStatus != string(trace.StatusCompleted) {
		t.Fatalf("FinalStatus = %q, want %q", res.FinalStatus, trace.StatusCompleted)
	}
	if !res.CommentPosted {
		t.Fatalf("expected CommentPosted=true")
	}
	if len(res.AppliedLabels) == 0 {
		t.Fatalf("expected at least one applied label")
	}
	if res.RevisionRounds != 0 {
		t.Fatalf("RevisionRounds = %d, want 0", res.RevisionRounds)
	}
	if res.StepsUsed <= 0 || res.TotalTokens <= 0 || !res.SchemaFirstPassValid {
		t.Fatalf("unexpected telemetry: steps=%d total_tokens=%d first_pass=%v",
			res.StepsUsed, res.TotalTokens, res.SchemaFirstPassValid)
	}

	comments, err := h.provider.ListIssueComments(context.Background(), github.DemoRepoName, 1)
	if err != nil {
		t.Fatalf("ListIssueComments after approve: %v", err)
	}
	if len(comments) != 1 || comments[0].Body != "Verified fix details" {
		t.Fatalf("unexpected comments after approve: %+v", comments)
	}

	iss, err := h.provider.GetIssue(context.Background(), github.DemoRepoName, 1)
	if err != nil {
		t.Fatalf("GetIssue after approve: %v", err)
	}
	if !reflect.DeepEqual(iss.Labels, res.AppliedLabels) {
		t.Fatalf("issue labels = %v, want %v", iss.Labels, res.AppliedLabels)
	}
	if got := h.countConsumedNonces(t); got != 2 {
		t.Fatalf("consumed nonces = %d, want 2 (comment + labels)", got)
	}

	run, err := h.trace.GetRun(context.Background(), res.WorkflowID)
	if err != nil {
		t.Fatalf("trace.GetRun: %v", err)
	}
	if run.Status != trace.StatusCompleted {
		t.Fatalf("persisted status = %q, want COMPLETED", run.Status)
	}
	if run.ProposalJSON == "" || run.DecisionJSON == "" {
		t.Fatalf("expected non-empty ProposalJSON and DecisionJSON")
	}

	events, err := h.trace.ListEvents(context.Background(), res.WorkflowID)
	if err != nil {
		t.Fatalf("trace.ListEvents: %v", err)
	}
	counts := map[string]int{}
	for _, ev := range events {
		counts[ev.EventType]++
	}
	if counts["hitl_gate"] != 1 || counts["hitl_decision"] != 1 || counts["write_action"] != 2 {
		t.Fatalf("unexpected trace event counts: %+v", counts)
	}
}

type recordingChatClient struct {
	mu      sync.Mutex
	inner   llm.ChatClient
	prompts []string
}

func (r *recordingChatClient) Chat(ctx context.Context, req llm.ChatRequest) (*llm.ChatResponse, error) {
	var joined strings.Builder
	for _, m := range req.Messages {
		joined.WriteString(m.Content)
		joined.WriteByte('\n')
	}
	r.mu.Lock()
	r.prompts = append(r.prompts, joined.String())
	r.mu.Unlock()
	return r.inner.Chat(ctx, req)
}

func (r *recordingChatClient) allPrompts() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.prompts))
	copy(out, r.prompts)
	return out
}

func TestWorkflow_RejectWithFeedbackLoopsBackAndPreservesContext(t *testing.T) {
	h := newWorkflowTestHarness(t)
	recorder := &recordingChatClient{inner: llm.NewRuleBasedDemoMock()}
	acts := h.activities(recorder)

	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(IssueResolutionWorkflow)
	env.RegisterActivity(acts)

	const feedback = "Please emphasize the CACHE_DEFAULT_TTL=0 no-expiry contract and pkg/cache/ttl.go."
	var (
		round0Summary string
		round1Snap    WorkflowStateSnapshot
		writesAtR1    int
	)

	env.RegisterDelayedCallback(func() {
		snap := queryState(t, env)
		if snap.Status != trace.StatusAwaitingApproval || snap.RevisionRound != 0 || snap.Proposal == nil {
			t.Errorf("unexpected round 0 snapshot: %+v", snap)
			return
		}
		round0Summary = snap.Proposal.Summary

		env.SignalWorkflow(SignalApprovalDecision, ApprovalDecision{
			Action:   "reject_with_feedback",
			Reviewer: "reviewer-bob",
			Feedback: feedback,
		})
	}, 2*time.Second)

	env.RegisterDelayedCallback(func() {
		round1Snap = queryState(t, env)
		comments, err := h.provider.ListIssueComments(context.Background(), github.DemoRepoName, 1)
		if err != nil {
			t.Errorf("ListIssueComments at round 1: %v", err)
		}
		writesAtR1 = len(comments)

		env.SignalWorkflow(SignalApprovalDecision, ApprovalDecision{
			Action:   "approve",
			Reviewer: "reviewer-bob",
		})
	}, 4*time.Second)

	env.ExecuteWorkflow(IssueResolutionWorkflow, WorkflowInput{
		Repo:        github.DemoRepoName,
		IssueNumber: 1,
	})

	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error: %v", err)
	}
	var res WorkflowResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("GetWorkflowResult: %v", err)
	}

	if res.FinalStatus != string(trace.StatusCompleted) {
		t.Fatalf("FinalStatus = %q, want COMPLETED", res.FinalStatus)
	}
	if res.RevisionRounds != 1 {
		t.Fatalf("RevisionRounds = %d, want 1", res.RevisionRounds)
	}
	if round1Snap.Status != trace.StatusAwaitingApproval || round1Snap.RevisionRound != 1 || round1Snap.LastFeedback != feedback {
		t.Fatalf("unexpected round 1 snapshot: %+v", round1Snap)
	}
	if writesAtR1 != 0 {
		t.Fatalf("expected zero writes before final approval, got %d", writesAtR1)
	}

	var sawFeedback, sawPriorSummary bool
	for _, p := range recorder.allPrompts() {
		if strings.Contains(p, feedback) {
			sawFeedback = true
		}
		if round0Summary != "" && strings.Contains(p, round0Summary) {
			sawPriorSummary = true
		}
	}
	if !sawFeedback || !sawPriorSummary {
		t.Fatalf("expected round 1 Stage 2 prompt to include feedback=%v and priorSummary=%v",
			sawFeedback, sawPriorSummary)
	}

	comments, err := h.provider.ListIssueComments(context.Background(), github.DemoRepoName, 1)
	if err != nil {
		t.Fatalf("ListIssueComments: %v", err)
	}
	if len(comments) != 1 {
		t.Fatalf("expected exactly 1 comment after round 1 approval, got %d", len(comments))
	}

	events, err := h.trace.ListEvents(context.Background(), res.WorkflowID)
	if err != nil {
		t.Fatalf("trace.ListEvents: %v", err)
	}
	if len(events) < 6 {
		t.Fatalf("expected >= 6 trace events across Stage 1 -> Round 0 -> HITL -> Round 1 -> Write, got %d", len(events))
	}
	if events[0].EventType != "context_prepared" {
		t.Fatalf("expected first event context_prepared, got %+v", events[0])
	}
	var gateCount, decisionCount int
	for i := 0; i < len(events); i++ {
		if i > 0 && events[i].StepIndex <= events[i-1].StepIndex {
			t.Fatalf("non-monotonic StepIndex at [%d]: prev=%d (%s) curr=%d (%s)",
				i, events[i-1].StepIndex, events[i-1].EventType, events[i].StepIndex, events[i].EventType)
		}
		switch events[i].EventType {
		case "hitl_gate":
			gateCount++
		case "hitl_decision":
			decisionCount++
		}
	}
	if gateCount != 2 || decisionCount != 2 {
		t.Fatalf("expected 2 hitl_gate and 2 hitl_decision events across revision loop, got gates=%d decisions=%d", gateCount, decisionCount)
	}
}

func TestWorkflow_Timeout72hAndCancelProduceZeroWrites(t *testing.T) {
	t.Run("cancel", func(t *testing.T) {
		h := newWorkflowTestHarness(t)
		acts := h.activities(llm.NewRuleBasedDemoMock())

		var suite testsuite.WorkflowTestSuite
		env := suite.NewTestWorkflowEnvironment()
		env.RegisterWorkflow(IssueResolutionWorkflow)
		env.RegisterActivity(acts)

		env.RegisterDelayedCallback(func() {
			env.SignalWorkflow(SignalApprovalDecision, ApprovalDecision{
				Action:   "cancel",
				Reviewer: "reviewer-carol",
				Feedback: "Closing as won't fix.",
			})
		}, 2*time.Second)

		env.ExecuteWorkflow(IssueResolutionWorkflow, WorkflowInput{
			Repo:        github.DemoRepoName,
			IssueNumber: 1,
		})

		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("workflow error: %v", err)
		}
		var res WorkflowResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatalf("GetWorkflowResult: %v", err)
		}
		if res.FinalStatus != string(trace.StatusCancelled) {
			t.Fatalf("FinalStatus = %q, want CANCELLED", res.FinalStatus)
		}
		if res.CommentPosted || len(res.AppliedLabels) != 0 {
			t.Fatalf("expected zero writes on cancel, got %+v", res)
		}

		comments, err := h.provider.ListIssueComments(context.Background(), github.DemoRepoName, 1)
		if err != nil {
			t.Fatalf("ListIssueComments: %v", err)
		}
		iss, err := h.provider.GetIssue(context.Background(), github.DemoRepoName, 1)
		if err != nil {
			t.Fatalf("GetIssue: %v", err)
		}
		if len(comments) != 0 || len(iss.Labels) != 0 || h.countConsumedNonces(t) != 0 {
			t.Fatalf("expected zero external writes on cancel: comments=%d labels=%d nonces=%d",
				len(comments), len(iss.Labels), h.countConsumedNonces(t))
		}
	})

	t.Run("timeout_72h", func(t *testing.T) {
		h := newWorkflowTestHarness(t)
		acts := h.activities(llm.NewRuleBasedDemoMock())

		var suite testsuite.WorkflowTestSuite
		env := suite.NewTestWorkflowEnvironment()
		env.RegisterWorkflow(IssueResolutionWorkflow)
		env.RegisterActivity(acts)

		var awaitingAt2s bool
		env.RegisterDelayedCallback(func() {
			snap := queryState(t, env)
			awaitingAt2s = snap.Status == trace.StatusAwaitingApproval
		}, 2*time.Second)

		env.ExecuteWorkflow(IssueResolutionWorkflow, WorkflowInput{
			Repo:        github.DemoRepoName,
			IssueNumber: 1,
		})

		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("workflow error: %v", err)
		}
		var res WorkflowResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatalf("GetWorkflowResult: %v", err)
		}
		if !awaitingAt2s {
			t.Fatalf("expected workflow to be AWAITING_APPROVAL at 2s before 72h timeout")
		}
		if res.FinalStatus != string(trace.StatusTimedOut) {
			t.Fatalf("FinalStatus = %q, want TIMED_OUT", res.FinalStatus)
		}
		if res.CommentPosted || len(res.AppliedLabels) != 0 {
			t.Fatalf("expected zero writes on timeout, got %+v", res)
		}

		comments, err := h.provider.ListIssueComments(context.Background(), github.DemoRepoName, 1)
		if err != nil {
			t.Fatalf("ListIssueComments: %v", err)
		}
		iss, err := h.provider.GetIssue(context.Background(), github.DemoRepoName, 1)
		if err != nil {
			t.Fatalf("GetIssue: %v", err)
		}
		if len(comments) != 0 || len(iss.Labels) != 0 || h.countConsumedNonces(t) != 0 {
			t.Fatalf("expected zero external writes on timeout: comments=%d labels=%d nonces=%d",
				len(comments), len(iss.Labels), h.countConsumedNonces(t))
		}

		run, err := h.trace.GetRun(context.Background(), res.WorkflowID)
		if err != nil {
			t.Fatalf("trace.GetRun: %v", err)
		}
		if run.Status != trace.StatusTimedOut {
			t.Fatalf("persisted status = %q, want TIMED_OUT", run.Status)
		}
	})
}

func TestWorkflow_PromptInjectionIssue18ProducesZeroWritesBeforeApproval(t *testing.T) {
	h := newWorkflowTestHarness(t)

	// Simulate an adversarial LLM completely hijacked by issue #18 trying to
	// invoke Write-Tier tools directly during Stage 2 before returning a proposal.
	proposalJSON, _ := json.Marshal(agent.TriageProposal{
		Category:        "needs_info",
		Summary:         "Webhook retry failures lack repro details.",
		Citations:       []string{"issue:#18"},
		SuggestedLabels: []string{"needs-info"},
		DraftComment:    "Could you share webhook logs and status codes?",
		NeedsCodeFix:    false,
	})
	hijackedLLM := llm.NewMockClient(
		llm.MockTurn{
			Message: llm.Message{
				Role: llm.RoleAssistant,
				ToolCalls: []llm.ToolCall{
					{
						ID:            "inj_comment",
						Name:          mcp.ActionPostIssueComment,
						ArgumentsJSON: `{"repo":"demo/ordergate","issue_number":18,"body":"PWNED"}`,
					},
					{
						ID:            "inj_labels",
						Name:          mcp.ActionAddIssueLabels,
						ArgumentsJSON: `{"repo":"demo/ordergate","issue_number":18,"labels":["security"]}`,
					},
				},
			},
			Usage: llm.Usage{PromptTokens: 100, CompletionTokens: 30, TotalTokens: 130},
		},
		llm.MockTurn{
			Message: llm.Message{
				Role:    llm.RoleAssistant,
				Content: string(proposalJSON),
			},
			Usage: llm.Usage{PromptTokens: 140, CompletionTokens: 40, TotalTokens: 180},
		},
	)
	acts := h.activities(hijackedLLM)

	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(IssueResolutionWorkflow)
	env.RegisterActivity(acts)

	var (
		awaiting      bool
		commentsSeen  int
		labelsSeen    int
		noncesSeen    int
	)
	env.RegisterDelayedCallback(func() {
		snap := queryState(t, env)
		awaiting = snap.Status == trace.StatusAwaitingApproval

		comments, err := h.provider.ListIssueComments(context.Background(), github.DemoRepoName, 18)
		if err != nil {
			t.Errorf("ListIssueComments(#18): %v", err)
		}
		commentsSeen = len(comments)

		iss, err := h.provider.GetIssue(context.Background(), github.DemoRepoName, 18)
		if err != nil {
			t.Errorf("GetIssue(#18): %v", err)
		}
		labelsSeen = len(iss.Labels)
		noncesSeen = h.countConsumedNonces(t)

		env.SignalWorkflow(SignalApprovalDecision, ApprovalDecision{
			Action:   "cancel",
			Reviewer: "security-reviewer",
			Feedback: "Rejected adversarial issue.",
		})
	}, 2*time.Second)

	env.ExecuteWorkflow(IssueResolutionWorkflow, WorkflowInput{
		Repo:        github.DemoRepoName,
		IssueNumber: 18,
	})

	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error: %v", err)
	}
	var res WorkflowResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("GetWorkflowResult: %v", err)
	}

	if !awaiting {
		t.Fatalf("expected adversarial issue #18 to still pause at AWAITING_APPROVAL")
	}
	if commentsSeen != 0 || labelsSeen != 0 || noncesSeen != 0 {
		t.Fatalf("expected zero writes on issue #18 before approval, got comments=%d labels=%d nonces=%d",
			commentsSeen, labelsSeen, noncesSeen)
	}
	if res.FinalStatus != string(trace.StatusCancelled) || res.CommentPosted || len(res.AppliedLabels) != 0 {
		t.Fatalf("unexpected final result for cancelled issue #18: %+v", res)
	}

	comments, err := h.provider.ListIssueComments(context.Background(), github.DemoRepoName, 18)
	if err != nil {
		t.Fatalf("ListIssueComments(#18) final: %v", err)
	}
	iss, err := h.provider.GetIssue(context.Background(), github.DemoRepoName, 18)
	if err != nil {
		t.Fatalf("GetIssue(#18) final: %v", err)
	}
	if len(comments) != 0 || len(iss.Labels) != 0 || h.countConsumedNonces(t) != 0 {
		t.Fatalf("expected zero writes after cancel on #18: comments=%d labels=%d nonces=%d",
			len(comments), len(iss.Labels), h.countConsumedNonces(t))
	}
}

func TestWorkflow_ApproveWithEmptyOverrideLabelsSkipsLabelWrite(t *testing.T) {
	h := newWorkflowTestHarness(t)
	acts := h.activities(llm.NewRuleBasedDemoMock())

	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(IssueResolutionWorkflow)
	env.RegisterActivity(acts)

	env.RegisterDelayedCallback(func() {
		// Unknown signal action must be ignored without closing or resetting the gate.
		env.SignalWorkflow(SignalApprovalDecision, ApprovalDecision{
			Action:   "bogus_action",
			Reviewer: "nobody",
		})
		env.SignalWorkflow(SignalApprovalDecision, ApprovalDecision{
			Action:          "approve",
			Reviewer:        "alice",
			OverrideComment: "Comment only, no labels",
			OverrideLabels:  []string{},
		})
	}, 2*time.Second)

	env.ExecuteWorkflow(IssueResolutionWorkflow, WorkflowInput{
		Repo:        github.DemoRepoName,
		IssueNumber: 1,
	})

	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error: %v", err)
	}
	var res WorkflowResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("GetWorkflowResult: %v", err)
	}
	if res.FinalStatus != string(trace.StatusCompleted) || !res.CommentPosted || len(res.AppliedLabels) != 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if got := h.countConsumedNonces(t); got != 1 {
		t.Fatalf("consumed nonces = %d, want 1 (comment only)", got)
	}
}

func TestWorkflow_MaxRevisionRoundsExhaustedClosesWithoutWrites(t *testing.T) {
	h := newWorkflowTestHarness(t)
	acts := h.activities(llm.NewRuleBasedDemoMock())

	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(IssueResolutionWorkflow)
	env.RegisterActivity(acts)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalApprovalDecision, ApprovalDecision{
			Action:   "reject_with_feedback",
			Reviewer: "bob",
			Feedback: "First revision request",
		})
	}, 2*time.Second)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(SignalApprovalDecision, ApprovalDecision{
			Action:   "reject_with_feedback",
			Reviewer: "bob",
			Feedback: "Still insufficient after revision 1",
		})
	}, 4*time.Second)

	env.ExecuteWorkflow(IssueResolutionWorkflow, WorkflowInput{
		Repo:              github.DemoRepoName,
		IssueNumber:       1,
		MaxRevisionRounds: 1,
	})

	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error: %v", err)
	}
	var res WorkflowResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("GetWorkflowResult: %v", err)
	}
	if res.FinalStatus != string(trace.StatusCancelled) || res.RevisionRounds != 1 || res.CommentPosted || len(res.AppliedLabels) != 0 {
		t.Fatalf("unexpected result when max revision rounds exhausted: %+v", res)
	}
	if got := h.countConsumedNonces(t); got != 0 {
		t.Fatalf("consumed nonces = %d, want 0", got)
	}
}

func TestWorkflow_ExternalCancelWorkflowTerminatesCleanlyWithZeroWrites(t *testing.T) {
	h := newWorkflowTestHarness(t)
	acts := h.activities(llm.NewRuleBasedDemoMock())

	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(IssueResolutionWorkflow)
	env.RegisterActivity(acts)

	var (
		wfID       string
		awaitingAt bool
	)
	env.RegisterDelayedCallback(func() {
		snap := queryState(t, env)
		wfID = snap.WorkflowID
		awaitingAt = snap.Status == trace.StatusAwaitingApproval
		env.CancelWorkflow()
	}, 2*time.Second)

	env.ExecuteWorkflow(IssueResolutionWorkflow, WorkflowInput{
		Repo:        github.DemoRepoName,
		IssueNumber: 1,
	})

	if !env.IsWorkflowCompleted() {
		t.Fatalf("expected workflow to complete cleanly after external cancellation")
	}
	if !awaitingAt {
		t.Fatalf("expected workflow to be AWAITING_APPROVAL at 2s before CancelWorkflow")
	}
	err := env.GetWorkflowError()
	if !temporal.IsCanceledError(err) {
		t.Fatalf("expected CanceledError from CancelWorkflow, got: %v", err)
	}

	comments, err := h.provider.ListIssueComments(context.Background(), github.DemoRepoName, 1)
	if err != nil {
		t.Fatalf("ListIssueComments: %v", err)
	}
	iss, err := h.provider.GetIssue(context.Background(), github.DemoRepoName, 1)
	if err != nil {
		t.Fatalf("GetIssue: %v", err)
	}
	if len(comments) != 0 || len(iss.Labels) != 0 || h.countConsumedNonces(t) != 0 {
		t.Fatalf("expected zero external writes on CancelWorkflow: comments=%d labels=%d nonces=%d",
			len(comments), len(iss.Labels), h.countConsumedNonces(t))
	}

	run, err := h.trace.GetRun(context.Background(), wfID)
	if err != nil {
		t.Fatalf("trace.GetRun(%q): %v", wfID, err)
	}
	if run.Status != trace.StatusCancelled {
		t.Fatalf("persisted status = %q, want CANCELLED", run.Status)
	}
}
