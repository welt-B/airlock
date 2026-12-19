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

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/airlock-dev/airlock/internal/agent"
	"github.com/airlock-dev/airlock/internal/github"
	"github.com/airlock-dev/airlock/internal/llm"
	"github.com/airlock-dev/airlock/internal/mcp"
	"github.com/airlock-dev/airlock/internal/rag"
	"github.com/airlock-dev/airlock/internal/sandbox"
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

func (h *workflowTestHarness) activitiesWithFixer(chat llm.ChatClient, fixer *agent.Fixer) *Activities {
	return NewActivities(ActivityDeps{
		Provider:       h.provider,
		RAG:            h.rag,
		Investigator:   agent.NewInvestigator(chat, h.trace, agent.BudgetConfig{}),
		Fixer:          fixer,
		TokenManager:   h.tokens,
		Trace:          h.trace,
		WriteTokenTTL:  5 * time.Minute,
		MaxFixAttempts: 3,
	})
}

func registerWhenAwaiting(t *testing.T, env *testsuite.TestWorkflowEnvironment, fn func(WorkflowStateSnapshot)) {
	t.Helper()
	var poll func()
	poll = func() {
		if env.IsWorkflowCompleted() {
			return
		}
		snap := queryState(t, env)
		if snap.Status == trace.StatusInvestigating || snap.Status == trace.StatusTestingFix {
			env.RegisterDelayedCallback(poll, 2*time.Second)
			return
		}
		fn(snap)
	}
	env.RegisterDelayedCallback(poll, 2*time.Second)
}

func TestWorkflow_Stage3VerifiedPatchCreatesDraftPROnApproveAndHonorsSkipPR(t *testing.T) {
	t.Run("approve_with_pr", func(t *testing.T) {
		h := newWorkflowTestHarness(t)
		mockLLM := llm.NewRuleBasedDemoMock()
		fixer := agent.NewFixer(mockLLM, sandbox.NewLocalProcessRunner(60*time.Second), h.trace)
		acts := h.activitiesWithFixer(mockLLM, fixer)

		var suite testsuite.WorkflowTestSuite
		env := suite.NewTestWorkflowEnvironment()
		env.SetTestTimeout(2 * time.Minute)
		env.RegisterWorkflow(IssueResolutionWorkflow)
		env.RegisterActivity(acts)

		var (
			snapAtAirlock     WorkflowStateSnapshot
			commentsAtAirlock int
			labelsAtAirlock   int
			prsAtAirlock      int
			noncesAtAirlock   int
		)
		registerWhenAwaiting(t, env, func(snap WorkflowStateSnapshot) {
			snapAtAirlock = snap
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
			prs, err := h.provider.ListPullRequests(context.Background(), github.DemoRepoName)
			if err != nil {
				t.Errorf("ListPullRequests before approve: %v", err)
			}
			prsAtAirlock = len(prs)
			noncesAtAirlock = h.countConsumedNonces(t)

			env.SignalWorkflow(SignalApprovalDecision, ApprovalDecision{
				Action:   ActionApprove,
				Reviewer: "maintainer-alice",
			})
		})

		env.ExecuteWorkflow(IssueResolutionWorkflow, WorkflowInput{
			Repo:          github.DemoRepoName,
			IssueNumber:   1,
			EnableCodeFix: true,
		})

		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("workflow error: %v", err)
		}
		var res WorkflowResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatalf("GetWorkflowResult: %v", err)
		}

		if snapAtAirlock.Status != trace.StatusAwaitingApproval || snapAtAirlock.Patch == nil || snapAtAirlock.Patch.Status != sandbox.PatchStatusVerified {
			t.Fatalf("expected AWAITING_APPROVAL with verified patch, got status=%q patch=%+v", snapAtAirlock.Status, snapAtAirlock.Patch)
		}
		if commentsAtAirlock != 0 || labelsAtAirlock != 0 || prsAtAirlock != 0 || noncesAtAirlock != 0 {
			t.Fatalf("expected zero external writes before approval, got comments=%d labels=%d prs=%d nonces=%d",
				commentsAtAirlock, labelsAtAirlock, prsAtAirlock, noncesAtAirlock)
		}
		if !res.CommentPosted || !res.DraftPRCreated || res.DraftPRURL == "" {
			t.Fatalf("expected CommentPosted=true, DraftPRCreated=true, and non-empty DraftPRURL, got %+v", res)
		}
		if res.Patch == nil || res.Patch.Status != sandbox.PatchStatusVerified || strings.TrimSpace(res.Patch.UnifiedDiff) == "" {
			t.Fatalf("expected verified patch with unified diff in result, got %+v", res.Patch)
		}
		if got := h.countConsumedNonces(t); got != 3 {
			t.Fatalf("consumed nonces = %d, want 3 (comment + labels + draft PR)", got)
		}

		prs, err := h.provider.ListPullRequests(context.Background(), github.DemoRepoName)
		if err != nil {
			t.Fatalf("ListPullRequests after approve: %v", err)
		}
		if len(prs) != 1 || !prs[0].Draft || prs[0].HTMLURL != res.DraftPRURL {
			t.Fatalf("expected 1 persisted draft PR matching %q, got %+v", res.DraftPRURL, prs)
		}

		run, err := h.trace.GetRun(context.Background(), res.WorkflowID)
		if err != nil {
			t.Fatalf("trace.GetRun: %v", err)
		}
		if run.Status != trace.StatusCompleted || strings.TrimSpace(run.PatchJSON) == "" {
			t.Fatalf("expected COMPLETED run with persisted patch_json, got status=%q patch_len=%d", run.Status, len(run.PatchJSON))
		}
	})

	t.Run("approve_skip_pr", func(t *testing.T) {
		h := newWorkflowTestHarness(t)
		mockLLM := llm.NewRuleBasedDemoMock()
		fixer := agent.NewFixer(mockLLM, sandbox.NewLocalProcessRunner(60*time.Second), h.trace)
		acts := h.activitiesWithFixer(mockLLM, fixer)

		var suite testsuite.WorkflowTestSuite
		env := suite.NewTestWorkflowEnvironment()
		env.SetTestTimeout(2 * time.Minute)
		env.RegisterWorkflow(IssueResolutionWorkflow)
		env.RegisterActivity(acts)

		registerWhenAwaiting(t, env, func(_ WorkflowStateSnapshot) {
			env.SignalWorkflow(SignalApprovalDecision, ApprovalDecision{
				Action:   ActionApprove,
				Reviewer: "maintainer-bob",
				SkipPR:   true,
			})
		})

		env.ExecuteWorkflow(IssueResolutionWorkflow, WorkflowInput{
			Repo:          github.DemoRepoName,
			IssueNumber:   1,
			EnableCodeFix: true,
		})

		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("workflow error: %v", err)
		}
		var res WorkflowResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatalf("GetWorkflowResult: %v", err)
		}
		if !res.CommentPosted || res.DraftPRCreated || res.DraftPRURL != "" {
			t.Fatalf("expected comment posted with zero draft PR when SkipPR=true, got %+v", res)
		}
		prs, err := h.provider.ListPullRequests(context.Background(), github.DemoRepoName)
		if err != nil {
			t.Fatalf("ListPullRequests: %v", err)
		}
		if len(prs) != 0 {
			t.Fatalf("expected 0 draft PRs when SkipPR=true, got %+v", prs)
		}
		if got := h.countConsumedNonces(t); got != 2 {
			t.Fatalf("consumed nonces = %d, want 2 (comment + labels only)", got)
		}
	})

	t.Run("failed_fix_degrades_gracefully", func(t *testing.T) {
		h := newWorkflowTestHarness(t)
		investMock := llm.NewRuleBasedDemoMock()
		failingFixLLM := llm.NewMockClient(
			llm.MockTurn{Message: llm.Message{Role: llm.RoleAssistant, Content: `not json`}},
			llm.MockTurn{Message: llm.Message{Role: llm.RoleAssistant, Content: `{"explanation":"bad","edits":[]}`}},
			llm.MockTurn{Message: llm.Message{Role: llm.RoleAssistant, Content: `still broken`}},
		)
		fixer := agent.NewFixer(failingFixLLM, sandbox.NewLocalProcessRunner(60*time.Second), h.trace)
		acts := h.activitiesWithFixer(investMock, fixer)

		var suite testsuite.WorkflowTestSuite
		env := suite.NewTestWorkflowEnvironment()
		env.SetTestTimeout(2 * time.Minute)
		env.RegisterWorkflow(IssueResolutionWorkflow)
		env.RegisterActivity(acts)

		var snapAtAirlock WorkflowStateSnapshot
		registerWhenAwaiting(t, env, func(snap WorkflowStateSnapshot) {
			snapAtAirlock = snap
			env.SignalWorkflow(SignalApprovalDecision, ApprovalDecision{
				Action:   ActionApprove,
				Reviewer: "maintainer-carol",
			})
		})

		env.ExecuteWorkflow(IssueResolutionWorkflow, WorkflowInput{
			Repo:          github.DemoRepoName,
			IssueNumber:   1,
			EnableCodeFix: true,
		})

		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("expected failed fix to degrade gracefully, got workflow error: %v", err)
		}
		var res WorkflowResult
		if err := env.GetWorkflowResult(&res); err != nil {
			t.Fatalf("GetWorkflowResult: %v", err)
		}
		if snapAtAirlock.Status != trace.StatusAwaitingApproval || snapAtAirlock.Patch == nil || snapAtAirlock.Patch.Status != sandbox.PatchStatusFailed {
			t.Fatalf("expected AWAITING_APPROVAL with failed patch, got status=%q patch=%+v", snapAtAirlock.Status, snapAtAirlock.Patch)
		}
		if snapAtAirlock.Patch.Attempts != 3 {
			t.Fatalf("expected 3 failed attempts, got %d", snapAtAirlock.Patch.Attempts)
		}
		if !res.CommentPosted || res.DraftPRCreated || res.DraftPRURL != "" {
			t.Fatalf("expected comment/labels without draft PR on failed patch, got %+v", res)
		}
		prs, err := h.provider.ListPullRequests(context.Background(), github.DemoRepoName)
		if err != nil {
			t.Fatalf("ListPullRequests: %v", err)
		}
		if len(prs) != 0 {
			t.Fatalf("expected 0 draft PRs when patch failed, got %+v", prs)
		}
	})
}

type countingPassRunner struct {
	mu    sync.Mutex
	calls int
}

func (r *countingPassRunner) Backend() string { return sandbox.RunnerBackendLocal }

func (r *countingPassRunner) RunTests(context.Context, string, ...string) (*sandbox.TestRunResult, error) {
	r.mu.Lock()
	r.calls++
	r.mu.Unlock()
	return &sandbox.TestRunResult{
		Passed:     true,
		ExitCode:   0,
		Output:     "ok  github.com/airlock-dev/ordergate/pkg/cache 0.01s",
		Backend:    sandbox.RunnerBackendLocal,
		DurationMs: 10,
	}, nil
}

func (r *countingPassRunner) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func TestWorkflow_RevisionLoopRerunsStage3AndClearsStalePatch(t *testing.T) {
	h := newWorkflowTestHarness(t)
	const (
		fbRerun = "Re-run the fix loop after double-checking edge cases."
		fbFlip  = "Wait, re-check if we even need a code fix here."
	)
	baseMock := llm.NewRuleBasedDemoMock()
	flippingChat := &funcChatClient{
		fn: func(ctx context.Context, req llm.ChatRequest) (*llm.ChatResponse, error) {
			for _, m := range req.Messages {
				if strings.Contains(m.Content, fbFlip) {
					raw, _ := json.Marshal(agent.TriageProposal{
						Category:        "needs_info",
						Summary:         "Reviewer indicated this needs clarification rather than a patch.",
						Citations:       []string{"issue:#1"},
						SuggestedLabels: []string{"needs-info"},
						DraftComment:    "Could you confirm expected behavior for ttl=0?",
						NeedsCodeFix:    false,
					})
					return &llm.ChatResponse{
						Message: llm.Message{Role: llm.RoleAssistant, Content: string(raw)},
						Usage:   llm.Usage{PromptTokens: 100, CompletionTokens: 30, TotalTokens: 130},
					}, nil
				}
			}
			return baseMock.Chat(ctx, req)
		},
	}
	runner := &countingPassRunner{}
	fixer := agent.NewFixer(baseMock, runner, h.trace)
	acts := h.activitiesWithFixer(flippingChat, fixer)

	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.SetTestTimeout(30 * time.Second)
	env.RegisterWorkflow(IssueResolutionWorkflow)
	env.RegisterActivity(acts)

	var round0Snap, round1Snap, round2Snap WorkflowStateSnapshot
	var waitForRound func(targetRound int, onReady func(WorkflowStateSnapshot))
	waitForRound = func(targetRound int, onReady func(WorkflowStateSnapshot)) {
		registerWhenAwaiting(t, env, func(snap WorkflowStateSnapshot) {
			if snap.RevisionRound < targetRound {
				waitForRound(targetRound, onReady)
				return
			}
			onReady(snap)
		})
	}

	waitForRound(0, func(snap0 WorkflowStateSnapshot) {
		round0Snap = snap0
		env.SignalWorkflow(SignalApprovalDecision, ApprovalDecision{
			Action:   ActionRejectWithFeedback,
			Reviewer: "reviewer-dan",
			Feedback: fbRerun,
		})
		waitForRound(1, func(snap1 WorkflowStateSnapshot) {
			round1Snap = snap1
			env.SignalWorkflow(SignalApprovalDecision, ApprovalDecision{
				Action:   ActionRejectWithFeedback,
				Reviewer: "reviewer-dan",
				Feedback: fbFlip,
			})
			waitForRound(2, func(snap2 WorkflowStateSnapshot) {
				round2Snap = snap2
				env.SignalWorkflow(SignalApprovalDecision, ApprovalDecision{
					Action:   ActionApprove,
					Reviewer: "reviewer-dan",
				})
			})
		})
	})

	env.ExecuteWorkflow(IssueResolutionWorkflow, WorkflowInput{
		Repo:          github.DemoRepoName,
		IssueNumber:   1,
		EnableCodeFix: true,
	})

	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error: %v", err)
	}
	var res WorkflowResult
	if err := env.GetWorkflowResult(&res); err != nil {
		t.Fatalf("GetWorkflowResult: %v", err)
	}
	if round0Snap.Patch == nil || round0Snap.Patch.Status != sandbox.PatchStatusVerified {
		t.Fatalf("expected round 0 verified patch, got %+v", round0Snap.Patch)
	}
	if round1Snap.Patch == nil || round1Snap.Patch.Status != sandbox.PatchStatusVerified {
		t.Fatalf("expected round 1 re-run verified patch, got %+v", round1Snap.Patch)
	}
	if got := runner.count(); got != 2 {
		t.Fatalf("expected Stage 3 runner to run exactly 2 times (round 0 and round 1, skipped round 2), got %d", got)
	}
	if round2Snap.Patch != nil {
		t.Fatalf("expected stale patch cleared on round 2 when NeedsCodeFix=false, got %+v", round2Snap.Patch)
	}
	if res.Patch != nil || res.DraftPRCreated {
		t.Fatalf("expected nil Patch and DraftPRCreated=false in final result, got patch=%+v pr=%v", res.Patch, res.DraftPRCreated)
	}
	run, err := h.trace.GetRun(context.Background(), res.WorkflowID)
	if err != nil {
		t.Fatalf("trace.GetRun: %v", err)
	}
	if strings.TrimSpace(run.PatchJSON) != "" {
		t.Fatalf("expected persisted patch_json cleared after NeedsCodeFix flipped false, got %q", run.PatchJSON)
	}
	events, err := h.trace.ListEvents(context.Background(), res.WorkflowID)
	if err != nil {
		t.Fatalf("trace.ListEvents: %v", err)
	}
	for i := 1; i < len(events); i++ {
		if events[i].StepIndex <= events[i-1].StepIndex {
			t.Fatalf("non-monotonic StepIndex at [%d]: prev=%d (%s) curr=%d (%s)",
				i, events[i-1].StepIndex, events[i-1].EventType, events[i].StepIndex, events[i].EventType)
		}
	}
}

type funcChatClient struct {
	fn func(ctx context.Context, req llm.ChatRequest) (*llm.ChatResponse, error)
}

func (f *funcChatClient) Chat(ctx context.Context, req llm.ChatRequest) (*llm.ChatResponse, error) {
	return f.fn(ctx, req)
}

type blockingCancelRunner struct {
	started chan struct{}
	once    sync.Once
}

func (r *blockingCancelRunner) Backend() string { return sandbox.RunnerBackendLocal }

func (r *blockingCancelRunner) RunTests(ctx context.Context, _ string, _ ...string) (*sandbox.TestRunResult, error) {
	r.once.Do(func() { close(r.started) })
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestWorkflow_ExternalCancelDuringStage3RecordsCancelledNotFailed(t *testing.T) {
	h := newWorkflowTestHarness(t)
	mockLLM := llm.NewRuleBasedDemoMock()
	runner := &blockingCancelRunner{started: make(chan struct{})}
	fixer := agent.NewFixer(mockLLM, runner, h.trace)
	acts := h.activitiesWithFixer(mockLLM, fixer)

	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.SetTestTimeout(30 * time.Second)
	env.RegisterWorkflow(IssueResolutionWorkflow)
	env.RegisterActivity(acts)

	var (
		wfID       string
		sawTesting bool
	)
	env.RegisterDelayedCallback(func() {
		snap := queryState(t, env)
		wfID = snap.WorkflowID
		sawTesting = snap.Status == trace.StatusTestingFix
		env.CancelWorkflow()
	}, 2*time.Second)

	env.ExecuteWorkflow(IssueResolutionWorkflow, WorkflowInput{
		Repo:          github.DemoRepoName,
		IssueNumber:   1,
		EnableCodeFix: true,
	})

	if !env.IsWorkflowCompleted() {
		t.Fatalf("expected workflow to complete cleanly after Stage 3 cancellation")
	}
	if !sawTesting {
		t.Fatalf("expected workflow to be in TESTING_FIX when cancelled")
	}
	err := env.GetWorkflowError()
	if !temporal.IsCanceledError(err) {
		t.Fatalf("expected CanceledError from CancelWorkflow during Stage 3, got: %v", err)
	}

	run, err := h.trace.GetRun(context.Background(), wfID)
	if err != nil {
		t.Fatalf("trace.GetRun(%q): %v", wfID, err)
	}
	if run.Status != trace.StatusCancelled {
		t.Fatalf("persisted status = %q, want CANCELLED (must not be FAILED)", run.Status)
	}
	if got := h.countConsumedNonces(t); got != 0 {
		t.Fatalf("expected zero consumed nonces on Stage 3 cancel, got %d", got)
	}
	prs, err := h.provider.ListPullRequests(context.Background(), github.DemoRepoName)
	if err != nil {
		t.Fatalf("ListPullRequests: %v", err)
	}
	if len(prs) != 0 {
		t.Fatalf("expected zero draft PRs on Stage 3 cancel, got %+v", prs)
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

type manualTriageStubActivities struct {
	*Activities
}

func (s *manualTriageStubActivities) RunInvestigationActivity(_ context.Context, _ RunInvestigationInput) (*agent.InvestigationResult, error) {
	return &agent.InvestigationResult{
		Proposal: agent.TriageProposal{
			Category:        "bug",
			Summary:         "Escalated proposal that still carries NeedsCodeFix=true.",
			Citations:       []string{"file:pkg/cache/ttl.go:50"},
			SuggestedLabels: []string{"bug"},
			DraftComment:    "Needs manual triage.",
			NeedsCodeFix:    true,
		},
		NeedsManualTriage: true,
		StepsUsed:         1,
	}, nil
}

func TestWorkflow_SkipsStage3WhenNeedsManualTriageEvenIfNeedsCodeFixTrue(t *testing.T) {
	h := newWorkflowTestHarness(t)
	runner := &countingPassRunner{}
	mockLLM := llm.NewRuleBasedDemoMock()
	fixer := agent.NewFixer(mockLLM, runner, h.trace)
	acts := &manualTriageStubActivities{
		Activities: h.activitiesWithFixer(mockLLM, fixer),
	}

	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.SetTestTimeout(30 * time.Second)
	env.RegisterWorkflow(IssueResolutionWorkflow)
	env.RegisterActivity(acts)

	var snapAtAirlock WorkflowStateSnapshot
	registerWhenAwaiting(t, env, func(snap WorkflowStateSnapshot) {
		snapAtAirlock = snap
		env.SignalWorkflow(SignalApprovalDecision, ApprovalDecision{
			Action:   ActionCancel,
			Reviewer: "reviewer-eve",
		})
	})

	env.ExecuteWorkflow(IssueResolutionWorkflow, WorkflowInput{
		Repo:          github.DemoRepoName,
		IssueNumber:   1,
		EnableCodeFix: true,
	})

	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error: %v", err)
	}
	if !snapAtAirlock.NeedsManualTriage {
		t.Fatalf("expected NeedsManualTriage=true at gate")
	}
	if snapAtAirlock.Patch != nil {
		t.Fatalf("expected nil Patch when NeedsManualTriage=true, got %+v", snapAtAirlock.Patch)
	}
	if got := runner.count(); got != 0 {
		t.Fatalf("expected Stage 3 runner NOT to execute when NeedsManualTriage=true, got %d calls", got)
	}
}

func TestFinalizeDraftPROutput_PopulatesFallbackAndWarningOnDecodeError(t *testing.T) {
	malformed := &sdkmcp.CallToolResult{
		Content: []sdkmcp.Content{
			&sdkmcp.TextContent{Text: "{not valid json"},
		},
	}
	prOut, warning := finalizeDraftPROutput(malformed, "Fix #1: cache ttl", "airlock/issue-1", "main")
	if warning == "" {
		t.Fatal("expected non-empty decode warning for malformed MCP tool output")
	}
	if prOut.Title != "Fix #1: cache ttl" || prOut.HeadBranch != "airlock/issue-1" || prOut.BaseBranch != "main" || !prOut.Draft {
		t.Fatalf("unexpected fallback CreateDraftPROutput: %+v", prOut)
	}

	valid := &sdkmcp.CallToolResult{
		Content: []sdkmcp.Content{
			&sdkmcp.TextContent{Text: `{"number":7,"title":"Custom","head_branch":"b","base_branch":"main","html_url":"demo://x/pull/7","draft":true}`},
		},
	}
	prOut, warning = finalizeDraftPROutput(valid, "Fallback", "fb", "main")
	if warning != "" {
		t.Fatalf("expected empty warning for valid output, got %q", warning)
	}
	if prOut.Number != 7 || prOut.HTMLURL != "demo://x/pull/7" || prOut.Title != "Custom" {
		t.Fatalf("unexpected decoded CreateDraftPROutput: %+v", prOut)
	}
}
