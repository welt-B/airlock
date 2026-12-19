package workflow

import (
	"fmt"
	"strings"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/airlock-dev/airlock/internal/agent"
	"github.com/airlock-dev/airlock/internal/sandbox"
	"github.com/airlock-dev/airlock/internal/trace"
)

// IssueResolutionWorkflow orchestrates Airlock's durable issue triage pipeline.
//
// Determinism contract:
//   - Everything in this file must remain strictly deterministic for Temporal
//     event-sourcing replay. Never call time.Now(), os.Getenv(), math/rand,
//     HTTP clients, or SQLite directly here; delegate all I/O and capability
//     token minting/verification to Activities methods.
//
// Zero-compute HITL airlock:
//   - At Stage 4, the workflow blocks on a Temporal Signal channel paired with
//     a cancellable durable timer (72h default). While awaiting human review,
//     it consumes zero worker goroutines, zero LLM tokens, and zero polling
//     loops, yet survives worker restarts seamlessly.
func IssueResolutionWorkflow(ctx workflow.Context, in WorkflowInput) (*WorkflowResult, error) {
	if strings.TrimSpace(in.Repo) == "" {
		return nil, fmt.Errorf("workflow: repo must not be empty")
	}
	if in.IssueNumber <= 0 {
		return nil, fmt.Errorf("workflow: issue_number must be positive, got %d", in.IssueNumber)
	}

	approvalTimeout := in.ApprovalTimeout
	if approvalTimeout <= 0 {
		approvalTimeout = DefaultApprovalTimeout
	}
	maxRevisionRounds := in.MaxRevisionRounds
	if maxRevisionRounds <= 0 {
		maxRevisionRounds = DefaultMaxRevisionRounds
	}

	wfID := workflow.GetInfo(ctx).WorkflowExecution.ID
	logger := workflow.GetLogger(ctx)

	state := WorkflowStateSnapshot{
		WorkflowID:  wfID,
		Repo:        in.Repo,
		IssueNumber: in.IssueNumber,
		Status:      trace.StatusInvestigating,
	}

	// Register the live query handler before executing any activity so UI, CLI,
	// and tests can inspect state immediately at any point in the lifecycle.
	if err := workflow.SetQueryHandler(ctx, QueryWorkflowState, func() (WorkflowStateSnapshot, error) {
		return cloneStateSnapshot(state), nil
	}); err != nil {
		return nil, fmt.Errorf("workflow: register query handler: %w", err)
	}

	activityCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 3 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			MaximumAttempts: 3,
		},
	})
	// Stage 3 runs its own bounded self-fix loop inside an isolated workspace;
	// keep MaximumAttempts=1 so Temporal retries never multiply LLM/sandbox runs.
	sandboxActivityCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 6 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			MaximumAttempts: 1,
		},
	})
	// Stage 5 performs external side effects with fresh single-use nonces per
	// call, so disabling automatic activity retries prevents duplicate comments
	// or PRs if one write succeeds before a subsequent call fails transiently.
	writeActivityCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 3 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			MaximumAttempts: 1,
		},
	})

	markFailed := func(err error) {
		state.Status = trace.StatusFailed
		discCtx, cancel := workflow.NewDisconnectedContext(activityCtx)
		defer cancel()
		_ = workflow.ExecuteActivity(discCtx, (*Activities).UpdateStatusActivity, UpdateStatusInput{
			WorkflowID: wfID,
			Status:     trace.StatusFailed,
			ErrorText:  err.Error(),
		}).Get(discCtx, nil)
	}

	recordExternalCancel := func(round int, note string) {
		state.Status = trace.StatusCancelled
		// Detach from the cancelled workflow context so SQLite still records
		// CANCELLED before we propagate the cancellation error to Temporal.
		discCtx, cancelDisc := workflow.NewDisconnectedContext(activityCtx)
		defer cancelDisc()
		_ = workflow.ExecuteActivity(discCtx, (*Activities).RecordDecisionAndStatusActivity, RecordDecisionInput{
			WorkflowID:    wfID,
			Decision:      ApprovalDecision{Action: ActionCancel, Feedback: "workflow externally cancelled"},
			Status:        trace.StatusCancelled,
			RevisionRound: round,
			Note:          note,
		}).Get(discCtx, nil)
	}

	// Stage 1: Fetch context, persist initial workflow_runs row, and index Hybrid RAG.
	var prep PrepareContextOutput
	if err := workflow.ExecuteActivity(activityCtx, (*Activities).PrepareContextActivity, PrepareContextInput{
		WorkflowID:  wfID,
		Repo:        in.Repo,
		IssueNumber: in.IssueNumber,
	}).Get(activityCtx, &prep); err != nil {
		markFailed(err)
		return nil, err
	}

	var (
		revisionRound         int
		priorSummary          string
		reviewerFeedback      string
		latestProposal        agent.TriageProposal
		latestPatch           *sandbox.PatchProposal
		needsManualTriage     bool
		totalSteps            int
		totalPromptTokens     int
		totalCompletionTokens int
		totalTokens           int
		totalSchemaRepairs    int
		approvedDecision      ApprovalDecision
		sigCh                 = workflow.GetSignalChannel(ctx, SignalApprovalDecision)
	)

	buildResult := func(status trace.RunStatus, commentPosted bool, appliedLabels []string, draftPRCreated bool, draftPRURL string) *WorkflowResult {
		return &WorkflowResult{
			WorkflowID:           wfID,
			FinalStatus:          string(status),
			Proposal:             cloneProposal(latestProposal),
			Patch:                clonePatchPtr(latestPatch),
			NeedsManualTriage:    needsManualTriage,
			CommentPosted:        commentPosted,
			AppliedLabels:        append([]string(nil), appliedLabels...),
			DraftPRCreated:       draftPRCreated,
			DraftPRURL:           draftPRURL,
			RevisionRounds:       revisionRound,
			StepsUsed:            totalSteps,
			PromptTokens:         totalPromptTokens,
			CompletionTokens:     totalCompletionTokens,
			TotalTokens:          totalTokens,
			SchemaRepairs:        totalSchemaRepairs,
			SchemaFirstPassValid: !needsManualTriage && totalSchemaRepairs == 0,
		}
	}

	for {
		// Stage 2: Read-Tier investigation loop (no write tools registered).
		var invRes agent.InvestigationResult
		if err := workflow.ExecuteActivity(activityCtx, (*Activities).RunInvestigationActivity, RunInvestigationInput{
			WorkflowID:       wfID,
			Repo:             prep.Repo,
			RepoPath:         prep.RepoPath,
			Issue:            prep.Issue,
			Comments:         prep.Comments,
			AllowedLabels:    prep.AllowedLabels,
			RevisionRound:    revisionRound,
			PriorSummary:     priorSummary,
			ReviewerFeedback: reviewerFeedback,
			PriorTotalTokens: totalTokens,
		}).Get(activityCtx, &invRes); err != nil {
			markFailed(err)
			return nil, err
		}

		latestProposal = cloneProposal(invRes.Proposal)
		needsManualTriage = invRes.NeedsManualTriage
		totalSteps += invRes.StepsUsed
		totalPromptTokens += invRes.PromptTokens
		totalCompletionTokens += invRes.CompletionTokens
		totalTokens += invRes.TotalTokens
		totalSchemaRepairs += invRes.SchemaRepairs

		proposalCopy := cloneProposal(latestProposal)
		state.Proposal = &proposalCopy
		state.NeedsManualTriage = needsManualTriage
		state.RevisionRound = revisionRound

		// Stage 3: Optional sandboxed code-fix generation and verification.
		// Any failure degrades gracefully into PatchStatusFailed so Stage 4 HITL
		// triage still proceeds rather than aborting the workflow.
		var (
			clearPersistedPatch bool
			persistFailedPatch  bool
		)
		if in.EnableCodeFix && latestProposal.NeedsCodeFix && !needsManualTriage {
			state.Status = trace.StatusTestingFix
			state.Patch = nil
			latestPatch = nil

			var fixRes agent.FixResult
			fixErr := workflow.ExecuteActivity(sandboxActivityCtx, (*Activities).RunSandboxFixActivity, RunSandboxFixInput{
				WorkflowID:       wfID,
				Repo:             prep.Repo,
				RepoPath:         prep.RepoPath,
				Issue:            prep.Issue,
				Proposal:         latestProposal,
				PriorTotalTokens: totalTokens,
			}).Get(sandboxActivityCtx, &fixRes)
			if fixErr != nil {
				// Preserve external cancellation as CANCELLED instead of misclassifying
				// it as a soft sandbox failure or calling RecordHITLGateActivity on a
				// cancelled context (which would overwrite status to FAILED). Activity
				// timeouts with ctx.Err() == nil still degrade gracefully.
				if ctx.Err() != nil || temporal.IsCanceledError(fixErr) {
					recordExternalCancel(revisionRound, "workflow externally cancelled during stage 3")
					if ctx.Err() != nil {
						return nil, ctx.Err()
					}
					return nil, fixErr
				}
				logger.Warn("stage 3 sandbox fix failed; degrading to awaiting approval", "error", fixErr)
				failed := sandbox.PatchProposal{
					Status:        sandbox.PatchStatusFailed,
					FailureReason: fixErr.Error(),
				}
				latestPatch = &failed
				persistFailedPatch = true
			} else {
				totalPromptTokens += fixRes.PromptTokens
				totalCompletionTokens += fixRes.CompletionTokens
				totalTokens += fixRes.TotalTokens
				patchCopy := clonePatch(fixRes.Patch)
				if patchCopy.Status == "" {
					patchCopy.Status = sandbox.PatchStatusFailed
				}
				latestPatch = &patchCopy
			}
			state.Patch = clonePatchPtr(latestPatch)
		} else if latestPatch != nil {
			// Clear stale patch when a revised triage report flips NeedsCodeFix to false.
			latestPatch = nil
			state.Patch = nil
			clearPersistedPatch = true
		}

		state.Status = trace.StatusAwaitingApproval

		// Stage 4: Transition to AWAITING_APPROVAL and block on signal or durable timer.
		if err := workflow.ExecuteActivity(activityCtx, (*Activities).RecordHITLGateActivity, RecordHITLGateInput{
			WorkflowID:         wfID,
			RevisionRound:      revisionRound,
			Proposal:           latestProposal,
			NeedsManualTriage:  needsManualTriage,
			Patch:              clonePatchPtr(latestPatch),
			PersistFailedPatch: persistFailedPatch,
			ClearPatch:         clearPersistedPatch,
			TotalTokens:        totalTokens,
		}).Get(activityCtx, nil); err != nil {
			markFailed(err)
			return nil, err
		}

		decision, timedOut, waitErr := waitForApprovalDecision(ctx, sigCh, approvalTimeout, logger)
		if waitErr != nil {
			recordExternalCancel(revisionRound, "workflow externally cancelled")
			return nil, waitErr
		}

		if timedOut {
			state.Status = trace.StatusTimedOut
			if err := workflow.ExecuteActivity(activityCtx, (*Activities).RecordDecisionAndStatusActivity, RecordDecisionInput{
				WorkflowID:    wfID,
				Decision:      ApprovalDecision{},
				Status:        trace.StatusTimedOut,
				RevisionRound: revisionRound,
				Note:          "approval gate timed out",
			}).Get(activityCtx, nil); err != nil {
				markFailed(err)
				return nil, err
			}
			return buildResult(trace.StatusTimedOut, false, nil, false, ""), nil
		}

		switch decision.Action {
		case ActionApprove:
			approvedDecision = decision
			// Keep status AWAITING_APPROVAL until Stage 5 confirms writes succeeded.
			if err := workflow.ExecuteActivity(activityCtx, (*Activities).RecordDecisionAndStatusActivity, RecordDecisionInput{
				WorkflowID:    wfID,
				Decision:      decision,
				Status:        trace.StatusAwaitingApproval,
				RevisionRound: revisionRound,
				Note:          "approved for Write-Tier execution",
			}).Get(activityCtx, nil); err != nil {
				markFailed(err)
				return nil, err
			}

		case ActionRejectWithFeedback:
			state.LastFeedback = decision.Feedback
			if revisionRound >= maxRevisionRounds {
				state.Status = trace.StatusCancelled
				if err := workflow.ExecuteActivity(activityCtx, (*Activities).RecordDecisionAndStatusActivity, RecordDecisionInput{
					WorkflowID:    wfID,
					Decision:      decision,
					Status:        trace.StatusCancelled,
					RevisionRound: revisionRound,
					Note:          fmt.Sprintf("max revision rounds (%d) exceeded", maxRevisionRounds),
				}).Get(activityCtx, nil); err != nil {
					markFailed(err)
					return nil, err
				}
				return buildResult(trace.StatusCancelled, false, nil, false, ""), nil
			}

			if err := workflow.ExecuteActivity(activityCtx, (*Activities).RecordDecisionAndStatusActivity, RecordDecisionInput{
				WorkflowID:    wfID,
				Decision:      decision,
				Status:        trace.StatusInvestigating,
				RevisionRound: revisionRound,
				Note:          "revision requested by reviewer",
			}).Get(activityCtx, nil); err != nil {
				markFailed(err)
				return nil, err
			}

			priorSummary = latestProposal.Summary
			reviewerFeedback = decision.Feedback
			revisionRound++
			state.RevisionRound = revisionRound
			state.Status = trace.StatusInvestigating
			continue

		case ActionCancel:
			state.Status = trace.StatusCancelled
			if err := workflow.ExecuteActivity(activityCtx, (*Activities).RecordDecisionAndStatusActivity, RecordDecisionInput{
				WorkflowID:    wfID,
				Decision:      decision,
				Status:        trace.StatusCancelled,
				RevisionRound: revisionRound,
				Note:          "cancelled by reviewer",
			}).Get(activityCtx, nil); err != nil {
				markFailed(err)
				return nil, err
			}
			return buildResult(trace.StatusCancelled, false, nil, false, ""), nil
		}

		// Reached only when decision.Action == ActionApprove.
		break
	}

	// Stage 5: Execute human-approved payload through the Write-Tier MCP airlock.
	commentBody := latestProposal.DraftComment
	if approvedDecision.OverrideComment != "" {
		commentBody = approvedDecision.OverrideComment
	}
	labels := latestProposal.SuggestedLabels
	if approvedDecision.OverrideLabels != nil {
		// Allow an explicit empty non-nil slice to skip applying any labels.
		labels = approvedDecision.OverrideLabels
	}

	var writeOut ExecuteApprovedWritesOutput
	if err := workflow.ExecuteActivity(writeActivityCtx, (*Activities).ExecuteApprovedWritesActivity, ExecuteApprovedWritesInput{
		WorkflowID:  wfID,
		Repo:        prep.Repo,
		IssueNumber: in.IssueNumber,
		IssueTitle:  prep.Issue.Title,
		CommentBody: commentBody,
		Labels:      labels,
		Patch:       clonePatchPtr(latestPatch),
		SkipPR:      approvedDecision.SkipPR,
	}).Get(writeActivityCtx, &writeOut); err != nil {
		markFailed(err)
		return nil, err
	}

	state.Status = trace.StatusCompleted
	return buildResult(trace.StatusCompleted, writeOut.CommentPosted, writeOut.AppliedLabels, writeOut.DraftPRCreated, writeOut.DraftPRURL), nil
}

// waitForApprovalDecision blocks on sigCh, a single cancellable durable timer,
// or external workflow cancellation (ctx.Done). Unknown signal actions are
// logged and ignored without resetting the deadline.
func waitForApprovalDecision(
	ctx workflow.Context,
	sigCh workflow.ReceiveChannel,
	timeout time.Duration,
	logger interface{ Warn(msg string, keyvals ...any) },
) (decision ApprovalDecision, timedOut bool, err error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ApprovalDecision{}, false, ctxErr
	}

	timerCtx, cancelTimer := workflow.WithCancel(ctx)
	defer cancelTimer()

	timerFuture := workflow.NewTimer(timerCtx, timeout)
	decided := false
	var cancelErr error

	for !decided && !timedOut && cancelErr == nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ApprovalDecision{}, false, ctxErr
		}
		sel := workflow.NewSelector(ctx)
		sel.AddReceive(ctx.Done(), func(workflow.ReceiveChannel, bool) {
			cancelErr = ctx.Err()
			cancelTimer()
		})
		sel.AddReceive(sigCh, func(c workflow.ReceiveChannel, _ bool) {
			var incoming ApprovalDecision
			c.Receive(ctx, &incoming)
			incoming.Action = strings.TrimSpace(incoming.Action)
			switch incoming.Action {
			case ActionApprove, ActionRejectWithFeedback, ActionCancel:
				decision = incoming
				decided = true
				cancelTimer()
			default:
				logger.Warn("ignoring unknown approval decision action", "action", incoming.Action)
			}
		})
		sel.AddFuture(timerFuture, func(f workflow.Future) {
			if fErr := f.Get(timerCtx, nil); fErr != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					cancelErr = ctxErr
				} else {
					cancelErr = fErr
				}
				return
			}
			timedOut = true
		})
		sel.Select(ctx)
	}
	return decision, timedOut, cancelErr
}

func cloneProposal(p agent.TriageProposal) agent.TriageProposal {
	cp := p
	if p.Citations != nil {
		cp.Citations = append([]string(nil), p.Citations...)
	}
	if p.SuggestedLabels != nil {
		cp.SuggestedLabels = append([]string(nil), p.SuggestedLabels...)
	}
	return cp
}

func clonePatch(p sandbox.PatchProposal) sandbox.PatchProposal {
	cp := p
	if p.TouchedFiles != nil {
		cp.TouchedFiles = append([]string(nil), p.TouchedFiles...)
	}
	return cp
}

func clonePatchPtr(p *sandbox.PatchProposal) *sandbox.PatchProposal {
	if p == nil {
		return nil
	}
	cp := clonePatch(*p)
	return &cp
}

func cloneStateSnapshot(s WorkflowStateSnapshot) WorkflowStateSnapshot {
	cp := s
	if s.Proposal != nil {
		p := cloneProposal(*s.Proposal)
		cp.Proposal = &p
	}
	if s.Patch != nil {
		cp.Patch = clonePatchPtr(s.Patch)
	}
	return cp
}
