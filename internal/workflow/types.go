// Package workflow orchestrates Airlock's durable, human-in-the-loop issue
// triage and sandboxed code-fix lifecycle on Temporal.
//
// Stage pipeline:
//  1. PrepareContextActivity: fetch issue/comments/closed issues/labels, resolve
//     the local repo checkout, index Hybrid RAG, and insert the initial
//     workflow_runs row (the sole caller of trace.Service.UpsertRun).
//  2. RunInvestigationActivity: attach an in-memory Read-Tier MCP server and run
//     the bounded agent.Investigator loop to produce a citation-grounded proposal.
//  3. RunSandboxFixActivity (optional, when EnableCodeFix && NeedsCodeFix): run
//     the bounded agent.Fixer loop inside an isolated git workspace and persist
//     the resulting PatchProposal (degrading gracefully to "failed" on error).
//  4. HITL Signal Gate (in workflow code): persist AWAITING_APPROVAL, then block
//     at zero compute on a Temporal Signal or cancellable 72h timer. On
//     reject_with_feedback, loop back to Stage 2 (and Stage 3 when enabled).
//  5. ExecuteApprovedWritesActivity: reached exclusively after an explicit
//     approve signal; mints single-use payload-bound HMAC tokens and executes
//     approved comment, label, and Draft PR writes through the Write-Tier MCP
//     airlock.
package workflow

import (
	"time"

	"github.com/airlock-dev/airlock/internal/agent"
	"github.com/airlock-dev/airlock/internal/github"
	"github.com/airlock-dev/airlock/internal/mcp"
	"github.com/airlock-dev/airlock/internal/rag"
	"github.com/airlock-dev/airlock/internal/sandbox"
	"github.com/airlock-dev/airlock/internal/trace"
)

const (
	// TaskQueue is the default Temporal task queue hosting IssueResolutionWorkflow and its activities.
	TaskQueue = "AIRLOCK_ISSUE_QUEUE"

	// SignalApprovalDecision delivers a human maintainer's ApprovalDecision to the HITL gate.
	SignalApprovalDecision = "approval_decision"

	// QueryWorkflowState exposes a read-only WorkflowStateSnapshot of the running workflow.
	QueryWorkflowState = "workflow_state"

	// DefaultApprovalTimeout is how long Stage 4 waits before closing as TIMED_OUT with zero writes.
	DefaultApprovalTimeout = 72 * time.Hour

	// DefaultMaxRevisionRounds caps reject_with_feedback iterations back to Stage 2.
	DefaultMaxRevisionRounds = 3

	// ActionApprove authorizes Stage 5 to execute the approved comment and labels via Write-Tier MCP.
	ActionApprove = "approve"

	// ActionRejectWithFeedback returns to Stage 2 with reviewer feedback preserved.
	ActionRejectWithFeedback = "reject_with_feedback"

	// ActionCancel terminates the workflow cleanly as CANCELLED with zero writes.
	ActionCancel = "cancel"

	defaultWriteTokenTTL = 5 * time.Minute
)

// WorkflowInput configures a single IssueResolutionWorkflow execution.
// Zero values for ApprovalTimeout and MaxRevisionRounds default to 72h and 3.
// When EnableCodeFix is false (default), Stage 3 is skipped completely.
type WorkflowInput struct {
	Repo              string        `json:"repo"`
	IssueNumber       int           `json:"issue_number"`
	ApprovalTimeout   time.Duration `json:"approval_timeout,omitempty"`
	MaxRevisionRounds int           `json:"max_revision_rounds,omitempty"`
	EnableCodeFix     bool          `json:"enable_code_fix,omitempty"`
}

// ApprovalDecision is the payload sent over SignalApprovalDecision.
// Action must be one of "approve", "reject_with_feedback", or "cancel".
type ApprovalDecision struct {
	Action          string   `json:"action"`
	Reviewer        string   `json:"reviewer,omitempty"`
	Feedback        string   `json:"feedback,omitempty"`
	OverrideComment string   `json:"override_comment,omitempty"`
	// Omit omitempty so an explicit empty slice ([]) survives JSON serialization
	// over Temporal signals and clears suggested labels, distinct from nil.
	OverrideLabels []string `json:"override_labels"`
	SkipPR         bool     `json:"skip_pr,omitempty"`
}

// WorkflowStateSnapshot is returned by the QueryWorkflowState query handler.
type WorkflowStateSnapshot struct {
	WorkflowID        string                 `json:"workflow_id"`
	Repo              string                 `json:"repo"`
	IssueNumber       int                    `json:"issue_number"`
	Status            trace.RunStatus        `json:"status"`
	RevisionRound     int                    `json:"revision_round"`
	Proposal          *agent.TriageProposal  `json:"proposal,omitempty"`
	Patch             *sandbox.PatchProposal `json:"patch,omitempty"`
	NeedsManualTriage bool                   `json:"needs_manual_triage,omitempty"`
	LastFeedback      string                 `json:"last_feedback,omitempty"`
}

// WorkflowResult summarizes the terminal outcome and cumulative agent telemetry
// of an IssueResolutionWorkflow run.
type WorkflowResult struct {
	WorkflowID           string                 `json:"workflow_id"`
	FinalStatus          string                 `json:"final_status"`
	Proposal             agent.TriageProposal   `json:"proposal"`
	Patch                *sandbox.PatchProposal `json:"patch,omitempty"`
	NeedsManualTriage    bool                   `json:"needs_manual_triage,omitempty"`
	CommentPosted        bool                   `json:"comment_posted"`
	AppliedLabels        []string               `json:"applied_labels,omitempty"`
	DraftPRCreated       bool                   `json:"draft_pr_created,omitempty"`
	DraftPRURL           string                 `json:"draft_pr_url,omitempty"`
	RevisionRounds       int                    `json:"revision_rounds"`
	StepsUsed            int                    `json:"steps_used"`
	PromptTokens         int                    `json:"prompt_tokens"`
	CompletionTokens     int                    `json:"completion_tokens"`
	TotalTokens          int                    `json:"total_tokens"`
	SchemaRepairs        int                    `json:"schema_repairs"`
	SchemaFirstPassValid bool                   `json:"schema_first_pass_valid"`
}

// ActivityDeps supplies the live I/O dependencies bound to Temporal Activities.
type ActivityDeps struct {
	Provider           github.Provider
	RAG                *rag.Engine
	Investigator       *agent.Investigator
	Fixer              *agent.Fixer
	TokenManager       *mcp.TokenManager
	Trace              *trace.Service
	WriteTokenTTL      time.Duration
	MaxFixAttempts     int
	MaxToolOutputBytes int
}

// PrepareContextInput is the payload for Stage 1 (PrepareContextActivity).
type PrepareContextInput struct {
	WorkflowID  string `json:"workflow_id"`
	Repo        string `json:"repo"`
	IssueNumber int    `json:"issue_number"`
}

// PrepareContextOutput carries fetched repository metadata into Stage 2.
type PrepareContextOutput struct {
	Repo          string           `json:"repo"`
	RepoPath      string           `json:"repo_path"`
	Issue         github.Issue     `json:"issue"`
	Comments      []github.Comment `json:"comments"`
	AllowedLabels []string         `json:"allowed_labels"`
	IndexedChunks int              `json:"indexed_chunks"`
}

// RunInvestigationInput is the payload for Stage 2 (RunInvestigationActivity).
// PriorTotalTokens lets the activity persist cumulative tokens idempotently on retries.
type RunInvestigationInput struct {
	WorkflowID       string           `json:"workflow_id"`
	Repo             string           `json:"repo"`
	RepoPath         string           `json:"repo_path"`
	Issue            github.Issue     `json:"issue"`
	Comments         []github.Comment `json:"comments"`
	AllowedLabels    []string         `json:"allowed_labels"`
	RevisionRound    int              `json:"revision_round"`
	PriorSummary     string           `json:"prior_summary,omitempty"`
	ReviewerFeedback string           `json:"reviewer_feedback,omitempty"`
	PriorTotalTokens int              `json:"prior_total_tokens,omitempty"`
}

// RunSandboxFixInput is the payload for Stage 3 (RunSandboxFixActivity).
// PriorTotalTokens keeps cumulative token accounting idempotent across retries.
type RunSandboxFixInput struct {
	WorkflowID       string               `json:"workflow_id"`
	Repo             string               `json:"repo"`
	RepoPath         string               `json:"repo_path"`
	Issue            github.Issue         `json:"issue"`
	Proposal         agent.TriageProposal `json:"proposal"`
	MaxAttempts      int                  `json:"max_attempts,omitempty"`
	PriorTotalTokens int                  `json:"prior_total_tokens,omitempty"`
}

// RecordHITLGateInput transitions the persisted run to AWAITING_APPROVAL and
// emits a hitl_gate audit event.
type RecordHITLGateInput struct {
	WorkflowID         string                 `json:"workflow_id"`
	RevisionRound      int                    `json:"revision_round"`
	Proposal           agent.TriageProposal   `json:"proposal"`
	NeedsManualTriage  bool                   `json:"needs_manual_triage,omitempty"`
	Patch              *sandbox.PatchProposal `json:"patch,omitempty"`
	PersistFailedPatch bool                   `json:"persist_failed_patch,omitempty"`
	ClearPatch         bool                   `json:"clear_patch,omitempty"`
	TotalTokens        int                    `json:"total_tokens,omitempty"`
}

// RecordDecisionInput persists a human decision (or timeout/exhaustion event)
// along with the resulting run status.
type RecordDecisionInput struct {
	WorkflowID    string           `json:"workflow_id"`
	Decision      ApprovalDecision `json:"decision"`
	Status        trace.RunStatus  `json:"status"`
	RevisionRound int              `json:"revision_round"`
	Note          string           `json:"note,omitempty"`
}

// UpdateStatusInput updates a workflow run's status and error text in SQLite.
type UpdateStatusInput struct {
	WorkflowID string          `json:"workflow_id"`
	Status     trace.RunStatus `json:"status"`
	ErrorText  string          `json:"error_text,omitempty"`
}

// ExecuteApprovedWritesInput carries the final human-approved comment, labels,
// and optional verified patch into Stage 5 (ExecuteApprovedWritesActivity).
type ExecuteApprovedWritesInput struct {
	WorkflowID  string                 `json:"workflow_id"`
	Repo        string                 `json:"repo"`
	IssueNumber int                    `json:"issue_number"`
	IssueTitle  string                 `json:"issue_title,omitempty"`
	CommentBody string                 `json:"comment_body,omitempty"`
	Labels      []string               `json:"labels,omitempty"`
	Patch       *sandbox.PatchProposal `json:"patch,omitempty"`
	SkipPR      bool                   `json:"skip_pr,omitempty"`
}

// ExecuteApprovedWritesOutput reports what the Write-Tier MCP airlock committed.
type ExecuteApprovedWritesOutput struct {
	CommentPosted  bool     `json:"comment_posted"`
	CommentID      int64    `json:"comment_id,omitempty"`
	AppliedLabels  []string `json:"applied_labels,omitempty"`
	DraftPRCreated bool     `json:"draft_pr_created,omitempty"`
	DraftPRNumber  int      `json:"draft_pr_number,omitempty"`
	DraftPRURL     string   `json:"draft_pr_url,omitempty"`
}
