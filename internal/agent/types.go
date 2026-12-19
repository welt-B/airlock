// Package agent implements Airlock's native read-only investigation loop with
// prompt fencing, context budgeting, citation-grounded proposal validation, and
// bounded auto-repair.
package agent

import "github.com/airlock-dev/airlock/internal/github"

const (
	defaultMaxSteps           = 8
	defaultMaxTotalTokens     = 32000
	defaultMaxToolOutputBytes = 12000
	defaultMaxContextTokens   = 24000
	defaultMaxAutoRepairs     = 2
)

// TriageProposal is the structured, grounded output produced by the
// Investigator for human maintainer review.
type TriageProposal struct {
	Category           string   `json:"category"`
	Summary            string   `json:"summary"`
	Citations          []string `json:"citations"`
	SuggestedLabels    []string `json:"suggested_labels"`
	DraftComment       string   `json:"draft_comment"`
	NeedsCodeFix       bool     `json:"needs_code_fix"`
	FixPlan            string   `json:"fix_plan,omitempty"`
	ManualTriageReason string   `json:"manual_triage_reason,omitempty"`
}

// BudgetConfig bounds tool steps, token consumption, tool output size, active
// context window size, and JSON auto-repair retries for a single investigation.
type BudgetConfig struct {
	MaxSteps           int
	MaxTotalTokens     int
	MaxToolOutputBytes int
	MaxContextTokens   int
	MaxAutoRepairs     int
}

func (b BudgetConfig) withDefaults() BudgetConfig {
	if b.MaxSteps <= 0 {
		b.MaxSteps = defaultMaxSteps
	}
	if b.MaxTotalTokens <= 0 {
		b.MaxTotalTokens = defaultMaxTotalTokens
	}
	if b.MaxToolOutputBytes <= 0 {
		b.MaxToolOutputBytes = defaultMaxToolOutputBytes
	}
	if b.MaxContextTokens <= 0 {
		b.MaxContextTokens = defaultMaxContextTokens
	}
	if b.MaxAutoRepairs <= 0 {
		b.MaxAutoRepairs = defaultMaxAutoRepairs
	}
	return b
}

// InvestigationInput provides the issue metadata, allowed repository labels,
// repository path for citation verification, and optional revision feedback
// from a prior human review round.
type InvestigationInput struct {
	WorkflowID       string
	Repo             string
	RepoPath         string
	Issue            github.Issue
	Comments         []github.Comment
	AllowedLabels    []string
	RevisionRound    int
	PriorSummary     string
	ReviewerFeedback string
	InitialStepIndex int
}

// InvestigationResult captures the validated (or safely escalated) proposal
// along with execution metrics for tracing and evaluation.
type InvestigationResult struct {
	Proposal          TriageProposal
	NeedsManualTriage bool
	StepsUsed         int
	PromptTokens      int
	CompletionTokens  int
	TotalTokens       int
	SchemaRepairs     int
}
