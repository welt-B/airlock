// Package trace persists Airlock workflow run state and append-only,
// step-level execution traces (LLM calls, tool invocations, HITL decisions)
// in SQLite, with ordered querying and JSONL export for audit and Eval tooling.
package trace

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/airlock-dev/airlock/internal/store"
)

// RunStatus represents the persisted lifecycle state of an IssueResolutionWorkflow run.
type RunStatus string

const (
	StatusInvestigating    RunStatus = "INVESTIGATING"
	StatusTestingFix       RunStatus = "TESTING_FIX"
	StatusAwaitingApproval RunStatus = "AWAITING_APPROVAL"
	StatusCompleted        RunStatus = "COMPLETED"
	StatusCancelled        RunStatus = "CANCELLED"
	StatusTimedOut         RunStatus = "TIMED_OUT"
	StatusFailed           RunStatus = "FAILED"
)

const defaultListLimit = 100

// ErrNotFound is returned when a requested workflow run does not exist.
var ErrNotFound = errors.New("trace: run not found")

// RunRecord stores the latest workflow snapshot synchronized from Temporal
// activities so the HTTP API and Approval UI can query runs without polling
// Temporal visibility on every request.
type RunRecord struct {
	WorkflowID    string    `json:"workflow_id"`
	Repo          string    `json:"repo"`
	IssueNumber   int       `json:"issue_number"`
	IssueTitle    string    `json:"issue_title"`
	Status        RunStatus `json:"status"`
	ProposalJSON  string    `json:"proposal_json"`
	PatchJSON     string    `json:"patch_json,omitempty"`
	DecisionJSON  string    `json:"decision_json"`
	RevisionRound int       `json:"revision_round"`
	TotalTokens   int       `json:"total_tokens"`
	ErrorText     string    `json:"error_text"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// Event captures a single structured step inside a workflow run (such as
// "llm_call", "tool_call", or "hitl_decision").
type Event struct {
	ID               int64     `json:"id"`
	WorkflowID       string    `json:"workflow_id"`
	StepIndex        int       `json:"step_index"`
	Stage            string    `json:"stage"`
	EventType        string    `json:"event_type"`
	Model            string    `json:"model,omitempty"`
	ToolName         string    `json:"tool_name,omitempty"`
	InputJSON        string    `json:"input_json,omitempty"`
	OutputJSON       string    `json:"output_json,omitempty"`
	PromptTokens     int       `json:"prompt_tokens,omitempty"`
	CompletionTokens int       `json:"completion_tokens,omitempty"`
	LatencyMs        int64     `json:"latency_ms,omitempty"`
	ErrorText        string    `json:"error_text,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

// Service provides SQLite-backed persistence for workflow runs and trace events.
type Service struct {
	store *store.Store
}

// NewService constructs a trace Service backed by the shared SQLite Store.
func NewService(st *store.Store) *Service {
	return &Service{store: st}
}

// UpsertRun inserts a new workflow run record or updates mutable fields when
// workflow_id already exists, preserving the original created_at timestamp.
func (s *Service) UpsertRun(ctx context.Context, rec RunRecord) error {
	if strings.TrimSpace(rec.WorkflowID) == "" {
		return fmt.Errorf("trace: workflow_id must not be empty")
	}
	now := time.Now().UTC()
	createdAt := rec.CreatedAt.UTC()
	if rec.CreatedAt.IsZero() {
		createdAt = now
	}
	updatedAt := rec.UpdatedAt.UTC()
	if rec.UpdatedAt.IsZero() {
		updatedAt = now
	}

	_, err := s.store.DB().ExecContext(ctx, `
		INSERT INTO workflow_runs (
			workflow_id, repo, issue_number, issue_title, status,
			proposal_json, patch_json, decision_json, revision_round, total_tokens,
			error_text, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(workflow_id) DO UPDATE SET
			repo           = excluded.repo,
			issue_number   = excluded.issue_number,
			issue_title    = excluded.issue_title,
			status         = excluded.status,
			proposal_json  = excluded.proposal_json,
			patch_json     = excluded.patch_json,
			decision_json  = excluded.decision_json,
			revision_round = excluded.revision_round,
			total_tokens   = excluded.total_tokens,
			error_text     = excluded.error_text,
			updated_at     = excluded.updated_at
	`,
		rec.WorkflowID, rec.Repo, rec.IssueNumber, rec.IssueTitle, string(rec.Status),
		rec.ProposalJSON, rec.PatchJSON, rec.DecisionJSON, rec.RevisionRound, rec.TotalTokens,
		rec.ErrorText, createdAt, updatedAt,
	)
	if err != nil {
		return fmt.Errorf("trace: upsert run %q: %w", rec.WorkflowID, err)
	}
	return nil
}

// UpdateRunStatus updates a workflow run's status and error_text.
func (s *Service) UpdateRunStatus(ctx context.Context, workflowID string, status RunStatus, errText string) error {
	if strings.TrimSpace(workflowID) == "" {
		return fmt.Errorf("trace: workflow_id must not be empty")
	}
	res, err := s.store.DB().ExecContext(ctx, `
		UPDATE workflow_runs
		SET status = ?, error_text = ?, updated_at = ?
		WHERE workflow_id = ?
	`, string(status), errText, time.Now().UTC(), workflowID)
	if err != nil {
		return fmt.Errorf("trace: update status for %q: %w", workflowID, err)
	}
	return requireUpdated(res, workflowID)
}

// SaveProposal persists the latest TriageProposal JSON, revision round, and
// cumulative token count for a workflow run.
func (s *Service) SaveProposal(ctx context.Context, workflowID, proposalJSON string, revisionRound, totalTokens int) error {
	if strings.TrimSpace(workflowID) == "" {
		return fmt.Errorf("trace: workflow_id must not be empty")
	}
	res, err := s.store.DB().ExecContext(ctx, `
		UPDATE workflow_runs
		SET proposal_json = ?, revision_round = ?, total_tokens = ?, updated_at = ?
		WHERE workflow_id = ?
	`, proposalJSON, revisionRound, totalTokens, time.Now().UTC(), workflowID)
	if err != nil {
		return fmt.Errorf("trace: save proposal for %q: %w", workflowID, err)
	}
	return requireUpdated(res, workflowID)
}

// SavePatch persists the latest PatchProposal JSON and cumulative token count
// for a workflow run.
func (s *Service) SavePatch(ctx context.Context, workflowID, patchJSON string, totalTokens int) error {
	if strings.TrimSpace(workflowID) == "" {
		return fmt.Errorf("trace: workflow_id must not be empty")
	}
	res, err := s.store.DB().ExecContext(ctx, `
		UPDATE workflow_runs
		SET patch_json = ?, total_tokens = ?, updated_at = ?
		WHERE workflow_id = ?
	`, patchJSON, totalTokens, time.Now().UTC(), workflowID)
	if err != nil {
		return fmt.Errorf("trace: save patch for %q: %w", workflowID, err)
	}
	return requireUpdated(res, workflowID)
}

// SaveDecision records a human reviewer's approval/rejection/cancel payload
// alongside the resulting workflow status.
func (s *Service) SaveDecision(ctx context.Context, workflowID, decisionJSON string, status RunStatus) error {
	if strings.TrimSpace(workflowID) == "" {
		return fmt.Errorf("trace: workflow_id must not be empty")
	}
	res, err := s.store.DB().ExecContext(ctx, `
		UPDATE workflow_runs
		SET decision_json = ?, status = ?, updated_at = ?
		WHERE workflow_id = ?
	`, decisionJSON, string(status), time.Now().UTC(), workflowID)
	if err != nil {
		return fmt.Errorf("trace: save decision for %q: %w", workflowID, err)
	}
	return requireUpdated(res, workflowID)
}

// GetRun returns the persisted RunRecord for workflowID or ErrNotFound.
func (s *Service) GetRun(ctx context.Context, workflowID string) (*RunRecord, error) {
	if strings.TrimSpace(workflowID) == "" {
		return nil, fmt.Errorf("trace: workflow_id must not be empty")
	}
	var rec RunRecord
	var status string
	err := s.store.DB().QueryRowContext(ctx, `
		SELECT
			workflow_id, repo, issue_number, issue_title, status,
			proposal_json, patch_json, decision_json, revision_round, total_tokens,
			error_text, created_at, updated_at
		FROM workflow_runs
		WHERE workflow_id = ?
	`, workflowID).Scan(
		&rec.WorkflowID, &rec.Repo, &rec.IssueNumber, &rec.IssueTitle, &status,
		&rec.ProposalJSON, &rec.PatchJSON, &rec.DecisionJSON, &rec.RevisionRound, &rec.TotalTokens,
		&rec.ErrorText, &rec.CreatedAt, &rec.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, workflowID)
		}
		return nil, fmt.Errorf("trace: get run %q: %w", workflowID, err)
	}
	rec.Status = RunStatus(status)
	return &rec, nil
}

// ListRuns returns workflow runs ordered newest-first by updated_at. An empty
// statusFilter returns all statuses; a non-positive limit defaults to 100.
func (s *Service) ListRuns(ctx context.Context, statusFilter string, limit int) ([]RunRecord, error) {
	if limit <= 0 {
		limit = defaultListLimit
	}
	statusFilter = strings.TrimSpace(statusFilter)

	var (
		rows *sql.Rows
		err  error
	)
	if statusFilter != "" {
		rows, err = s.store.DB().QueryContext(ctx, `
			SELECT
				workflow_id, repo, issue_number, issue_title, status,
				proposal_json, patch_json, decision_json, revision_round, total_tokens,
				error_text, created_at, updated_at
			FROM workflow_runs
			WHERE status = ?
			ORDER BY updated_at DESC, created_at DESC, workflow_id ASC
			LIMIT ?
		`, statusFilter, limit)
	} else {
		rows, err = s.store.DB().QueryContext(ctx, `
			SELECT
				workflow_id, repo, issue_number, issue_title, status,
				proposal_json, patch_json, decision_json, revision_round, total_tokens,
				error_text, created_at, updated_at
			FROM workflow_runs
			ORDER BY updated_at DESC, created_at DESC, workflow_id ASC
			LIMIT ?
		`, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("trace: list runs: %w", err)
	}
	defer rows.Close()

	out := make([]RunRecord, 0)
	for rows.Next() {
		var rec RunRecord
		var status string
		if err := rows.Scan(
			&rec.WorkflowID, &rec.Repo, &rec.IssueNumber, &rec.IssueTitle, &status,
			&rec.ProposalJSON, &rec.PatchJSON, &rec.DecisionJSON, &rec.RevisionRound, &rec.TotalTokens,
			&rec.ErrorText, &rec.CreatedAt, &rec.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("trace: scan run: %w", err)
		}
		rec.Status = RunStatus(status)
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("trace: iterate runs: %w", err)
	}
	return out, nil
}

// RecordEvent appends a structured step-level trace event for a workflow run.
func (s *Service) RecordEvent(ctx context.Context, ev Event) error {
	if strings.TrimSpace(ev.WorkflowID) == "" {
		return fmt.Errorf("trace: workflow_id must not be empty")
	}
	createdAt := ev.CreatedAt.UTC()
	if ev.CreatedAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	_, err := s.store.DB().ExecContext(ctx, `
		INSERT INTO trace_events (
			workflow_id, step_index, stage, event_type, model, tool_name,
			input_json, output_json, prompt_tokens, completion_tokens,
			latency_ms, error_text, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		ev.WorkflowID, ev.StepIndex, ev.Stage, ev.EventType, ev.Model, ev.ToolName,
		ev.InputJSON, ev.OutputJSON, ev.PromptTokens, ev.CompletionTokens,
		ev.LatencyMs, ev.ErrorText, createdAt,
	)
	if err != nil {
		return fmt.Errorf("trace: record event for %q: %w", ev.WorkflowID, err)
	}
	return nil
}

// ListEvents returns all trace events for workflowID ordered deterministically
// by (step_index ASC, id ASC).
func (s *Service) ListEvents(ctx context.Context, workflowID string) ([]Event, error) {
	if strings.TrimSpace(workflowID) == "" {
		return nil, fmt.Errorf("trace: workflow_id must not be empty")
	}
	rows, err := s.store.DB().QueryContext(ctx, `
		SELECT
			id, workflow_id, step_index, stage, event_type, model, tool_name,
			input_json, output_json, prompt_tokens, completion_tokens,
			latency_ms, error_text, created_at
		FROM trace_events
		WHERE workflow_id = ?
		ORDER BY step_index ASC, id ASC
	`, workflowID)
	if err != nil {
		return nil, fmt.Errorf("trace: list events for %q: %w", workflowID, err)
	}
	defer rows.Close()

	out := make([]Event, 0)
	for rows.Next() {
		var ev Event
		if err := rows.Scan(
			&ev.ID, &ev.WorkflowID, &ev.StepIndex, &ev.Stage, &ev.EventType,
			&ev.Model, &ev.ToolName, &ev.InputJSON, &ev.OutputJSON,
			&ev.PromptTokens, &ev.CompletionTokens, &ev.LatencyMs,
			&ev.ErrorText, &ev.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("trace: scan event: %w", err)
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("trace: iterate events: %w", err)
	}
	return out, nil
}

// ExportJSONL writes a workflow run's ordered trace events as newline-delimited
// JSON (JSONL) without HTML escaping so code snippets and operators stay verbatim.
func (s *Service) ExportJSONL(ctx context.Context, workflowID string, w io.Writer) error {
	if w == nil {
		return fmt.Errorf("trace: export writer must not be nil")
	}
	events, err := s.ListEvents(ctx, workflowID)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, ev := range events {
		if err := enc.Encode(ev); err != nil {
			return fmt.Errorf("trace: encode jsonl event %d: %w", ev.ID, err)
		}
	}
	return nil
}

func requireUpdated(res sql.Result, workflowID string) error {
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("trace: check rows affected for %q: %w", workflowID, err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, workflowID)
	}
	return nil
}
