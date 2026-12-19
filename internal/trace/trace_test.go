package trace

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/airlock-dev/airlock/internal/store"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "trace.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestTraceService_LifecycleAndJSONLExport(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	svc := NewService(st)

	created := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	wfID := "airlock-demo__ordergate-1"

	if err := svc.UpsertRun(ctx, RunRecord{
		WorkflowID:  wfID,
		Repo:        "demo/ordergate",
		IssueNumber: 1,
		IssueTitle:  "Cache entries with TTL=0 expire immediately",
		Status:      StatusInvestigating,
		CreatedAt:   created,
		UpdatedAt:   created,
	}); err != nil {
		t.Fatalf("UpsertRun: %v", err)
	}

	run, err := svc.GetRun(ctx, wfID)
	if err != nil {
		t.Fatalf("GetRun after UpsertRun: %v", err)
	}
	if run.Status != StatusInvestigating {
		t.Fatalf("got status %q, want %q", run.Status, StatusInvestigating)
	}
	if run.IssueNumber != 1 || run.Repo != "demo/ordergate" {
		t.Fatalf("unexpected run metadata: %+v", run)
	}

	proposalJSON := `{"category":"bug","summary":"ttl==0 treated as expired"}`
	if err := svc.SaveProposal(ctx, wfID, proposalJSON, 0, 420); err != nil {
		t.Fatalf("SaveProposal: %v", err)
	}
	if err := svc.UpdateRunStatus(ctx, wfID, StatusAwaitingApproval, ""); err != nil {
		t.Fatalf("UpdateRunStatus(AWAITING_APPROVAL): %v", err)
	}

	run, err = svc.GetRun(ctx, wfID)
	if err != nil {
		t.Fatalf("GetRun after SaveProposal: %v", err)
	}
	if run.Status != StatusAwaitingApproval || run.ProposalJSON != proposalJSON || run.TotalTokens != 420 {
		t.Fatalf("unexpected awaiting state: %+v", run)
	}

	if err := svc.UpdateRunStatus(ctx, wfID, StatusTestingFix, ""); err != nil {
		t.Fatalf("UpdateRunStatus(TESTING_FIX): %v", err)
	}
	patchJSON := `{"status":"verified","unified_diff":"diff --git a/a.go b/a.go\n"}`
	if err := svc.SavePatch(ctx, wfID, patchJSON, 640); err != nil {
		t.Fatalf("SavePatch: %v", err)
	}
	run, err = svc.GetRun(ctx, wfID)
	if err != nil {
		t.Fatalf("GetRun after SavePatch: %v", err)
	}
	if run.Status != StatusTestingFix || run.PatchJSON != patchJSON || run.TotalTokens != 640 {
		t.Fatalf("unexpected testing fix state: %+v", run)
	}
	listed, err := svc.ListRuns(ctx, string(StatusTestingFix), 10)
	if err != nil {
		t.Fatalf("ListRuns(TESTING_FIX): %v", err)
	}
	if len(listed) != 1 || listed[0].PatchJSON != patchJSON {
		t.Fatalf("ListRuns did not return patch_json: %+v", listed)
	}

	decisionJSON := `{"action":"approve","reviewer":"alice"}`
	if err := svc.SaveDecision(ctx, wfID, decisionJSON, StatusCompleted); err != nil {
		t.Fatalf("SaveDecision: %v", err)
	}

	run, err = svc.GetRun(ctx, wfID)
	if err != nil {
		t.Fatalf("GetRun after SaveDecision: %v", err)
	}
	if run.Status != StatusCompleted || run.DecisionJSON != decisionJSON {
		t.Fatalf("unexpected completed state: %+v", run)
	}
	if !run.CreatedAt.Equal(created) {
		t.Fatalf("CreatedAt changed: got %v, want %v", run.CreatedAt, created)
	}

	// Insert events out of step order to verify ListEvents sorts by (step_index, id).
	eventsToInsert := []Event{
		{
			WorkflowID: wfID,
			StepIndex:  2,
			Stage:      "hitl",
			EventType:  "hitl_decision",
			InputJSON:  decisionJSON,
			OutputJSON: `{"approved":true}`,
			CreatedAt:  created.Add(3 * time.Second),
		},
		{
			WorkflowID:       wfID,
			StepIndex:        0,
			Stage:            "investigate",
			EventType:        "llm_call",
			Model:            "mock-gpt",
			InputJSON:        `{"prompt":"investigate"}`,
			OutputJSON:       `{"tool_call":"read_file"}`,
			PromptTokens:     120,
			CompletionTokens: 45,
			LatencyMs:        85,
			CreatedAt:        created.Add(1 * time.Second),
		},
		{
			WorkflowID: wfID,
			StepIndex:  1,
			Stage:      "investigate",
			EventType:  "tool_call",
			ToolName:   "read_file",
			InputJSON:  `{"path":"pkg/cache/ttl.go"}`,
			OutputJSON: `{"citation":"file:pkg/cache/ttl.go:1-20"}`,
			LatencyMs:  12,
			CreatedAt:  created.Add(2 * time.Second),
		},
	}
	for _, ev := range eventsToInsert {
		if err := svc.RecordEvent(ctx, ev); err != nil {
			t.Fatalf("RecordEvent(%s): %v", ev.EventType, err)
		}
	}

	gotEvents, err := svc.ListEvents(ctx, wfID)
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	if len(gotEvents) != 3 {
		t.Fatalf("got %d events, want 3", len(gotEvents))
	}

	wantOrder := []string{"llm_call", "tool_call", "hitl_decision"}
	for i, wantType := range wantOrder {
		if gotEvents[i].StepIndex != i || gotEvents[i].EventType != wantType {
			t.Fatalf("event[%d] = (step=%d, type=%q), want (step=%d, type=%q)",
				i, gotEvents[i].StepIndex, gotEvents[i].EventType, i, wantType)
		}
	}
	if gotEvents[0].Model != "mock-gpt" || gotEvents[0].PromptTokens != 120 || gotEvents[0].CompletionTokens != 45 || gotEvents[0].LatencyMs != 85 {
		t.Fatalf("unexpected llm_call fields: %+v", gotEvents[0])
	}
	if gotEvents[1].ToolName != "read_file" {
		t.Fatalf("unexpected tool_call fields: %+v", gotEvents[1])
	}

	var buf bytes.Buffer
	if err := svc.ExportJSONL(ctx, wfID, &buf); err != nil {
		t.Fatalf("ExportJSONL: %v", err)
	}

	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d JSONL lines, want 3: %q", len(lines), buf.String())
	}
	for i, line := range lines {
		var decoded Event
		if err := json.Unmarshal([]byte(line), &decoded); err != nil {
			t.Fatalf("line %d is invalid JSON (%q): %v", i, line, err)
		}
		if decoded.EventType != wantOrder[i] || decoded.StepIndex != i {
			t.Fatalf("decoded JSONL[%d] = (step=%d, type=%q), want (step=%d, type=%q)",
				i, decoded.StepIndex, decoded.EventType, i, wantOrder[i])
		}
	}
}

func TestTraceService_ListRunsFilteringLimitAndNotFound(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	svc := NewService(st)

	base := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	runs := []RunRecord{
		{WorkflowID: "wf-1", Repo: "demo/ordergate", IssueNumber: 1, Status: StatusInvestigating, CreatedAt: base, UpdatedAt: base.Add(1 * time.Minute)},
		{WorkflowID: "wf-2", Repo: "demo/ordergate", IssueNumber: 2, Status: StatusAwaitingApproval, CreatedAt: base, UpdatedAt: base.Add(2 * time.Minute)},
		{WorkflowID: "wf-3", Repo: "demo/ordergate", IssueNumber: 3, Status: StatusCancelled, CreatedAt: base, UpdatedAt: base.Add(3 * time.Minute)},
		{WorkflowID: "wf-4", Repo: "demo/ordergate", IssueNumber: 4, Status: StatusTimedOut, CreatedAt: base, UpdatedAt: base.Add(4 * time.Minute)},
		{WorkflowID: "wf-5", Repo: "demo/ordergate", IssueNumber: 5, Status: StatusFailed, ErrorText: "boom", CreatedAt: base, UpdatedAt: base.Add(5 * time.Minute)},
	}
	for _, r := range runs {
		if err := svc.UpsertRun(ctx, r); err != nil {
			t.Fatalf("UpsertRun(%s): %v", r.WorkflowID, err)
		}
	}

	// Filter by status.
	awaiting, err := svc.ListRuns(ctx, string(StatusAwaitingApproval), 10)
	if err != nil {
		t.Fatalf("ListRuns(AWAITING_APPROVAL): %v", err)
	}
	if len(awaiting) != 1 || awaiting[0].WorkflowID != "wf-2" {
		t.Fatalf("got awaiting runs %+v, want [wf-2]", awaiting)
	}

	// Empty filter returns newest-first capped by limit.
	recent, err := svc.ListRuns(ctx, "", 2)
	if err != nil {
		t.Fatalf("ListRuns(limit=2): %v", err)
	}
	if len(recent) != 2 || recent[0].WorkflowID != "wf-5" || recent[1].WorkflowID != "wf-4" {
		t.Fatalf("got recent runs %+v, want [wf-5, wf-4]", recent)
	}

	// Non-matching filter returns empty non-nil slice.
	none, err := svc.ListRuns(ctx, string(StatusCompleted), 10)
	if err != nil {
		t.Fatalf("ListRuns(COMPLETED): %v", err)
	}
	if none == nil || len(none) != 0 {
		t.Fatalf("got %#v, want empty non-nil slice", none)
	}

	// Upsert preserves original CreatedAt when updating an existing row.
	if err := svc.UpsertRun(ctx, RunRecord{
		WorkflowID:  "wf-1",
		Repo:        "demo/ordergate",
		IssueNumber: 1,
		IssueTitle:  "Updated title",
		Status:      StatusCompleted,
		CreatedAt:   base.Add(10 * time.Hour),
		UpdatedAt:   base.Add(10 * time.Hour),
	}); err != nil {
		t.Fatalf("UpsertRun update: %v", err)
	}
	updated, err := svc.GetRun(ctx, "wf-1")
	if err != nil {
		t.Fatalf("GetRun(wf-1): %v", err)
	}
	if !updated.CreatedAt.Equal(base) {
		t.Fatalf("UpsertRun overwrote CreatedAt: got %v, want %v", updated.CreatedAt, base)
	}
	if updated.IssueTitle != "Updated title" || updated.Status != StatusCompleted {
		t.Fatalf("UpsertRun did not update mutable fields: %+v", updated)
	}

	// Not-found checks.
	if _, err := svc.GetRun(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRun(missing) err = %v, want ErrNotFound", err)
	}
	if err := svc.UpdateRunStatus(ctx, "missing", StatusFailed, "err"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateRunStatus(missing) err = %v, want ErrNotFound", err)
	}
	if err := svc.SaveProposal(ctx, "missing", "{}", 1, 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SaveProposal(missing) err = %v, want ErrNotFound", err)
	}
	if err := svc.SaveDecision(ctx, "missing", "{}", StatusCancelled); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SaveDecision(missing) err = %v, want ErrNotFound", err)
	}
	if err := svc.SavePatch(ctx, "missing", "{}", 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SavePatch(missing) err = %v, want ErrNotFound", err)
	}
	if err := svc.SavePatch(ctx, "  ", "{}", 10); err == nil {
		t.Fatal("expected error for SavePatch with empty WorkflowID")
	}

	// Input validation checks.
	if err := svc.RecordEvent(ctx, Event{EventType: "llm_call"}); err == nil {
		t.Fatal("expected error for RecordEvent with empty WorkflowID")
	}
	if err := svc.ExportJSONL(ctx, "wf-1", nil); err == nil {
		t.Fatal("expected error for ExportJSONL with nil writer")
	}
}
