package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStore_OpenEnablesFTS5AndConcurrentWALWrites(t *testing.T) {
	// Place the DB under a nested directory that does not exist yet to confirm
	// Open creates parent directories automatically.
	dbPath := filepath.Join(t.TempDir(), "nested", "airlock.db")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(%q): %v", dbPath, err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()

	var journalMode string
	if err := st.DB().QueryRow(`PRAGMA journal_mode;`).Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if strings.ToLower(journalMode) != "wal" {
		t.Fatalf("got journal_mode=%q, want wal", journalMode)
	}

	var busyTimeout int
	if err := st.DB().QueryRow(`PRAGMA busy_timeout;`).Scan(&busyTimeout); err != nil {
		t.Fatalf("query busy_timeout: %v", err)
	}
	if busyTimeout < 5000 {
		t.Fatalf("got busy_timeout=%d, want >= 5000", busyTimeout)
	}

	var foreignKeys int
	if err := st.DB().QueryRow(`PRAGMA foreign_keys;`).Scan(&foreignKeys); err != nil {
		t.Fatalf("query foreign_keys: %v", err)
	}
	if foreignKeys != 1 {
		t.Fatalf("got foreign_keys=%d, want 1", foreignKeys)
	}

	wantTables := []string{
		"workflow_runs",
		"trace_events",
		"rag_chunks",
		"rag_chunks_fts",
		"demo_issues",
		"demo_comments",
		"demo_pull_requests",
		"used_approval_nonces",
	}
	for _, tbl := range wantTables {
		var name string
		err := st.DB().QueryRow(
			`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`,
			tbl,
		).Scan(&name)
		if err != nil {
			t.Fatalf("expected table %q to exist: %v", tbl, err)
		}
	}

	// Verify FTS5 virtual table supports MATCH queries.
	_, err = st.DB().Exec(
		`INSERT INTO rag_chunks_fts (chunk_id, repo, citation_id, title, content) VALUES (?, ?, ?, ?, ?)`,
		"chunk-1", "demo/ordergate", "doc:docs/configuration.md", "Cache TTL",
		"Setting cache TTL to zero disables expiration completely.",
	)
	if err != nil {
		t.Fatalf("insert into rag_chunks_fts: %v", err)
	}

	var matchedID string
	err = st.DB().QueryRow(
		`SELECT chunk_id FROM rag_chunks_fts WHERE rag_chunks_fts MATCH ?`,
		`"expiration"`,
	).Scan(&matchedID)
	if err != nil {
		t.Fatalf("FTS5 MATCH query failed: %v", err)
	}
	if matchedID != "chunk-1" {
		t.Fatalf("got FTS5 match %q, want chunk-1", matchedID)
	}

	// Re-opening the same DB must succeed cleanly (idempotent DDL).
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-Open(%q): %v", dbPath, err)
	}
	if err := st2.Close(); err != nil {
		t.Fatalf("close second handle: %v", err)
	}

	// Concurrent writes across 16 goroutines x 20 rows must not fail with SQLITE_BUSY.
	const workers = 16
	const rowsPerWorker = 20

	var wg sync.WaitGroup
	errCh := make(chan error, workers*rowsPerWorker)
	now := time.Now().UTC()

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < rowsPerWorker; i++ {
				_, execErr := st.DB().Exec(
					`INSERT INTO trace_events (workflow_id, step_index, stage, event_type, created_at)
					 VALUES (?, ?, ?, ?, ?)`,
					fmt.Sprintf("wf-%d", workerID), i, "investigate", "tool_call", now,
				)
				if execErr != nil {
					errCh <- fmt.Errorf("worker %d row %d: %w", workerID, i, execErr)
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Errorf("concurrent write failed: %v", err)
	}

	var count int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM trace_events`).Scan(&count); err != nil {
		t.Fatalf("count trace_events: %v", err)
	}
	if want := workers * rowsPerWorker; count != want {
		t.Fatalf("got %d trace_events rows, want %d", count, want)
	}
}

func TestStore_OpenMemoryAndRejectsEmptyPath(t *testing.T) {
	if _, err := Open(""); err == nil {
		t.Fatal("expected error for empty dbPath")
	}

	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:): %v", err)
	}
	defer st.Close()

	if _, err := st.DB().Exec(
		`INSERT INTO rag_chunks_fts (chunk_id, repo, citation_id, title, content) VALUES (?, ?, ?, ?, ?)`,
		"mem-1", "demo/ordergate", "issue:#101", "Zero TTL", "cache entry expires immediately",
	); err != nil {
		t.Fatalf("insert memory fts5: %v", err)
	}

	var count int
	if err := st.DB().QueryRow(
		`SELECT COUNT(*) FROM rag_chunks_fts WHERE rag_chunks_fts MATCH ?`,
		`"expires"`,
	).Scan(&count); err != nil {
		t.Fatalf("query memory fts5: %v", err)
	}
	if count != 1 {
		t.Fatalf("got %d matches, want 1", count)
	}
}

func TestStore_MigratesM1WorkflowRunsWithoutPatchJSON(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "m1_legacy.db")

	// Simulate an existing Milestone 1 database whose workflow_runs table lacks patch_json.
	legacyDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open legacy: %v", err)
	}
	now := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	_, err = legacyDB.Exec(`CREATE TABLE workflow_runs (
		workflow_id    TEXT PRIMARY KEY,
		repo           TEXT NOT NULL,
		issue_number   INTEGER NOT NULL,
		issue_title    TEXT NOT NULL DEFAULT '',
		status         TEXT NOT NULL,
		proposal_json  TEXT NOT NULL DEFAULT '',
		decision_json  TEXT NOT NULL DEFAULT '',
		revision_round INTEGER NOT NULL DEFAULT 0,
		total_tokens   INTEGER NOT NULL DEFAULT 0,
		error_text     TEXT NOT NULL DEFAULT '',
		created_at     DATETIME NOT NULL,
		updated_at     DATETIME NOT NULL
	)`)
	if err != nil {
		_ = legacyDB.Close()
		t.Fatalf("create legacy workflow_runs: %v", err)
	}
	_, err = legacyDB.Exec(
		`INSERT INTO workflow_runs (workflow_id, repo, issue_number, issue_title, status, proposal_json, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		"wf-legacy-1", "demo/ordergate", 1, "Legacy TTL issue", "COMPLETED", `{"summary":"existing"}`, now, now,
	)
	if err != nil {
		_ = legacyDB.Close()
		t.Fatalf("insert legacy row: %v", err)
	}
	if err := legacyDB.Close(); err != nil {
		t.Fatalf("close legacy db: %v", err)
	}

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open migrated db: %v", err)
	}
	defer st.Close()

	// Existing row must remain intact with patch_json defaulted to empty string.
	var title, proposal, patch string
	err = st.DB().QueryRow(
		`SELECT issue_title, proposal_json, patch_json FROM workflow_runs WHERE workflow_id = ?`,
		"wf-legacy-1",
	).Scan(&title, &proposal, &patch)
	if err != nil {
		t.Fatalf("query migrated row: %v", err)
	}
	if title != "Legacy TTL issue" || proposal != `{"summary":"existing"}` || patch != "" {
		t.Fatalf("unexpected migrated row: title=%q proposal=%q patch=%q", title, proposal, patch)
	}

	// demo_pull_requests table and index must exist and accept inserts.
	_, err = st.DB().Exec(
		`INSERT INTO demo_pull_requests (repo, issue_number, title, body, head_branch, base_branch, unified_diff, draft, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"demo/ordergate", 1, "fix: handle TTL=0", "Fixes expiration bug", "airlock/issue-1", "main", "diff --git a/a.go b/a.go\n", 1, now,
	)
	if err != nil {
		t.Fatalf("insert demo_pull_requests: %v", err)
	}

	var idxName string
	if err := st.DB().QueryRow(
		`SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_demo_prs_repo_issue'`,
	).Scan(&idxName); err != nil {
		t.Fatalf("expected idx_demo_prs_repo_issue index: %v", err)
	}

	// Re-opening must be idempotent (no duplicate column error).
	if err := st.Close(); err != nil {
		t.Fatalf("close before reopen: %v", err)
	}
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-Open migrated db: %v", err)
	}
	_ = st2.Close()
}
