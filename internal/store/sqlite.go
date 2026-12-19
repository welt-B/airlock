// Package store manages Airlock's pure-Go SQLite connection, WAL/concurrency
// pragmas, and idempotent schema initialization for workflow state, execution
// traces, Hybrid RAG chunks, local demo GitHub fixtures, and single-use HITL
// approval nonces.
package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite" // Register pure-Go "sqlite" database/sql driver (CGO_ENABLED=0).
)

// Store owns the configured SQLite database handle used across Airlock
// packages (trace, rag, github DemoProvider, and mcp TokenManager).
type Store struct {
	db *sql.DB
}

type ddlStatement struct {
	name string
	sql  string
}

// schemaDDL defines Airlock's pinned 8-table SQLite schema.
//
// Table overview:
//   - workflow_runs: latest workflow state, proposal JSON, patch JSON, HITL decision JSON, and token budget totals.
//   - trace_events: append-only step-level LLM/tool/HITL telemetry ordered by (workflow_id, step_index, id).
//   - rag_chunks: canonical doc/closed-issue chunks with SHA-256 content hashes and optional float32 embeddings.
//   - rag_chunks_fts: FTS5 inverted index (unicode61 tokenizer) kept in sync with rag_chunks for BM25 ranking.
//   - demo_issues: local mock GitHub issues seeded in demo mode so seed_issues.json stays immutable on disk.
//   - demo_comments: mock issue comments written only after approved Write-Tier MCP calls.
//   - demo_pull_requests: mock draft pull requests persisted in demo mode after verified fix approval.
//   - used_approval_nonces: primary-key ledger preventing replay of single-use HMAC capability tokens.
var schemaDDL = []ddlStatement{
	{
		name: "workflow_runs",
		sql: `CREATE TABLE IF NOT EXISTS workflow_runs (
			workflow_id    TEXT PRIMARY KEY,
			repo           TEXT NOT NULL,
			issue_number   INTEGER NOT NULL,
			issue_title    TEXT NOT NULL DEFAULT '',
			status         TEXT NOT NULL,
			proposal_json  TEXT NOT NULL DEFAULT '',
			patch_json     TEXT NOT NULL DEFAULT '',
			decision_json  TEXT NOT NULL DEFAULT '',
			revision_round INTEGER NOT NULL DEFAULT 0,
			total_tokens   INTEGER NOT NULL DEFAULT 0,
			error_text     TEXT NOT NULL DEFAULT '',
			created_at     DATETIME NOT NULL,
			updated_at     DATETIME NOT NULL
		)`,
	},
	{
		name: "trace_events",
		sql: `CREATE TABLE IF NOT EXISTS trace_events (
			id                INTEGER PRIMARY KEY AUTOINCREMENT,
			workflow_id       TEXT NOT NULL,
			step_index        INTEGER NOT NULL,
			stage             TEXT NOT NULL,
			event_type        TEXT NOT NULL,
			model             TEXT NOT NULL DEFAULT '',
			tool_name         TEXT NOT NULL DEFAULT '',
			input_json        TEXT NOT NULL DEFAULT '',
			output_json       TEXT NOT NULL DEFAULT '',
			prompt_tokens     INTEGER NOT NULL DEFAULT 0,
			completion_tokens INTEGER NOT NULL DEFAULT 0,
			latency_ms        INTEGER NOT NULL DEFAULT 0,
			error_text        TEXT NOT NULL DEFAULT '',
			created_at        DATETIME NOT NULL
		)`,
	},
	{
		name: "idx_trace_events_workflow_step",
		sql:  `CREATE INDEX IF NOT EXISTS idx_trace_events_workflow_step ON trace_events (workflow_id, step_index, id)`,
	},
	{
		name: "rag_chunks",
		sql: `CREATE TABLE IF NOT EXISTS rag_chunks (
			chunk_id       TEXT PRIMARY KEY,
			repo           TEXT NOT NULL,
			citation_id    TEXT NOT NULL,
			source_type    TEXT NOT NULL,
			title          TEXT NOT NULL,
			content        TEXT NOT NULL,
			content_hash   TEXT NOT NULL,
			embedding_blob BLOB,
			updated_at     DATETIME NOT NULL
		)`,
	},
	{
		name: "idx_rag_chunks_repo_citation",
		sql:  `CREATE INDEX IF NOT EXISTS idx_rag_chunks_repo_citation ON rag_chunks (repo, citation_id)`,
	},
	{
		name: "rag_chunks_fts",
		sql: `CREATE VIRTUAL TABLE IF NOT EXISTS rag_chunks_fts USING fts5(
			chunk_id UNINDEXED,
			repo UNINDEXED,
			citation_id,
			title,
			content,
			tokenize='unicode61'
		)`,
	},
	{
		name: "demo_issues",
		sql: `CREATE TABLE IF NOT EXISTS demo_issues (
			repo        TEXT NOT NULL,
			number      INTEGER NOT NULL,
			title       TEXT NOT NULL,
			body        TEXT NOT NULL,
			state       TEXT NOT NULL,
			author      TEXT NOT NULL,
			labels_json TEXT NOT NULL DEFAULT '[]',
			updated_at  DATETIME NOT NULL,
			PRIMARY KEY (repo, number)
		)`,
	},
	{
		name: "demo_comments",
		sql: `CREATE TABLE IF NOT EXISTS demo_comments (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			repo         TEXT NOT NULL,
			issue_number INTEGER NOT NULL,
			author       TEXT NOT NULL,
			body         TEXT NOT NULL,
			created_at   DATETIME NOT NULL
		)`,
	},
	{
		name: "idx_demo_comments_repo_issue",
		sql:  `CREATE INDEX IF NOT EXISTS idx_demo_comments_repo_issue ON demo_comments (repo, issue_number)`,
	},
	{
		name: "demo_pull_requests",
		sql: `CREATE TABLE IF NOT EXISTS demo_pull_requests (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			repo         TEXT NOT NULL,
			issue_number INTEGER NOT NULL,
			title        TEXT NOT NULL,
			body         TEXT NOT NULL,
			head_branch  TEXT NOT NULL,
			base_branch  TEXT NOT NULL,
			unified_diff TEXT NOT NULL,
			draft        INTEGER NOT NULL DEFAULT 1,
			created_at   DATETIME NOT NULL
		)`,
	},
	{
		name: "idx_demo_prs_repo_issue",
		sql:  `CREATE INDEX IF NOT EXISTS idx_demo_prs_repo_issue ON demo_pull_requests (repo, issue_number)`,
	},
	{
		name: "used_approval_nonces",
		sql: `CREATE TABLE IF NOT EXISTS used_approval_nonces (
			nonce       TEXT PRIMARY KEY,
			workflow_id TEXT NOT NULL,
			action      TEXT NOT NULL,
			consumed_at DATETIME NOT NULL
		)`,
	},
}

// Open initializes a pure-Go SQLite database at dbPath, creates missing parent
// directories for file-backed databases, applies WAL/timeout/foreign-key
// pragmas, and executes idempotent DDL migrations.
func Open(dbPath string) (*Store, error) {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" {
		return nil, fmt.Errorf("store: dbPath must not be empty")
	}

	if trimmed != ":memory:" {
		dir := filepath.Dir(trimmed)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("store: create parent dir %q: %w", dir, err)
			}
		}
	}

	db, err := sql.Open("sqlite", trimmed)
	if err != nil {
		return nil, fmt.Errorf("store: open sqlite %q: %w", trimmed, err)
	}

	// Single-connection serialization is intentional for SQLite:
	// SQLite permits only one writer at a time, and pure-Go modernc.org/sqlite
	// under concurrent goroutines (Temporal Activities + HTTP API handlers) on
	// Windows/Linux/macOS will otherwise race into SQLITE_BUSY. Pairing
	// SetMaxOpenConns(1) with WAL mode and busy_timeout=5000 serializes
	// in-process callers cleanly in database/sql's pool while allowing external
	// processes (e.g., CLI or sqlite3 inspection) to wait/read without contention.
	// It also guarantees ":memory:" databases share one connection instead of
	// creating isolated empty databases per pooled connection.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	if err := configurePragmas(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := applySchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	return &Store{db: db}, nil
}

func configurePragmas(db *sql.DB) error {
	// Set busy_timeout first so subsequent WAL transition waits if another
	// process momentarily holds a write lock on the file.
	if _, err := db.Exec(`PRAGMA busy_timeout=5000;`); err != nil {
		return fmt.Errorf("store: set busy_timeout pragma: %w", err)
	}
	// On ":memory:" databases SQLite reports "memory" instead of "wal" without
	// returning an error; scanning the returned mode works for both cases.
	var journalMode string
	if err := db.QueryRow(`PRAGMA journal_mode=WAL;`).Scan(&journalMode); err != nil {
		return fmt.Errorf("store: set journal_mode=WAL pragma: %w", err)
	}
	if _, err := db.Exec(`PRAGMA foreign_keys=ON;`); err != nil {
		return fmt.Errorf("store: set foreign_keys pragma: %w", err)
	}
	return nil
}

func applySchema(db *sql.DB) error {
	for _, stmt := range schemaDDL {
		if _, err := db.Exec(stmt.sql); err != nil {
			return fmt.Errorf("store: apply schema %s: %w", stmt.name, err)
		}
	}
	return migrateSchema(db)
}

func migrateSchema(db *sql.DB) error {
	hasPatchJSON, err := tableHasColumn(db, "workflow_runs", "patch_json")
	if err != nil {
		return err
	}
	if !hasPatchJSON {
		if _, err := db.Exec(`ALTER TABLE workflow_runs ADD COLUMN patch_json TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("store: migrate workflow_runs.patch_json: %w", err)
		}
	}
	return nil
}

func tableHasColumn(db *sql.DB, table, column string) (bool, error) {
	rows, err := db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return false, fmt.Errorf("store: inspect table %s: %w", table, err)
	}
	found := false
	for rows.Next() {
		var (
			cid       int
			name      string
			colType   string
			notNull   int
			dfltValue sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); err != nil {
			_ = rows.Close()
			return false, fmt.Errorf("store: scan table_info(%s): %w", table, err)
		}
		if strings.EqualFold(name, column) {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return false, fmt.Errorf("store: iterate table_info(%s): %w", table, err)
	}
	// Close before any subsequent ALTER TABLE so SQLite's single-connection pool
	// cannot deadlock waiting for the active query cursor.
	if err := rows.Close(); err != nil {
		return false, fmt.Errorf("store: close table_info(%s): %w", table, err)
	}
	return found, nil
}

// DB exposes the underlying *sql.DB handle for package repositories.
func (s *Store) DB() *sql.DB {
	return s.db
}

// Close closes the underlying SQLite connection handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}
