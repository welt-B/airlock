package github

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/airlock-dev/airlock/internal/store"
)

var defaultDemoLabels = []string{
	"bug",
	"duplicate",
	"question",
	"needs-info",
	"security",
	"cache",
	"webhook",
	"pagination",
	"ratelimit",
	"worker",
}

type seedFile struct {
	Repo   string   `json:"repo"`
	Labels []string `json:"labels"`
	Issues []Issue  `json:"issues"`
}

// DemoProvider implements Provider against Airlock's SQLite demo_issues and
// demo_comments tables plus an isolated runtime git checkout produced by
// EnsureDemoRepo. seed_issues.json is only read during initialization and is
// never mutated by approved comments or label updates.
type DemoProvider struct {
	store          *store.Store
	repo           string
	labels         []string
	demoFixtureDir string
	runtimeRepoDir string
}

// NewDemoProvider loads seedIssuesPath (read-only), initializes the runtime git
// checkout when fixture/runtime directories are provided, and idempotently seeds
// demo_issues and demo_comments in SQLite.
func NewDemoProvider(st *store.Store, seedIssuesPath, demoFixtureDir, runtimeRepoDir string) (*DemoProvider, error) {
	if st == nil || st.DB() == nil {
		return nil, fmt.Errorf("demo provider: store must not be nil")
	}
	if strings.TrimSpace(seedIssuesPath) == "" {
		return nil, fmt.Errorf("demo provider: seedIssuesPath must not be empty")
	}

	raw, err := os.ReadFile(seedIssuesPath)
	if err != nil {
		return nil, fmt.Errorf("demo provider: read seed file %q: %w", seedIssuesPath, err)
	}
	var seed seedFile
	if err := json.Unmarshal(raw, &seed); err != nil {
		return nil, fmt.Errorf("demo provider: decode seed file %q: %w", seedIssuesPath, err)
	}

	repo := strings.TrimSpace(seed.Repo)
	if repo == "" {
		repo = DemoRepoName
	}

	labels := append([]string(nil), seed.Labels...)
	if len(labels) == 0 {
		labels = append([]string(nil), defaultDemoLabels...)
	}

	fixtureRepoDir := resolveFixtureRepoDir(demoFixtureDir)
	absRuntimeDir := ""
	if strings.TrimSpace(runtimeRepoDir) != "" {
		absRuntimeDir, err = filepath.Abs(runtimeRepoDir)
		if err != nil {
			return nil, fmt.Errorf("demo provider: resolve runtimeRepoDir %q: %w", runtimeRepoDir, err)
		}
		if fixtureRepoDir != "" {
			if err := EnsureDemoRepo(fixtureRepoDir, absRuntimeDir); err != nil {
				return nil, err
			}
		}
	}

	p := &DemoProvider{
		store:          st,
		repo:           repo,
		labels:         labels,
		demoFixtureDir: fixtureRepoDir,
		runtimeRepoDir: absRuntimeDir,
	}

	if err := p.seedIssues(seed.Issues); err != nil {
		return nil, err
	}

	return p, nil
}

// resolveFixtureRepoDir accepts either the top-level "demo" directory (which
// contains "repo/go.mod") or the "demo/repo" directory directly.
func resolveFixtureRepoDir(dir string) string {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return ""
	}
	nested := filepath.Join(trimmed, "repo")
	if _, err := os.Stat(filepath.Join(nested, "go.mod")); err == nil {
		return nested
	}
	return trimmed
}

func (p *DemoProvider) seedIssues(issues []Issue) error {
	tx, err := p.store.DB().Begin()
	if err != nil {
		return fmt.Errorf("demo provider: begin seed tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, iss := range issues {
		labels := iss.Labels
		if labels == nil {
			labels = []string{}
		}
		labelsJSON, err := json.Marshal(labels)
		if err != nil {
			return fmt.Errorf("demo provider: marshal labels for issue #%d: %w", iss.Number, err)
		}
		updatedAt := iss.UpdatedAt
		if updatedAt.IsZero() {
			updatedAt = time.Now().UTC()
		}

		res, err := tx.Exec(
			`INSERT OR IGNORE INTO demo_issues (repo, number, title, body, state, author, labels_json, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			p.repo, iss.Number, iss.Title, iss.Body, iss.State, iss.Author, string(labelsJSON), updatedAt.UTC().Format(time.RFC3339Nano),
		)
		if err != nil {
			return fmt.Errorf("demo provider: seed issue #%d: %w", iss.Number, err)
		}
		inserted, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("demo provider: rows affected for issue #%d: %w", iss.Number, err)
		}
		// Only seed comments when the issue row was newly inserted so restarts
		// never duplicate historical or user-approved comments.
		if inserted == 0 {
			continue
		}

		for _, c := range iss.Comments {
			createdAt := c.CreatedAt
			if createdAt.IsZero() {
				createdAt = updatedAt
			}
			if _, err := tx.Exec(
				`INSERT INTO demo_comments (repo, issue_number, author, body, created_at)
				 VALUES (?, ?, ?, ?, ?)`,
				p.repo, iss.Number, c.Author, c.Body, createdAt.UTC().Format(time.RFC3339Nano),
			); err != nil {
				return fmt.Errorf("demo provider: seed comment for issue #%d: %w", iss.Number, err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("demo provider: commit seed tx: %w", err)
	}
	return nil
}

// GetIssue returns the requested issue and its persisted comments from SQLite.
func (p *DemoProvider) GetIssue(ctx context.Context, repo string, number int) (*Issue, error) {
	if err := p.checkRepo(repo); err != nil {
		return nil, err
	}
	var iss Issue
	var labelsJSON, updatedRaw string
	err := p.store.DB().QueryRowContext(
		ctx,
		`SELECT number, title, body, state, author, labels_json, updated_at
		 FROM demo_issues
		 WHERE repo = ? AND number = ?`,
		repo, number,
	).Scan(&iss.Number, &iss.Title, &iss.Body, &iss.State, &iss.Author, &labelsJSON, &updatedRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("demo provider: issue %s#%d: %w", repo, number, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("demo provider: get issue %s#%d: %w", repo, number, err)
	}

	if err := json.Unmarshal([]byte(labelsJSON), &iss.Labels); err != nil {
		return nil, fmt.Errorf("demo provider: decode labels for %s#%d: %w", repo, number, err)
	}
	if iss.Labels == nil {
		iss.Labels = []string{}
	}
	iss.UpdatedAt = parseSQLiteTime(updatedRaw)

	comments, err := p.ListIssueComments(ctx, repo, number)
	if err != nil {
		return nil, err
	}
	iss.Comments = comments
	return &iss, nil
}

// ListIssueComments returns all comments for repo#number ordered chronologically.
func (p *DemoProvider) ListIssueComments(ctx context.Context, repo string, number int) ([]Comment, error) {
	if err := p.checkRepo(repo); err != nil {
		return nil, err
	}
	rows, err := p.store.DB().QueryContext(
		ctx,
		`SELECT id, author, body, created_at
		 FROM demo_comments
		 WHERE repo = ? AND issue_number = ?
		 ORDER BY id ASC`,
		repo, number,
	)
	if err != nil {
		return nil, fmt.Errorf("demo provider: list comments %s#%d: %w", repo, number, err)
	}
	defer rows.Close()

	comments := []Comment{}
	for rows.Next() {
		var c Comment
		var createdRaw string
		if err := rows.Scan(&c.ID, &c.Author, &c.Body, &createdRaw); err != nil {
			return nil, fmt.Errorf("demo provider: scan comment %s#%d: %w", repo, number, err)
		}
		c.CreatedAt = parseSQLiteTime(createdRaw)
		comments = append(comments, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("demo provider: iterate comments %s#%d: %w", repo, number, err)
	}
	return comments, nil
}

// ListClosedIssues returns closed issues (with their resolution comments) ordered
// most-recently updated first. A limit <= 0 returns all closed issues.
func (p *DemoProvider) ListClosedIssues(ctx context.Context, repo string, limit int) ([]Issue, error) {
	if err := p.checkRepo(repo); err != nil {
		return nil, err
	}
	query := `SELECT number, title, body, state, author, labels_json, updated_at
		FROM demo_issues
		WHERE repo = ? AND state = 'closed'
		ORDER BY updated_at DESC, number DESC`
	args := []any{repo}
	if limit > 0 {
		query += " LIMIT ?"
		args = append(args, limit)
	}

	rows, err := p.store.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("demo provider: list closed issues %s: %w", repo, err)
	}
	defer rows.Close()

	issues := []Issue{}
	for rows.Next() {
		var iss Issue
		var labelsJSON, updatedRaw string
		if err := rows.Scan(&iss.Number, &iss.Title, &iss.Body, &iss.State, &iss.Author, &labelsJSON, &updatedRaw); err != nil {
			return nil, fmt.Errorf("demo provider: scan closed issue: %w", err)
		}
		if err := json.Unmarshal([]byte(labelsJSON), &iss.Labels); err != nil {
			return nil, fmt.Errorf("demo provider: decode closed issue #%d labels: %w", iss.Number, err)
		}
		if iss.Labels == nil {
			iss.Labels = []string{}
		}
		iss.UpdatedAt = parseSQLiteTime(updatedRaw)
		issues = append(issues, iss)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("demo provider: iterate closed issues: %w", err)
	}

	for i := range issues {
		comments, err := p.ListIssueComments(ctx, repo, issues[i].Number)
		if err != nil {
			return nil, err
		}
		issues[i].Comments = comments
	}
	return issues, nil
}

// ListRepoLabels returns a copy of the allowed labels configured for the demo repo.
func (p *DemoProvider) ListRepoLabels(_ context.Context, repo string) ([]string, error) {
	if err := p.checkRepo(repo); err != nil {
		return nil, err
	}
	return append([]string(nil), p.labels...), nil
}

// ResolveRepoPath ensures the isolated runtime git checkout exists and returns its path.
func (p *DemoProvider) ResolveRepoPath(_ context.Context, repo string) (string, error) {
	if err := p.checkRepo(repo); err != nil {
		return "", err
	}
	if p.runtimeRepoDir == "" {
		return "", fmt.Errorf("demo provider: runtimeRepoDir is not configured")
	}
	if p.demoFixtureDir != "" {
		if err := EnsureDemoRepo(p.demoFixtureDir, p.runtimeRepoDir); err != nil {
			return "", err
		}
	}
	return p.runtimeRepoDir, nil
}

// PostIssueComment appends a new comment to demo_comments in SQLite.
func (p *DemoProvider) PostIssueComment(ctx context.Context, repo string, number int, body string) (*Comment, error) {
	if err := p.checkRepo(repo); err != nil {
		return nil, err
	}
	if err := p.ensureIssueExists(ctx, repo, number); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	res, err := p.store.DB().ExecContext(
		ctx,
		`INSERT INTO demo_comments (repo, issue_number, author, body, created_at)
		 VALUES (?, ?, ?, ?, ?)`,
		repo, number, "airlock-bot", body, now.Format(time.RFC3339Nano),
	)
	if err != nil {
		return nil, fmt.Errorf("demo provider: insert comment %s#%d: %w", repo, number, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("demo provider: last insert id for %s#%d: %w", repo, number, err)
	}
	return &Comment{
		ID:        id,
		Author:    "airlock-bot",
		Body:      body,
		CreatedAt: now,
	}, nil
}

// AddIssueLabels merges labels onto repo#number in demo_issues, preserving order
// and deduplicating duplicates.
func (p *DemoProvider) AddIssueLabels(ctx context.Context, repo string, number int, labels []string) ([]string, error) {
	if err := p.checkRepo(repo); err != nil {
		return nil, err
	}

	tx, err := p.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("demo provider: begin label tx %s#%d: %w", repo, number, err)
	}
	defer func() { _ = tx.Rollback() }()

	var labelsJSON string
	err = tx.QueryRowContext(
		ctx,
		`SELECT labels_json FROM demo_issues WHERE repo = ? AND number = ?`,
		repo, number,
	).Scan(&labelsJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("demo provider: issue %s#%d: %w", repo, number, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("demo provider: read labels %s#%d: %w", repo, number, err)
	}

	var existing []string
	if err := json.Unmarshal([]byte(labelsJSON), &existing); err != nil {
		return nil, fmt.Errorf("demo provider: decode labels %s#%d: %w", repo, number, err)
	}

	seen := make(map[string]bool, len(existing)+len(labels))
	merged := make([]string, 0, len(existing)+len(labels))
	for _, lbl := range existing {
		lbl = strings.TrimSpace(lbl)
		if lbl != "" && !seen[lbl] {
			seen[lbl] = true
			merged = append(merged, lbl)
		}
	}
	for _, lbl := range labels {
		lbl = strings.TrimSpace(lbl)
		if lbl != "" && !seen[lbl] {
			seen[lbl] = true
			merged = append(merged, lbl)
		}
	}

	updatedJSON, err := json.Marshal(merged)
	if err != nil {
		return nil, fmt.Errorf("demo provider: encode labels %s#%d: %w", repo, number, err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(
		ctx,
		`UPDATE demo_issues SET labels_json = ?, updated_at = ? WHERE repo = ? AND number = ?`,
		string(updatedJSON), now, repo, number,
	); err != nil {
		return nil, fmt.Errorf("demo provider: update labels %s#%d: %w", repo, number, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("demo provider: commit label tx %s#%d: %w", repo, number, err)
	}
	return merged, nil
}

// CreateDraftPR validates that req.UnifiedDiff applies cleanly against the demo
// repository (read-only via git apply --check) and persists the draft PR row in
// SQLite's demo_pull_requests table without mutating the demo checkout.
func (p *DemoProvider) CreateDraftPR(ctx context.Context, req CreateDraftPRRequest) (*PullRequest, error) {
	if err := p.checkRepo(req.Repo); err != nil {
		return nil, err
	}
	if err := p.ensureIssueExists(ctx, req.Repo, req.IssueNumber); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Title) == "" {
		return nil, fmt.Errorf("demo provider: draft PR title must not be empty")
	}
	if !isSafeBranchName(req.HeadBranch) {
		return nil, fmt.Errorf("demo provider: unsafe head branch name %q", req.HeadBranch)
	}
	baseBranch := strings.TrimSpace(req.BaseBranch)
	if baseBranch == "" {
		baseBranch = "main"
	}
	if !isSafeBranchName(baseBranch) {
		return nil, fmt.Errorf("demo provider: unsafe base branch name %q", baseBranch)
	}
	if strings.TrimSpace(req.UnifiedDiff) == "" {
		return nil, fmt.Errorf("demo provider: draft PR unified_diff must not be empty")
	}

	repoPath, err := p.ResolveRepoPath(ctx, req.Repo)
	if err != nil {
		return nil, err
	}
	checkCmd := exec.CommandContext(ctx, "git", "-C", repoPath, "-c", "core.autocrlf=false", "apply", "--check")
	checkCmd.Stdin = strings.NewReader(req.UnifiedDiff)
	if out, err := checkCmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("demo provider: unified diff failed git apply --check: %w: %s", err, strings.TrimSpace(string(out)))
	}

	now := time.Now().UTC()
	res, err := p.store.DB().ExecContext(
		ctx,
		`INSERT INTO demo_pull_requests (repo, issue_number, title, body, head_branch, base_branch, unified_diff, draft, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)`,
		req.Repo, req.IssueNumber, req.Title, req.Body, req.HeadBranch, baseBranch, req.UnifiedDiff, now.Format(time.RFC3339Nano),
	)
	if err != nil {
		return nil, fmt.Errorf("demo provider: insert draft PR %s#%d: %w", req.Repo, req.IssueNumber, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("demo provider: last insert id for draft PR %s#%d: %w", req.Repo, req.IssueNumber, err)
	}

	return &PullRequest{
		Number:      int(id),
		Title:       req.Title,
		Body:        req.Body,
		HeadBranch:  req.HeadBranch,
		BaseBranch:  baseBranch,
		HTMLURL:     fmt.Sprintf("demo://%s/pull/%d", req.Repo, id),
		UnifiedDiff: req.UnifiedDiff,
		Draft:       true,
		CreatedAt:   now,
	}, nil
}

// ListPullRequests returns persisted draft pull requests for repo ordered newest first (id DESC).
func (p *DemoProvider) ListPullRequests(ctx context.Context, repo string) ([]PullRequest, error) {
	if err := p.checkRepo(repo); err != nil {
		return nil, err
	}
	rows, err := p.store.DB().QueryContext(
		ctx,
		`SELECT id, title, body, head_branch, base_branch, unified_diff, draft, created_at
		 FROM demo_pull_requests
		 WHERE repo = ?
		 ORDER BY id DESC`,
		repo,
	)
	if err != nil {
		return nil, fmt.Errorf("demo provider: list pull requests %s: %w", repo, err)
	}
	defer rows.Close()

	prs := []PullRequest{}
	for rows.Next() {
		var (
			id         int64
			pr         PullRequest
			draftInt   int
			createdRaw string
		)
		if err := rows.Scan(&id, &pr.Title, &pr.Body, &pr.HeadBranch, &pr.BaseBranch, &pr.UnifiedDiff, &draftInt, &createdRaw); err != nil {
			return nil, fmt.Errorf("demo provider: scan pull request %s: %w", repo, err)
		}
		pr.Number = int(id)
		pr.HTMLURL = fmt.Sprintf("demo://%s/pull/%d", repo, id)
		pr.Draft = draftInt != 0
		pr.CreatedAt = parseSQLiteTime(createdRaw)
		prs = append(prs, pr)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("demo provider: iterate pull requests %s: %w", repo, err)
	}
	return prs, nil
}

func (p *DemoProvider) checkRepo(repo string) error {
	if repo != p.repo {
		return fmt.Errorf("demo provider: unknown repo %q (configured %q): %w", repo, p.repo, ErrNotFound)
	}
	return nil
}

func (p *DemoProvider) ensureIssueExists(ctx context.Context, repo string, number int) error {
	var exists int
	err := p.store.DB().QueryRowContext(
		ctx,
		`SELECT 1 FROM demo_issues WHERE repo = ? AND number = ?`,
		repo, number,
	).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("demo provider: issue %s#%d: %w", repo, number, ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("demo provider: check issue %s#%d: %w", repo, number, err)
	}
	return nil
}

func parseSQLiteTime(raw string) time.Time {
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05-07:00",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
