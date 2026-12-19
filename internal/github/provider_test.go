package github

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/airlock-dev/airlock/internal/store"
)

func TestEnsureDemoRepo_CreatesGreenGitRepoWithCommitHistory(t *testing.T) {
	fixtureDir, err := filepath.Abs(filepath.Join("..", "..", "demo", "repo"))
	if err != nil {
		t.Fatalf("resolve fixtureDir: %v", err)
	}
	runtimeDir := filepath.Join(t.TempDir(), "ordergate")

	if err := EnsureDemoRepo(fixtureDir, runtimeDir); err != nil {
		t.Fatalf("EnsureDemoRepo failed: %v", err)
	}

	if _, err := os.Stat(filepath.Join(runtimeDir, ".git")); err != nil {
		t.Fatalf("expected .git inside runtimeDir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fixtureDir, ".git")); !os.IsNotExist(err) {
		t.Fatalf("source fixtureDir must never contain .git (stat err=%v)", err)
	}

	expectedFiles := []string{
		"go.mod",
		"pkg/cache/ttl.go",
		"pkg/webhook/verify.go",
		"pkg/pagination/cursor.go",
		"pkg/ratelimit/limiter.go",
		"pkg/worker/pool.go",
		"docs/architecture.md",
		"docs/configuration.md",
		"docs/runbook-troubleshooting.md",
	}
	for _, rel := range expectedFiles {
		p := filepath.Join(runtimeDir, filepath.FromSlash(rel))
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected copied file %s: %v", rel, err)
		}
	}

	logOut := runGitForTest(t, runtimeDir, "log", "--oneline")
	lines := nonEmptyLines(logOut)
	if len(lines) < 3 {
		t.Fatalf("expected at least 3 commits, got %d:\n%s", len(lines), logOut)
	}
	if !strings.Contains(lines[0], "update troubleshooting runbook") ||
		!strings.Contains(lines[1], "add pagination and rate limiter") ||
		!strings.Contains(lines[2], "initial ordergate service") {
		t.Fatalf("unexpected commit history:\n%s", logOut)
	}

	headBefore := strings.TrimSpace(runGitForTest(t, runtimeDir, "rev-parse", "HEAD"))
	// Second call must be idempotent and leave commit history intact.
	if err := EnsureDemoRepo(fixtureDir, runtimeDir); err != nil {
		t.Fatalf("second EnsureDemoRepo failed: %v", err)
	}
	headAfter := strings.TrimSpace(runGitForTest(t, runtimeDir, "rev-parse", "HEAD"))
	if headBefore != headAfter {
		t.Fatalf("expected idempotent HEAD %s, got %s", headBefore, headAfter)
	}
}

func TestEnsureDemoRepo_FailedInitDoesNotLeavePartialGitRepo(t *testing.T) {
	fixtureDir, err := filepath.Abs(filepath.Join("..", "..", "demo", "repo"))
	if err != nil {
		t.Fatalf("resolve fixtureDir: %v", err)
	}
	parent := t.TempDir()
	runtimeDir := filepath.Join(parent, "ordergate")

	// Case 1: non-existent fixtureDir fails without creating runtimeDir/.git.
	if err := EnsureDemoRepo(filepath.Join(parent, "does-not-exist"), runtimeDir); err == nil {
		t.Fatalf("expected error for non-existent fixtureDir")
	}
	if _, err := os.Stat(filepath.Join(runtimeDir, ".git")); !os.IsNotExist(err) {
		t.Fatalf("expected no .git after failed non-existent fixtureDir call (stat err=%v)", err)
	}

	// Case 2: empty fixtureDir fails after git init in staging and still leaves
	// no runtimeDir/.git and no leftover staging directories.
	emptyFixture := filepath.Join(parent, "empty-fixture")
	if err := os.MkdirAll(emptyFixture, 0o755); err != nil {
		t.Fatalf("mkdir emptyFixture: %v", err)
	}
	if err := EnsureDemoRepo(emptyFixture, runtimeDir); err == nil {
		t.Fatalf("expected error for empty fixtureDir")
	}
	if _, err := os.Stat(filepath.Join(runtimeDir, ".git")); !os.IsNotExist(err) {
		t.Fatalf("expected no .git after post-init failure (stat err=%v)", err)
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatalf("read parent dir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".airlock-demo-staging-") {
			t.Fatalf("leftover staging directory found: %s", entry.Name())
		}
	}

	// Subsequent valid call must succeed cleanly with all 3 commits.
	if err := EnsureDemoRepo(fixtureDir, runtimeDir); err != nil {
		t.Fatalf("subsequent valid EnsureDemoRepo failed: %v", err)
	}
	lines := nonEmptyLines(runGitForTest(t, runtimeDir, "log", "--oneline"))
	if len(lines) != 3 {
		t.Fatalf("expected 3 commits after recovery, got %d: %v", len(lines), lines)
	}
}

func TestDemoProvider_ReadSeedAndPersistWritesIsolatedInSQLite(t *testing.T) {
	ctx := context.Background()
	seedPath, err := filepath.Abs(filepath.Join("..", "..", "demo", "issues", "seed_issues.json"))
	if err != nil {
		t.Fatalf("resolve seedPath: %v", err)
	}
	demoRootDir, err := filepath.Abs(filepath.Join("..", "..", "demo"))
	if err != nil {
		t.Fatalf("resolve demoRootDir: %v", err)
	}

	seedHashBefore := fileSHA256(t, seedPath)

	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "airlock.db")
	runtimeRepoDir := filepath.Join(tmp, "demo-repo")

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	provider, err := NewDemoProvider(st, seedPath, demoRootDir, runtimeRepoDir)
	if err != nil {
		t.Fatalf("NewDemoProvider: %v", err)
	}

	wantLabels := []string{"bug", "duplicate", "question", "needs-info", "security", "cache", "webhook", "pagination", "ratelimit", "worker"}
	gotLabels, err := provider.ListRepoLabels(ctx, DemoRepoName)
	if err != nil {
		t.Fatalf("ListRepoLabels: %v", err)
	}
	if !reflect.DeepEqual(gotLabels, wantLabels) {
		t.Fatalf("labels mismatch:\ngot:  %v\nwant: %v", gotLabels, wantLabels)
	}

	iss1, err := provider.GetIssue(ctx, DemoRepoName, 1)
	if err != nil {
		t.Fatalf("GetIssue #1: %v", err)
	}
	if iss1.State != "open" || !strings.Contains(iss1.Title, "ttl == 0") {
		t.Fatalf("unexpected issue #1: %+v", iss1)
	}
	if len(iss1.Comments) != 0 {
		t.Fatalf("expected 0 initial comments on #1, got %d", len(iss1.Comments))
	}

	closed, err := provider.ListClosedIssues(ctx, DemoRepoName, 10)
	if err != nil {
		t.Fatalf("ListClosedIssues: %v", err)
	}
	if len(closed) != 6 {
		t.Fatalf("expected 6 closed issues (#101..#106), got %d", len(closed))
	}
	closedNums := make(map[int]Issue)
	for _, c := range closed {
		closedNums[c.Number] = c
	}
	for num := 101; num <= 106; num++ {
		item, ok := closedNums[num]
		if !ok {
			t.Fatalf("missing closed issue #%d", num)
		}
		if len(item.Comments) == 0 {
			t.Fatalf("expected resolution comment on closed issue #%d", num)
		}
	}

	repoPath, err := provider.ResolveRepoPath(ctx, DemoRepoName)
	if err != nil {
		t.Fatalf("ResolveRepoPath: %v", err)
	}
	if repoPath != runtimeRepoDir {
		t.Fatalf("expected repoPath %q, got %q", runtimeRepoDir, repoPath)
	}

	comment, err := provider.PostIssueComment(ctx, DemoRepoName, 1, "Approved triage reply")
	if err != nil {
		t.Fatalf("PostIssueComment: %v", err)
	}
	if comment.ID <= 0 || comment.Body != "Approved triage reply" {
		t.Fatalf("unexpected posted comment: %+v", comment)
	}

	updatedLabels, err := provider.AddIssueLabels(ctx, DemoRepoName, 1, []string{"bug", "cache", "bug"})
	if err != nil {
		t.Fatalf("AddIssueLabels: %v", err)
	}
	if !reflect.DeepEqual(updatedLabels, []string{"bug", "cache"}) {
		t.Fatalf("expected deduplicated labels [bug cache], got %v", updatedLabels)
	}

	// Re-initializing DemoProvider against the same SQLite DB must not overwrite
	// persisted writes or duplicate seed comments.
	provider2, err := NewDemoProvider(st, seedPath, demoRootDir, runtimeRepoDir)
	if err != nil {
		t.Fatalf("second NewDemoProvider: %v", err)
	}
	reloaded, err := provider2.GetIssue(ctx, DemoRepoName, 1)
	if err != nil {
		t.Fatalf("reloaded GetIssue #1: %v", err)
	}
	if !reflect.DeepEqual(reloaded.Labels, []string{"bug", "cache"}) {
		t.Fatalf("expected persisted labels [bug cache], got %v", reloaded.Labels)
	}
	if len(reloaded.Comments) != 1 || reloaded.Comments[0].Body != "Approved triage reply" {
		t.Fatalf("expected 1 persisted comment, got %+v", reloaded.Comments)
	}

	reloaded101, err := provider2.ListIssueComments(ctx, DemoRepoName, 101)
	if err != nil {
		t.Fatalf("ListIssueComments #101: %v", err)
	}
	if len(reloaded101) != 1 {
		t.Fatalf("expected seed comment on #101 not duplicated, got %d", len(reloaded101))
	}

	seedHashAfter := fileSHA256(t, seedPath)
	if seedHashBefore != seedHashAfter {
		t.Fatalf("seed_issues.json was modified on disk")
	}
}

func TestGitHubProvider_RESTEndpointsAgainstMockServer(t *testing.T) {
	const token = "ghp_secret_test_token"

	var receivedAuth []string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos/acme/api/issues/42", func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = append(receivedAuth, r.Header.Get("Authorization"))
		writeJSON(w, http.StatusOK, map[string]any{
			"number":     42,
			"title":      "Webhook fails",
			"body":       "Lowercase header returns 401",
			"state":      "open",
			"user":       map[string]any{"login": "octocat"},
			"labels":     []map[string]any{{"name": "bug"}},
			"updated_at": "2026-12-10T10:00:00Z",
		})
	})
	mux.HandleFunc("GET /repos/acme/api/issues", func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = append(receivedAuth, r.Header.Get("Authorization"))
		if r.URL.Query().Get("state") != "closed" {
			t.Errorf("expected state=closed, got %q", r.URL.Query().Get("state"))
		}
		writeJSON(w, http.StatusOK, []map[string]any{
			{
				"number":       10,
				"title":        "Closed PR should be filtered out",
				"body":         "PR body",
				"state":        "closed",
				"user":         map[string]any{"login": "dev"},
				"pull_request": map[string]any{"url": "https://api.github.com/repos/acme/api/pulls/10"},
				"updated_at":   "2026-12-01T10:00:00Z",
			},
			{
				"number":     9,
				"title":      "Real closed issue",
				"body":       "Resolved by config update",
				"state":      "closed",
				"user":       map[string]any{"login": "alice"},
				"labels":     []map[string]any{{"name": "cache"}},
				"updated_at": "2026-12-02T10:00:00Z",
			},
		})
	})
	mux.HandleFunc("GET /repos/acme/api/issues/42/comments", func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = append(receivedAuth, r.Header.Get("Authorization"))
		writeJSON(w, http.StatusOK, []map[string]any{
			{
				"id":         77,
				"user":       map[string]any{"login": "bob"},
				"body":       "Reproduced on staging",
				"created_at": "2026-12-10T11:00:00Z",
			},
		})
	})
	mux.HandleFunc("GET /repos/acme/api/labels", func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = append(receivedAuth, r.Header.Get("Authorization"))
		writeJSON(w, http.StatusOK, []map[string]any{
			{"name": "bug"},
			{"name": "question"},
		})
	})
	mux.HandleFunc("POST /repos/acme/api/issues/42/comments", func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = append(receivedAuth, r.Header.Get("Authorization"))
		bodyBytes, _ := io.ReadAll(r.Body)
		var req map[string]string
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			t.Errorf("unmarshal comment request: %v", err)
		}
		if req["body"] != "Verified fix" {
			t.Errorf("unexpected comment body: %q", req["body"])
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"id":         99,
			"user":       map[string]any{"login": "airlock-bot"},
			"body":       req["body"],
			"created_at": "2026-12-10T12:00:00Z",
		})
	})
	mux.HandleFunc("POST /repos/acme/api/issues/42/labels", func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = append(receivedAuth, r.Header.Get("Authorization"))
		var req struct {
			Labels []string `json:"labels"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("unmarshal labels request: %v", err)
		}
		writeJSON(w, http.StatusOK, []map[string]any{
			{"name": "bug"},
			{"name": "webhook"},
		})
	})
	mux.HandleFunc("GET /repos/acme/api/issues/999", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"bad credentials"}`))
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	p := NewGitHubProvider(srv.URL, token, t.TempDir(), srv.Client())
	ctx := context.Background()

	iss, err := p.GetIssue(ctx, "acme/api", 42)
	if err != nil {
		t.Fatalf("GetIssue: %v", err)
	}
	if iss.Number != 42 || iss.Author != "octocat" || !reflect.DeepEqual(iss.Labels, []string{"bug"}) {
		t.Fatalf("unexpected issue: %+v", iss)
	}

	closed, err := p.ListClosedIssues(ctx, "acme/api", 10)
	if err != nil {
		t.Fatalf("ListClosedIssues: %v", err)
	}
	if len(closed) != 1 || closed[0].Number != 9 {
		t.Fatalf("expected PR #10 filtered out and only issue #9 returned, got %+v", closed)
	}

	comments, err := p.ListIssueComments(ctx, "acme/api", 42)
	if err != nil {
		t.Fatalf("ListIssueComments: %v", err)
	}
	if len(comments) != 1 || comments[0].ID != 77 || comments[0].Author != "bob" {
		t.Fatalf("unexpected comments: %+v", comments)
	}

	labels, err := p.ListRepoLabels(ctx, "acme/api")
	if err != nil {
		t.Fatalf("ListRepoLabels: %v", err)
	}
	if !reflect.DeepEqual(labels, []string{"bug", "question"}) {
		t.Fatalf("unexpected repo labels: %v", labels)
	}

	posted, err := p.PostIssueComment(ctx, "acme/api", 42, "Verified fix")
	if err != nil {
		t.Fatalf("PostIssueComment: %v", err)
	}
	if posted.ID != 99 || posted.Author != "airlock-bot" {
		t.Fatalf("unexpected posted comment: %+v", posted)
	}

	applied, err := p.AddIssueLabels(ctx, "acme/api", 42, []string{"webhook"})
	if err != nil {
		t.Fatalf("AddIssueLabels: %v", err)
	}
	if !reflect.DeepEqual(applied, []string{"bug", "webhook"}) {
		t.Fatalf("unexpected applied labels: %v", applied)
	}

	if _, err := p.GetIssue(ctx, "acme/api", 999); err == nil {
		t.Fatalf("expected error on 401 response")
	} else if strings.Contains(err.Error(), token) {
		t.Fatalf("error leaked bearer token: %v", err)
	}

	if _, err := p.ResolveRepoPath(ctx, "../escape"); err == nil {
		t.Fatalf("expected invalid repo path to be rejected")
	}

	if len(receivedAuth) < 6 {
		t.Fatalf("expected at least 6 authenticated requests, got %d", len(receivedAuth))
	}
	for i, auth := range receivedAuth {
		if auth != "Bearer "+token {
			t.Fatalf("request %d had wrong Authorization header: %q", i, auth)
		}
	}
}

func TestGitHubProvider_GitAuthUsesEnvNotArgv(t *testing.T) {
	const token = "ghp_super_secret_pat_value"
	wantCreds := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))

	p := NewGitHubProvider("https://api.github.com", token, t.TempDir(), nil)
	env := p.gitAuthEnv()
	wantEnv := []string{
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http.extraheader",
		"GIT_CONFIG_VALUE_0=AUTHORIZATION: basic " + wantCreds,
	}
	if !reflect.DeepEqual(env, wantEnv) {
		t.Fatalf("gitAuthEnv mismatch:\ngot:  %v\nwant: %v", env, wantEnv)
	}

	cmd := p.gitCommand(context.Background(), "-C", "/repo", "fetch", "--depth", "50", "origin")
	for _, arg := range cmd.Args {
		if strings.Contains(arg, token) || strings.Contains(arg, wantCreds) || strings.Contains(strings.ToLower(arg), "extraheader") {
			t.Fatalf("git command argv leaked auth credential: %v", cmd.Args)
		}
	}
	envJoined := strings.Join(cmd.Env, "\n")
	for _, entry := range wantEnv {
		if !strings.Contains(envJoined, entry) {
			t.Fatalf("git command Env missing %q", entry)
		}
	}

	// Empty token omits GIT_CONFIG_* auth overrides.
	anon := NewGitHubProvider("https://api.github.com", "", t.TempDir(), nil)
	if got := anon.gitAuthEnv(); len(got) != 0 {
		t.Fatalf("expected empty gitAuthEnv for empty token, got %v", got)
	}
}

func TestGitHubProvider_ResolveRepoPathRefreshesWorkingTree(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	bareDir := filepath.Join(root, "remote.git")
	workDir := filepath.Join(root, "work")
	cacheDir := filepath.Join(root, "cache")

	if out, err := exec.Command("git", "init", "--bare", bareDir).CombinedOutput(); err != nil {
		t.Fatalf("git init --bare: %v\n%s", err, string(out))
	}
	if out, err := exec.Command("git", "init", "-b", "main", workDir).CombinedOutput(); err != nil {
		// Fallback for older git without -b on init.
		if out2, err2 := exec.Command("git", "init", workDir).CombinedOutput(); err2 != nil {
			t.Fatalf("git init work: %v (%s) / %v (%s)", err, string(out), err2, string(out2))
		}
	}
	runGitForTest(t, workDir, "config", "user.email", "test@airlock.local")
	runGitForTest(t, workDir, "config", "user.name", "Airlock Test")
	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("version 1\n"), 0o644); err != nil {
		t.Fatalf("write README v1: %v", err)
	}
	runGitForTest(t, workDir, "add", ".")
	runGitForTest(t, workDir, "commit", "-m", "initial commit")
	branch := strings.TrimSpace(runGitForTest(t, workDir, "rev-parse", "--abbrev-ref", "HEAD"))
	bareURL := "file://" + filepath.ToSlash(bareDir)
	if !strings.HasPrefix(bareURL, "file:///") {
		bareURL = "file:///" + filepath.ToSlash(bareDir)
	}
	runGitForTest(t, workDir, "remote", "add", "origin", bareURL)
	runGitForTest(t, workDir, "push", "-u", "origin", branch)
	runGitForTest(t, bareDir, "symbolic-ref", "HEAD", "refs/heads/"+branch)

	// Pre-populate cache clone matching GitHubProvider's layout (<owner>__<name>).
	dest := filepath.Join(cacheDir, "acme__widget")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatalf("mkdir cacheDir: %v", err)
	}
	if out, err := exec.Command("git", "clone", "--depth", "50", bareURL, dest).CombinedOutput(); err != nil {
		t.Fatalf("seed clone: %v\n%s", err, string(out))
	}

	p := NewGitHubProvider("https://api.github.com", "", cacheDir, nil)
	gotPath, err := p.ResolveRepoPath(ctx, "acme/widget")
	if err != nil {
		t.Fatalf("first ResolveRepoPath: %v", err)
	}
	if gotPath != dest {
		t.Fatalf("ResolveRepoPath = %q, want %q", gotPath, dest)
	}
	v1, err := os.ReadFile(filepath.Join(dest, "README.md"))
	if err != nil {
		t.Fatalf("read cached README v1: %v", err)
	}
	if strings.TrimSpace(string(v1)) != "version 1" {
		t.Fatalf("expected version 1 before second push, got %q", string(v1))
	}

	// Push commit 2 updating README.md and adding second.txt.
	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("version 2\n"), 0o644); err != nil {
		t.Fatalf("write README v2: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "second.txt"), []byte("new file\n"), 0o644); err != nil {
		t.Fatalf("write second.txt: %v", err)
	}
	runGitForTest(t, workDir, "add", ".")
	runGitForTest(t, workDir, "commit", "-m", "second commit")
	runGitForTest(t, workDir, "push", "origin", "HEAD")

	// Second ResolveRepoPath must fetch AND reset --hard FETCH_HEAD so working tree reflects commit 2.
	if _, err := p.ResolveRepoPath(ctx, "acme/widget"); err != nil {
		t.Fatalf("second ResolveRepoPath: %v", err)
	}
	v2, err := os.ReadFile(filepath.Join(dest, "README.md"))
	if err != nil {
		t.Fatalf("read cached README v2: %v", err)
	}
	if strings.TrimSpace(string(v2)) != "version 2" {
		t.Fatalf("working tree not refreshed after second push: README.md=%q, want %q", string(v2), "version 2")
	}
	if second, err := os.ReadFile(filepath.Join(dest, "second.txt")); err != nil || strings.TrimSpace(string(second)) != "new file" {
		t.Fatalf("expected second.txt from commit 2 after refresh, got content=%q err=%v", string(second), err)
	}
}

func TestDemoProvider_CreateDraftPRAndListPullRequests(t *testing.T) {
	ctx := context.Background()
	seedPath, err := filepath.Abs(filepath.Join("..", "..", "demo", "issues", "seed_issues.json"))
	if err != nil {
		t.Fatalf("resolve seedPath: %v", err)
	}
	demoRootDir, err := filepath.Abs(filepath.Join("..", "..", "demo"))
	if err != nil {
		t.Fatalf("resolve demoRootDir: %v", err)
	}

	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "airlock.db")
	runtimeRepoDir := filepath.Join(tmp, "demo-repo")

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	provider, err := NewDemoProvider(st, seedPath, demoRootDir, runtimeRepoDir)
	if err != nil {
		t.Fatalf("NewDemoProvider: %v", err)
	}

	repoPath, err := provider.ResolveRepoPath(ctx, DemoRepoName)
	if err != nil {
		t.Fatalf("ResolveRepoPath: %v", err)
	}
	// Build a guaranteed-applicable unified diff against the checked-out demo file without keeping edits.
	targetFile := filepath.Join(repoPath, "pkg", "cache", "ttl.go")
	origBytes, err := os.ReadFile(targetFile)
	if err != nil {
		t.Fatalf("read ttl.go: %v", err)
	}
	updatedBytes := strings.Replace(string(origBytes), "expiresAt := c.now().Add(ttl)", "var expiresAt time.Time\n\tif ttl > 0 {\n\t\texpiresAt = c.now().Add(ttl)\n\t}", 1)
	if updatedBytes == string(origBytes) {
		t.Fatalf("expected ttl.go snippet not found")
	}
	if err := os.WriteFile(targetFile, []byte(updatedBytes), 0o644); err != nil {
		t.Fatalf("temp edit ttl.go: %v", err)
	}
	validDiff := runGitForTest(t, repoPath, "diff", "--", "pkg/cache/ttl.go")
	runGitForTest(t, repoPath, "checkout", "--", "pkg/cache/ttl.go")

	// Corrupt/malformed diffs must be rejected by git apply --check.
	badDiffs := []string{
		"",
		"not a valid unified diff\n",
		"--- a/pkg/cache/ttl.go\n+++ b/pkg/cache/ttl.go\n@@ -1,1 +1,1 @@\n-nonexistent line\n+replacement\n",
	}
	for i, diff := range badDiffs {
		if _, err := provider.CreateDraftPR(ctx, CreateDraftPRRequest{
			Repo:        DemoRepoName,
			IssueNumber: 1,
			Title:       "Bad diff PR",
			Body:        "Should fail",
			HeadBranch:  "airlock/bad-diff",
			UnifiedDiff: diff,
		}); err == nil {
			t.Errorf("badDiff[%d]: expected CreateDraftPR error for malformed diff", i)
		}
	}

	// Unsafe branch names, empty title, missing issue, and unknown repo must fail.
	badReqs := []CreateDraftPRRequest{
		{Repo: DemoRepoName, IssueNumber: 1, Title: "Unsafe flag branch", HeadBranch: "--exec=evil", UnifiedDiff: validDiff},
		{Repo: DemoRepoName, IssueNumber: 1, Title: "Dotdot branch", HeadBranch: "airlock/../main", UnifiedDiff: validDiff},
		{Repo: DemoRepoName, IssueNumber: 1, Title: "Space branch", HeadBranch: "airlock/bad branch", UnifiedDiff: validDiff},
		{Repo: DemoRepoName, IssueNumber: 1, Title: "   ", HeadBranch: "airlock/empty-title", UnifiedDiff: validDiff},
		{Repo: DemoRepoName, IssueNumber: 999, Title: "Missing issue", HeadBranch: "airlock/missing-issue", UnifiedDiff: validDiff},
		{Repo: "demo/other", IssueNumber: 1, Title: "Wrong repo", HeadBranch: "airlock/wrong-repo", UnifiedDiff: validDiff},
	}
	for i, req := range badReqs {
		if _, err := provider.CreateDraftPR(ctx, req); err == nil {
			t.Errorf("badReq[%d] (%s): expected CreateDraftPR error", i, req.Title)
		}
	}

	emptyPRs, err := provider.ListPullRequests(ctx, DemoRepoName)
	if err != nil {
		t.Fatalf("ListPullRequests (empty): %v", err)
	}
	if len(emptyPRs) != 0 {
		t.Fatalf("expected 0 PRs after rejected calls, got %d", len(emptyPRs))
	}

	pr1, err := provider.CreateDraftPR(ctx, CreateDraftPRRequest{
		Repo:        DemoRepoName,
		IssueNumber: 1,
		Title:       "Fix ttl == 0 handling",
		Body:        "Fixes #1",
		HeadBranch:  "airlock/fix-issue-1",
		BaseBranch:  "",
		UnifiedDiff: validDiff,
	})
	if err != nil {
		t.Fatalf("CreateDraftPR #1: %v", err)
	}
	if pr1.Number <= 0 || !pr1.Draft || pr1.BaseBranch != "main" || pr1.HeadBranch != "airlock/fix-issue-1" {
		t.Fatalf("unexpected pr1: %+v", pr1)
	}
	if pr1.HTMLURL != "demo://demo/ordergate/pull/1" {
		t.Fatalf("pr1.HTMLURL = %q, want demo://demo/ordergate/pull/1", pr1.HTMLURL)
	}
	if pr1.UnifiedDiff != validDiff {
		t.Fatalf("pr1.UnifiedDiff mismatch")
	}

	// Demo checkout must remain completely clean (git apply --check is read-only).
	if status := strings.TrimSpace(runGitForTest(t, repoPath, "status", "--porcelain")); status != "" {
		t.Fatalf("expected clean demo repo after CreateDraftPR, got:\n%s", status)
	}

	pr2, err := provider.CreateDraftPR(ctx, CreateDraftPRRequest{
		Repo:        DemoRepoName,
		IssueNumber: 1,
		Title:       "Second draft PR",
		Body:        "Follow-up for #1",
		HeadBranch:  "airlock/fix-issue-1-v2",
		BaseBranch:  "main",
		UnifiedDiff: validDiff,
	})
	if err != nil {
		t.Fatalf("CreateDraftPR #2: %v", err)
	}

	prs, err := provider.ListPullRequests(ctx, DemoRepoName)
	if err != nil {
		t.Fatalf("ListPullRequests: %v", err)
	}
	if len(prs) != 2 || prs[0].Number != pr2.Number || prs[1].Number != pr1.Number {
		t.Fatalf("expected PRs ordered DESC [%d, %d], got %+v", pr2.Number, pr1.Number, prs)
	}
}

func TestGitHubProvider_CreateDraftPRAgainstBareRemoteAndMockServer(t *testing.T) {
	const token = "ghp_draft_pr_secret_token"
	ctx := context.Background()
	root := t.TempDir()
	bareDir := filepath.Join(root, "remote.git")
	workDir := filepath.Join(root, "work")
	cacheDir := filepath.Join(root, "cache")

	if out, err := exec.Command("git", "init", "--bare", bareDir).CombinedOutput(); err != nil {
		t.Fatalf("git init --bare: %v\n%s", err, string(out))
	}
	if out, err := exec.Command("git", "init", "-b", "main", workDir).CombinedOutput(); err != nil {
		if out2, err2 := exec.Command("git", "init", workDir).CombinedOutput(); err2 != nil {
			t.Fatalf("git init work: %v (%s) / %v (%s)", err, string(out), err2, string(out2))
		}
	}
	runGitForTest(t, workDir, "config", "user.email", "test@airlock.local")
	runGitForTest(t, workDir, "config", "user.name", "Airlock Test")
	readmePath := filepath.Join(workDir, "README.md")
	if err := os.WriteFile(readmePath, []byte("line 1\nline 2\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	runGitForTest(t, workDir, "add", ".")
	runGitForTest(t, workDir, "commit", "-m", "initial commit")
	bareURL := "file://" + filepath.ToSlash(bareDir)
	if !strings.HasPrefix(bareURL, "file:///") {
		bareURL = "file:///" + filepath.ToSlash(bareDir)
	}
	runGitForTest(t, workDir, "remote", "add", "origin", bareURL)
	runGitForTest(t, workDir, "push", "-u", "origin", "main")
	runGitForTest(t, bareDir, "symbolic-ref", "HEAD", "refs/heads/main")

	// Generate valid unified diff without committing it to main.
	if err := os.WriteFile(readmePath, []byte("line 1\nline 2 patched\n"), 0o644); err != nil {
		t.Fatalf("write patched README: %v", err)
	}
	validDiff := runGitForTest(t, workDir, "diff", "--", "README.md")
	runGitForTest(t, workDir, "checkout", "--", "README.md")

	var (
		gotRepoGet bool
		gotPRPost  bool
		prPayload  map[string]any
	)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos/acme/widget", func(w http.ResponseWriter, r *http.Request) {
		gotRepoGet = true
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Errorf("GET repo wrong auth header: %q", r.Header.Get("Authorization"))
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"default_branch": "main",
		})
	})
	mux.HandleFunc("POST /repos/acme/widget/pulls", func(w http.ResponseWriter, r *http.Request) {
		gotPRPost = true
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Errorf("POST pulls wrong auth header: %q", r.Header.Get("Authorization"))
		}
		if err := json.NewDecoder(r.Body).Decode(&prPayload); err != nil {
			t.Errorf("decode POST pulls body: %v", err)
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"number":     12,
			"title":      prPayload["title"],
			"body":       prPayload["body"],
			"html_url":   "https://github.com/acme/widget/pull/12",
			"draft":      prPayload["draft"],
			"created_at": "2026-12-19T07:00:00Z",
			"head":       map[string]any{"ref": prPayload["head"]},
			"base":       map[string]any{"ref": prPayload["base"]},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	p := NewGitHubProvider(srv.URL, token, cacheDir, srv.Client())
	p.gitRemoteURL = bareURL

	// Verify push command uses env-based auth and never exposes token in argv.
	pushCmd := p.gitCommand(ctx, "-C", workDir, "push", "--", "origin", "HEAD:refs/heads/airlock/fix-7")
	wantCreds := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	for _, arg := range pushCmd.Args {
		if strings.Contains(arg, token) || strings.Contains(arg, wantCreds) || strings.Contains(strings.ToLower(arg), "extraheader") {
			t.Fatalf("git push argv leaked auth credential: %v", pushCmd.Args)
		}
	}
	if !strings.Contains(strings.Join(pushCmd.Env, "\n"), "GIT_CONFIG_COUNT=1") {
		t.Fatalf("git push Env missing GIT_CONFIG_COUNT=1")
	}

	// Unsafe branch name and malformed diff must fail before pushing or calling POST /pulls.
	if _, err := p.CreateDraftPR(ctx, CreateDraftPRRequest{
		Repo:        "acme/widget",
		IssueNumber: 7,
		Title:       "Bad branch",
		HeadBranch:  "-bad-branch",
		UnifiedDiff: validDiff,
	}); err == nil {
		t.Fatalf("expected error for unsafe branch name")
	}
	if _, err := p.CreateDraftPR(ctx, CreateDraftPRRequest{
		Repo:        "acme/widget",
		IssueNumber: 7,
		Title:       "Bad diff",
		HeadBranch:  "airlock/bad-diff",
		UnifiedDiff: "not a valid diff\n",
	}); err == nil {
		t.Fatalf("expected error for invalid diff")
	}
	if gotPRPost {
		t.Fatalf("POST /pulls must not be called when validation or git apply fails")
	}

	pr, err := p.CreateDraftPR(ctx, CreateDraftPRRequest{
		Repo:        "acme/widget",
		IssueNumber: 7,
		Title:       "Fix README typo",
		Body:        "Closes #7",
		HeadBranch:  "airlock/fix-7",
		BaseBranch:  "",
		UnifiedDiff: validDiff,
	})
	if err != nil {
		t.Fatalf("CreateDraftPR: %v", err)
	}
	if !gotRepoGet || !gotPRPost {
		t.Fatalf("expected GET repo (%v) and POST pulls (%v)", gotRepoGet, gotPRPost)
	}
	if prPayload["draft"] != true || prPayload["head"] != "airlock/fix-7" || prPayload["base"] != "main" {
		t.Fatalf("unexpected POST /pulls payload: %+v", prPayload)
	}
	if pr.Number != 12 || !pr.Draft || pr.HeadBranch != "airlock/fix-7" || pr.BaseBranch != "main" || pr.HTMLURL != "https://github.com/acme/widget/pull/12" {
		t.Fatalf("unexpected returned PR: %+v", pr)
	}

	// Verify the branch was pushed to the bare remote with the applied diff and main is untouched.
	pushedContent := runGitForTest(t, bareDir, "show", "airlock/fix-7:README.md")
	if !strings.Contains(pushedContent, "line 2 patched") {
		t.Fatalf("expected pushed branch README.md to contain patch, got %q", pushedContent)
	}
	mainContent := runGitForTest(t, bareDir, "show", "main:README.md")
	if strings.Contains(mainContent, "patched") {
		t.Fatalf("main branch must remain unmodified, got %q", mainContent)
	}
}

func runGitForTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return string(out)
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
