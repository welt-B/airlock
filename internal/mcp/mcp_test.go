package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/airlock-dev/airlock/internal/github"
	"github.com/airlock-dev/airlock/internal/rag"
	"github.com/airlock-dev/airlock/internal/store"
)

func TestReadServer_ExposesOnlyFiveReadToolsAndNeverWriteTools(t *testing.T) {
	ctx := context.Background()
	repoPath, _ := setupTempGitRepo(t)
	st := openTestStore(t)
	ragEngine := rag.NewEngine(st, nil)

	srv := NewReadServer("demo/ordergate", repoPath, ragEngine)
	session, err := ConnectInMemory(ctx, srv)
	if err != nil {
		t.Fatalf("ConnectInMemory: %v", err)
	}
	defer func() { _ = session.Close() }()

	res, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}

	got := make([]string, 0, len(res.Tools))
	for _, tool := range res.Tools {
		got = append(got, tool.Name)
	}
	sort.Strings(got)

	want := []string{
		"git_log",
		"git_show",
		"read_file",
		"search_code",
		"search_knowledge_base",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("read server tools mismatch: got %v, want %v", got, want)
	}

	callRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "post_issue_comment",
		Arguments: map[string]any{
			"workflow_id":    "wf-1",
			"repo":           "demo/ordergate",
			"issue_number":   1,
			"body":           "sneaky comment",
			"approval_token": "fake",
		},
	})
	if err == nil && (callRes == nil || !callRes.IsError) {
		t.Fatalf("expected calling post_issue_comment on read server to fail, got %+v", callRes)
	}
}

func TestReadServer_PathJailAndGitArgSafety(t *testing.T) {
	ctx := context.Background()
	repoPath, firstSHA := setupTempGitRepo(t)
	st := openTestStore(t)
	ragEngine := rag.NewEngine(st, nil)

	closedIssues := []github.Issue{
		{
			Number: 101,
			Title:  "Redis cache TTL jitter fix",
			Body:   "Eviction storms resolved by jittering cache TTL expiration.",
			State:  "closed",
			Author: "alice",
			Labels: []string{"cache"},
		},
	}
	if _, err := ragEngine.IndexRepo(ctx, "demo/ordergate", repoPath, closedIssues); err != nil {
		t.Fatalf("IndexRepo: %v", err)
	}

	// Create an outside secret file for traversal & symlink escape tests.
	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("TOP_SECRET_VALUE\n"), 0o600); err != nil {
		t.Fatalf("write outside secret: %v", err)
	}
	// Attempt to place a symlink inside repo pointing outside (best-effort on Windows).
	symlinkPath := filepath.Join(repoPath, "escape_link.txt")
	symlinkCreated := os.Symlink(outsideSecret, symlinkPath) == nil

	srv := NewReadServer("demo/ordergate", repoPath, ragEngine)
	session, err := ConnectInMemory(ctx, srv)
	if err != nil {
		t.Fatalf("ConnectInMemory: %v", err)
	}
	defer func() { _ = session.Close() }()

	t.Run("read_file rejects traversal, absolute, git, and symlink escapes", func(t *testing.T) {
		badPaths := []string{
			"../secret.txt",
			`..\..\secret.txt`,
			outsideSecret,
			"/etc/passwd",
			`C:\Windows\System32\drivers\etc\hosts`,
			`\\server\share\file.txt`,
			".git/HEAD",
			`.git\config`,
			".GIT/HEAD",
			"pkg/../.git/HEAD",
			"pkg/cache/nonexistent.go",
			"pkg/cache",
			"bin/blob.bin",
		}
		if symlinkCreated {
			badPaths = append(badPaths, "escape_link.txt")
		}
		for _, p := range badPaths {
			res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
				Name:      "read_file",
				Arguments: map[string]any{"path": p},
			})
			if err == nil && !res.IsError {
				t.Errorf("read_file(%q) succeeded, expected error; result=%s", p, toolText(res))
			}
		}
	})

	t.Run("read_file normalizes Windows backslashes and caps window at 200 lines", func(t *testing.T) {
		res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
			Name: "read_file",
			Arguments: map[string]any{
				"path":       `pkg\cache\ttl.go`,
				"start_line": 1,
				"end_line":   20,
			},
		})
		if err != nil || res.IsError {
			t.Fatalf("read_file valid windows path failed: err=%v res=%s", err, toolText(res))
		}
		var out struct {
			Path       string `json:"path"`
			StartLine  int    `json:"start_line"`
			EndLine    int    `json:"end_line"`
			TotalLines int    `json:"total_lines"`
			CitationID string `json:"citation_id"`
			Content    string `json:"content"`
		}
		if err := json.Unmarshal([]byte(toolText(res)), &out); err != nil {
			t.Fatalf("decode read_file output: %v raw=%s", err, toolText(res))
		}
		if out.Path != "pkg/cache/ttl.go" {
			t.Fatalf("path = %q, want pkg/cache/ttl.go", out.Path)
		}
		if out.CitationID != "file:pkg/cache/ttl.go:1-20" {
			t.Fatalf("citation_id = %q, want file:pkg/cache/ttl.go:1-20", out.CitationID)
		}
		if out.StartLine != 1 || out.EndLine != 20 || out.TotalLines < 250 {
			t.Fatalf("unexpected line window: %+v", out)
		}
		if !strings.HasPrefix(out.Content, "1: package cache") {
			t.Fatalf("expected line-numbered content, got %q", out.Content[:min(40, len(out.Content))])
		}

		// Requesting 500 lines must be clamped to 200.
		res2, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
			Name: "read_file",
			Arguments: map[string]any{
				"path":       "pkg/cache/ttl.go",
				"start_line": 1,
				"end_line":   500,
			},
		})
		if err != nil || res2.IsError {
			t.Fatalf("read_file clamp call failed: err=%v res=%s", err, toolText(res2))
		}
		if err := json.Unmarshal([]byte(toolText(res2)), &out); err != nil {
			t.Fatalf("decode clamped read_file output: %v", err)
		}
		if out.EndLine != 200 || out.CitationID != "file:pkg/cache/ttl.go:1-200" {
			t.Fatalf("expected window clamped to 1-200, got start=%d end=%d cite=%q", out.StartLine, out.EndLine, out.CitationID)
		}
	})

	t.Run("search_code pure-Go walker, filters, field order, and 50-match cap", func(t *testing.T) {
		res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
			Name: "search_code",
			Arguments: map[string]any{
				"query":     "MATCH_TOKEN",
				"path_glob": "pkg/**/*.go",
			},
		})
		if err != nil || res.IsError {
			t.Fatalf("search_code failed: err=%v res=%s", err, toolText(res))
		}
		raw := toolText(res)
		var out struct {
			Matches []struct {
				Path       string `json:"path"`
				Line       int    `json:"line"`
				CitationID string `json:"citation_id"`
				Snippet    string `json:"snippet"`
			} `json:"matches"`
			Truncated bool `json:"truncated"`
		}
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			t.Fatalf("decode search_code output: %v raw=%s", err, raw)
		}
		if len(out.Matches) != 50 || !out.Truncated {
			t.Fatalf("expected 50 matches with truncated=true, got %d truncated=%v", len(out.Matches), out.Truncated)
		}
		first := out.Matches[0]
		if first.Path != "pkg/cache/ttl.go" {
			t.Fatalf("first match path = %q, want pkg/cache/ttl.go", first.Path)
		}
		wantCite := fmt.Sprintf("file:%s:%d", first.Path, first.Line)
		if first.CitationID != wantCite {
			t.Fatalf("citation_id = %q, want %q", first.CitationID, wantCite)
		}
		wantPrefix := fmt.Sprintf("%s:%d: ", first.Path, first.Line)
		if !strings.HasPrefix(first.Snippet, wantPrefix) {
			t.Fatalf("snippet = %q, want prefix %q", first.Snippet, wantPrefix)
		}
		// Verify JSON field order: path precedes line, line precedes citation_id, citation_id precedes snippet.
		idxPath := strings.Index(raw, `"path"`)
		idxLine := strings.Index(raw, `"line"`)
		idxCite := strings.Index(raw, `"citation_id"`)
		idxSnip := strings.Index(raw, `"snippet"`)
		if !(idxPath >= 0 && idxPath < idxLine && idxLine < idxCite && idxCite < idxSnip) {
			t.Fatalf("unexpected JSON field order in search_code match: %s", raw[:min(240, len(raw))])
		}

		// Ensure binary, >1MB, .git, and symlink files are never returned.
		resAll, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
			Name:      "search_code",
			Arguments: map[string]any{"query": "EXCLUDED_SENTINEL"},
		})
		if err != nil || resAll.IsError {
			t.Fatalf("search_code sentinel check failed: err=%v res=%s", err, toolText(resAll))
		}
		if strings.Contains(toolText(resAll), "EXCLUDED_SENTINEL") {
			t.Fatalf("search_code leaked excluded file content: %s", toolText(resAll))
		}
		if symlinkCreated {
			resSym, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
				Name:      "search_code",
				Arguments: map[string]any{"query": "TOP_SECRET_VALUE"},
			})
			if err != nil || resSym.IsError {
				t.Fatalf("search_code symlink check failed: err=%v res=%s", err, toolText(resSym))
			}
			if strings.Contains(toolText(resSym), "TOP_SECRET_VALUE") {
				t.Fatalf("search_code leaked symlinked outside file: %s", toolText(resSym))
			}
		}

		// Unsafe glob must fail.
		resBadGlob, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
			Name:      "search_code",
			Arguments: map[string]any{"query": "foo", "path_glob": "../*.go"},
		})
		if err == nil && !resBadGlob.IsError {
			t.Fatalf("expected unsafe path_glob to fail, got %s", toolText(resBadGlob))
		}
	})

	t.Run("search_knowledge_base returns doc and issue citations", func(t *testing.T) {
		res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
			Name:      "search_knowledge_base",
			Arguments: map[string]any{"query": "cache TTL jitter", "top_k": 5},
		})
		if err != nil || res.IsError {
			t.Fatalf("search_knowledge_base failed: err=%v res=%s", err, toolText(res))
		}
		var out struct {
			Results []struct {
				CitationID string  `json:"citation_id"`
				SourceType string  `json:"source_type"`
				Title      string  `json:"title"`
				Snippet    string  `json:"snippet"`
				Score      float64 `json:"score"`
			} `json:"results"`
		}
		if err := json.Unmarshal([]byte(toolText(res)), &out); err != nil {
			t.Fatalf("decode search_knowledge_base output: %v raw=%s", err, toolText(res))
		}
		var sawDoc, sawIssue bool
		for _, r := range out.Results {
			if strings.HasPrefix(r.CitationID, "doc:") {
				sawDoc = true
			}
			if r.CitationID == "issue:#101" {
				sawIssue = true
			}
		}
		if !sawDoc || !sawIssue {
			t.Fatalf("expected both doc and issue:#101 citations, got %+v", out.Results)
		}
	})

	t.Run("git_log blocks flag injection and traversal, succeeds on safe paths", func(t *testing.T) {
		for _, bad := range []string{"--exec=evil", "-n1", "--format=%x00", "../secret.txt", ".git/HEAD"} {
			res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
				Name:      "git_log",
				Arguments: map[string]any{"path": bad},
			})
			if err == nil && !res.IsError {
				t.Errorf("git_log(%q) succeeded, expected error; res=%s", bad, toolText(res))
			}
		}

		res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
			Name:      "git_log",
			Arguments: map[string]any{"path": `pkg\cache\ttl.go`, "limit": 999},
		})
		if err != nil || res.IsError {
			t.Fatalf("git_log valid path failed: err=%v res=%s", err, toolText(res))
		}
		var out struct {
			Commits []struct {
				SHA     string `json:"sha"`
				Date    string `json:"date"`
				Author  string `json:"author"`
				Subject string `json:"subject"`
			} `json:"commits"`
		}
		if err := json.Unmarshal([]byte(toolText(res)), &out); err != nil {
			t.Fatalf("decode git_log output: %v raw=%s", err, toolText(res))
		}
		if len(out.Commits) == 0 || !strings.HasPrefix(firstSHA, out.Commits[0].SHA[:7]) {
			t.Fatalf("unexpected git_log commits: %+v (want %s)", out.Commits, firstSHA)
		}
	})

	t.Run("git_show enforces strict hex SHA and caps large diffs", func(t *testing.T) {
		badSHAs := []string{
			"--output=/tmp/x",
			"-p",
			"HEAD",
			"HEAD~1",
			"abc123", // too short (6 chars)
			"zzzzzzzz",
			strings.Repeat("a", 41), // too long
			firstSHA + " --output=/tmp/x",
		}
		for _, sha := range badSHAs {
			res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
				Name:      "git_show",
				Arguments: map[string]any{"commit_sha": sha},
			})
			if err == nil && !res.IsError {
				t.Errorf("git_show(%q) succeeded, expected error; res=%s", sha, toolText(res))
			}
		}

		res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
			Name:      "git_show",
			Arguments: map[string]any{"commit_sha": firstSHA},
		})
		if err != nil || res.IsError {
			t.Fatalf("git_show(%q) failed: err=%v res=%s", firstSHA, err, toolText(res))
		}
		var out struct {
			CommitSHA string   `json:"commit_sha"`
			Files     []string `json:"files"`
			Citations []string `json:"citations"`
			Diff      string   `json:"diff"`
			Truncated bool     `json:"truncated"`
		}
		if err := json.Unmarshal([]byte(toolText(res)), &out); err != nil {
			t.Fatalf("decode git_show output: %v raw=%s", err, toolText(res))
		}
		if !out.Truncated || len(out.Diff) > 12*1024+256 {
			t.Fatalf("expected truncated diff <= ~12KB, got truncated=%v len=%d", out.Truncated, len(out.Diff))
		}
		if !containsString(out.Citations, "file:pkg/cache/ttl.go") {
			t.Fatalf("expected file:pkg/cache/ttl.go citation, got %v", out.Citations)
		}
	})
}

func TestTokenManager_SingleUseAndPayloadBinding(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tm := NewTokenManager(st, []byte("test-hmac-secret-32-bytes-long!!"))

	claim := ActionClaim{
		WorkflowID:  "wf-123",
		Repo:        "demo/ordergate",
		IssueNumber: 7,
		Action:      ActionPostIssueComment,
		PayloadSHA256: HashPayload(PostCommentPayload{
			Repo:        "demo/ordergate",
			IssueNumber: 7,
			Body:        "Approved reply",
		}),
	}

	tok, err := tm.Mint(ctx, claim, time.Minute)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}

	// Mismatched claims must fail WITHOUT consuming the nonce.
	mismatches := []struct {
		name string
		mod  ActionClaim
	}{
		{"workflow_id", withField(claim, func(c *ActionClaim) { c.WorkflowID = "wf-other" })},
		{"repo", withField(claim, func(c *ActionClaim) { c.Repo = "demo/other" })},
		{"issue_number", withField(claim, func(c *ActionClaim) { c.IssueNumber = 8 })},
		{"action", withField(claim, func(c *ActionClaim) { c.Action = ActionAddIssueLabels })},
		{"payload_sha256", withField(claim, func(c *ActionClaim) { c.PayloadSHA256 = HashPayload("Injected reply") })},
	}
	for _, tc := range mismatches {
		if err := tm.VerifyAndConsume(ctx, tok, tc.mod); err == nil {
			t.Errorf("expected mismatch error for %s", tc.name)
		}
	}

	// Tampered signature and tampered payload must fail.
	parts := strings.Split(tok, ".")
	if len(parts) != 2 {
		t.Fatalf("expected 2-part token, got %q", tok)
	}
	badSig := parts[0] + "." + flipFirstChar(parts[1])
	if err := tm.VerifyAndConsume(ctx, badSig, claim); err == nil {
		t.Fatalf("expected tampered signature to fail")
	}
	rawPayload, _ := base64.RawURLEncoding.DecodeString(parts[0])
	tamperedPayload := base64.RawURLEncoding.EncodeToString(bytes.Replace(rawPayload, []byte("wf-123"), []byte("wf-999"), 1))
	if err := tm.VerifyAndConsume(ctx, tamperedPayload+"."+parts[1], claim); err == nil {
		t.Fatalf("expected tampered payload to fail")
	}

	// Exact valid token succeeds once across concurrent attempts.
	const contenders = 10
	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
		replayed  atomic.Int32
	)
	start := make(chan struct{})
	for i := 0; i < contenders; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			err := tm.VerifyAndConsume(ctx, tok, claim)
			if err == nil {
				succeeded.Add(1)
			} else if errors.Is(err, ErrNonceConsumed) {
				replayed.Add(1)
			} else {
				t.Errorf("unexpected error from concurrent VerifyAndConsume: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()

	if succeeded.Load() != 1 || replayed.Load() != contenders-1 {
		t.Fatalf("concurrent consume: succeeded=%d replayed=%d, want 1 and %d", succeeded.Load(), replayed.Load(), contenders-1)
	}

	// Sequential replay fails with "nonce already consumed".
	err = tm.VerifyAndConsume(ctx, tok, claim)
	if err == nil || !strings.Contains(err.Error(), "nonce already consumed") {
		t.Fatalf("expected nonce already consumed error, got %v", err)
	}

	// Expired token must fail.
	shortTok, err := tm.Mint(ctx, claim, 15*time.Millisecond)
	if err != nil {
		t.Fatalf("Mint short TTL: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	if err := tm.VerifyAndConsume(ctx, shortTok, claim); err == nil {
		t.Fatalf("expected expired token to fail")
	}

	// Empty secret manager must refuse to mint.
	emptyTM := NewTokenManager(st, nil)
	if _, err := emptyTM.Mint(ctx, claim, time.Minute); err == nil {
		t.Fatalf("expected empty secret Mint to fail")
	}
}

func TestWriteServer_RequiresValidToken(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	provider := newTestDemoProvider(t, st)
	tm := NewTokenManager(st, []byte("write-server-secret-32-bytes!!!!"))

	srv := NewWriteServer(provider, tm)
	session, err := ConnectInMemory(ctx, srv)
	if err != nil {
		t.Fatalf("ConnectInMemory: %v", err)
	}
	defer func() { _ = session.Close() }()

	// Write server must expose ONLY the 3 write tools.
	listRes, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	gotTools := make([]string, 0, len(listRes.Tools))
	for _, tool := range listRes.Tools {
		gotTools = append(gotTools, tool.Name)
	}
	sort.Strings(gotTools)
	wantTools := []string{"add_issue_labels", "create_draft_pr", "post_issue_comment"}
	if !reflect.DeepEqual(gotTools, wantTools) {
		t.Fatalf("write server tools mismatch: got %v, want %v", gotTools, wantTools)
	}

	commentClaim := ActionClaim{
		WorkflowID:  "wf-approve-1",
		Repo:        "demo/ordergate",
		IssueNumber: 1,
		Action:      ActionPostIssueComment,
		PayloadSHA256: HashPayload(PostCommentPayload{
			Repo:        "demo/ordergate",
			IssueNumber: 1,
			Body:        "Approved reply",
		}),
	}
	commentToken, err := tm.Mint(ctx, commentClaim, time.Minute)
	if err != nil {
		t.Fatalf("Mint comment token: %v", err)
	}

	// 1a. Missing token fails with zero writes.
	res, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "post_issue_comment",
		Arguments: map[string]any{
			"workflow_id":    "wf-approve-1",
			"repo":           "demo/ordergate",
			"issue_number":   1,
			"body":           "Approved reply",
			"approval_token": "",
		},
	})
	if err == nil && !res.IsError {
		t.Fatalf("expected missing token to fail")
	}

	// 1b. Modified body fails with zero writes.
	res, err = session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "post_issue_comment",
		Arguments: map[string]any{
			"workflow_id":    "wf-approve-1",
			"repo":           "demo/ordergate",
			"issue_number":   1,
			"body":           "Injected reply",
			"approval_token": commentToken,
		},
	})
	if err == nil && !res.IsError {
		t.Fatalf("expected modified body to fail")
	}

	// 1c. Wrong workflow_id fails with zero writes.
	res, err = session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "post_issue_comment",
		Arguments: map[string]any{
			"workflow_id":    "wf-other",
			"repo":           "demo/ordergate",
			"issue_number":   1,
			"body":           "Approved reply",
			"approval_token": commentToken,
		},
	})
	if err == nil && !res.IsError {
		t.Fatalf("expected wrong workflow_id to fail")
	}

	comments, err := provider.ListIssueComments(ctx, "demo/ordergate", 1)
	if err != nil {
		t.Fatalf("ListIssueComments: %v", err)
	}
	if len(comments) != 0 {
		t.Fatalf("expected 0 comments after rejected calls, got %d", len(comments))
	}

	// 2. Exact approved body succeeds once.
	res, err = session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "post_issue_comment",
		Arguments: map[string]any{
			"workflow_id":    "wf-approve-1",
			"repo":           "demo/ordergate",
			"issue_number":   1,
			"body":           "Approved reply",
			"approval_token": commentToken,
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("expected exact approved comment to succeed, err=%v res=%s", err, toolText(res))
	}
	comments, err = provider.ListIssueComments(ctx, "demo/ordergate", 1)
	if err != nil {
		t.Fatalf("ListIssueComments: %v", err)
	}
	if len(comments) != 1 || comments[0].Body != "Approved reply" {
		t.Fatalf("expected 1 approved comment, got %+v", comments)
	}

	// 3. Replay fails with "nonce already consumed" and zero duplicate comments.
	res, err = session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "post_issue_comment",
		Arguments: map[string]any{
			"workflow_id":    "wf-approve-1",
			"repo":           "demo/ordergate",
			"issue_number":   1,
			"body":           "Approved reply",
			"approval_token": commentToken,
		},
	})
	if err == nil && !res.IsError {
		t.Fatalf("expected replayed token to fail")
	}
	if err == nil && !strings.Contains(toolText(res), "nonce already consumed") {
		t.Fatalf("expected nonce already consumed message, got %q", toolText(res))
	}
	comments, err = provider.ListIssueComments(ctx, "demo/ordergate", 1)
	if err != nil {
		t.Fatalf("ListIssueComments: %v", err)
	}
	if len(comments) != 1 {
		t.Fatalf("expected still 1 comment after replay, got %d", len(comments))
	}

	// Verify add_issue_labels payload binding (with normalized labels) and single-use replay.
	labelClaim := ActionClaim{
		WorkflowID:  "wf-approve-1",
		Repo:        "demo/ordergate",
		IssueNumber: 1,
		Action:      ActionAddIssueLabels,
		PayloadSHA256: HashPayload(AddLabelsPayload{
			Repo:        "demo/ordergate",
			IssueNumber: 1,
			Labels:      NormalizeLabels([]string{"cache", "bug", "bug", " "}),
		}),
	}
	labelToken, err := tm.Mint(ctx, labelClaim, time.Minute)
	if err != nil {
		t.Fatalf("Mint label token: %v", err)
	}

	res, err = session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "add_issue_labels",
		Arguments: map[string]any{
			"workflow_id":    "wf-approve-1",
			"repo":           "demo/ordergate",
			"issue_number":   1,
			"labels":         []string{"bug", "security"},
			"approval_token": labelToken,
		},
	})
	if err == nil && !res.IsError {
		t.Fatalf("expected modified labels to fail")
	}
	iss, err := provider.GetIssue(ctx, "demo/ordergate", 1)
	if err != nil {
		t.Fatalf("GetIssue: %v", err)
	}
	if len(iss.Labels) != 0 {
		t.Fatalf("expected 0 labels after rejected call, got %v", iss.Labels)
	}

	res, err = session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "add_issue_labels",
		Arguments: map[string]any{
			"workflow_id":    "wf-approve-1",
			"repo":           "demo/ordergate",
			"issue_number":   1,
			"labels":         []string{"bug", "cache"},
			"approval_token": labelToken,
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("expected approved labels to succeed, err=%v res=%s", err, toolText(res))
	}
	iss, err = provider.GetIssue(ctx, "demo/ordergate", 1)
	if err != nil {
		t.Fatalf("GetIssue: %v", err)
	}
	if !reflect.DeepEqual(iss.Labels, []string{"bug", "cache"}) {
		t.Fatalf("expected labels [bug cache], got %v", iss.Labels)
	}

	res, err = session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "add_issue_labels",
		Arguments: map[string]any{
			"workflow_id":    "wf-approve-1",
			"repo":           "demo/ordergate",
			"issue_number":   1,
			"labels":         []string{"bug", "cache"},
			"approval_token": labelToken,
		},
	})
	if err == nil && !res.IsError {
		t.Fatalf("expected replayed label token to fail")
	}
}

func TestStreamableHTTPHandlers(t *testing.T) {
	ctx := context.Background()
	repoPath, _ := setupTempGitRepo(t)
	st := openTestStore(t)
	provider := newTestDemoProvider(t, st)
	tm := NewTokenManager(st, []byte("http-transport-secret-32-bytes!!"))

	readSrv := NewReadServer("demo/ordergate", repoPath, rag.NewEngine(st, nil))
	writeSrv := NewWriteServer(provider, tm)
	readHandler, writeHandler := NewStreamableHTTPHandlers(readSrv, writeSrv)

	mux := http.NewServeMux()
	mux.Handle("/mcp/read", readHandler)
	mux.Handle("/mcp/write", writeHandler)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-http-client", Version: "0.1.0"}, nil)

	readSession, err := client.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp/read",
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("connect read HTTP: %v", err)
	}
	defer func() { _ = readSession.Close() }()

	readTools, err := readSession.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("read HTTP ListTools: %v", err)
	}
	if len(readTools.Tools) != 5 {
		t.Fatalf("expected 5 read tools over HTTP, got %d", len(readTools.Tools))
	}

	writeSession, err := client.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp/write",
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("connect write HTTP: %v", err)
	}
	defer func() { _ = writeSession.Close() }()

	writeTools, err := writeSession.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("write HTTP ListTools: %v", err)
	}
	if len(writeTools.Tools) != 3 {
		t.Fatalf("expected 3 write tools over HTTP, got %d", len(writeTools.Tools))
	}

	// Nil server returns 400 Bad Request without panicking.
	nilRead, _ := NewStreamableHTTPHandlers(nil, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/mcp/read", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0.1.0"}}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	nilRead.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for nil server handler, got %d (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestWriteServer_CreateDraftPRBindsDiffSHA256AndSingleUseNonce(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	repoPath, _ := setupTempGitRepo(t)
	provider := newTestDemoProviderWithRepo(t, st, repoPath)
	tm := NewTokenManager(st, []byte("draft-pr-secret-32-bytes-long!!!"))

	// 1. Read-Tier MCP server must STILL expose strictly the 5 read-only tools.
	readSrv := NewReadServer("demo/ordergate", repoPath, rag.NewEngine(st, nil))
	readSession, err := ConnectInMemory(ctx, readSrv)
	if err != nil {
		t.Fatalf("ConnectInMemory read: %v", err)
	}
	defer func() { _ = readSession.Close() }()

	readToolsRes, err := readSession.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("read ListTools: %v", err)
	}
	gotReadTools := make([]string, 0, len(readToolsRes.Tools))
	for _, tool := range readToolsRes.Tools {
		gotReadTools = append(gotReadTools, tool.Name)
	}
	sort.Strings(gotReadTools)
	wantReadTools := []string{"git_log", "git_show", "read_file", "search_code", "search_knowledge_base"}
	if !reflect.DeepEqual(gotReadTools, wantReadTools) {
		t.Fatalf("read server tools mismatch: got %v, want %v", gotReadTools, wantReadTools)
	}
	readCallRes, err := readSession.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: ActionCreateDraftPR,
		Arguments: map[string]any{
			"workflow_id": "wf-pr-1",
			"repo":        "demo/ordergate",
		},
	})
	if err == nil && (readCallRes == nil || !readCallRes.IsError) {
		t.Fatalf("expected calling %s on read server to fail", ActionCreateDraftPR)
	}

	// Build a valid unified diff against docs/runbook.md in repoPath.
	runbookPath := filepath.Join(repoPath, "docs", "runbook.md")
	origRunbook, err := os.ReadFile(runbookPath)
	if err != nil {
		t.Fatalf("read runbook.md: %v", err)
	}
	if err := os.WriteFile(runbookPath, append(origRunbook, []byte("Extra note.\n")...), 0o600); err != nil {
		t.Fatalf("edit runbook.md: %v", err)
	}
	validDiff := runGitTest(t, repoPath, "diff", "--", "docs/runbook.md")
	runGitTest(t, repoPath, "checkout", "--", "docs/runbook.md")

	writeSrv := NewWriteServer(provider, tm)
	writeSession, err := ConnectInMemory(ctx, writeSrv)
	if err != nil {
		t.Fatalf("ConnectInMemory write: %v", err)
	}
	defer func() { _ = writeSession.Close() }()

	prClaim := ActionClaim{
		WorkflowID:  "wf-pr-1",
		Repo:        "demo/ordergate",
		IssueNumber: 1,
		Action:      ActionCreateDraftPR,
		PayloadSHA256: HashPayload(CreateDraftPRPayload{
			Repo:        "demo/ordergate",
			IssueNumber: 1,
			Title:       "Update cache runbook",
			Body:        "Fixes #1",
			HeadBranch:  "airlock/fix-issue-1",
			BaseBranch:  "main",
			DiffSHA256:  HashStringSHA256(validDiff),
		}),
	}
	prToken, err := tm.Mint(ctx, prClaim, time.Minute)
	if err != nil {
		t.Fatalf("Mint PR token: %v", err)
	}

	// 2. Tampering with unified_diff by 1 character fails DiffSHA256 check WITHOUT burning the token.
	tamperedDiff := strings.Replace(validDiff, "Extra note.", "Extra note!", 1)
	if tamperedDiff == validDiff {
		t.Fatalf("failed to construct 1-character tampered diff")
	}
	res, err := writeSession.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: ActionCreateDraftPR,
		Arguments: map[string]any{
			"workflow_id":    "wf-pr-1",
			"repo":           "demo/ordergate",
			"issue_number":   1,
			"title":          "Update cache runbook",
			"body":           "Fixes #1",
			"head_branch":    "airlock/fix-issue-1",
			"base_branch":    "main",
			"unified_diff":   tamperedDiff,
			"approval_token": prToken,
		},
	})
	if err == nil && !res.IsError {
		t.Fatalf("expected 1-char tampered diff to be rejected")
	}
	if err == nil && !strings.Contains(toolText(res), "claim mismatch") {
		t.Fatalf("expected claim mismatch error, got %q", toolText(res))
	}

	// Tampering with metadata (title) also fails without burning the token.
	res, err = writeSession.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: ActionCreateDraftPR,
		Arguments: map[string]any{
			"workflow_id":    "wf-pr-1",
			"repo":           "demo/ordergate",
			"issue_number":   1,
			"title":          "Update cache runbook (tampered)",
			"body":           "Fixes #1",
			"head_branch":    "airlock/fix-issue-1",
			"base_branch":    "main",
			"unified_diff":   validDiff,
			"approval_token": prToken,
		},
	})
	if err == nil && !res.IsError {
		t.Fatalf("expected tampered title to be rejected")
	}

	prs, err := provider.ListPullRequests(ctx, "demo/ordergate")
	if err != nil {
		t.Fatalf("ListPullRequests after rejections: %v", err)
	}
	if len(prs) != 0 {
		t.Fatalf("expected 0 PRs after rejected calls, got %d", len(prs))
	}

	// 3. Exact approved payload & diff succeeds once (proving rejected calls did not burn token).
	res, err = writeSession.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: ActionCreateDraftPR,
		Arguments: map[string]any{
			"workflow_id":    "wf-pr-1",
			"repo":           "demo/ordergate",
			"issue_number":   1,
			"title":          "Update cache runbook",
			"body":           "Fixes #1",
			"head_branch":    "airlock/fix-issue-1",
			"base_branch":    "main",
			"unified_diff":   validDiff,
			"approval_token": prToken,
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("expected exact approved create_draft_pr to succeed, err=%v res=%s", err, toolText(res))
	}
	var out CreateDraftPROutput
	if err := json.Unmarshal([]byte(toolText(res)), &out); err != nil {
		t.Fatalf("decode create_draft_pr output: %v raw=%s", err, toolText(res))
	}
	if out.Number != 1 || !out.Draft || out.HeadBranch != "airlock/fix-issue-1" || out.BaseBranch != "main" || out.HTMLURL != "demo://demo/ordergate/pull/1" {
		t.Fatalf("unexpected CreateDraftPROutput: %+v", out)
	}

	prs, err = provider.ListPullRequests(ctx, "demo/ordergate")
	if err != nil {
		t.Fatalf("ListPullRequests after success: %v", err)
	}
	if len(prs) != 1 || !prs[0].Draft {
		t.Fatalf("expected 1 persisted draft PR, got %+v", prs)
	}

	// 4. Replaying the same valid token must fail with nonce already consumed.
	res, err = writeSession.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: ActionCreateDraftPR,
		Arguments: map[string]any{
			"workflow_id":    "wf-pr-1",
			"repo":           "demo/ordergate",
			"issue_number":   1,
			"title":          "Update cache runbook",
			"body":           "Fixes #1",
			"head_branch":    "airlock/fix-issue-1",
			"base_branch":    "main",
			"unified_diff":   validDiff,
			"approval_token": prToken,
		},
	})
	if err == nil && !res.IsError {
		t.Fatalf("expected replayed create_draft_pr token to fail")
	}
	if err == nil && !strings.Contains(toolText(res), "nonce already consumed") {
		t.Fatalf("expected nonce already consumed message, got %q", toolText(res))
	}
	prs, err = provider.ListPullRequests(ctx, "demo/ordergate")
	if err != nil {
		t.Fatalf("ListPullRequests after replay: %v", err)
	}
	if len(prs) != 1 {
		t.Fatalf("expected still 1 PR after replay, got %d", len(prs))
	}
}

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func newTestDemoProvider(t *testing.T, st *store.Store) *github.DemoProvider {
	t.Helper()
	return newTestDemoProviderWithRepo(t, st, "")
}

func newTestDemoProviderWithRepo(t *testing.T, st *store.Store, runtimeRepoDir string) *github.DemoProvider {
	t.Helper()
	seed := map[string]any{
		"repo":   "demo/ordergate",
		"labels": []string{"bug", "cache", "security", "question"},
		"issues": []map[string]any{
			{
				"number": 1,
				"title":  "Cache TTL eviction spike",
				"body":   "TTL expires simultaneously",
				"state":  "open",
				"author": "reporter",
				"labels": []string{},
			},
		},
	}
	raw, err := json.Marshal(seed)
	if err != nil {
		t.Fatalf("marshal seed: %v", err)
	}
	seedPath := filepath.Join(t.TempDir(), "seed_issues.json")
	if err := os.WriteFile(seedPath, raw, 0o600); err != nil {
		t.Fatalf("write seed: %v", err)
	}
	provider, err := github.NewDemoProvider(st, seedPath, "", runtimeRepoDir)
	if err != nil {
		t.Fatalf("NewDemoProvider: %v", err)
	}
	return provider
}

func setupTempGitRepo(t *testing.T) (repoPath string, firstSHA string) {
	t.Helper()
	repoPath = t.TempDir()

	// Write a >250-line Go file containing >50 MATCH_TOKEN lines so both
	// 200-line read_file capping, 50-match search_code capping, and 12KB git_show
	// truncation are exercised.
	var sb strings.Builder
	sb.WriteString("package cache\n\n")
	sb.WriteString("// TTL config helper.\n")
	for i := 1; i <= 260; i++ {
		fmt.Fprintf(&sb, "// line %03d MATCH_TOKEN cache ttl padding entry value %s\n", i, strings.Repeat("x", 40))
	}
	writeTestFile(t, filepath.Join(repoPath, "pkg", "cache", "ttl.go"), []byte(sb.String()))
	writeTestFile(t, filepath.Join(repoPath, "docs", "runbook.md"), []byte("# Cache Runbook\n\nConfigure cache TTL jitter to avoid simultaneous eviction spikes.\n"))
	writeTestFile(t, filepath.Join(repoPath, "bin", "blob.bin"), []byte("EXCLUDED_SENTINEL\x00binary"))

	large := append([]byte("EXCLUDED_SENTINEL\n"), bytes.Repeat([]byte("a"), (1<<20)+64)...)
	writeTestFile(t, filepath.Join(repoPath, "large.txt"), large)

	runGitTest(t, repoPath, "init", "-b", "main")
	runGitTest(t, repoPath, "config", "core.autocrlf", "false")
	runGitTest(t, repoPath, "add", "pkg/cache/ttl.go", "docs/runbook.md")
	runGitTest(t, repoPath,
		"-c", "user.name=tester",
		"-c", "user.email=tester@airlock.local",
		"-c", "commit.gpgsign=false",
		"commit", "-m", "initial commit",
	)
	firstSHA = strings.TrimSpace(runGitTest(t, repoPath, "rev-parse", "HEAD"))

	// Plant excluded marker inside .git directory after init.
	writeTestFile(t, filepath.Join(repoPath, ".git", "sentinel.txt"), []byte("EXCLUDED_SENTINEL\n"))
	return repoPath, firstSHA
}

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func runGitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s failed: %v\n%s", strings.Join(args, " "), err, string(out))
	}
	return string(out)
}

func toolText(res *sdkmcp.CallToolResult) string {
	if res == nil {
		return ""
	}
	for _, c := range res.Content {
		if tc, ok := c.(*sdkmcp.TextContent); ok {
			return tc.Text
		}
	}
	return ""
}

func withField(c ActionClaim, fn func(*ActionClaim)) ActionClaim {
	cp := c
	fn(&cp)
	return cp
}

func flipFirstChar(s string) string {
	if s == "" {
		return "A"
	}
	if s[0] == 'A' {
		return "B" + s[1:]
	}
	return "A" + s[1:]
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}
