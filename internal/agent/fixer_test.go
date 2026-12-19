package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/airlock-dev/airlock/internal/github"
	"github.com/airlock-dev/airlock/internal/llm"
	"github.com/airlock-dev/airlock/internal/sandbox"
	"github.com/airlock-dev/airlock/internal/trace"
)

func TestFixer_RequiresBothReproTestAndSourceEditAndRetriesOnTestFailure(t *testing.T) {
	ctx := context.Background()
	repoPath, _, traceSvc := setupTestEnv(t)

	workflowID := "wf-fixer-retry-1"
	if err := traceSvc.RecordEvent(ctx, trace.Event{
		WorkflowID: workflowID,
		StepIndex:  5,
		Stage:      "investigate",
		EventType:  "llm_call",
	}); err != nil {
		t.Fatalf("seed trace event: %v", err)
	}

	var seenFeedback []string
	attempt := 0
	mockChat := llm.NewMockClient(
		// Attempt 1: source edit only without any *_test.go edit -> must be rejected before accepting.
		llm.MockTurn{
			Message: llm.Message{
				Role: llm.RoleAssistant,
				Content: mustJSON(map[string]any{
					"explanation": "Only editing source without test.",
					"edits": []sandbox.FileEdit{
						{
							Path:      "pkg/cache/ttl.go",
							Operation: sandbox.EditOpReplace,
							Search:    "expiresAt := c.now().Add(ttl)",
							Replace:   "var expiresAt time.Time\n\tif ttl > 0 {\n\t\texpiresAt = c.now().Add(ttl)\n\t}",
						},
					},
				}),
			},
			Usage: llm.Usage{PromptTokens: 100, CompletionTokens: 30, TotalTokens: 130},
		},
		// Attempt 2: includes both *_test.go and .go edit, but with a compile error -> go test fails and feeds compiler output back.
		llm.MockTurn{
			Message: llm.Message{
				Role: llm.RoleAssistant,
				Content: mustJSON(map[string]any{
					"explanation": "Broken syntax attempt.",
					"edits": []sandbox.FileEdit{
						{
							Path:      "pkg/cache/ttl.go",
							Operation: sandbox.EditOpReplace,
							Search:    "expiresAt := c.now().Add(ttl)",
							Replace:   "expiresAt := undefinedSymbol(ttl)",
						},
						{
							Path:      "pkg/cache/repro_ttl_test.go",
							Operation: sandbox.EditOpCreate,
							Replace:   "package cache\nimport \"testing\"\nfunc TestZeroTTL(t *testing.T) {}\n",
						},
					},
				}),
			},
			Usage: llm.Usage{PromptTokens: 120, CompletionTokens: 40, TotalTokens: 160},
		},
		// Attempt 3: clean ttl == 0 fix + real regression test -> passes go test.
		llm.MockTurn{
			Message: llm.Message{
				Role: llm.RoleAssistant,
				Content: mustJSON(map[string]any{
					"explanation": "Preserve ttl == 0 without expiry and add regression test.",
					"edits": []sandbox.FileEdit{
						{
							Path:      "pkg/cache/ttl.go",
							Operation: sandbox.EditOpReplace,
							Search:    "expiresAt := c.now().Add(ttl)",
							Replace:   "var expiresAt time.Time\n\tif ttl > 0 {\n\t\texpiresAt = c.now().Add(ttl)\n\t}",
						},
						{
							Path:      "pkg/cache/ttl.go",
							Operation: sandbox.EditOpReplace,
							Search:    "if !c.now().Before(e.expiresAt) {",
							Replace:   "if !e.expiresAt.IsZero() && !c.now().Before(e.expiresAt) {",
						},
						{
							Path:      "pkg/cache/ttl_test.go",
							Operation: sandbox.EditOpReplace,
							Search:    "func TestCache_Delete(t *testing.T) {",
							Replace: "func TestCache_ZeroTTLPersists(t *testing.T) {\n" +
								"\tnow := time.Date(2026, 1, 10, 9, 0, 0, 0, time.UTC)\n" +
								"\tc := NewWithClock(func() time.Time { return now })\n" +
								"\tc.Set(\"k\", \"v\", 0)\n" +
								"\tnow = now.Add(24 * time.Hour)\n" +
								"\tgot, ok := c.Get(\"k\")\n" +
								"\tif !ok || got != \"v\" {\n" +
								"\t\tt.Fatalf(\"expected persistent hit for ttl==0, got (%v, %v)\", got, ok)\n" +
								"\t}\n" +
								"}\n\n" +
								"func TestCache_Delete(t *testing.T) {",
						},
					},
				}),
			},
			Usage: llm.Usage{PromptTokens: 150, CompletionTokens: 60, TotalTokens: 210},
		},
	)

	spyChat := &recordingChatClient{
		inner: mockChat,
		onChat: func(req llm.ChatRequest) {
			attempt++
			if attempt > 1 && len(req.Messages) > 0 {
				seenFeedback = append(seenFeedback, req.Messages[len(req.Messages)-1].Content)
			}
		},
	}

	runner := sandbox.NewLocalProcessRunner(60 * time.Second)
	fixer := NewFixer(spyChat, runner, traceSvc)
	res, err := fixer.Run(ctx, FixInput{
		WorkflowID: workflowID,
		Repo:       github.DemoRepoName,
		RepoPath:   repoPath,
		Issue: github.Issue{
			Number: 1,
			Title:  "Cache entries stored with ttl == 0 expire immediately",
			Body:   "Calling c.Set(\"k\", \"v\", 0) followed by c.Get(\"k\") returns false.",
		},
		Proposal: TriageProposal{
			Category:     "bug",
			Summary:      "Cache ttl == 0 sets an immediate expiry.",
			Citations:    []string{"file:pkg/cache/ttl.go:50-80", "doc:docs/configuration.md"},
			NeedsCodeFix: true,
			FixPlan:      "Skip expiration when ttl <= 0 and add unit test.",
		},
		MaxAttempts: 3,
	})
	if err != nil {
		t.Fatalf("Fixer.Run error: %v", err)
	}
	if res.Patch.Status != sandbox.PatchStatusVerified {
		t.Fatalf("Patch.Status = %q, want %q (failure=%q, out=%s)", res.Patch.Status, sandbox.PatchStatusVerified, res.Patch.FailureReason, res.Patch.TestOutput)
	}
	if res.Patch.Attempts != 3 {
		t.Fatalf("Patch.Attempts = %d, want 3", res.Patch.Attempts)
	}
	if strings.TrimSpace(res.Patch.UnifiedDiff) == "" {
		t.Fatalf("expected non-empty UnifiedDiff")
	}
	if res.Patch.RunnerBackend != sandbox.RunnerBackendLocal {
		t.Fatalf("RunnerBackend = %q, want %q", res.Patch.RunnerBackend, sandbox.RunnerBackendLocal)
	}
	if res.PromptTokens != 370 || res.CompletionTokens != 130 || res.TotalTokens != 500 {
		t.Fatalf("unexpected token totals: (%d, %d, %d)", res.PromptTokens, res.CompletionTokens, res.TotalTokens)
	}
	if len(seenFeedback) != 2 {
		t.Fatalf("expected 2 feedback messages, got %d", len(seenFeedback))
	}
	if !strings.Contains(seenFeedback[0], "_test.go") {
		t.Fatalf("expected attempt 2 feedback to require *_test.go edit, got: %s", seenFeedback[0])
	}
	if !strings.Contains(seenFeedback[1], "undefinedSymbol") {
		t.Fatalf("expected attempt 3 feedback to include compiler error from attempt 2, got: %s", seenFeedback[1])
	}

	// Verify monotonic trace_events starting strictly after seeded step_index=5.
	events, err := traceSvc.ListEvents(ctx, workflowID)
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	if len(events) < 5 {
		t.Fatalf("expected seeded event + Stage 3 trace events, got %d", len(events))
	}
	prevStep := 0
	var patchAttempts, sandboxTests int
	for i, ev := range events {
		if i > 0 && ev.StepIndex <= prevStep {
			t.Fatalf("trace step_index not strictly monotonic at %d: %d <= %d", i, ev.StepIndex, prevStep)
		}
		prevStep = ev.StepIndex
		if ev.Stage == "stage3_sandbox" {
			switch ev.EventType {
			case "patch_attempt":
				patchAttempts++
			case "sandbox_test":
				sandboxTests++
			}
		}
	}
	if patchAttempts != 3 || sandboxTests != 2 {
		t.Fatalf("expected 3 patch_attempt and 2 sandbox_test events, got patch_attempt=%d sandbox_test=%d", patchAttempts, sandboxTests)
	}

	// Source repo must remain unmodified.
	origTTL, err := os.ReadFile(filepath.Join(repoPath, "pkg", "cache", "ttl.go"))
	if err != nil {
		t.Fatalf("read source ttl.go: %v", err)
	}
	if strings.Contains(string(origTTL), "if ttl > 0") {
		t.Fatalf("source repo was unexpectedly mutated")
	}
}

func TestFixer_GracefullyReturnsFailedProposalWhenMaxAttemptsExhausted(t *testing.T) {
	ctx := context.Background()
	repoPath, _, traceSvc := setupTestEnv(t)

	badTurn := llm.MockTurn{
		Message: llm.Message{
			Role: llm.RoleAssistant,
			Content: mustJSON(map[string]any{
				"explanation": "Failing test attempt.",
				"edits": []sandbox.FileEdit{
					{
						Path:      "pkg/cache/ttl.go",
						Operation: sandbox.EditOpReplace,
						Search:    "expiresAt := c.now().Add(ttl)",
						Replace:   "expiresAt := c.now().Add(ttl) // unchanged bug",
					},
					{
						Path:      "pkg/cache/repro_fail_test.go",
						Operation: sandbox.EditOpCreate,
						Replace: "package cache\nimport \"testing\"\nfunc TestStillFails(t *testing.T) {\n" +
							"\tc := New()\n\tc.Set(\"k\", \"v\", 0)\n" +
							"\tif _, ok := c.Get(\"k\"); !ok { t.Fatal(\"still expires\") }\n" +
							"}\n",
					},
				},
			}),
		},
		Usage: llm.Usage{PromptTokens: 80, CompletionTokens: 25, TotalTokens: 105},
	}

	fixer := NewFixer(llm.NewMockClient(badTurn, badTurn, badTurn), sandbox.NewLocalProcessRunner(60*time.Second), traceSvc)
	res, err := fixer.Run(ctx, FixInput{
		WorkflowID: "wf-fixer-exhausted",
		Repo:       github.DemoRepoName,
		RepoPath:   repoPath,
		Issue: github.Issue{
			Number: 1,
			Title:  "Cache entries stored with ttl == 0 expire immediately",
			Body:   "c.Set(\"k\", \"v\", 0) expires immediately.",
		},
		Proposal: TriageProposal{
			Category:     "bug",
			Summary:      "Cache ttl == 0 bug.",
			Citations:    []string{"file:pkg/cache/ttl.go:50-80"},
			NeedsCodeFix: true,
		},
		MaxAttempts: 3,
	})
	if err != nil {
		t.Fatalf("expected graceful degradation (err == nil), got: %v", err)
	}
	if res.Patch.Status != sandbox.PatchStatusFailed {
		t.Fatalf("Patch.Status = %q, want %q", res.Patch.Status, sandbox.PatchStatusFailed)
	}
	if res.Patch.Attempts != 3 {
		t.Fatalf("Patch.Attempts = %d, want 3", res.Patch.Attempts)
	}
	if strings.TrimSpace(res.Patch.FailureReason) == "" {
		t.Fatalf("expected non-empty FailureReason")
	}
	if !strings.Contains(res.Patch.TestOutput, "still expires") {
		t.Fatalf("expected TestOutput to retain failing test message, got: %s", res.Patch.TestOutput)
	}
	if res.TotalTokens != 315 {
		t.Fatalf("TotalTokens = %d, want 315", res.TotalTokens)
	}
}

func TestFixer_DemoMockFixesAllSevenSeededOrdergateBugs(t *testing.T) {
	ctx := context.Background()
	repoPath, _, traceSvc := setupTestEnv(t)

	seedPath := filepath.Join("..", "..", "demo", "issues", "seed_issues.json")
	rawSeed, err := os.ReadFile(seedPath)
	if err != nil {
		t.Fatalf("read seed_issues.json: %v", err)
	}
	var seed struct {
		Issues []github.Issue `json:"issues"`
	}
	if err := json.Unmarshal(rawSeed, &seed); err != nil {
		t.Fatalf("unmarshal seed_issues.json: %v", err)
	}
	issueByNum := make(map[int]github.Issue, len(seed.Issues))
	for _, iss := range seed.Issues {
		issueByNum[iss.Number] = iss
	}

	cases := []struct {
		num            int
		citation       string
		wantFile       string
		wantTestFile   string
		wantDiffMarker string
	}{
		{num: 1, citation: "file:pkg/cache/ttl.go:50-80", wantFile: "pkg/cache/ttl.go", wantTestFile: "pkg/cache/repro_ttl_zero_test.go", wantDiffMarker: "!e.expiresAt.IsZero()"},
		{num: 2, citation: "file:pkg/cache/ttl.go:90-97", wantFile: "pkg/cache/ttl.go", wantTestFile: "pkg/cache/repro_stats_race_test.go", wantDiffMarker: "c.mu.RLock()"},
		{num: 3, citation: "file:pkg/webhook/verify.go:27-50", wantFile: "pkg/webhook/verify.go", wantTestFile: "pkg/webhook/repro_verify_test.go", wantDiffMarker: "strings.EqualFold(k, SignatureHeader)"},
		{num: 4, citation: "file:pkg/pagination/cursor.go:18-43", wantFile: "pkg/pagination/cursor.go", wantTestFile: "pkg/pagination/repro_cursor_encoding_test.go", wantDiffMarker: "base64.RawURLEncoding"},
		{num: 5, citation: "file:pkg/pagination/cursor.go:45-69", wantFile: "pkg/pagination/cursor.go", wantTestFile: "pkg/pagination/repro_paginate_limit_test.go", wantDiffMarker: "limit = DefaultLimit"},
		{num: 6, citation: "file:pkg/ratelimit/limiter.go:17-29", wantFile: "pkg/ratelimit/limiter.go", wantTestFile: "pkg/ratelimit/repro_low_rpm_test.go", wantDiffMarker: "float64(ratePerMinute) / 60.0"},
		{num: 7, citation: "file:pkg/worker/pool.go:48-89", wantFile: "pkg/worker/pool.go", wantTestFile: "pkg/worker/repro_cancel_leak_test.go", wantDiffMarker: "case <-ctx.Done():"},
	}

	runner := sandbox.NewLocalProcessRunner(60 * time.Second)
	fixer := NewFixer(llm.NewRuleBasedDemoMock(), runner, traceSvc)

	for _, tc := range cases {
		iss, ok := issueByNum[tc.num]
		if !ok {
			t.Fatalf("seeded issue #%d not found", tc.num)
		}
		t.Run(iss.Title, func(t *testing.T) {
			res, err := fixer.Run(ctx, FixInput{
				WorkflowID: "wf-demo-bug-" + string(rune('0'+tc.num)),
				Repo:       github.DemoRepoName,
				RepoPath:   repoPath,
				Issue:      iss,
				Proposal: TriageProposal{
					Category:     "bug",
					Summary:      iss.Title,
					Citations:    []string{tc.citation, "doc:docs/configuration.md"},
					NeedsCodeFix: true,
				},
				MaxAttempts: 3,
			})
			if err != nil {
				t.Fatalf("issue #%d Fixer.Run error: %v", tc.num, err)
			}
			if res.Patch.Status != sandbox.PatchStatusVerified {
				t.Fatalf("issue #%d Patch.Status = %q, want %q (failure=%q, out=%s)",
					tc.num, res.Patch.Status, sandbox.PatchStatusVerified, res.Patch.FailureReason, res.Patch.TestOutput)
			}
			if strings.TrimSpace(res.Patch.UnifiedDiff) == "" {
				t.Fatalf("issue #%d expected non-empty UnifiedDiff", tc.num)
			}
			var hasSource, hasTest bool
			for _, f := range res.Patch.TouchedFiles {
				if f == tc.wantFile {
					hasSource = true
				}
				if f == tc.wantTestFile {
					hasTest = true
				}
			}
			if !hasSource || !hasTest {
				t.Fatalf("issue #%d TouchedFiles = %v, want %q and %q", tc.num, res.Patch.TouchedFiles, tc.wantFile, tc.wantTestFile)
			}
			if !strings.Contains(res.Patch.UnifiedDiff, tc.wantDiffMarker) {
				t.Fatalf("issue #%d UnifiedDiff missing expected marker %q:\n%s", tc.num, tc.wantDiffMarker, res.Patch.UnifiedDiff)
			}
		})
	}
}

func TestPreloadWorkspaceFiles_MissingCompanionsDoNotConsumeSlots(t *testing.T) {
	wsDir := t.TempDir()
	files := map[string]string{
		"pkg/a/a.go":          "package a\n",
		"pkg/a/other_test.go": "package a\n",
		"pkg/b/b.go":          "package b\n",
		"pkg/c/c.go":          "package c\n",
		"pkg/d/d.go":          "package d\n",
		"pkg/e/e.go":          "package e\n",
	}
	for rel, content := range files {
		full := filepath.Join(wsDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	citations := []string{
		"file:pkg/a/a.go:1",
		"file:pkg/b/b.go:1",
		"file:pkg/c/c.go:1",
		"file:pkg/d/d.go:1",
		"file:pkg/e/e.go:1",
	}
	loaded := preloadWorkspaceFiles(wsDir, citations)
	got := make(map[string]bool, len(loaded))
	for _, pf := range loaded {
		got[pf.path] = true
	}

	for want := range files {
		if !got[want] {
			t.Fatalf("expected readable file %q to be preloaded, got %v", want, loaded)
		}
	}
	if len(loaded) != maxPreloadedFiles {
		t.Fatalf("loaded len = %d, want %d", len(loaded), maxPreloadedFiles)
	}
}

func TestPreloadWorkspaceFiles_IncludesCitedDocsAfterSourceFiles(t *testing.T) {
	wsDir := t.TempDir()
	files := map[string]string{
		"docs/configuration.md": "# Config\n`<= 0` means no expiry.\n",
		"pkg/cache/ttl.go":      "package cache\n",
		"pkg/cache/ttl_test.go": "package cache\n",
	}
	for rel, content := range files {
		full := filepath.Join(wsDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	citations := []string{
		"doc:docs/configuration.md",
		"file:pkg/cache/ttl.go:10-20",
	}
	loaded := preloadWorkspaceFiles(wsDir, citations)
	if len(loaded) != 3 {
		t.Fatalf("loaded len = %d, want 3: %v", len(loaded), loaded)
	}
	if loaded[0].path != "pkg/cache/ttl.go" || loaded[1].path != "pkg/cache/ttl_test.go" || loaded[2].path != "docs/configuration.md" {
		t.Fatalf("unexpected preload order (want source -> companion test -> doc): %v", loaded)
	}
}

func TestParseAndValidatePatchPlan_RejectsNoOpReplaceEdits(t *testing.T) {
	cases := []struct {
		name  string
		edits []sandbox.FileEdit
	}{
		{
			name: "noop_source_edit_with_new_test",
			edits: []sandbox.FileEdit{
				{
					Path:      "pkg/cache/ttl.go",
					Operation: sandbox.EditOpReplace,
					Search:    "expiresAt := c.now().Add(ttl)",
					Replace:   "expiresAt := c.now().Add(ttl)",
				},
				{
					Path:      "pkg/cache/repro_noop_test.go",
					Operation: sandbox.EditOpCreate,
					Replace:   "package cache\nimport \"testing\"\nfunc TestNoop(t *testing.T) {}\n",
				},
			},
		},
		{
			name: "crlf_normalized_noop_source_edit_with_new_test",
			edits: []sandbox.FileEdit{
				{
					Path:      "pkg/cache/ttl.go",
					Operation: sandbox.EditOpReplace,
					Search:    "a := 1\r\nb := 2",
					Replace:   "a := 1\nb := 2",
				},
				{
					Path:      "pkg/cache/repro_noop_test.go",
					Operation: sandbox.EditOpCreate,
					Replace:   "package cache\nimport \"testing\"\nfunc TestNoop(t *testing.T) {}\n",
				},
			},
		},
		{
			name: "real_source_edit_with_noop_test_edit",
			edits: []sandbox.FileEdit{
				{
					Path:      "pkg/cache/ttl.go",
					Operation: sandbox.EditOpReplace,
					Search:    "expiresAt := c.now().Add(ttl)",
					Replace:   "var expiresAt time.Time\nif ttl > 0 { expiresAt = c.now().Add(ttl) }",
				},
				{
					Path:      "pkg/cache/ttl_test.go",
					Operation: sandbox.EditOpReplace,
					Search:    "func TestCache_Delete(t *testing.T) {",
					Replace:   "func TestCache_Delete(t *testing.T) {",
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := mustJSON(map[string]any{
				"explanation": "attempted no-op edit",
				"edits":       tc.edits,
			})
			_, err := parseAndValidatePatchPlan(raw)
			if err == nil {
				t.Fatalf("expected parseAndValidatePatchPlan to reject %s, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), "no-op replace edit") {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
		})
	}
}

type recordingChatClient struct {
	inner  llm.ChatClient
	onChat func(req llm.ChatRequest)
}

func (r *recordingChatClient) Chat(ctx context.Context, req llm.ChatRequest) (*llm.ChatResponse, error) {
	if r.onChat != nil {
		r.onChat(req)
	}
	return r.inner.Chat(ctx, req)
}
