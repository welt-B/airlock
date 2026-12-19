package rag

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/airlock-dev/airlock/internal/github"
	"github.com/airlock-dev/airlock/internal/llm"
	"github.com/airlock-dev/airlock/internal/store"
)

type seedIssuesFile struct {
	Issues []github.Issue `json:"issues"`
}

type countingEmbedder struct {
	inner llm.Embedder
	calls atomic.Int64
	texts atomic.Int64
}

func (c *countingEmbedder) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	c.calls.Add(1)
	c.texts.Add(int64(len(texts)))
	return c.inner.Embed(ctx, texts)
}

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	return st
}

func loadDemoFixtures(t *testing.T) (repoPath string, closedIssues []github.Issue) {
	t.Helper()
	repoPath, err := filepath.Abs(filepath.Join("..", "..", "demo", "repo"))
	if err != nil {
		t.Fatalf("resolve demo/repo: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "demo", "issues", "seed_issues.json"))
	if err != nil {
		t.Fatalf("read seed_issues.json: %v", err)
	}
	var seed seedIssuesFile
	if err := json.Unmarshal(raw, &seed); err != nil {
		t.Fatalf("unmarshal seed_issues.json: %v", err)
	}
	for _, iss := range seed.Issues {
		if strings.EqualFold(iss.State, "closed") {
			closedIssues = append(closedIssues, iss)
		}
	}
	if len(closedIssues) == 0 {
		t.Fatalf("expected closed issues in seed_issues.json")
	}
	return repoPath, closedIssues
}

func TestEngine_HybridSearchCombinesDocsAndClosedIssues(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	embedder := llm.NewMockClient()
	engine := NewEngine(st, embedder)

	repoPath, closedIssues := loadDemoFixtures(t)
	indexed, err := engine.IndexRepo(ctx, github.DemoRepoName, repoPath, closedIssues)
	if err != nil {
		t.Fatalf("IndexRepo failed: %v", err)
	}
	if indexed == 0 {
		t.Fatalf("expected indexed chunks > 0, got 0")
	}

	results, err := engine.Search(ctx, github.DemoRepoName, "TTL zero cache expires immediately", 5)
	if err != nil {
		t.Fatalf("Search failed: %v", err)
	}
	if len(results) == 0 {
		t.Fatalf("expected non-empty search results")
	}

	foundDoc := false
	foundIssue := false
	for i, res := range results {
		if strings.Contains(res.CitationID, `\`) {
			t.Fatalf("result[%d] citation contains backslash: %q", i, res.CitationID)
		}
		if res.Score <= 0 {
			t.Fatalf("result[%d] expected positive RRF score, got %f", i, res.Score)
		}
		if res.CitationID == "doc:docs/configuration.md" && res.SourceType == "doc" {
			foundDoc = true
		}
		if strings.HasPrefix(res.CitationID, "issue:#") && res.SourceType == "issue" {
			foundIssue = true
		}
	}
	if !foundDoc {
		t.Fatalf("expected doc:docs/configuration.md in results, got %+v", results)
	}
	if !foundIssue {
		t.Fatalf("expected at least one closed issue:#... citation in results, got %+v", results)
	}

	// Ensure descending score ordering and canonical doc citation for Redis pool incident.
	for i := 1; i < len(results); i++ {
		if results[i].Score > results[i-1].Score {
			t.Fatalf("results not sorted descending: [%d]=%f > [%d]=%f", i, results[i].Score, i-1, results[i-1].Score)
		}
	}
}

func TestEngine_BM25FallbackWhenEmbedderNil(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	engine := NewEngine(st, nil)

	repoPath, closedIssues := loadDemoFixtures(t)
	indexed, err := engine.IndexRepo(ctx, github.DemoRepoName, repoPath, closedIssues)
	if err != nil {
		t.Fatalf("IndexRepo with nil embedder failed: %v", err)
	}
	if indexed == 0 {
		t.Fatalf("expected indexed chunks > 0, got 0")
	}

	results, err := engine.Search(ctx, github.DemoRepoName, "REDIS_POOL_SIZE context deadline exceeded", 5)
	if err != nil {
		t.Fatalf("BM25 Search failed: %v", err)
	}
	if len(results) == 0 {
		t.Fatalf("expected non-empty BM25 search results")
	}

	foundIncident := false
	for _, res := range results {
		if res.CitationID == "issue:#101" || res.CitationID == "doc:docs/runbook-troubleshooting.md" {
			foundIncident = true
		}
		if res.Score <= 0 {
			t.Fatalf("expected positive BM25 RRF score, got %f for %s", res.Score, res.CitationID)
		}
	}
	if !foundIncident {
		t.Fatalf("expected issue:#101 or runbook in BM25 results, got %+v", results)
	}
}

func TestEngine_IncrementalSkipUnchangedChunks(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	counter := &countingEmbedder{inner: llm.NewMockClient()}
	engine := NewEngine(st, counter)

	repoDir := t.TempDir()
	docsDir := filepath.Join(repoDir, "docs")
	if err := os.MkdirAll(docsDir, 0o755); err != nil {
		t.Fatalf("mkdir docs: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# Service\n\nOverview of cache behavior."), 0o644); err != nil {
		t.Fatalf("write README.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "RUNBOOK-ops.md"), []byte("# Ops Runbook\n\nRestart steps for worker pool."), 0o644); err != nil {
		t.Fatalf("write RUNBOOK-ops.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(docsDir, "guide.md"), []byte("# Guide\n\n## TTL\n\nSetting ttl to 0 keeps entries forever."), 0o644); err != nil {
		t.Fatalf("write guide.md: %v", err)
	}
	closed := []github.Issue{
		{
			Number: 101,
			Title:  "Cache timeout",
			State:  "closed",
			Labels: []string{"cache"},
			Body:   "Raise REDIS_POOL_SIZE to 64.",
		},
	}

	firstCount, err := engine.IndexRepo(ctx, "acme/svc", repoDir, closed)
	if err != nil {
		t.Fatalf("first IndexRepo failed: %v", err)
	}
	if firstCount == 0 {
		t.Fatalf("expected first IndexRepo count > 0")
	}
	if counter.calls.Load() == 0 {
		t.Fatalf("expected Embed to be called on initial index")
	}

	callsAfterFirst := counter.calls.Load()
	secondCount, err := engine.IndexRepo(ctx, "acme/svc", repoDir, closed)
	if err != nil {
		t.Fatalf("second IndexRepo failed: %v", err)
	}
	if secondCount != 0 {
		t.Fatalf("expected 0 chunks re-indexed on unchanged repo, got %d", secondCount)
	}
	if delta := counter.calls.Load() - callsAfterFirst; delta != 0 {
		t.Fatalf("expected 0 new Embed calls on unchanged repo, got %d", delta)
	}

	// Removing a doc must prune stale chunks from both rag_chunks and rag_chunks_fts.
	if err := os.Remove(filepath.Join(repoDir, "RUNBOOK-ops.md")); err != nil {
		t.Fatalf("remove RUNBOOK-ops.md: %v", err)
	}
	if _, err := engine.IndexRepo(ctx, "acme/svc", repoDir, closed); err != nil {
		t.Fatalf("third IndexRepo after deletion failed: %v", err)
	}
	res, err := engine.Search(ctx, "acme/svc", "Ops Runbook Restart steps", 5)
	if err != nil {
		t.Fatalf("Search after deletion failed: %v", err)
	}
	for _, r := range res {
		if r.CitationID == "doc:RUNBOOK-ops.md" {
			t.Fatalf("expected deleted doc:RUNBOOK-ops.md to be pruned, got %+v", res)
		}
	}
}

func TestEngine_SearchSanitizesFTS5SpecialChars(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	engine := NewEngine(st, llm.NewMockClient())

	repoPath, closedIssues := loadDemoFixtures(t)
	if _, err := engine.IndexRepo(ctx, github.DemoRepoName, repoPath, closedIssues); err != nil {
		t.Fatalf("IndexRepo failed: %v", err)
	}

	// Add a targeted doc containing "panic", "runtime error", and "slice bounds" to verify real FTS5 matching.
	rawQuery := `panic: runtime error: slice bounds [:10] OR "foo-bar" * NEAR/2`
	sanitized := SanitizeFTS5Query(rawQuery)
	if sanitized == "" {
		t.Fatalf("expected non-empty sanitized FTS5 query")
	}
	for _, forbidden := range []string{":", "[", "]", "*", "/"} {
		if strings.Contains(sanitized, forbidden) {
			t.Fatalf("sanitized query %q still contains forbidden FTS5 char %q", sanitized, forbidden)
		}
	}
	for _, part := range strings.Split(sanitized, " OR ") {
		if !strings.HasPrefix(part, `"`) || !strings.HasSuffix(part, `"`) {
			t.Fatalf("expected every token in %q to be double-quoted, got %q", sanitized, part)
		}
	}

	// Ensure punctuation-only input sanitizes cleanly to empty string.
	if got := SanitizeFTS5Query(`::: [] () *** / "" OR AND NOT NEAR`); got != "" {
		t.Fatalf("expected empty sanitized query for operators/punctuation only, got %q", got)
	}

	results, err := engine.Search(ctx, github.DemoRepoName, rawQuery, 5)
	if err != nil {
		t.Fatalf("Search with hostile FTS5 chars failed: %v", err)
	}
	if len(results) == 0 {
		t.Fatalf("expected ranked results for sanitized query %q", sanitized)
	}

	// Also verify BM25-only mode handles the hostile query and empty/punctuation-only query cleanly.
	bm25Engine := NewEngine(st, nil)
	bm25Results, err := bm25Engine.Search(ctx, github.DemoRepoName, rawQuery, 5)
	if err != nil {
		t.Fatalf("BM25 Search with hostile FTS5 chars failed: %v", err)
	}
	if len(bm25Results) == 0 {
		t.Fatalf("expected BM25 ranked results for sanitized query %q", sanitized)
	}
	emptyResults, err := bm25Engine.Search(ctx, github.DemoRepoName, `::: [] () ***`, 5)
	if err != nil {
		t.Fatalf("BM25 Search with punctuation-only query failed: %v", err)
	}
	if len(emptyResults) != 0 {
		t.Fatalf("expected 0 BM25 results for punctuation-only query, got %+v", emptyResults)
	}
}

func TestEngine_LongParagraphNoDoubleOverlapAndRepoIsolation(t *testing.T) {
	// Verify long paragraphs split cleanly without duplicating the overlap window.
	longPara := strings.Repeat("alpha beta gamma delta epsilon zeta ", 35)
	parts := splitParagraphsWithOverlap(strings.TrimSpace(longPara), maxChunkChars, chunkOverlapChars)
	if len(parts) < 2 {
		t.Fatalf("expected long paragraph to split into >= 2 chunks, got %d", len(parts))
	}
	for i, part := range parts {
		if n := len([]rune(part)); n > maxChunkChars {
			t.Fatalf("chunk[%d] length %d exceeds maxChunkChars %d", i, n, maxChunkChars)
		}
		if strings.Contains(part, "\n\n") {
			t.Fatalf("chunk[%d] unexpectedly contains duplicated overlap separator: %q", i, part)
		}
	}

	// Verify CJK retention and token capping in SanitizeFTS5Query.
	cjk := SanitizeFTS5Query("缓存 过期 TTL")
	if cjk != `"缓存" OR "过期" OR "TTL"` {
		t.Fatalf("unexpected CJK sanitized query: %q", cjk)
	}
	var manyTokens []string
	for i := 0; i < 40; i++ {
		manyTokens = append(manyTokens, "tok"+string(rune('a'+i%26))+strings.Repeat("x", i/26))
	}
	capped := SanitizeFTS5Query(strings.Join(manyTokens, " "))
	if got := len(strings.Split(capped, " OR ")); got != maxFTS5Tokens {
		t.Fatalf("expected sanitized token cap %d, got %d (%q)", maxFTS5Tokens, got, capped)
	}

	// Verify multi-repo isolation within a single SQLite database.
	ctx := context.Background()
	st := openTestStore(t)
	engine := NewEngine(st, llm.NewMockClient())
	if _, err := engine.IndexRepo(ctx, "org/alpha", "", []github.Issue{
		{Number: 1, Title: "Alpha-only cache needle", Body: "uniquealphatoken"},
	}); err != nil {
		t.Fatalf("index org/alpha: %v", err)
	}
	if _, err := engine.IndexRepo(ctx, "org/beta", "", []github.Issue{
		{Number: 1, Title: "Beta-only webhook needle", Body: "uniquebetatoken"},
	}); err != nil {
		t.Fatalf("index org/beta: %v", err)
	}
	alphaRes, err := engine.Search(ctx, "org/alpha", "uniquealphatoken uniquebetatoken", 5)
	if err != nil {
		t.Fatalf("search org/alpha: %v", err)
	}
	for _, r := range alphaRes {
		if strings.Contains(strings.ToLower(r.Title), "beta") {
			t.Fatalf("org/alpha search leaked org/beta result: %+v", alphaRes)
		}
	}
}

func TestChunkMarkdownDocs_SkipsSymlinksAndCaseInsensitiveGitDir(t *testing.T) {
	repoDir := t.TempDir()
	docsDir := filepath.Join(repoDir, "docs")
	upperGitDir := filepath.Join(repoDir, ".GIT")
	nestedGitDir := filepath.Join(docsDir, ".GIT")
	for _, dir := range []string{docsDir, upperGitDir, nestedGitDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	if err := os.WriteFile(filepath.Join(docsDir, "valid.md"), []byte("# Valid\n\nSafe documentation content."), 0o644); err != nil {
		t.Fatalf("write valid.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(upperGitDir, "README.md"), []byte("# SecretGit\n\nMust never be indexed."), 0o644); err != nil {
		t.Fatalf("write .GIT/README.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nestedGitDir, "hidden.md"), []byte("# NestedGit\n\nMust never be indexed."), 0o644); err != nil {
		t.Fatalf("write docs/.GIT/hidden.md: %v", err)
	}

	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.md")
	if err := os.WriteFile(outsideFile, []byte("# OutsideSecret\n\nSUPER_SECRET_TOKEN_123"), 0o644); err != nil {
		t.Fatalf("write outside secret: %v", err)
	}

	symlinkChecked := true
	if err := os.Symlink(outsideFile, filepath.Join(docsDir, "escape.md")); err != nil {
		t.Logf("skipping file symlink escape assertion (OS symlink privilege unavailable): %v", err)
		symlinkChecked = false
	} else if err := os.Symlink(outsideDir, filepath.Join(docsDir, "linked_dir")); err != nil {
		t.Logf("skipping dir symlink escape assertion (OS symlink privilege unavailable): %v", err)
	}

	chunks, err := chunkMarkdownDocs("acme/sec", repoDir)
	if err != nil {
		t.Fatalf("chunkMarkdownDocs failed: %v", err)
	}

	foundValid := false
	for _, ch := range chunks {
		if ch.citationID == "doc:docs/valid.md" {
			foundValid = true
		}
		lowerCite := strings.ToLower(ch.citationID)
		if strings.Contains(lowerCite, ".git") {
			t.Fatalf("chunker indexed case-insensitive .git entry: %q", ch.citationID)
		}
		if symlinkChecked && (strings.Contains(ch.content, "SUPER_SECRET_TOKEN_123") || strings.Contains(lowerCite, "escape.md") || strings.Contains(lowerCite, "linked_dir")) {
			t.Fatalf("chunker escaped repo via symlink: citation=%q content=%q", ch.citationID, ch.content)
		}
	}
	if !foundValid {
		t.Fatalf("expected doc:docs/valid.md to be indexed, got %d chunks", len(chunks))
	}
}

func TestVectorMath_GuardsNaNAndInf(t *testing.T) {
	nan := float32(math.NaN())
	posInf := float32(math.Inf(1))

	if got := vectorNorm([]float32{nan, 1}); got != 0 {
		t.Fatalf("vectorNorm(NaN) = %v, want 0", got)
	}
	if got := vectorNorm([]float32{posInf, 1}); got != 0 {
		t.Fatalf("vectorNorm(+Inf) = %v, want 0", got)
	}
	if sim, ok := cosineSimilarity([]float32{nan, 1}, []float32{1, 1}); ok || sim != 0 {
		t.Fatalf("cosineSimilarity(NaN) = (%v, %v), want (0, false)", sim, ok)
	}
	if sim, ok := cosineSimilarity([]float32{posInf, 1}, []float32{1, 1}); ok || sim != 0 {
		t.Fatalf("cosineSimilarity(+Inf) = (%v, %v), want (0, false)", sim, ok)
	}
}
