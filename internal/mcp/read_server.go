package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/airlock-dev/airlock/internal/rag"
)

const (
	defaultKBTopK       = 5
	maxKBTopK           = 20
	maxSearchMatches    = 50
	maxSearchFileBytes  = 1 << 20 // 1 MiB
	maxSnippetLineRunes = 240
	defaultReadLines    = 200
	maxReadLines        = 200
	maxReadFileBytes    = 10 << 20 // 10 MiB
	binaryProbeBytes    = 8192
	defaultGitLogLimit  = 10
	maxGitLogLimit      = 30
	maxGitShowBytes     = 12 * 1024 // 12 KiB
	gitCommandTimeout   = 15 * time.Second
)

var reHexCommitSHA = regexp.MustCompile(`^[0-9a-fA-F]{7,40}$`)

// SearchKnowledgeBaseInput defines arguments for the search_knowledge_base tool.
type SearchKnowledgeBaseInput struct {
	Query string `json:"query" jsonschema:"Search query for repository documentation and resolved issues"`
	TopK  int    `json:"top_k,omitempty" jsonschema:"Maximum number of results to return (default 5, max 20)"`
}

// KnowledgeBaseResult represents one deduplicated RAG hit with canonical citation metadata.
type KnowledgeBaseResult struct {
	CitationID string  `json:"citation_id"`
	SourceType string  `json:"source_type"`
	Title      string  `json:"title"`
	Snippet    string  `json:"snippet"`
	Score      float64 `json:"score"`
}

// SearchKnowledgeBaseOutput defines the structured response of search_knowledge_base.
type SearchKnowledgeBaseOutput struct {
	Results []KnowledgeBaseResult `json:"results"`
}

// SearchCodeInput defines arguments for the search_code tool.
type SearchCodeInput struct {
	Query    string `json:"query" jsonschema:"Case-insensitive literal substring to search for in repository files"`
	PathGlob string `json:"path_glob,omitempty" jsonschema:"Optional slash-separated glob relative to repo root (e.g. pkg/**/*.go)"`
}

// CodeMatch represents one line match from search_code. Field order places path
// and line ahead of citation_id and snippet for structured and regex parsers.
type CodeMatch struct {
	Path       string `json:"path"`
	Line       int    `json:"line"`
	CitationID string `json:"citation_id"`
	Snippet    string `json:"snippet"`
}

// SearchCodeOutput defines the structured response of search_code.
type SearchCodeOutput struct {
	Matches   []CodeMatch `json:"matches"`
	Truncated bool        `json:"truncated,omitempty"`
}

// ReadFileInput defines arguments for the read_file tool.
type ReadFileInput struct {
	Path      string `json:"path" jsonschema:"Relative file path inside the repository root"`
	StartLine int    `json:"start_line,omitempty" jsonschema:"1-based start line number (default 1)"`
	EndLine   int    `json:"end_line,omitempty" jsonschema:"1-based inclusive end line number (max 200 lines per call)"`
}

// ReadFileOutput defines the structured response of read_file.
type ReadFileOutput struct {
	Path       string `json:"path"`
	StartLine  int    `json:"start_line"`
	EndLine    int    `json:"end_line"`
	TotalLines int    `json:"total_lines"`
	CitationID string `json:"citation_id"`
	Content    string `json:"content"`
}

// GitLogInput defines arguments for the git_log tool.
type GitLogInput struct {
	Path  string `json:"path,omitempty" jsonschema:"Optional relative repository file or directory path to filter history"`
	Limit int    `json:"limit,omitempty" jsonschema:"Maximum number of commits to return (default 10, max 30)"`
}

// GitCommit summarizes one commit returned by git_log.
type GitCommit struct {
	SHA     string `json:"sha"`
	Date    string `json:"date"`
	Author  string `json:"author"`
	Subject string `json:"subject"`
}

// GitLogOutput defines the structured response of git_log.
type GitLogOutput struct {
	Commits []GitCommit `json:"commits"`
}

// GitShowInput defines arguments for the git_show tool.
type GitShowInput struct {
	CommitSHA string `json:"commit_sha" jsonschema:"Hex commit SHA (7 to 40 hexadecimal characters)"`
}

// GitShowOutput defines the structured response of git_show.
type GitShowOutput struct {
	CommitSHA string   `json:"commit_sha"`
	Files     []string `json:"files"`
	Citations []string `json:"citations"`
	Diff      string   `json:"diff"`
	Truncated bool     `json:"truncated,omitempty"`
}

// NewReadServer creates the Read-Tier MCP server exposing strictly the 5
// read-only tools: search_knowledge_base, search_code, read_file, git_log, and
// git_show. Write tools are intentionally absent from this server.
func NewReadServer(repo, repoPath string, ragEngine *rag.Engine) *sdkmcp.Server {
	srv := sdkmcp.NewServer(&sdkmcp.Implementation{
		Name:        "airlock-read",
		Version:     "0.1.0",
		Description: "Read-tier MCP server exposing read-only repository and knowledge-base tools.",
	}, nil)

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "search_knowledge_base",
		Description: "Search indexed repository documentation and resolved issues with canonical doc:/issue:# citations.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, input SearchKnowledgeBaseInput) (*sdkmcp.CallToolResult, SearchKnowledgeBaseOutput, error) {
		out, err := handleSearchKnowledgeBase(ctx, repo, ragEngine, input)
		return nil, out, err
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "search_code",
		Description: "Search repository source files using a pure-Go walker (skips .git, binary files, symlinks, and files >1MB; capped at 50 matches).",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, input SearchCodeInput) (*sdkmcp.CallToolResult, SearchCodeOutput, error) {
		out, err := handleSearchCode(ctx, repoPath, input)
		if err != nil {
			return nil, SearchCodeOutput{}, err
		}
		// Explicitly marshal Content so the SDK's map-based canonicalization does
		// not reorder struct fields alphabetically (keeping path before line).
		raw, err := json.Marshal(out)
		if err != nil {
			return nil, SearchCodeOutput{}, fmt.Errorf("search_code: marshal output: %w", err)
		}
		return &sdkmcp.CallToolResult{
			Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: string(raw)}},
		}, out, nil
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "read_file",
		Description: "Read a bounded window (max 200 lines) of a file inside the repository root.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, input ReadFileInput) (*sdkmcp.CallToolResult, ReadFileOutput, error) {
		out, err := handleReadFile(ctx, repoPath, input)
		return nil, out, err
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "git_log",
		Description: "Inspect recent git commits, optionally filtered to a validated repository path (max 30 commits).",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, input GitLogInput) (*sdkmcp.CallToolResult, GitLogOutput, error) {
		out, err := handleGitLog(ctx, repoPath, input)
		return nil, out, err
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "git_show",
		Description: "Inspect touched files and bounded diff output for a specific hexadecimal commit SHA.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, input GitShowInput) (*sdkmcp.CallToolResult, GitShowOutput, error) {
		out, err := handleGitShow(ctx, repoPath, input)
		return nil, out, err
	})

	return srv
}

func handleSearchKnowledgeBase(ctx context.Context, repo string, ragEngine *rag.Engine, input SearchKnowledgeBaseInput) (SearchKnowledgeBaseOutput, error) {
	if ragEngine == nil {
		return SearchKnowledgeBaseOutput{}, fmt.Errorf("search_knowledge_base: rag engine is not configured")
	}
	query := strings.TrimSpace(input.Query)
	if query == "" {
		return SearchKnowledgeBaseOutput{Results: []KnowledgeBaseResult{}}, nil
	}
	topK := input.TopK
	if topK <= 0 {
		topK = defaultKBTopK
	}
	if topK > maxKBTopK {
		topK = maxKBTopK
	}

	hits, err := ragEngine.Search(ctx, repo, query, topK)
	if err != nil {
		return SearchKnowledgeBaseOutput{}, fmt.Errorf("search_knowledge_base: %w", err)
	}
	results := make([]KnowledgeBaseResult, len(hits))
	for i, h := range hits {
		results[i] = KnowledgeBaseResult{
			CitationID: h.CitationID,
			SourceType: h.SourceType,
			Title:      h.Title,
			Snippet:    h.Snippet,
			Score:      h.Score,
		}
	}
	return SearchKnowledgeBaseOutput{Results: results}, nil
}

func handleSearchCode(ctx context.Context, repoPath string, input SearchCodeInput) (SearchCodeOutput, error) {
	query := strings.TrimSpace(input.Query)
	if query == "" {
		return SearchCodeOutput{}, fmt.Errorf("search_code: query must not be empty")
	}
	lowerQuery := strings.ToLower(query)

	glob, err := normalizeSafeGlob(input.PathGlob)
	if err != nil {
		return SearchCodeOutput{}, fmt.Errorf("search_code: %w", err)
	}

	realRoot, err := resolveRealRepoRoot(repoPath)
	if err != nil {
		return SearchCodeOutput{}, fmt.Errorf("search_code: %w", err)
	}

	out := SearchCodeOutput{Matches: make([]CodeMatch, 0)}
	err = filepath.WalkDir(realRoot, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			if strings.EqualFold(d.Name(), ".git") {
				return filepath.SkipDir
			}
			return nil
		}
		// Never follow symlinks during repo walks so outside files remain unreachable.
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}

		rel, err := filepath.Rel(realRoot, fullPath)
		if err != nil {
			return nil
		}
		slashRel := filepath.ToSlash(rel)
		if hasDotGitSegment(slashRel) {
			return nil
		}
		if glob != "" {
			matched, matchErr := matchPathGlob(glob, slashRel)
			if matchErr != nil {
				return fmt.Errorf("invalid path_glob %q: %w", glob, matchErr)
			}
			if !matched {
				return nil
			}
		}

		info, err := d.Info()
		if err != nil || info.Size() > maxSearchFileBytes {
			return nil
		}
		data, err := os.ReadFile(fullPath)
		if err != nil || bytes.IndexByte(data, 0) >= 0 {
			return nil
		}

		lines := strings.Split(string(data), "\n")
		for idx, rawLine := range lines {
			line := strings.TrimSuffix(rawLine, "\r")
			if !strings.Contains(strings.ToLower(line), lowerQuery) {
				continue
			}
			if len(out.Matches) >= maxSearchMatches {
				out.Truncated = true
				return fs.SkipAll
			}
			lineNum := idx + 1
			trimmed := truncateRunes(strings.TrimSpace(line), maxSnippetLineRunes)
			out.Matches = append(out.Matches, CodeMatch{
				Path:       slashRel,
				Line:       lineNum,
				CitationID: fmt.Sprintf("file:%s:%d", slashRel, lineNum),
				Snippet:    fmt.Sprintf("%s:%d: %s", slashRel, lineNum, trimmed),
			})
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.SkipAll) {
		return SearchCodeOutput{}, fmt.Errorf("search_code: %w", err)
	}
	return out, nil
}

func handleReadFile(ctx context.Context, repoPath string, input ReadFileInput) (ReadFileOutput, error) {
	if err := ctx.Err(); err != nil {
		return ReadFileOutput{}, err
	}
	absPath, slashRel, err := resolveSafeRepoFile(repoPath, input.Path)
	if err != nil {
		return ReadFileOutput{}, fmt.Errorf("read_file: %w", err)
	}

	info, err := os.Stat(absPath)
	if err != nil {
		return ReadFileOutput{}, fmt.Errorf("read_file: stat %q: %w", slashRel, err)
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		return ReadFileOutput{}, fmt.Errorf("read_file: %q is not a regular file", slashRel)
	}
	if info.Size() > maxReadFileBytes {
		return ReadFileOutput{}, fmt.Errorf("read_file: %q exceeds %d-byte limit", slashRel, maxReadFileBytes)
	}

	startLine := input.StartLine
	if startLine <= 0 {
		startLine = 1
	}
	endLine := input.EndLine
	if endLine <= 0 {
		endLine = startLine + defaultReadLines - 1
	}
	if endLine < startLine {
		return ReadFileOutput{}, fmt.Errorf("read_file: end_line (%d) must be >= start_line (%d)", endLine, startLine)
	}
	if endLine-startLine+1 > maxReadLines {
		endLine = startLine + maxReadLines - 1
	}

	f, err := os.Open(absPath)
	if err != nil {
		return ReadFileOutput{}, fmt.Errorf("read_file: open %q: %w", slashRel, err)
	}
	defer f.Close()

	// Reject binary files early by inspecting the initial chunk for NUL bytes.
	probe := make([]byte, binaryProbeBytes)
	n, err := f.Read(probe)
	if err != nil && !errors.Is(err, io.EOF) {
		return ReadFileOutput{}, fmt.Errorf("read_file: probe %q: %w", slashRel, err)
	}
	if bytes.IndexByte(probe[:n], 0) >= 0 {
		return ReadFileOutput{}, fmt.Errorf("read_file: %q appears to be a binary file", slashRel)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return ReadFileOutput{}, fmt.Errorf("read_file: seek %q: %w", slashRel, err)
	}

	reader := bufio.NewReader(f)
	totalLines := 0
	var selected []string
	for {
		line, readErr := reader.ReadString('\n')
		if len(line) > 0 {
			totalLines++
			if totalLines >= startLine && totalLines <= endLine {
				clean := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
				selected = append(selected, fmt.Sprintf("%d: %s", totalLines, clean))
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return ReadFileOutput{}, fmt.Errorf("read_file: read %q: %w", slashRel, readErr)
		}
	}

	if totalLines == 0 {
		return ReadFileOutput{
			Path:       slashRel,
			StartLine:  0,
			EndLine:    0,
			TotalLines: 0,
			CitationID: fmt.Sprintf("file:%s:0-0", slashRel),
			Content:    "",
		}, nil
	}
	if startLine > totalLines {
		return ReadFileOutput{}, fmt.Errorf("read_file: start_line %d exceeds total lines (%d) in %q", startLine, totalLines, slashRel)
	}
	actualEnd := endLine
	if actualEnd > totalLines {
		actualEnd = totalLines
	}

	return ReadFileOutput{
		Path:       slashRel,
		StartLine:  startLine,
		EndLine:    actualEnd,
		TotalLines: totalLines,
		CitationID: fmt.Sprintf("file:%s:%d-%d", slashRel, startLine, actualEnd),
		Content:    strings.Join(selected, "\n"),
	}, nil
}

func handleGitLog(ctx context.Context, repoPath string, input GitLogInput) (GitLogOutput, error) {
	realRoot, err := resolveRealRepoRoot(repoPath)
	if err != nil {
		return GitLogOutput{}, fmt.Errorf("git_log: %w", err)
	}

	limit := input.Limit
	if limit <= 0 {
		limit = defaultGitLogLimit
	}
	if limit > maxGitLogLimit {
		limit = maxGitLogLimit
	}

	args := []string{"-C", realRoot, "log", "-n", strconv.Itoa(limit), "--format=%H%x1f%aI%x1f%an%x1f%s"}
	if input.Path != "" {
		// Reject flag-shaped paths explicitly before resolving and placing "--" separator.
		if strings.HasPrefix(input.Path, "-") || strings.HasPrefix(strings.TrimSpace(input.Path), "-") {
			return GitLogOutput{}, fmt.Errorf("git_log: path %q must not start with '-'", input.Path)
		}
		_, slashRel, err := resolveSafeRepoFile(realRoot, input.Path)
		if err != nil {
			return GitLogOutput{}, fmt.Errorf("git_log: %w", err)
		}
		args = append(args, "--", slashRel)
	}

	stdout, err := runGitCommand(ctx, args...)
	if err != nil {
		return GitLogOutput{}, fmt.Errorf("git_log: %w", err)
	}

	commits := make([]GitCommit, 0)
	for _, rawLine := range strings.Split(stdout, "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\x1f", 4)
		if len(parts) != 4 {
			continue
		}
		commits = append(commits, GitCommit{
			SHA:     parts[0],
			Date:    parts[1],
			Author:  parts[2],
			Subject: parts[3],
		})
	}
	return GitLogOutput{Commits: commits}, nil
}

func handleGitShow(ctx context.Context, repoPath string, input GitShowInput) (GitShowOutput, error) {
	sha := strings.TrimSpace(input.CommitSHA)
	if !reHexCommitSHA.MatchString(sha) {
		return GitShowOutput{}, fmt.Errorf("git_show: invalid commit_sha %q (must match ^[0-9a-fA-F]{7,40}$)", input.CommitSHA)
	}

	realRoot, err := resolveRealRepoRoot(repoPath)
	if err != nil {
		return GitShowOutput{}, fmt.Errorf("git_show: %w", err)
	}

	// --root ensures root commits report their added files too.
	filesOut, err := runGitCommand(ctx, "-C", realRoot, "diff-tree", "--no-commit-id", "--name-only", "-r", "--root", sha)
	if err != nil {
		return GitShowOutput{}, fmt.Errorf("git_show: %w", err)
	}
	files := make([]string, 0)
	citations := make([]string, 0)
	for _, rawLine := range strings.Split(filesOut, "\n") {
		rel := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if rel == "" || hasDotGitSegment(rel) {
			continue
		}
		slashRel := filepath.ToSlash(rel)
		files = append(files, slashRel)
		citations = append(citations, "file:"+slashRel)
	}

	diffOut, err := runGitCommand(ctx, "-C", realRoot, "show", "--no-ext-diff", "--no-textconv", "--stat", "--patch", sha)
	if err != nil {
		return GitShowOutput{}, fmt.Errorf("git_show: %w", err)
	}
	diff, truncated := truncateHeadTailUTF8(diffOut, maxGitShowBytes)
	return GitShowOutput{
		CommitSHA: sha,
		Files:     files,
		Citations: citations,
		Diff:      diff,
		Truncated: truncated,
	}, nil
}

func runGitCommand(ctx context.Context, args ...string) (string, error) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, gitCommandTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, "git", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return "", fmt.Errorf("git command failed: %w", err)
		}
		return "", fmt.Errorf("git command failed: %w: %s", err, msg)
	}
	return stdout.String(), nil
}

func resolveRealRepoRoot(repoPath string) (string, error) {
	if strings.TrimSpace(repoPath) == "" {
		return "", fmt.Errorf("repository path is not configured")
	}
	absRoot, err := filepath.Abs(repoPath)
	if err != nil {
		return "", fmt.Errorf("resolve repo root: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", fmt.Errorf("eval repo root symlinks: %w", err)
	}
	return realRoot, nil
}

// resolveSafeRepoFile enforces strict repository containment for both files and
// directories (callers that require a regular file validate os.Stat separately).
// It rejects absolute paths, Windows drive/UNC prefixes, traversal segments,
// case-insensitive .git access, and symlink escapes outside repoRoot.
func resolveSafeRepoFile(repoRoot, rawPath string) (absPath, slashRel string, err error) {
	realRoot, err := resolveRealRepoRoot(repoRoot)
	if err != nil {
		return "", "", err
	}
	if rawPath == "" || strings.TrimSpace(rawPath) == "" {
		return "", "", fmt.Errorf("path must not be empty")
	}
	if strings.ContainsRune(rawPath, 0) {
		return "", "", fmt.Errorf("path contains NUL byte")
	}

	slashInput := strings.ReplaceAll(rawPath, "\\", "/")
	if filepath.IsAbs(rawPath) || strings.HasPrefix(slashInput, "/") || hasWindowsDrivePrefix(slashInput) {
		return "", "", fmt.Errorf("absolute path %q is not allowed", rawPath)
	}
	for _, seg := range strings.Split(slashInput, "/") {
		if seg == ".." {
			return "", "", fmt.Errorf("path traversal in %q is not allowed", rawPath)
		}
		if strings.EqualFold(seg, ".git") {
			return "", "", fmt.Errorf("access to .git path %q is forbidden", rawPath)
		}
	}

	cleaned := path.Clean(slashInput)
	if cleaned == "" || cleaned == "." || cleaned == ".." ||
		strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "../") ||
		hasDotGitSegment(cleaned) {
		return "", "", fmt.Errorf("invalid repository path %q", rawPath)
	}

	joined := filepath.Join(realRoot, filepath.FromSlash(cleaned))
	if !isContainedWithin(realRoot, joined) {
		return "", "", fmt.Errorf("path %q escapes repository root", rawPath)
	}

	realTarget, err := filepath.EvalSymlinks(joined)
	if err != nil {
		return "", "", fmt.Errorf("resolve path %q: %w", cleaned, err)
	}
	rel, err := filepath.Rel(realRoot, realTarget)
	if err != nil || !isRelContained(rel) {
		return "", "", fmt.Errorf("path %q escapes repository root via symlink", rawPath)
	}
	finalSlash := filepath.ToSlash(rel)
	if hasDotGitSegment(finalSlash) {
		return "", "", fmt.Errorf("access to .git path %q is forbidden", rawPath)
	}
	return realTarget, finalSlash, nil
}

func isContainedWithin(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return isRelContained(rel)
}

func isRelContained(rel string) bool {
	if rel == "." {
		return false
	}
	if rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel)
}

func hasWindowsDrivePrefix(s string) bool {
	if len(s) < 2 {
		return false
	}
	c := s[0]
	isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	return isAlpha && s[1] == ':'
}

func hasDotGitSegment(slashPath string) bool {
	for _, seg := range strings.Split(slashPath, "/") {
		if strings.EqualFold(seg, ".git") {
			return true
		}
	}
	return false
}

func normalizeSafeGlob(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	slash := strings.ReplaceAll(trimmed, "\\", "/")
	if strings.HasPrefix(slash, "/") || hasWindowsDrivePrefix(slash) {
		return "", fmt.Errorf("path_glob %q must be relative", raw)
	}
	for _, seg := range strings.Split(slash, "/") {
		if seg == ".." {
			return "", fmt.Errorf("path_glob %q must not contain '..'", raw)
		}
		if strings.EqualFold(seg, ".git") {
			return "", fmt.Errorf("path_glob %q must not target .git", raw)
		}
	}
	slash = strings.TrimPrefix(path.Clean(slash), "./")
	if slash == "." || slash == "" {
		return "", nil
	}
	// Validate every pattern segment eagerly so malformed globs deeper than
	// segment 0 (e.g. "pkg/[bad/*.go") fail before walking the repository.
	for _, seg := range strings.Split(slash, "/") {
		if seg == "**" {
			continue
		}
		if _, err := path.Match(seg, "x"); err != nil {
			return "", fmt.Errorf("invalid path_glob %q: %w", raw, err)
		}
	}
	return slash, nil
}

// matchPathGlob matches slash-separated relative paths against glob patterns
// supporting standard path.Match syntax plus '**' multi-segment wildcards.
func matchPathGlob(glob, slashRel string) (bool, error) {
	if !strings.Contains(glob, "/") && !strings.Contains(glob, "**") {
		return path.Match(glob, path.Base(slashRel))
	}
	return matchSegments(strings.Split(glob, "/"), strings.Split(slashRel, "/"))
}

func matchSegments(patSegs, pathSegs []string) (bool, error) {
	if len(patSegs) == 0 {
		return len(pathSegs) == 0, nil
	}
	if patSegs[0] == "**" {
		// '**' matches zero or more path segments.
		if matched, err := matchSegments(patSegs[1:], pathSegs); err != nil || matched {
			return matched, err
		}
		if len(pathSegs) > 0 {
			return matchSegments(patSegs, pathSegs[1:])
		}
		return false, nil
	}
	if len(pathSegs) == 0 {
		return false, nil
	}
	ok, err := path.Match(patSegs[0], pathSegs[0])
	if err != nil || !ok {
		return false, err
	}
	return matchSegments(patSegs[1:], pathSegs[1:])
}

func truncateRunes(s string, maxRunes int) string {
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "..."
}

func truncateHeadTailUTF8(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	omitted := len(s) - maxBytes
	marker := fmt.Sprintf("\n... [truncated %d bytes] ...\n", omitted)
	budget := maxBytes - len(marker)
	if budget <= 0 {
		return trimValidUTF8Prefix(s, maxBytes), true
	}
	headLen := (budget * 2) / 3
	tailLen := budget - headLen
	head := trimValidUTF8Prefix(s, headLen)
	tail := trimValidUTF8Suffix(s, tailLen)
	return head + marker + tail, true
}

func trimValidUTF8Prefix(s string, maxBytes int) string {
	if maxBytes >= len(s) {
		return s
	}
	b := s[:maxBytes]
	for len(b) > 0 && !utf8.ValidString(b) {
		b = b[:len(b)-1]
	}
	return b
}

func trimValidUTF8Suffix(s string, maxBytes int) string {
	if maxBytes >= len(s) {
		return s
	}
	b := s[len(s)-maxBytes:]
	for len(b) > 0 && !utf8.ValidString(b) {
		b = b[1:]
	}
	return b
}
