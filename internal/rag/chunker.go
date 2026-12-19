// Package rag implements Airlock's lightweight Hybrid RAG engine combining
// SQLite FTS5 BM25 lexical search with pure-Go float32 cosine similarity,
// fused via Reciprocal Rank Fusion (RRF).
package rag

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/airlock-dev/airlock/internal/github"
)

const (
	sourceTypeDoc   = "doc"
	sourceTypeIssue = "issue"

	maxChunkChars     = 800
	chunkOverlapChars = 120
)

type ragChunk struct {
	chunkID    string
	repo       string
	citationID string
	sourceType string
	title      string
	content    string
	hash       string
	embedding  []byte
}

type textSection struct {
	title   string
	content string
}

// chunkMarkdownDocs walks repoPath for Markdown files under docs/ as well as
// root-level README.md and RUNBOOK*.md files, splitting each file on #/##/###
// headings and paragraph boundaries with bounded overlap.
func chunkMarkdownDocs(repo, repoPath string) ([]ragChunk, error) {
	info, err := os.Stat(repoPath)
	if err != nil {
		return nil, fmt.Errorf("rag: stat repo path %q: %w", repoPath, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("rag: repo path %q is not a directory", repoPath)
	}

	absRoot, err := filepath.Abs(repoPath)
	if err != nil {
		return nil, fmt.Errorf("rag: resolve repo path %q: %w", repoPath, err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("rag: eval repo path symlinks %q: %w", repoPath, err)
	}

	var relPaths []string
	err = filepath.WalkDir(realRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == realRoot {
			return nil
		}
		rel, err := filepath.Rel(realRoot, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)

		if d.IsDir() {
			name := d.Name()
			if strings.EqualFold(name, ".git") {
				return filepath.SkipDir
			}
			// Only descend into docs/ (and its subdirectories); root files are visited directly.
			if !strings.Contains(relSlash, "/") && !strings.EqualFold(name, "docs") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}

		if !isIndexableDoc(relSlash) {
			return nil
		}
		relPaths = append(relPaths, relSlash)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("rag: walk repo path %q: %w", repoPath, err)
	}
	sort.Strings(relPaths)

	var chunks []ragChunk
	for _, relSlash := range relPaths {
		fullPath := filepath.Join(realRoot, filepath.FromSlash(relSlash))
		realPath, err := filepath.EvalSymlinks(fullPath)
		if err != nil {
			return nil, fmt.Errorf("rag: resolve doc %q: %w", relSlash, err)
		}
		realRel, err := filepath.Rel(realRoot, realPath)
		if err != nil || realRel == "." || realRel == ".." ||
			strings.HasPrefix(realRel, ".."+string(os.PathSeparator)) ||
			filepath.IsAbs(realRel) || hasGitSegment(filepath.ToSlash(realRel)) {
			continue
		}
		realInfo, err := os.Stat(realPath)
		if err != nil || !realInfo.Mode().IsRegular() {
			continue
		}
		raw, err := os.ReadFile(realPath)
		if err != nil {
			return nil, fmt.Errorf("rag: read doc %q: %w", relSlash, err)
		}
		citationID := "doc:" + relSlash
		fallbackTitle := filepath.Base(relSlash)
		sections := splitMarkdown(string(raw), fallbackTitle)

		chunkIdx := 0
		for _, sec := range sections {
			parts := splitParagraphsWithOverlap(sec.content, maxChunkChars, chunkOverlapChars)
			for _, part := range parts {
				chunks = append(chunks, buildChunk(repo, citationID, sourceTypeDoc, sec.title, part, chunkIdx))
				chunkIdx++
			}
		}
	}
	return chunks, nil
}

func hasGitSegment(relSlash string) bool {
	for _, seg := range strings.Split(relSlash, "/") {
		if strings.EqualFold(seg, ".git") {
			return true
		}
	}
	return false
}

func isIndexableDoc(relSlash string) bool {
	slashIdx := strings.IndexByte(relSlash, '/')
	if slashIdx == -1 {
		upper := strings.ToUpper(relSlash)
		return upper == "README.MD" || (strings.HasPrefix(upper, "RUNBOOK") && strings.HasSuffix(upper, ".MD"))
	}
	firstDir := relSlash[:slashIdx]
	return strings.EqualFold(firstDir, "docs") && strings.HasSuffix(strings.ToLower(relSlash), ".md")
}

// chunkIssues converts closed issues (title, labels, body, and comments) into
// canonical issue:#<number> chunks.
func chunkIssues(repo string, issues []github.Issue) []ragChunk {
	var chunks []ragChunk
	for _, iss := range issues {
		if iss.Number <= 0 {
			continue
		}
		citationID := fmt.Sprintf("issue:#%d", iss.Number)
		cleanTitle := strings.TrimSpace(iss.Title)
		title := fmt.Sprintf("#%d", iss.Number)
		if cleanTitle != "" {
			title = fmt.Sprintf("#%d: %s", iss.Number, cleanTitle)
		}

		var b strings.Builder
		if cleanTitle != "" {
			b.WriteString(cleanTitle)
			b.WriteString("\n\n")
		}
		if len(iss.Labels) > 0 {
			labels := make([]string, 0, len(iss.Labels))
			for _, l := range iss.Labels {
				if trimmed := strings.TrimSpace(l); trimmed != "" {
					labels = append(labels, trimmed)
				}
			}
			if len(labels) > 0 {
				b.WriteString("Labels: ")
				b.WriteString(strings.Join(labels, ", "))
				b.WriteString("\n\n")
			}
		}
		if body := strings.TrimSpace(normalizeNewlines(iss.Body)); body != "" {
			b.WriteString(body)
			b.WriteString("\n\n")
		}
		for _, c := range iss.Comments {
			commentBody := strings.TrimSpace(normalizeNewlines(c.Body))
			if commentBody == "" {
				continue
			}
			if author := strings.TrimSpace(c.Author); author != "" {
				b.WriteString("Comment by ")
				b.WriteString(author)
				b.WriteString(": ")
			} else {
				b.WriteString("Comment: ")
			}
			b.WriteString(commentBody)
			b.WriteString("\n\n")
		}

		fullText := strings.TrimSpace(b.String())
		if fullText == "" {
			continue
		}
		parts := splitParagraphsWithOverlap(fullText, maxChunkChars, chunkOverlapChars)
		for idx, part := range parts {
			chunks = append(chunks, buildChunk(repo, citationID, sourceTypeIssue, title, part, idx))
		}
	}
	return chunks
}

func buildChunk(repo, citationID, sourceType, title, content string, index int) ragChunk {
	sum := sha256.Sum256([]byte(sourceType + "\x00" + title + "\x00" + content))
	return ragChunk{
		chunkID:    fmt.Sprintf("%s|%s|%d", repo, citationID, index),
		repo:       repo,
		citationID: citationID,
		sourceType: sourceType,
		title:      title,
		content:    content,
		hash:       hex.EncodeToString(sum[:]),
	}
}

func normalizeNewlines(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
}

func splitMarkdown(raw, fallbackTitle string) []textSection {
	lines := strings.Split(normalizeNewlines(raw), "\n")
	var (
		sections []textSection
		body     []string
		h1       string
		h2       string
		h3       string
		fenceCh  rune
	)

	currentTitle := func() string {
		var parts []string
		for _, h := range []string{h1, h2, h3} {
			if h != "" {
				parts = append(parts, h)
			}
		}
		if len(parts) == 0 {
			return fallbackTitle
		}
		return strings.Join(parts, " > ")
	}

	flush := func() {
		text := strings.TrimSpace(strings.Join(body, "\n"))
		body = body[:0]
		if text == "" {
			return
		}
		sections = append(sections, textSection{
			title:   currentTitle(),
			content: text,
		})
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if ch := detectFenceMarker(trimmed); ch != 0 {
			if fenceCh == 0 {
				fenceCh = ch
			} else if fenceCh == ch {
				fenceCh = 0
			}
			body = append(body, line)
			continue
		}

		if fenceCh == 0 {
			if level, heading := parseMarkdownHeading(trimmed); level > 0 {
				flush()
				switch level {
				case 1:
					h1, h2, h3 = heading, "", ""
				case 2:
					h2, h3 = heading, ""
				case 3:
					h3 = heading
				}
				continue
			}
		}
		body = append(body, line)
	}
	flush()
	return sections
}

func detectFenceMarker(trimmed string) rune {
	if strings.HasPrefix(trimmed, "```") {
		return '`'
	}
	if strings.HasPrefix(trimmed, "~~~") {
		return '~'
	}
	return 0
}

func parseMarkdownHeading(trimmed string) (level int, text string) {
	hashes := 0
	for hashes < len(trimmed) && trimmed[hashes] == '#' {
		hashes++
	}
	if hashes < 1 || hashes > 3 || hashes >= len(trimmed) || trimmed[hashes] != ' ' {
		return 0, ""
	}
	heading := strings.TrimSpace(trimmed[hashes+1:])
	heading = strings.TrimSpace(strings.TrimRight(heading, "#"))
	if heading == "" {
		return 0, ""
	}
	return hashes, heading
}

// splitParagraphsWithOverlap packs blank-line-separated paragraphs into windows
// up to maxRunes runes, carrying up to overlapRunes runes from the prior chunk
// tail so sentences spanning boundaries remain retrievable.
func splitParagraphsWithOverlap(text string, maxRunes, overlapRunes int) []string {
	paragraphs := splitParagraphs(text)
	if len(paragraphs) == 0 {
		return nil
	}

	type expandedPart struct {
		text       string
		hasOverlap bool
	}

	var expanded []expandedPart
	for _, p := range paragraphs {
		if len([]rune(p)) <= maxRunes {
			expanded = append(expanded, expandedPart{text: p})
			continue
		}
		for i, part := range splitLongText(p, maxRunes, overlapRunes) {
			expanded = append(expanded, expandedPart{
				text:       part,
				hasOverlap: i > 0,
			})
		}
	}

	var chunks []string
	current := ""
	for _, p := range expanded {
		if current == "" {
			current = p.text
			continue
		}
		if p.hasOverlap {
			// Part already carries the trailing overlap window from splitLongText.
			chunks = append(chunks, current)
			current = p.text
			continue
		}
		candidate := current + "\n\n" + p.text
		if len([]rune(candidate)) <= maxRunes {
			current = candidate
			continue
		}

		chunks = append(chunks, current)
		overlap := trailingOverlap(current, overlapRunes)
		if overlap != "" && len([]rune(overlap))+2+len([]rune(p.text)) <= maxRunes {
			current = overlap + "\n\n" + p.text
		} else {
			current = p.text
		}
	}
	if current != "" {
		chunks = append(chunks, current)
	}
	return chunks
}

func splitParagraphs(text string) []string {
	lines := strings.Split(normalizeNewlines(text), "\n")
	var (
		paragraphs []string
		buf        []string
	)
	flush := func() {
		p := strings.TrimSpace(strings.Join(buf, "\n"))
		buf = buf[:0]
		if p != "" {
			paragraphs = append(paragraphs, p)
		}
	}
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		buf = append(buf, line)
	}
	flush()
	return paragraphs
}

func splitLongText(text string, maxRunes, overlapRunes int) []string {
	runes := []rune(text)
	if len(runes) <= maxRunes {
		return []string{text}
	}
	if overlapRunes >= maxRunes {
		overlapRunes = maxRunes / 4
	}

	var parts []string
	start := 0
	for start < len(runes) {
		end := start + maxRunes
		if end >= len(runes) {
			if part := strings.TrimSpace(string(runes[start:])); part != "" {
				parts = append(parts, part)
			}
			break
		}

		cut := end
		searchFloor := start + maxRunes/2
		for i := end; i > searchFloor; i-- {
			if unicode.IsSpace(runes[i-1]) {
				cut = i
				break
			}
		}
		if part := strings.TrimSpace(string(runes[start:cut])); part != "" {
			parts = append(parts, part)
		}
		nextStart := cut - overlapRunes
		if nextStart <= start {
			nextStart = cut
		}
		for nextStart < cut && unicode.IsSpace(runes[nextStart]) {
			nextStart++
		}
		start = nextStart
	}
	return parts
}

func trailingOverlap(text string, overlapRunes int) string {
	if overlapRunes <= 0 {
		return ""
	}
	runes := []rune(strings.TrimSpace(text))
	if len(runes) <= overlapRunes {
		return string(runes)
	}
	start := len(runes) - overlapRunes
	// Advance past a split word when whitespace appears in the first half of the overlap.
	limit := start + overlapRunes/2
	for i := start; i < limit; i++ {
		if unicode.IsSpace(runes[i]) {
			start = i + 1
			break
		}
	}
	return strings.TrimSpace(string(runes[start:]))
}
