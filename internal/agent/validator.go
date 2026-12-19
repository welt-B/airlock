package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var validCategories = map[string]bool{
	"bug":        true,
	"question":   true,
	"duplicate":  true,
	"needs_info": true,
}

var (
	reFileCitation = regexp.MustCompile(`^file:([^:\s\\]+):(\d+)(?:-(\d+))?$`)
	reDocCitation  = regexp.MustCompile(`^doc:([^:\s\\]+)$`)
	reIssueCite    = regexp.MustCompile(`^issue:#([1-9]\d*)$`)
)

// ValidateProposal parses a model's JSON completion (stripping optional
// markdown code fences) and enforces Airlock's grounding contract:
// allowed category, non-empty summary and draft_comment without internal fence
// tags, allowed repo labels only, and canonical citations backed by both
// observedCitations and real files contained within repoPath.
func ValidateProposal(rawJSON string, repoPath string, allowedLabels []string, observedCitations map[string]bool) (*TriageProposal, []string) {
	cleaned := stripMarkdownJSONFence(rawJSON)
	if strings.TrimSpace(cleaned) == "" {
		return nil, []string{"proposal output is empty; return a valid JSON object matching TriageProposal"}
	}

	var p TriageProposal
	if err := json.Unmarshal([]byte(cleaned), &p); err != nil {
		return nil, []string{fmt.Sprintf("invalid JSON: %v", err)}
	}

	var errs []string
	p.Category = strings.TrimSpace(p.Category)
	if !validCategories[p.Category] {
		errs = append(errs, fmt.Sprintf("category %q must be one of: bug, question, duplicate, needs_info", p.Category))
	}

	if strings.TrimSpace(p.Summary) == "" {
		errs = append(errs, "summary must not be empty")
	}

	if strings.TrimSpace(p.DraftComment) == "" {
		errs = append(errs, "draft_comment must not be empty")
	} else if containsInternalFenceTag(p.DraftComment) {
		errs = append(errs, "draft_comment must not contain internal fence tags such as <untrusted_issue_data>")
	}

	allowedSet := make(map[string]bool, len(allowedLabels))
	for _, label := range allowedLabels {
		allowedSet[label] = true
	}
	for _, label := range p.SuggestedLabels {
		if !allowedSet[label] {
			errs = append(errs, fmt.Sprintf("suggested_labels contains unallowed label %q", label))
		}
	}

	if len(p.Citations) == 0 {
		errs = append(errs, "citations must contain at least one grounded citation")
	} else {
		for _, cit := range p.Citations {
			if citErr := validateCitation(cit, repoPath, observedCitations); citErr != "" {
				errs = append(errs, citErr)
			}
		}
	}

	if len(errs) > 0 {
		return nil, errs
	}
	return &p, nil
}

func stripMarkdownJSONFence(raw string) string {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "```") {
		return s
	}
	// Drop opening ``` or ```json line.
	newlineIdx := strings.IndexByte(s, '\n')
	if newlineIdx == -1 {
		return s
	}
	lang := strings.TrimSpace(strings.ToLower(strings.TrimPrefix(s[:newlineIdx], "```")))
	if lang != "" && lang != "json" {
		return s
	}
	rest := s[newlineIdx+1:]
	if closeIdx := strings.LastIndex(rest, "```"); closeIdx != -1 {
		return strings.TrimSpace(rest[:closeIdx])
	}
	return strings.TrimSpace(rest)
}

func validateCitation(raw, repoPath string, observedCitations map[string]bool) string {
	cit := strings.TrimSpace(raw)
	if cit == "" {
		return "citation entry must not be empty"
	}
	if strings.Contains(cit, `\`) {
		return fmt.Sprintf("citation %q must use forward slashes, not backslashes", raw)
	}

	base, relPath, kind, ok := parseCanonicalCitation(cit)
	if !ok {
		return fmt.Sprintf("citation %q does not match canonical format (file:<path>:<line[-end]>, doc:<path>, or issue:#<num>)", raw)
	}

	if !observedCitations[base] {
		return fmt.Sprintf("citation %q (base %q) was not observed in any Read-Tier tool output during this run", raw, base)
	}

	if kind == "file" || kind == "doc" {
		if err := verifyRepoFileExists(repoPath, relPath); err != nil {
			return fmt.Sprintf("citation %q failed repository existence check: %v", raw, err)
		}
	}
	return ""
}

// parseCanonicalCitation validates canonical citation syntax and returns the
// base resource key used in observedCitations ("file:<path>", "doc:<path>", or
// "issue:#<num>"), the repository-relative slash path (for file/doc), and kind.
func parseCanonicalCitation(cit string) (base, relPath, kind string, ok bool) {
	if m := reIssueCite.FindStringSubmatch(cit); m != nil {
		base = "issue:#" + m[1]
		return base, "", "issue", true
	}
	if m := reDocCitation.FindStringSubmatch(cit); m != nil {
		if !isSafeCitationRelPath(m[1]) {
			return "", "", "", false
		}
		return "doc:" + m[1], m[1], "doc", true
	}
	if m := reFileCitation.FindStringSubmatch(cit); m != nil {
		if !isSafeCitationRelPath(m[1]) {
			return "", "", "", false
		}
		start, err := strconv.Atoi(m[2])
		if err != nil || start <= 0 {
			return "", "", "", false
		}
		if m[3] != "" {
			end, err := strconv.Atoi(m[3])
			if err != nil || end < start {
				return "", "", "", false
			}
		}
		return "file:" + m[1], m[1], "file", true
	}
	return "", "", "", false
}

// isSafeCitationRelPath rejects absolute paths, Windows drives, traversal
// segments, NUL bytes, non-canonical slashes, and .git metadata paths.
func isSafeCitationRelPath(rel string) bool {
	if rel == "" || strings.ContainsRune(rel, 0) || strings.Contains(rel, `\`) {
		return false
	}
	if strings.HasPrefix(rel, "/") || hasWindowsDrivePrefix(rel) {
		return false
	}
	if path.Clean(rel) != rel || rel == "." || rel == ".." {
		return false
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.EqualFold(seg, ".git") {
			return false
		}
	}
	return true
}

func hasWindowsDrivePrefix(s string) bool {
	if len(s) < 2 {
		return false
	}
	c := s[0]
	isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	return isAlpha && s[1] == ':'
}

func verifyRepoFileExists(repoPath, relSlash string) error {
	if strings.TrimSpace(repoPath) == "" {
		return fmt.Errorf("repository path is not configured")
	}
	absRoot, err := filepath.Abs(repoPath)
	if err != nil {
		return fmt.Errorf("resolve repo root: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return fmt.Errorf("eval repo root symlinks: %w", err)
	}
	joined := filepath.Join(realRoot, filepath.FromSlash(relSlash))
	info, err := os.Stat(joined)
	if err != nil {
		return err
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		return fmt.Errorf("%q is not a regular file", relSlash)
	}
	realTarget, err := filepath.EvalSymlinks(joined)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(realRoot, realTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("%q escapes repository root", relSlash)
	}
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if strings.EqualFold(seg, ".git") {
			return fmt.Errorf("%q resolves into .git metadata", relSlash)
		}
	}
	return nil
}
