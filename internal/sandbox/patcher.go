package sandbox

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// ApplyEdits validates and atomically applies structured FileEdit mutations
// inside the isolated workspace, returning sorted forward-slash touched paths.
//
// Why structured edits instead of raw LLM unified diffs?
// LLMs frequently miscalculate hunk line counts and offsets, causing `git apply`
// to reject otherwise correct fixes. Matching exact unique literal substrings
// inside a path-jailed workspace and letting `git diff HEAD` emit the unified
// diff yields canonical patches while blocking edits to .git, go.mod, go.sum,
// traversal paths, and symlinks.
func (w *Workspace) ApplyEdits(edits []FileEdit) ([]string, error) {
	if w == nil || w.dir == "" || w.realRoot == "" {
		return nil, fmt.Errorf("sandbox: workspace is closed")
	}
	if len(edits) == 0 {
		return nil, fmt.Errorf("sandbox: edits list must not be empty")
	}

	type plannedWrite struct {
		absPath string
		content []byte
		existed bool
	}

	pending := make(map[string]plannedWrite, len(edits))
	canonicalLower := make(map[string]string, len(edits))
	batchDirs := make(map[string]string, len(edits))
	touchedSet := make(map[string]struct{}, len(edits))

	// Stage and validate the entire batch in memory first so a later invalid
	// edit never leaves earlier edits half-applied on disk.
	for i, edit := range edits {
		if edit.Operation != EditOpReplace && edit.Operation != EditOpCreate {
			return nil, fmt.Errorf("sandbox: edit[%d]: unsupported operation %q", i, edit.Operation)
		}

		absPath, relSlash, err := resolveSafeWorkspacePath(w.realRoot, edit.Path, edit.Operation)
		if err != nil {
			return nil, fmt.Errorf("sandbox: edit[%d]: %w", i, err)
		}

		relLower := strings.ToLower(relSlash)
		if prev, exists := canonicalLower[relLower]; exists && prev != relSlash {
			return nil, fmt.Errorf("sandbox: edit[%d]: case-insensitive path collision between %q and %q", i, relSlash, prev)
		}
		if child, isDir := batchDirs[relLower]; isDir {
			return nil, fmt.Errorf("sandbox: edit[%d]: file %q collides with parent directory of %q", i, relSlash, child)
		}
		for dir := path.Dir(relLower); dir != "." && dir != "/"; dir = path.Dir(dir) {
			if existingFile, isFile := canonicalLower[dir]; isFile {
				return nil, fmt.Errorf("sandbox: edit[%d]: parent directory %q of %q collides with file %q", i, dir, relSlash, existingFile)
			}
		}

		switch edit.Operation {
		case EditOpCreate:
			if _, existsInBatch := pending[relSlash]; existsInBatch {
				return nil, fmt.Errorf("sandbox: edit[%d]: target %q already exists in workspace", i, relSlash)
			}
			if _, err := os.Lstat(absPath); err == nil {
				return nil, fmt.Errorf("sandbox: edit[%d]: target %q already exists", i, relSlash)
			} else if !os.IsNotExist(err) {
				return nil, fmt.Errorf("sandbox: edit[%d]: stat %q: %w", i, relSlash, err)
			}

			normReplace := normalizeLF(edit.Replace)
			pending[relSlash] = plannedWrite{
				absPath: absPath,
				content: []byte(normReplace),
				existed: false,
			}

		case EditOpReplace:
			if edit.Search == "" {
				return nil, fmt.Errorf("sandbox: edit[%d]: search text must not be empty for replace on %q", i, relSlash)
			}

			var raw []byte
			existed := true
			if staged, ok := pending[relSlash]; ok {
				raw = staged.content
				existed = staged.existed
			} else {
				info, err := os.Lstat(absPath)
				if err != nil {
					return nil, fmt.Errorf("sandbox: edit[%d]: stat %q: %w", i, relSlash, err)
				}
				if info.Mode()&os.ModeSymlink != 0 {
					return nil, fmt.Errorf("sandbox: edit[%d]: symlink path %q is forbidden", i, relSlash)
				}
				if !info.Mode().IsRegular() {
					return nil, fmt.Errorf("sandbox: edit[%d]: target %q is not a regular file", i, relSlash)
				}
				raw, err = os.ReadFile(absPath)
				if err != nil {
					return nil, fmt.Errorf("sandbox: edit[%d]: read %q: %w", i, relSlash, err)
				}
			}

			if bytes.IndexByte(raw, 0) >= 0 {
				return nil, fmt.Errorf("sandbox: edit[%d]: refusing to edit binary file %q", i, relSlash)
			}

			preserveCRLF := isPureCRLF(raw)
			normContent := normalizeLF(string(raw))
			normSearch := normalizeLF(edit.Search)
			normReplace := normalizeLF(edit.Replace)

			matches := strings.Count(normContent, normSearch)
			if matches == 0 {
				return nil, fmt.Errorf("sandbox: edit[%d]: search text not found in %q", i, relSlash)
			}
			if matches > 1 {
				return nil, fmt.Errorf("sandbox: edit[%d]: search text is ambiguous in %q (%d matches)", i, relSlash, matches)
			}

			updated := strings.Replace(normContent, normSearch, normReplace, 1)
			if preserveCRLF {
				updated = strings.ReplaceAll(updated, "\n", "\r\n")
			}

			pending[relSlash] = plannedWrite{
				absPath: absPath,
				content: []byte(updated),
				existed: existed,
			}
		}

		canonicalLower[relLower] = relSlash
		for dir := path.Dir(relLower); dir != "." && dir != "/"; dir = path.Dir(dir) {
			if _, exists := batchDirs[dir]; !exists {
				batchDirs[dir] = relSlash
			}
		}
		touchedSet[relSlash] = struct{}{}
	}

	touched := make([]string, 0, len(touchedSet))
	for rel := range touchedSet {
		touched = append(touched, rel)
	}
	sort.Strings(touched)

	for _, rel := range touched {
		pw := pending[rel]
		parentDir := filepath.Dir(pw.absPath)
		if !pw.existed {
			if err := os.MkdirAll(parentDir, 0o755); err != nil {
				return nil, fmt.Errorf("sandbox: create parent dir for %q: %w", rel, err)
			}
		}
		realParent, err := filepath.EvalSymlinks(parentDir)
		if err != nil {
			return nil, fmt.Errorf("sandbox: resolve parent dir for %q: %w", rel, err)
		}
		if !isSameOrWithinRoot(w.realRoot, realParent) {
			return nil, fmt.Errorf("sandbox: parent dir for %q escapes workspace root", rel)
		}
		if err := os.WriteFile(pw.absPath, pw.content, 0o644); err != nil {
			return nil, fmt.Errorf("sandbox: write %q: %w", rel, err)
		}
	}

	return touched, nil
}

func resolveSafeWorkspacePath(realRoot, rawPath, op string) (string, string, error) {
	if strings.TrimSpace(rawPath) == "" {
		return "", "", fmt.Errorf("path must not be empty")
	}
	if strings.ContainsRune(rawPath, 0) {
		return "", "", fmt.Errorf("path contains NUL byte")
	}
	// Reject ':' anywhere to block both Windows drive prefixes (C:...) and NTFS
	// alternate data streams (e.g., go.mod::$DATA, pkg/a.go:stream).
	if strings.ContainsRune(rawPath, ':') {
		return "", "", fmt.Errorf("path %q containing colon is forbidden", rawPath)
	}
	if filepath.IsAbs(rawPath) || strings.HasPrefix(rawPath, "/") || strings.HasPrefix(rawPath, `\`) {
		return "", "", fmt.Errorf("absolute path %q is forbidden", rawPath)
	}

	slash := strings.ReplaceAll(rawPath, `\`, "/")
	if strings.HasSuffix(slash, "/") {
		return "", "", fmt.Errorf("directory path %q is not a file", rawPath)
	}

	rawSegments := strings.Split(slash, "/")
	for _, seg := range rawSegments {
		if seg == ".." {
			return "", "", fmt.Errorf("path traversal %q is forbidden", rawPath)
		}
		// Reject trailing dots or spaces (other than ".") because Win32/NTFS
		// strips them during path normalization, allowing aliases like go.mod.
		// or .git. to bypass protected-name checks.
		if seg != "" && seg != "." && (strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ")) {
			return "", "", fmt.Errorf("trailing dot or space in path %q is forbidden", rawPath)
		}
		if strings.EqualFold(strings.TrimRight(seg, ". "), ".git") {
			return "", "", fmt.Errorf(".git path %q is protected", rawPath)
		}
	}

	cleaned := path.Clean(slash)
	if cleaned == "." || cleaned == "" || strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "../") || cleaned == ".." {
		return "", "", fmt.Errorf("path %q escapes workspace root", rawPath)
	}

	base := strings.TrimRight(path.Base(cleaned), ". ")
	if strings.EqualFold(base, "go.mod") || strings.EqualFold(base, "go.sum") {
		return "", "", fmt.Errorf("dependency manifest %q is protected", cleaned)
	}

	candidate := filepath.Join(realRoot, filepath.FromSlash(cleaned))
	if !isStrictlyWithinRoot(realRoot, candidate) {
		return "", "", fmt.Errorf("path %q escapes workspace root", rawPath)
	}

	// Reject any symlink along the path (intermediate directories or final file)
	// and verify the deepest existing ancestor stays inside realRoot.
	cur := realRoot
	deepestExisting := realRoot
	segments := strings.Split(cleaned, "/")
	for _, seg := range segments {
		cur = filepath.Join(cur, seg)
		info, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				break
			}
			return "", "", fmt.Errorf("stat %q: %w", cleaned, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", "", fmt.Errorf("symlink component in %q is forbidden", cleaned)
		}
		deepestExisting = cur
	}

	resolvedAncestor, err := filepath.EvalSymlinks(deepestExisting)
	if err != nil {
		return "", "", fmt.Errorf("resolve %q: %w", cleaned, err)
	}
	if !isSameOrWithinRoot(realRoot, resolvedAncestor) {
		return "", "", fmt.Errorf("path %q resolves outside workspace root", cleaned)
	}

	if op == EditOpCreate && deepestExisting == candidate {
		return "", "", fmt.Errorf("target %q already exists", cleaned)
	}

	return candidate, cleaned, nil
}

func isStrictlyWithinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == "." || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func isSameOrWithinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func normalizeLF(s string) string {
	return strings.ReplaceAll(s, "\r\n", "\n")
}

func isPureCRLF(raw []byte) bool {
	if !bytes.Contains(raw, []byte("\r\n")) {
		return false
	}
	withoutCRLF := bytes.ReplaceAll(raw, []byte("\r\n"), nil)
	return !bytes.Contains(withoutCRLF, []byte("\n"))
}
