package sandbox

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func initFixtureRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}
	return dir
}

func runGitCheck(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
}

func TestApplyEdits_RejectsTraversalGitGoModAndAmbiguousMatches(t *testing.T) {
	ctx := context.Background()

	srcFiles := map[string]string{
		"go.mod":             "module example.com/demo\n\ngo 1.26\n",
		"go.sum":             "example.com/dep v1.0.0 h1:abc=\n",
		"sub/go.mod":         "module example.com/sub\n\ngo 1.26\n",
		"pkg/cache/ttl.go":   "package cache\n\nfunc IsExpired(ttl int) bool {\n\treturn ttl <= 0\n}\n",
		"pkg/cache/dup.go":   "package cache\n\nconst a = \"dup\"\nconst b = \"dup\"\n",
		"pkg/cache/crlf.go":  "package cache\r\n\r\nfunc Value() int {\r\n\treturn 1\r\n}\r\n",
		"pkg/cache/bin.dat":  "abc\x00def",
	}
	srcDir := initFixtureRepo(t, srcFiles)

	// Prepare an isolated baseline copy to verify git apply --check later.
	freshDir := initFixtureRepo(t, srcFiles)
	runGitCheck(t, freshDir, "-c", "core.autocrlf=false", "init", "-b", "main")
	runGitCheck(t, freshDir, "config", "core.autocrlf", "false")
	runGitCheck(t, freshDir, "add", "-A")
	runGitCheck(t, freshDir, "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "commit", "-m", "baseline")

	ws, err := PrepareWorkspace(ctx, srcDir)
	if err != nil {
		t.Fatalf("PrepareWorkspace: %v", err)
	}
	wsDir := ws.Dir()
	defer func() {
		if err := ws.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if _, err := os.Stat(wsDir); !os.IsNotExist(err) {
			t.Errorf("expected workspace %q to be deleted after Close", wsDir)
		}
	}()

	if wsDir == srcDir {
		t.Fatal("workspace dir must be isolated from srcDir")
	}

	// Create an outside file and optionally a symlink inside the workspace to
	// verify symlink escapes are rejected on both replace and create operations.
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.go")
	if err := os.WriteFile(outsideFile, []byte("package secret\nconst x = 1\n"), 0o644); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	symlinkFile := filepath.Join(wsDir, "link.go")
	symlinkDir := filepath.Join(wsDir, "linked_dir")
	hasFileSymlink := os.Symlink(outsideFile, symlinkFile) == nil
	hasDirSymlink := os.Symlink(outsideDir, symlinkDir) == nil

	rejectCases := []struct {
		name          string
		edits         []FileEdit
		wantErrSubstr string
	}{
		{
			name:  "empty_edits",
			edits: nil,
		},
		{
			name:  "empty_path",
			edits: []FileEdit{{Path: "  ", Operation: EditOpCreate, Replace: "x"}},
		},
		{
			name:  "nul_byte_path",
			edits: []FileEdit{{Path: "pkg/a\x00.go", Operation: EditOpCreate, Replace: "x"}},
		},
		{
			name:  "traversal_parent",
			edits: []FileEdit{{Path: "../escape.go", Operation: EditOpCreate, Replace: "package x\n"}},
		},
		{
			name:  "traversal_nested",
			edits: []FileEdit{{Path: "pkg/../../escape.go", Operation: EditOpCreate, Replace: "package x\n"}},
		},
		{
			name:  "traversal_backslash",
			edits: []FileEdit{{Path: `..\escape.go`, Operation: EditOpCreate, Replace: "package x\n"}},
		},
		{
			name:  "absolute_posix",
			edits: []FileEdit{{Path: "/etc/passwd", Operation: EditOpReplace, Search: "a", Replace: "b"}},
		},
		{
			name:  "drive_path",
			edits: []FileEdit{{Path: `C:\Windows\win.ini`, Operation: EditOpCreate, Replace: "x"}},
		},
		{
			name:  "git_config",
			edits: []FileEdit{{Path: ".git/config", Operation: EditOpReplace, Search: "false", Replace: "true"}},
		},
		{
			name:  "git_case_insensitive",
			edits: []FileEdit{{Path: ".GIT/HEAD", Operation: EditOpCreate, Replace: "ref"}},
		},
		{
			name:  "root_go_mod",
			edits: []FileEdit{{Path: "go.mod", Operation: EditOpReplace, Search: "1.26", Replace: "1.25"}},
		},
		{
			name:  "nested_go_mod_case",
			edits: []FileEdit{{Path: "sub/GO.MOD", Operation: EditOpReplace, Search: "1.26", Replace: "1.25"}},
		},
		{
			name:  "root_go_sum",
			edits: []FileEdit{{Path: "go.sum", Operation: EditOpReplace, Search: "abc=", Replace: "xyz="}},
		},
		{
			name:          "ntfs_go_mod_trailing_dot",
			edits:         []FileEdit{{Path: "go.mod.", Operation: EditOpReplace, Search: "1.26", Replace: "1.25"}},
			wantErrSubstr: "trailing dot or space",
		},
		{
			name:          "ntfs_go_mod_trailing_space",
			edits:         []FileEdit{{Path: "go.mod ", Operation: EditOpReplace, Search: "1.26", Replace: "1.25"}},
			wantErrSubstr: "trailing dot or space",
		},
		{
			name:          "ntfs_go_sum_trailing_dot",
			edits:         []FileEdit{{Path: "go.sum.", Operation: EditOpReplace, Search: "abc=", Replace: "xyz="}},
			wantErrSubstr: "trailing dot or space",
		},
		{
			name:          "ntfs_go_mod_ads",
			edits:         []FileEdit{{Path: "go.mod::$DATA", Operation: EditOpReplace, Search: "1.26", Replace: "1.25"}},
			wantErrSubstr: "colon is forbidden",
		},
		{
			name:          "ntfs_file_ads",
			edits:         []FileEdit{{Path: "pkg/a.go:stream", Operation: EditOpCreate, Replace: "hidden"}},
			wantErrSubstr: "colon is forbidden",
		},
		{
			name:          "ntfs_git_trailing_dot",
			edits:         []FileEdit{{Path: ".git./config", Operation: EditOpCreate, Replace: "evil"}},
			wantErrSubstr: "trailing dot or space",
		},
		{
			name:  "create_existing_file",
			edits: []FileEdit{{Path: "pkg/cache/ttl.go", Operation: EditOpCreate, Replace: "overwrite"}},
		},
		{
			name:  "unknown_operation",
			edits: []FileEdit{{Path: "pkg/cache/ttl.go", Operation: "delete", Replace: ""}},
		},
		{
			name:  "empty_search",
			edits: []FileEdit{{Path: "pkg/cache/ttl.go", Operation: EditOpReplace, Search: "", Replace: "x"}},
		},
		{
			name:  "missing_search_match",
			edits: []FileEdit{{Path: "pkg/cache/ttl.go", Operation: EditOpReplace, Search: "does not exist", Replace: "x"}},
		},
		{
			name:  "ambiguous_duplicate_search",
			edits: []FileEdit{{Path: "pkg/cache/dup.go", Operation: EditOpReplace, Search: `"dup"`, Replace: `"uniq"`}},
		},
		{
			name:  "binary_file_replace",
			edits: []FileEdit{{Path: "pkg/cache/bin.dat", Operation: EditOpReplace, Search: "abc", Replace: "xyz"}},
		},
		{
			name: "atomic_rollback_on_later_invalid_edit",
			edits: []FileEdit{
				{Path: "pkg/cache/ttl.go", Operation: EditOpReplace, Search: "ttl <= 0", Replace: "ttl < 0"},
				{Path: "go.mod", Operation: EditOpReplace, Search: "1.26", Replace: "1.25"},
			},
		},
	}

	if hasFileSymlink {
		rejectCases = append(rejectCases, struct {
			name          string
			edits         []FileEdit
			wantErrSubstr string
		}{
			name:  "symlink_file_replace",
			edits: []FileEdit{{Path: "link.go", Operation: EditOpReplace, Search: "const x = 1", Replace: "const x = 2"}},
		})
	}
	if hasDirSymlink {
		rejectCases = append(rejectCases, struct {
			name          string
			edits         []FileEdit
			wantErrSubstr string
		}{
			name:  "symlink_dir_create",
			edits: []FileEdit{{Path: "linked_dir/evil.go", Operation: EditOpCreate, Replace: "package evil\n"}},
		})
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ws.ApplyEdits(tc.edits)
			if err == nil {
				t.Fatalf("expected ApplyEdits to reject %s, but it succeeded", tc.name)
			}
			if tc.wantErrSubstr != "" && !strings.Contains(err.Error(), tc.wantErrSubstr) {
				t.Fatalf("ApplyEdits(%s) error = %q, want substring %q", tc.name, err.Error(), tc.wantErrSubstr)
			}
		})
	}

	// Ensure rejected edits (including atomic_rollback_on_later_invalid_edit) left
	// the tracked workspace tree untouched.
	ttlAfterReject, err := os.ReadFile(filepath.Join(wsDir, "pkg", "cache", "ttl.go"))
	if err != nil {
		t.Fatalf("read ttl.go: %v", err)
	}
	if string(ttlAfterReject) != srcFiles["pkg/cache/ttl.go"] {
		t.Fatalf("rejected batch mutated ttl.go:\ngot:  %q\nwant: %q", string(ttlAfterReject), srcFiles["pkg/cache/ttl.go"])
	}

	// Clean up test symlinks before testing valid edits and git diff.
	if hasFileSymlink {
		_ = os.Remove(symlinkFile)
	}
	if hasDirSymlink {
		_ = os.Remove(symlinkDir)
	}

	// Apply valid edits: LF replace, CRLF-normalized replace, and new file create.
	touched, err := ws.ApplyEdits([]FileEdit{
		{
			Path:      "pkg/cache/ttl.go",
			Operation: EditOpReplace,
			Search:    "return ttl <= 0",
			Replace:   "return ttl < 0",
		},
		{
			Path:      "pkg/cache/crlf.go",
			Operation: EditOpReplace,
			Search:    "func Value() int {\n\treturn 1\n}",
			Replace:   "func Value() int {\n\treturn 42\n}",
		},
		{
			Path:      "pkg/cache/ttl_test.go",
			Operation: EditOpCreate,
			Replace:   "package cache\r\n\r\nimport \"testing\"\r\n\r\nfunc TestTTL(t *testing.T) {}\r\n",
		},
	})
	if err != nil {
		t.Fatalf("valid ApplyEdits failed: %v", err)
	}
	wantTouched := []string{"pkg/cache/crlf.go", "pkg/cache/ttl.go", "pkg/cache/ttl_test.go"}
	if !reflect.DeepEqual(touched, wantTouched) {
		t.Fatalf("got touched=%v, want %v", touched, wantTouched)
	}

	diff, err := ws.Diff(ctx)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	for _, want := range []string{"pkg/cache/ttl.go", "pkg/cache/crlf.go", "pkg/cache/ttl_test.go", "return ttl < 0", "return 42", "new file mode"} {
		if !strings.Contains(diff, want) {
			t.Fatalf("expected diff to contain %q, got:\n%s", want, diff)
		}
	}

	// Patch must pass git apply --check on a fresh untouched copy of the repo.
	patchFile := filepath.Join(t.TempDir(), "fix.patch")
	if err := os.WriteFile(patchFile, []byte(diff), 0o644); err != nil {
		t.Fatalf("write patch file: %v", err)
	}
	runGitCheck(t, freshDir, "-c", "core.autocrlf=false", "apply", "--check", patchFile)

	// Source repository must never have been mutated.
	srcTTL, err := os.ReadFile(filepath.Join(srcDir, "pkg", "cache", "ttl.go"))
	if err != nil {
		t.Fatalf("read src ttl.go: %v", err)
	}
	if string(srcTTL) != srcFiles["pkg/cache/ttl.go"] {
		t.Fatalf("source repo was mutated: %q", string(srcTTL))
	}
	if _, err := os.Stat(filepath.Join(srcDir, "pkg", "cache", "ttl_test.go")); !os.IsNotExist(err) {
		t.Fatalf("unexpected file created in source repo")
	}

	// ResetToHEAD must restore a pristine tree and remove newly created files.
	if err := ws.ResetToHEAD(ctx); err != nil {
		t.Fatalf("ResetToHEAD: %v", err)
	}
	resetDiff, err := ws.Diff(ctx)
	if err != nil {
		t.Fatalf("Diff after ResetToHEAD: %v", err)
	}
	if strings.TrimSpace(resetDiff) != "" {
		t.Fatalf("expected empty diff after ResetToHEAD, got:\n%s", resetDiff)
	}
	if _, err := os.Stat(filepath.Join(wsDir, "pkg", "cache", "ttl_test.go")); !os.IsNotExist(err) {
		t.Fatalf("expected created file to be removed by ResetToHEAD")
	}
}

func TestPrepareWorkspace_HandlesUncommittedSourceState(t *testing.T) {
	ctx := context.Background()
	srcDir := initFixtureRepo(t, map[string]string{
		"main.go": "package main\n\nfunc main() {}\n",
	})
	runGitCheck(t, srcDir, "-c", "core.autocrlf=false", "init", "-b", "main")
	runGitCheck(t, srcDir, "add", "-A")
	runGitCheck(t, srcDir, "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "commit", "-m", "init")

	// Leave an uncommitted edit in srcDir; PrepareWorkspace must capture it
	// cleanly in the isolated baseline without mutating srcDir/.git.
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main\n\nfunc main() { println(\"dirty\") }\n"), 0o644); err != nil {
		t.Fatalf("dirty src main.go: %v", err)
	}

	ws, err := PrepareWorkspace(ctx, srcDir)
	if err != nil {
		t.Fatalf("PrepareWorkspace: %v", err)
	}
	defer ws.Close()

	diff, err := ws.Diff(ctx)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if strings.TrimSpace(diff) != "" {
		t.Fatalf("expected clean baseline diff in isolated workspace, got:\n%s", diff)
	}
}
