package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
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

func TestApplyEdits_RejectsCaseInsensitiveAndFileDirCollisions(t *testing.T) {
	ctx := context.Background()
	srcDir := initFixtureRepo(t, map[string]string{
		"go.mod": "module example.com/demo\n\ngo 1.26\n",
	})
	ws, err := PrepareWorkspace(ctx, srcDir)
	if err != nil {
		t.Fatalf("PrepareWorkspace: %v", err)
	}
	defer ws.Close()

	cases := []struct {
		name          string
		edits         []FileEdit
		wantErrSubstr string
		checkAbsent   []string
	}{
		{
			name: "case_insensitive_file_collision",
			edits: []FileEdit{
				{Path: "pkg/Case.go", Operation: EditOpCreate, Replace: "package pkg\n"},
				{Path: "pkg/case.go", Operation: EditOpCreate, Replace: "package pkg\n"},
			},
			wantErrSubstr: "case-insensitive path collision",
			checkAbsent:   []string{"pkg/Case.go", "pkg/case.go"},
		},
		{
			name: "file_before_child_dir_collision",
			edits: []FileEdit{
				{Path: "pkg/foo", Operation: EditOpCreate, Replace: "file\n"},
				{Path: "pkg/foo/bar.go", Operation: EditOpCreate, Replace: "package foo\n"},
			},
			wantErrSubstr: "collides with file",
			checkAbsent:   []string{"pkg/foo", "pkg/foo/bar.go"},
		},
		{
			name: "child_dir_before_file_collision",
			edits: []FileEdit{
				{Path: "pkg/bar/baz.go", Operation: EditOpCreate, Replace: "package bar\n"},
				{Path: "pkg/bar", Operation: EditOpCreate, Replace: "file\n"},
			},
			wantErrSubstr: "collides with parent directory",
			checkAbsent:   []string{"pkg/bar", "pkg/bar/baz.go"},
		},
		{
			name: "case_insensitive_file_dir_collision",
			edits: []FileEdit{
				{Path: "pkg/NewDir/file.go", Operation: EditOpCreate, Replace: "package newdir\n"},
				{Path: "pkg/newdir", Operation: EditOpCreate, Replace: "file\n"},
			},
			wantErrSubstr: "collides with parent directory",
			checkAbsent:   []string{"pkg/NewDir/file.go", "pkg/newdir"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ws.ApplyEdits(tc.edits); err == nil {
				t.Fatalf("expected ApplyEdits(%s) to fail, got nil", tc.name)
			} else if !strings.Contains(err.Error(), tc.wantErrSubstr) {
				t.Fatalf("ApplyEdits(%s) error = %q, want substring %q", tc.name, err.Error(), tc.wantErrSubstr)
			}
			for _, rel := range tc.checkAbsent {
				full := filepath.Join(ws.Dir(), filepath.FromSlash(rel))
				if _, err := os.Lstat(full); !os.IsNotExist(err) {
					t.Fatalf("expected %q not to be written after rejected batch (err=%v)", rel, err)
				}
			}
		})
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

var containerNamePattern = regexp.MustCompile(`^airlock-sbx-[0-9a-f]{12}$`)

func TestDockerRunner_BuildsHardenedArgsAndKillsContainerOnTimeout(t *testing.T) {
	wsDir := t.TempDir()
	modCacheDir := t.TempDir()
	absWs, err := filepath.Abs(wsDir)
	if err != nil {
		t.Fatalf("abs wsDir: %v", err)
	}
	absModCache, err := filepath.Abs(modCacheDir)
	if err != nil {
		t.Fatalf("abs modCacheDir: %v", err)
	}

	t.Run("hardened_args_and_pass", func(t *testing.T) {
		var calls [][]string
		var names []string
		runner := NewDockerRunner(DockerRunnerConfig{
			Image:         "golang:1.26-alpine",
			Timeout:       5 * time.Second,
			CPUs:          "1",
			Memory:        "512m",
			PIDsLimit:     128,
			GoModCacheDir: modCacheDir,
		})
		runner.execFn = func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			names = append(names, name)
			cp := append([]string(nil), args...)
			calls = append(calls, cp)
			return []byte("ok  \texample.com/pkg/cache\t0.012s\n"), 0, nil
		}

		res, err := runner.RunTests(context.Background(), wsDir, "./pkg/cache")
		if err != nil {
			t.Fatalf("RunTests unexpected error: %v", err)
		}
		if !res.Passed || res.TimedOut || res.ExitCode != 0 || res.Backend != "docker" {
			t.Fatalf("unexpected result: %+v", res)
		}
		if len(calls) != 1 || names[0] != "docker" {
			t.Fatalf("expected 1 docker call, got names=%v calls=%v", names, calls)
		}
		args := calls[0]
		if len(args) < 4 || !containerNamePattern.MatchString(args[3]) {
			t.Fatalf("expected generated container name airlock-sbx-<12-hex> at args[3], got %v", args)
		}
		want := []string{
			"run",
			"--rm",
			"--name", args[3],
			"--network=none",
			"--cpus=1",
			"--memory=512m",
			"--pids-limit=128",
			"--read-only",
			"--tmpfs", "/tmp:rw,exec,size=256m",
			"--tmpfs", "/gocache:rw,size=256m",
			"--user", "65532:65532",
			"-e", "HOME=/tmp",
			"-e", "GOCACHE=/gocache",
			"-e", "GOTOOLCHAIN=local",
			"-e", "CGO_ENABLED=0",
			"-v", absWs + ":/workspace:rw",
			"-v", absModCache + ":/gomodcache:ro",
			"-e", "GOMODCACHE=/gomodcache",
			"-w", "/workspace",
			"golang:1.26-alpine",
			"go", "test", "-count=1", "./pkg/cache",
		}
		if !reflect.DeepEqual(args, want) {
			t.Fatalf("docker args mismatch:\ngot:  %q\nwant: %q", args, want)
		}
	})

	t.Run("defaults_without_gomodcache", func(t *testing.T) {
		var gotArgs []string
		runner := NewDockerRunner(DockerRunnerConfig{})
		runner.execFn = func(_ context.Context, _ string, args ...string) ([]byte, int, error) {
			gotArgs = append([]string(nil), args...)
			return []byte("ok\n"), 0, nil
		}

		res, err := runner.RunTests(context.Background(), wsDir)
		if err != nil {
			t.Fatalf("RunTests unexpected error: %v", err)
		}
		if !res.Passed || res.Backend != "docker" {
			t.Fatalf("unexpected result: %+v", res)
		}
		for _, a := range gotArgs {
			if a == "GOMODCACHE=/gomodcache" {
				t.Fatalf("unexpected GOMODCACHE env when GoModCacheDir is empty: %v", gotArgs)
			}
		}
		tail := gotArgs[len(gotArgs)-5:]
		wantTail := []string{"golang:1.26-alpine", "go", "test", "-count=1", "./..."}
		if !reflect.DeepEqual(tail, wantTail) {
			t.Fatalf("unexpected default command tail: got %v, want %v", tail, wantTail)
		}
	})

	t.Run("rejects_flag_injection_and_traversal", func(t *testing.T) {
		called := false
		runner := NewDockerRunner(DockerRunnerConfig{})
		runner.execFn = func(_ context.Context, _ string, _ ...string) ([]byte, int, error) {
			called = true
			return nil, 0, nil
		}
		for _, pkg := range []string{"", "-exec=sh", "-race", "../outside", "./pkg/../../outside", "..", `..\escape`, "/etc", `C:\Windows`} {
			if _, err := runner.RunTests(context.Background(), wsDir, pkg); err == nil {
				t.Errorf("expected error for package %q, got nil", pkg)
			}
		}
		if called {
			t.Fatal("execFn must not be called when package validation fails")
		}
	})

	t.Run("timeout_kills_container", func(t *testing.T) {
		var mu sync.Mutex
		type recordedCall struct {
			name        string
			args        []string
			ctxErr      error
			hasDeadline bool
		}
		var recorded []recordedCall
		runner := NewDockerRunner(DockerRunnerConfig{
			Timeout: 100 * time.Millisecond,
		})
		runner.execFn = func(ctx context.Context, name string, args ...string) ([]byte, int, error) {
			if len(args) > 0 && args[0] == "run" {
				<-ctx.Done()
				mu.Lock()
				recorded = append(recorded, recordedCall{name: name, args: append([]string(nil), args...), ctxErr: ctx.Err()})
				mu.Unlock()
				return []byte("still running..."), -1, ctx.Err()
			}
			_, hasDeadline := ctx.Deadline()
			mu.Lock()
			recorded = append(recorded, recordedCall{name: name, args: append([]string(nil), args...), ctxErr: ctx.Err(), hasDeadline: hasDeadline})
			mu.Unlock()
			return []byte("removed"), 0, nil
		}

		res, err := runner.RunTests(context.Background(), wsDir, "./...")
		if err != nil {
			t.Fatalf("expected nil error on timeout, got %v", err)
		}
		if res.Passed || !res.TimedOut || res.ExitCode != -1 || res.Backend != "docker" {
			t.Fatalf("unexpected timeout result: %+v", res)
		}

		mu.Lock()
		defer mu.Unlock()
		if len(recorded) != 2 {
			t.Fatalf("expected 2 docker calls (run + rm -f), got %d: %+v", len(recorded), recorded)
		}
		containerName := recorded[0].args[3]
		if !containerNamePattern.MatchString(containerName) {
			t.Fatalf("unexpected container name: %q", containerName)
		}
		killCall := recorded[1]
		wantKill := []string{"rm", "-f", containerName}
		if killCall.name != "docker" || !reflect.DeepEqual(killCall.args, wantKill) {
			t.Fatalf("unexpected cleanup call: got %s %v, want docker %v", killCall.name, killCall.args, wantKill)
		}
		if killCall.ctxErr != nil || !killCall.hasDeadline {
			t.Fatalf("cleanup call must run with a fresh bounded context: err=%v hasDeadline=%v", killCall.ctxErr, killCall.hasDeadline)
		}
	})

	t.Run("rejects_docker_flag_injection", func(t *testing.T) {
		called := false
		badConfigs := []DockerRunnerConfig{
			{Image: "-v /:/host"},
			{Image: "--privileged"},
			{Image: "golang:1.26 --rm"},
			{CPUs: "--privileged"},
			{CPUs: "1 2"},
			{Memory: "-m"},
			{Memory: "512m --network=host"},
		}
		for _, cfg := range badConfigs {
			runner := NewDockerRunner(cfg)
			runner.execFn = func(_ context.Context, _ string, _ ...string) ([]byte, int, error) {
				called = true
				return nil, 0, nil
			}
			if _, err := runner.RunTests(context.Background(), wsDir, "./..."); err == nil {
				t.Errorf("expected flag-injection error for config %+v, got nil", cfg)
			}
		}
		if called {
			t.Fatal("execFn must not be called when docker flag validation fails")
		}
	})

	t.Run("canceled_error_returned_when_runctx_active", func(t *testing.T) {
		var calls [][]string
		runner := NewDockerRunner(DockerRunnerConfig{Timeout: 5 * time.Second})
		runner.execFn = func(_ context.Context, _ string, args ...string) ([]byte, int, error) {
			calls = append(calls, append([]string(nil), args...))
			if len(args) > 0 && args[0] == "run" {
				return []byte("interrupted"), -1, context.Canceled
			}
			return []byte("removed"), 0, nil
		}
		res, err := runner.RunTests(context.Background(), wsDir, "./...")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled even when runCtx is active, got err=%v res=%+v", err, res)
		}
		if res == nil || res.Passed {
			t.Fatalf("expected non-passing result on cancel, got %+v", res)
		}
		if len(calls) != 2 || calls[1][0] != "rm" {
			t.Fatalf("expected docker rm -f cleanup call after cancel, got %v", calls)
		}
	})

	t.Run("failure_returns_result_without_infra_error", func(t *testing.T) {
		runner := NewDockerRunner(DockerRunnerConfig{})
		runner.execFn = func(_ context.Context, _ string, _ ...string) ([]byte, int, error) {
			return []byte("--- FAIL: TestBroken\n"), 1, errors.New("exit status 1")
		}
		res, err := runner.RunTests(context.Background(), wsDir, "./pkg/cache")
		if err != nil {
			t.Fatalf("expected nil error on test failure, got %v", err)
		}
		if res.Passed || res.TimedOut || res.ExitCode != 1 || !strings.Contains(res.Output, "TestBroken") {
			t.Fatalf("unexpected failure result: %+v", res)
		}
	})

	t.Run("retries_once_and_cleans_up_on_transient_docker_pipe_eof", func(t *testing.T) {
		var calls [][]string
		runCount := 0
		runner := NewDockerRunner(DockerRunnerConfig{Timeout: 5 * time.Second})
		runner.execFn = func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			calls = append(calls, append([]string{name}, args...))
			if len(args) > 0 && args[0] == "run" {
				runCount++
				if runCount == 1 {
					return []byte(`docker: error during connect: Post "http://%2F%2F.%2Fpipe%2FdockerDesktopLinuxEngine/v1.47/containers/create": EOF.`), 125, errors.New("exit status 125")
				}
				return []byte("ok  \texample.com/demo/pkg/cache\t0.02s\n"), 0, nil
			}
			return []byte("removed"), 0, nil
		}

		res, err := runner.RunTests(context.Background(), wsDir, "./pkg/cache")
		if err != nil {
			t.Fatalf("expected nil error after transient EOF retry, got %v", err)
		}
		if !res.Passed || res.ExitCode != 0 {
			t.Fatalf("expected passing result on retry, got %+v", res)
		}
		if len(calls) != 3 {
			t.Fatalf("expected 3 calls (run -> rm -f -> run), got %d: %v", len(calls), calls)
		}
		firstName := calls[0][4]
		secondName := calls[2][4]
		if firstName == secondName {
			t.Fatalf("expected fresh container name on retry, got identical %q", firstName)
		}
		wantRm := []string{"docker", "rm", "-f", firstName}
		if !reflect.DeepEqual(calls[1], wantRm) {
			t.Fatalf("expected orphan cleanup %v, got %v", wantRm, calls[1])
		}
	})

	t.Run("caps_output_to_32kib_utf8_safe", func(t *testing.T) {
		headMarker := "HEAD-START-MARKER\n"
		tailMarker := "\nTAIL-END-MARKER"
		big := headMarker + strings.Repeat("中文日志🚀", 8000) + tailMarker
		runner := NewDockerRunner(DockerRunnerConfig{})
		runner.execFn = func(_ context.Context, _ string, _ ...string) ([]byte, int, error) {
			return []byte(big), 1, errors.New("exit status 1")
		}
		res, err := runner.RunTests(context.Background(), wsDir, "./...")
		if err != nil {
			t.Fatalf("RunTests unexpected error: %v", err)
		}
		if len(res.Output) > 32*1024 {
			t.Fatalf("output len = %d, want <= %d", len(res.Output), 32*1024)
		}
		if !utf8.ValidString(res.Output) {
			t.Fatal("truncated output is not valid UTF-8")
		}
		if !strings.HasPrefix(res.Output, headMarker) || !strings.HasSuffix(res.Output, tailMarker) {
			t.Fatal("truncated output must preserve head and tail markers")
		}
		if !strings.Contains(res.Output, "[... truncated ") {
			t.Fatal("truncated output missing truncation marker")
		}
	})
}

func TestLocalProcessRunner_ExecutesRealGoTestsAndCatchesFailureAndTimeout(t *testing.T) {
	ctx := context.Background()
	demoRepo := filepath.Join("..", "..", "demo", "repo")
	ws, err := PrepareWorkspace(ctx, demoRepo)
	if err != nil {
		t.Fatalf("PrepareWorkspace(demo/repo): %v", err)
	}
	wsDir := ws.Dir()
	defer func() {
		if err := ws.Close(); err != nil {
			t.Fatalf("Close workspace: %v", err)
		}
		if _, err := os.Stat(wsDir); !os.IsNotExist(err) {
			t.Fatalf("expected workspace %q to be deleted after Close", wsDir)
		}
	}()

	t.Run("green_pass_at_head", func(t *testing.T) {
		runner := NewLocalProcessRunner(30 * time.Second)
		res, err := runner.RunTests(ctx, wsDir, "./...")
		if err != nil {
			t.Fatalf("RunTests unexpected error: %v", err)
		}
		if !res.Passed || res.TimedOut || res.ExitCode != 0 || res.Backend != "local" {
			t.Fatalf("expected green pass, got %+v\noutput:\n%s", res, res.Output)
		}
	})

	t.Run("catches_failing_test", func(t *testing.T) {
		_, err := ws.ApplyEdits([]FileEdit{
			{
				Path:      "pkg/cache/fail_test.go",
				Operation: EditOpCreate,
				Replace:   "package cache\n\nimport \"testing\"\n\nfunc TestIntentionalFail(t *testing.T) {\n\tt.Fatal(\"boom-local-runner\")\n}\n",
			},
		})
		if err != nil {
			t.Fatalf("ApplyEdits failing test: %v", err)
		}
		runner := NewLocalProcessRunner(30 * time.Second)
		res, err := runner.RunTests(ctx, wsDir, "./pkg/cache")
		if err != nil {
			t.Fatalf("RunTests unexpected error: %v", err)
		}
		if res.Passed || res.TimedOut || res.ExitCode == 0 || res.Backend != "local" {
			t.Fatalf("expected failing result, got %+v", res)
		}
		if !strings.Contains(res.Output, "boom-local-runner") {
			t.Fatalf("expected failure output to contain boom-local-runner, got:\n%s", res.Output)
		}
	})

	t.Run("timeout_marks_timed_out", func(t *testing.T) {
		if err := ws.ResetToHEAD(ctx); err != nil {
			t.Fatalf("ResetToHEAD: %v", err)
		}
		_, err := ws.ApplyEdits([]FileEdit{
			{
				Path:      "pkg/cache/sleep_test.go",
				Operation: EditOpCreate,
				Replace:   "package cache\n\nimport (\n\t\"testing\"\n\t\"time\"\n)\n\nfunc TestHang(t *testing.T) {\n\ttime.Sleep(30 * time.Second)\n}\n",
			},
		})
		if err != nil {
			t.Fatalf("ApplyEdits sleeping test: %v", err)
		}
		start := time.Now()
		runner := NewLocalProcessRunner(1 * time.Second)
		res, err := runner.RunTests(ctx, wsDir, "./pkg/cache")
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("expected nil error on timeout, got %v", err)
		}
		if res.Passed || !res.TimedOut || res.Backend != "local" {
			t.Fatalf("expected timeout result, got %+v\noutput:\n%s", res, res.Output)
		}
		if elapsed > 15*time.Second {
			t.Fatalf("timeout test took too long (%s); child process may not have been killed", elapsed)
		}
	})

	t.Run("timeout_terminates_sleeping_test", func(t *testing.T) {
		if err := ws.ResetToHEAD(ctx); err != nil {
			t.Fatalf("ResetToHEAD: %v", err)
		}
		markerDir := t.TempDir()
		markerPath := filepath.Join(markerDir, "started.marker")
		heartbeatPath := filepath.Join(markerDir, "heartbeat.log")
		sleepTestSrc := fmt.Sprintf(`package cache

import (
	"os"
	"testing"
	"time"
)

func appendHeartbeat(path string) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	_, _ = f.WriteString("tick\n")
	_ = f.Close()
}

func TestSleepForever(t *testing.T) {
	appendHeartbeat(%s)
	if err := os.WriteFile(%s, []byte("started"), 0o644); err != nil {
		t.Fatalf("write marker: %%v", err)
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.After(60 * time.Second)
	for {
		select {
		case <-deadline:
			return
		case <-ticker.C:
			appendHeartbeat(%s)
		}
	}
}
`, strconv.Quote(heartbeatPath), strconv.Quote(markerPath), strconv.Quote(heartbeatPath))

		if _, err := ws.ApplyEdits([]FileEdit{
			{
				Path:      "pkg/cache/sleep_test.go",
				Operation: EditOpCreate,
				Replace:   sleepTestSrc,
			},
		}); err != nil {
			t.Fatalf("ApplyEdits sleeping test: %v", err)
		}

		type runOutcome struct {
			res *TestRunResult
			err error
		}
		done := make(chan runOutcome, 1)
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()

		go func() {
			// LocalProcessRunner uses a fresh empty GOCACHE per run; give cold
			// compilation enough headroom on contended 2-vCPU CI runners while
			// keeping the post-cancel termination check strictly bounded below.
			runner := NewLocalProcessRunner(90 * time.Second)
			res, err := runner.RunTests(runCtx, wsDir, "./pkg/cache")
			done <- runOutcome{res: res, err: err}
		}()

		waitDeadline := time.NewTimer(75 * time.Second)
		defer waitDeadline.Stop()
		poll := time.NewTicker(20 * time.Millisecond)
		defer poll.Stop()

		started := false
		for !started {
			if _, err := os.Stat(markerPath); err == nil {
				started = true
				break
			}
			select {
			case out := <-done:
				t.Fatalf("test exited before marker file was created: res=%+v err=%v", out.res, out.err)
			case <-waitDeadline.C:
				cancel()
				t.Fatalf("timed out waiting for compiled test binary to create %q", markerPath)
			case <-poll.C:
			}
		}

		cancelAt := time.Now()
		cancel()

		var out runOutcome
		select {
		case out = <-done:
		case <-time.After(15 * time.Second):
			t.Fatal("RunTests did not return after cancel; child process tree may still be alive")
		}
		elapsed := time.Since(cancelAt)

		if !errors.Is(out.err, context.Canceled) {
			t.Fatalf("expected context.Canceled after marker-triggered cancel, got %v (res=%+v)", out.err, out.res)
		}
		if out.res == nil || out.res.Passed || out.res.Backend != "local" {
			t.Fatalf("unexpected canceled result: %+v", out.res)
		}
		if elapsed > 10*time.Second {
			t.Fatalf("cancel took too long (%s); running *.test.exe may not have been killed", elapsed)
		}

		info1, err := os.Stat(heartbeatPath)
		if err != nil {
			t.Fatalf("stat heartbeat immediately after return: %v", err)
		}
		time.Sleep(350 * time.Millisecond)
		info2, err := os.Stat(heartbeatPath)
		if err != nil {
			t.Fatalf("stat heartbeat after wait: %v", err)
		}
		if info2.Size() != info1.Size() {
			t.Fatalf("compiled test binary continued running after RunTests returned: heartbeat grew from %d to %d bytes", info1.Size(), info2.Size())
		}
	})
}

func TestNewRunner_Modes(t *testing.T) {
	origProbe := probeDockerFn
	defer func() { probeDockerFn = origProbe }()

	r, err := NewRunner("docker", "golang:1.26-alpine", 10*time.Second)
	if err != nil {
		t.Fatalf("NewRunner(docker): %v", err)
	}
	if r.Backend() != "docker" {
		t.Fatalf("expected docker backend, got %q", r.Backend())
	}

	r, err = NewRunner("local", "", 10*time.Second)
	if err != nil {
		t.Fatalf("NewRunner(local): %v", err)
	}
	if r.Backend() != "local" {
		t.Fatalf("expected local backend, got %q", r.Backend())
	}

	probeDockerFn = func(_ context.Context) error { return nil }
	r, err = NewRunner("auto", "golang:1.26-alpine", 10*time.Second)
	if err != nil {
		t.Fatalf("NewRunner(auto/docker-up): %v", err)
	}
	if r.Backend() != "docker" {
		t.Fatalf("expected docker backend when probe succeeds, got %q", r.Backend())
	}

	probeDockerFn = func(ctx context.Context) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("expected docker probe context to carry a deadline")
		}
		return errors.New("daemon unavailable")
	}
	r, err = NewRunner("auto", "golang:1.26-alpine", 10*time.Second)
	if err != nil {
		t.Fatalf("NewRunner(auto/docker-down): %v", err)
	}
	if r.Backend() != "local" {
		t.Fatalf("expected local backend when probe fails, got %q", r.Backend())
	}

	for _, bad := range []string{"", "podman", "invalid"} {
		if _, err := NewRunner(bad, "", 10*time.Second); err == nil {
			t.Errorf("expected error for invalid mode %q, got nil", bad)
		}
	}
}
