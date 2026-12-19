package sandbox

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Workspace owns an isolated temporary copy of a repository with its own local
// baseline git commit so fix attempts can be edited, diffed, and reset without
// ever mutating the source repository.
type Workspace struct {
	dir      string
	realRoot string
}

// PrepareWorkspace copies srcRepoPath (excluding any .git directories) into a
// fresh temporary directory and creates a clean baseline git commit.
func PrepareWorkspace(ctx context.Context, srcRepoPath string) (*Workspace, error) {
	if strings.TrimSpace(srcRepoPath) == "" {
		return nil, fmt.Errorf("sandbox: srcRepoPath must not be empty")
	}
	absSrc, err := filepath.Abs(srcRepoPath)
	if err != nil {
		return nil, fmt.Errorf("sandbox: resolve srcRepoPath %q: %w", srcRepoPath, err)
	}
	srcInfo, err := os.Stat(absSrc)
	if err != nil {
		return nil, fmt.Errorf("sandbox: stat srcRepoPath %q: %w", absSrc, err)
	}
	if !srcInfo.IsDir() {
		return nil, fmt.Errorf("sandbox: srcRepoPath %q is not a directory", absSrc)
	}

	tmpDir, err := os.MkdirTemp("", "airlock-ws-*")
	if err != nil {
		return nil, fmt.Errorf("sandbox: create temp workspace: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = removeDirAllForce(tmpDir)
		}
	}()

	// Ensure non-root Docker sandbox containers (--user 65532:65532) can read and
	// traverse the bind-mounted workspace on POSIX hosts where MkdirTemp uses 0700.
	if err := os.Chmod(tmpDir, 0o755); err != nil {
		return nil, fmt.Errorf("sandbox: chmod temp workspace %q: %w", tmpDir, err)
	}

	if err := copyTreeSkippingGit(absSrc, tmpDir); err != nil {
		return nil, err
	}

	if err := initBaselineRepo(ctx, tmpDir); err != nil {
		return nil, err
	}

	realRoot, err := filepath.EvalSymlinks(tmpDir)
	if err != nil {
		return nil, fmt.Errorf("sandbox: resolve workspace realpath %q: %w", tmpDir, err)
	}

	cleanup = false
	return &Workspace{
		dir:      tmpDir,
		realRoot: filepath.Clean(realRoot),
	}, nil
}

// Dir returns the path to the isolated workspace directory.
func (w *Workspace) Dir() string {
	if w == nil {
		return ""
	}
	return w.dir
}

// ResetToHEAD restores tracked files to the baseline commit and removes all
// untracked and ignored files created by previous fix attempts or test runs.
func (w *Workspace) ResetToHEAD(ctx context.Context) error {
	if w == nil || w.dir == "" {
		return fmt.Errorf("sandbox: workspace is closed")
	}
	if _, err := runGit(ctx, w.dir, "reset", "--hard", "HEAD"); err != nil {
		return fmt.Errorf("sandbox: reset workspace to HEAD: %w", err)
	}
	if _, err := runGit(ctx, w.dir, "clean", "-fdx"); err != nil {
		return fmt.Errorf("sandbox: clean workspace: %w", err)
	}
	return nil
}

// Diff returns a canonical unified diff relative to the baseline HEAD commit,
// including newly created untracked files marked via intent-to-add.
func (w *Workspace) Diff(ctx context.Context) (string, error) {
	if w == nil || w.dir == "" {
		return "", fmt.Errorf("sandbox: workspace is closed")
	}
	if _, err := runGit(ctx, w.dir, "add", "-N", "--", "."); err != nil {
		return "", fmt.Errorf("sandbox: mark new files intent-to-add: %w", err)
	}
	out, err := runGit(
		ctx,
		w.dir,
		"-c", "core.autocrlf=false",
		"-c", "core.safecrlf=false",
		"-c", "core.quotepath=false",
		"diff", "HEAD", "--no-color", "--no-ext-diff", "--src-prefix=a/", "--dst-prefix=b/",
	)
	if err != nil {
		return "", fmt.Errorf("sandbox: compute git diff: %w", err)
	}
	if strings.TrimSpace(out) == "" {
		return "", nil
	}
	return out, nil
}

// Close removes the isolated temporary workspace directory and clears any
// read-only attributes that git pack files or Windows ACLs may leave behind.
func (w *Workspace) Close() error {
	if w == nil || w.dir == "" {
		return nil
	}
	dir := w.dir
	w.dir = ""
	w.realRoot = ""
	return removeDirAllForce(dir)
}

func initBaselineRepo(ctx context.Context, dir string) error {
	// Disable autocrlf and fileMode locally so diffs stay byte-faithful across
	// Windows, macOS, and Linux and pass `git apply --check` cleanly.
	cmds := [][]string{
		{"-c", "core.autocrlf=false", "init", "-b", "main"},
		{"config", "core.autocrlf", "false"},
		{"config", "core.fileMode", "false"},
		{"config", "core.safecrlf", "false"},
		{"add", "-A"},
		{
			"-c", "user.name=airlock-sandbox",
			"-c", "user.email=sandbox@airlock.local",
			"-c", "commit.gpgsign=false",
			"commit", "--allow-empty", "-m", "baseline",
		},
	}
	for _, args := range cmds {
		if _, err := runGit(ctx, dir, args...); err != nil {
			return fmt.Errorf("sandbox: init baseline git repo (%v): %w", args, err)
		}
	}
	return nil
}

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func copyTreeSkippingGit(srcRoot, dstRoot string) error {
	return filepath.WalkDir(srcRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == srcRoot {
			return nil
		}
		if strings.EqualFold(d.Name(), ".git") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		rel, err := filepath.Rel(srcRoot, path)
		if err != nil {
			return fmt.Errorf("sandbox: rel path %q: %w", path, err)
		}
		dstPath := filepath.Join(dstRoot, rel)

		if d.Type()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return fmt.Errorf("sandbox: read symlink %q: %w", path, err)
			}
			if err := os.Symlink(target, dstPath); err != nil {
				return fmt.Errorf("sandbox: recreate symlink %q: %w", dstPath, err)
			}
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("sandbox: stat %q: %w", path, err)
		}

		if d.IsDir() {
			dirMode := info.Mode().Perm() | 0o755
			if err := os.MkdirAll(dstPath, dirMode); err != nil {
				return fmt.Errorf("sandbox: mkdir %q: %w", dstPath, err)
			}
			if err := os.Chmod(dstPath, dirMode); err != nil {
				return fmt.Errorf("sandbox: chmod dir %q: %w", dstPath, err)
			}
			return nil
		}

		if !info.Mode().IsRegular() {
			return nil
		}
		return copyFile(path, dstPath, info.Mode().Perm())
	})
}

func copyFile(src, dst string, perm fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("sandbox: open %q: %w", src, err)
	}
	defer in.Close()

	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return fmt.Errorf("sandbox: mkdir parent for %q: %w", dst, err)
	}
	fileMode := perm.Perm() | 0o644
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, fileMode)
	if err != nil {
		return fmt.Errorf("sandbox: create %q: %w", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return fmt.Errorf("sandbox: copy %q to %q: %w", src, dst, err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("sandbox: close %q: %w", dst, err)
	}
	if err := os.Chmod(dst, fileMode); err != nil {
		return fmt.Errorf("sandbox: chmod %q: %w", dst, err)
	}
	return nil
}

func removeDirAllForce(dir string) error {
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return nil
	}
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(path, 0o700)
		} else {
			_ = os.Chmod(path, 0o600)
		}
		return nil
	})
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("sandbox: remove workspace %q: %w", dir, err)
	}
	return nil
}
