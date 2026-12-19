package github

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type demoCommitStage struct {
	message string
	date    string
	paths   []string
	rest    bool
}

var ordergateStages = []demoCommitStage{
	{
		message: "initial ordergate service",
		date:    "2026-01-10T09:00:00Z",
		paths: []string{
			"go.mod",
			"pkg/cache",
			"pkg/webhook",
			"pkg/worker",
			"docs/architecture.md",
			"docs/configuration.md",
		},
	},
	{
		message: "add pagination and rate limiter",
		date:    "2026-01-15T14:30:00Z",
		paths: []string{
			"pkg/pagination",
			"pkg/ratelimit",
		},
	},
	{
		message: "update troubleshooting runbook",
		date:    "2026-01-20T16:45:00Z",
		paths: []string{
			"docs/runbook-troubleshooting.md",
		},
		rest: true,
	},
}

// EnsureDemoRepo copies the static fixture repository at fixtureDir (e.g.,
// "demo/repo") into runtimeRepoDir and initializes a standalone Git repository
// with 3 deterministic commits.
//
// Keeping .git strictly inside runtimeRepoDir avoids committing a nested .git
// directory inside Airlock's own repository while still giving Demo Mode real
// git history for read-only git_log and git_show tools. Calling EnsureDemoRepo
// when runtimeRepoDir/.git already exists is a no-op so existing checkouts and
// commit history remain stable across restarts.
func EnsureDemoRepo(fixtureDir, runtimeRepoDir string) error {
	if strings.TrimSpace(fixtureDir) == "" {
		return fmt.Errorf("demo repo: fixtureDir must not be empty")
	}
	if strings.TrimSpace(runtimeRepoDir) == "" {
		return fmt.Errorf("demo repo: runtimeRepoDir must not be empty")
	}

	absFixture, err := filepath.Abs(fixtureDir)
	if err != nil {
		return fmt.Errorf("demo repo: resolve fixtureDir %q: %w", fixtureDir, err)
	}
	info, err := os.Stat(absFixture)
	if err != nil {
		return fmt.Errorf("demo repo: stat fixtureDir %q: %w", absFixture, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("demo repo: fixtureDir %q is not a directory", absFixture)
	}

	absRuntime, err := filepath.Abs(runtimeRepoDir)
	if err != nil {
		return fmt.Errorf("demo repo: resolve runtimeRepoDir %q: %w", runtimeRepoDir, err)
	}

	if _, err := os.Stat(filepath.Join(absRuntime, ".git")); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("demo repo: stat runtime .git: %w", err)
	}

	// Refuse to clobber a pre-existing non-empty directory that has no .git.
	preExistingEmptyDir := false
	if rtInfo, err := os.Stat(absRuntime); err == nil {
		if !rtInfo.IsDir() {
			return fmt.Errorf("demo repo: runtimeRepoDir %q exists and is not a directory", absRuntime)
		}
		entries, err := os.ReadDir(absRuntime)
		if err != nil {
			return fmt.Errorf("demo repo: read runtimeRepoDir %q: %w", absRuntime, err)
		}
		if len(entries) > 0 {
			return fmt.Errorf("demo repo: runtimeRepoDir %q exists and is non-empty without .git", absRuntime)
		}
		preExistingEmptyDir = true
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("demo repo: stat runtimeRepoDir %q: %w", absRuntime, err)
	}

	parentDir := filepath.Dir(absRuntime)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return fmt.Errorf("demo repo: mkdir parent of runtimeRepoDir %q: %w", parentDir, err)
	}

	// Stage inside a sibling directory on the same filesystem so publishing
	// runtimeRepoDir is atomic; failures never leave a partial .git behind.
	stagingDir, err := os.MkdirTemp(parentDir, ".airlock-demo-staging-*")
	if err != nil {
		return fmt.Errorf("demo repo: create staging dir under %q: %w", parentDir, err)
	}
	defer func() {
		if stagingDir != "" {
			_ = os.RemoveAll(stagingDir)
		}
	}()

	if err := runGit(stagingDir, nil, "-c", "core.autocrlf=false", "init", "-b", "main"); err != nil {
		return fmt.Errorf("demo repo: git init: %w", err)
	}
	if err := runGit(stagingDir, nil, "config", "core.autocrlf", "false"); err != nil {
		return fmt.Errorf("demo repo: git config core.autocrlf=false: %w", err)
	}
	if err := runGit(stagingDir, nil, "config", "core.safecrlf", "false"); err != nil {
		return fmt.Errorf("demo repo: git config core.safecrlf=false: %w", err)
	}

	copied := make(map[string]bool)
	commits := 0
	for _, stage := range ordergateStages {
		stageCopied := 0
		for _, rel := range stage.paths {
			n, err := copyPathIfExists(absFixture, stagingDir, rel, copied)
			if err != nil {
				return fmt.Errorf("demo repo: copy %q for stage %q: %w", rel, stage.message, err)
			}
			stageCopied += n
		}
		if stage.rest {
			n, err := copyRemainingFiles(absFixture, stagingDir, copied)
			if err != nil {
				return fmt.Errorf("demo repo: copy remaining files for stage %q: %w", stage.message, err)
			}
			stageCopied += n
		}
		if stageCopied == 0 {
			continue
		}

		if err := runGit(stagingDir, nil, "add", "-A"); err != nil {
			return fmt.Errorf("demo repo: git add for stage %q: %w", stage.message, err)
		}
		commitEnv := append(os.Environ(),
			"GIT_AUTHOR_DATE="+stage.date,
			"GIT_COMMITTER_DATE="+stage.date,
		)
		// Pass author/committer identity inline so users without global git config succeed.
		if err := runGit(
			stagingDir,
			commitEnv,
			"-c", "user.name=demo",
			"-c", "user.email=demo@airlock.local",
			"-c", "commit.gpgsign=false",
			"commit", "-m", stage.message,
		); err != nil {
			return fmt.Errorf("demo repo: git commit %q: %w", stage.message, err)
		}
		commits++
	}
	if commits == 0 {
		return fmt.Errorf("demo repo: fixtureDir %q contains no files to commit", absFixture)
	}

	if preExistingEmptyDir {
		// os.Remove only succeeds if absRuntime is still empty.
		if err := os.Remove(absRuntime); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("demo repo: prepare empty runtimeRepoDir %q: %w", absRuntime, err)
		}
	}
	if err := os.Rename(stagingDir, absRuntime); err != nil {
		if _, statErr := os.Stat(filepath.Join(absRuntime, ".git")); statErr == nil {
			return nil
		}
		return fmt.Errorf("demo repo: publish runtimeRepoDir %q: %w", absRuntime, err)
	}
	stagingDir = ""

	return nil
}

func copyPathIfExists(srcRoot, dstRoot, rel string, copied map[string]bool) (int, error) {
	srcPath := filepath.Join(srcRoot, filepath.FromSlash(rel))
	if _, err := os.Stat(srcPath); os.IsNotExist(err) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	return copyTree(srcRoot, srcPath, dstRoot, copied)
}

func copyRemainingFiles(srcRoot, dstRoot string, copied map[string]bool) (int, error) {
	return copyTree(srcRoot, srcRoot, dstRoot, copied)
}

func copyTree(srcRoot, walkRoot, dstRoot string, copied map[string]bool) (int, error) {
	count := 0
	err := filepath.WalkDir(walkRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Name() == ".git" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		relFile, err := filepath.Rel(srcRoot, path)
		if err != nil {
			return err
		}
		key := filepath.ToSlash(relFile)
		if copied[key] {
			return nil
		}
		if err := copyFile(path, filepath.Join(dstRoot, relFile)); err != nil {
			return err
		}
		copied[key] = true
		count++
		return nil
	})
	return count, err
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	info, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode()&0o777)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func runGit(dir string, env []string, args ...string) error {
	cmdArgs := append([]string{"-C", dir}, args...)
	cmd := exec.Command("git", cmdArgs...)
	if env != nil {
		cmd.Env = env
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
