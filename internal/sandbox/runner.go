package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// RunnerBackendDocker executes tests inside a restricted Docker container.
	RunnerBackendDocker = "docker"
	// RunnerBackendLocal executes tests via a local Go toolchain subprocess.
	RunnerBackendLocal = "local"

	// DefaultDockerImage is the default container image for DockerRunner.
	DefaultDockerImage = "golang:1.26-alpine"
	// DefaultTestTimeout is the default execution timeout for sandbox test runs.
	DefaultTestTimeout = 60 * time.Second
	// DefaultDockerCPUs is the default CPU limit applied to sandbox containers.
	DefaultDockerCPUs = "1"
	// DefaultDockerMemory is the default memory limit applied to sandbox containers.
	DefaultDockerMemory = "512m"
	// DefaultDockerPIDsLimit is the default PID limit applied to sandbox containers.
	DefaultDockerPIDsLimit = 128

	maxTestOutputBytes = 32 * 1024
	outputHeadPercent  = 70
	outputTailPercent  = 20
	dockerProbeTimeout = 2 * time.Second
	dockerKillTimeout  = 5 * time.Second
	processKillTimeout = 3 * time.Second
	localWaitDelay     = 2 * time.Second
)

// TestRunResult captures the outcome of executing Go tests in a sandbox backend.
type TestRunResult struct {
	Passed     bool   `json:"passed"`
	TimedOut   bool   `json:"timed_out,omitempty"`
	ExitCode   int    `json:"exit_code"`
	Output     string `json:"output,omitempty"`
	Backend    string `json:"backend"`
	DurationMs int64  `json:"duration_ms"`
}

// TestRunner executes Go tests against an isolated workspace directory.
type TestRunner interface {
	RunTests(ctx context.Context, workspaceDir string, packages ...string) (*TestRunResult, error)
	Backend() string
}

// DockerRunnerConfig configures the hardened Docker sandbox runner.
type DockerRunnerConfig struct {
	Image         string
	Timeout       time.Duration
	CPUs          string
	Memory        string
	PIDsLimit     int
	GoModCacheDir string
}

type commandExecutor func(ctx context.Context, name string, args ...string) (output []byte, exitCode int, err error)

var probeDockerFn = func(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, "docker", "info")
	return cmd.Run()
}

// DockerRunner executes Go tests inside an ephemeral, network-isolated,
// read-only, non-root Docker container.
type DockerRunner struct {
	cfg    DockerRunnerConfig
	execFn commandExecutor
}

// NewDockerRunner returns a DockerRunner populated with hardened defaults for
// any unset configuration field.
func NewDockerRunner(cfg DockerRunnerConfig) *DockerRunner {
	if strings.TrimSpace(cfg.Image) == "" {
		cfg.Image = DefaultDockerImage
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTestTimeout
	}
	if strings.TrimSpace(cfg.CPUs) == "" {
		cfg.CPUs = DefaultDockerCPUs
	}
	if strings.TrimSpace(cfg.Memory) == "" {
		cfg.Memory = DefaultDockerMemory
	}
	if cfg.PIDsLimit <= 0 {
		cfg.PIDsLimit = DefaultDockerPIDsLimit
	}
	cfg.GoModCacheDir = strings.TrimSpace(cfg.GoModCacheDir)

	return &DockerRunner{
		cfg:    cfg,
		execFn: runCommandCapture,
	}
}

// Backend returns the runner backend identifier ("docker").
func (r *DockerRunner) Backend() string {
	return RunnerBackendDocker
}

// RunTests executes `go test -count=1 <packages...>` in a hardened container
// with --network=none and forcibly removes the container on timeout or cancel.
func (r *DockerRunner) RunTests(ctx context.Context, workspaceDir string, packages ...string) (*TestRunResult, error) {
	if r == nil {
		return nil, fmt.Errorf("sandbox: docker runner is nil")
	}
	if strings.TrimSpace(workspaceDir) == "" {
		return nil, fmt.Errorf("sandbox: workspaceDir must not be empty")
	}
	absWorkspace, err := filepath.Abs(workspaceDir)
	if err != nil {
		return nil, fmt.Errorf("sandbox: resolve workspaceDir %q: %w", workspaceDir, err)
	}
	pkgs, err := normalizePackages(packages)
	if err != nil {
		return nil, err
	}
	if err := validateDockerFlagValue("image", r.cfg.Image); err != nil {
		return nil, err
	}
	if err := validateDockerFlagValue("cpus", r.cfg.CPUs); err != nil {
		return nil, err
	}
	if err := validateDockerFlagValue("memory", r.cfg.Memory); err != nil {
		return nil, err
	}

	var absModCache string
	if r.cfg.GoModCacheDir != "" {
		var err error
		absModCache, err = filepath.Abs(r.cfg.GoModCacheDir)
		if err != nil {
			return nil, fmt.Errorf("sandbox: resolve GoModCacheDir %q: %w", r.cfg.GoModCacheDir, err)
		}
	}

	execFn := r.execFn
	if execFn == nil {
		execFn = runCommandCapture
	}

	runCtx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()

	forceRemoveContainer := func(name string) {
		killCtx, killCancel := context.WithTimeout(context.Background(), dockerKillTimeout)
		_, _, _ = execFn(killCtx, "docker", "rm", "-f", name)
		killCancel()
	}

	start := time.Now()
	var (
		out      []byte
		exitCode int
		runErr   error
		timedOut bool
		canceled bool
	)

	// Retry once on transient Docker Desktop Windows named-pipe disconnects
	// (`error during connect: ... EOF`) that can leave a `Created` container
	// behind without firing `--rm`.
	for attempt := 0; attempt < 2; attempt++ {
		containerName, err := generateContainerName()
		if err != nil {
			return nil, err
		}

		args := []string{
			"run",
			"--rm",
			"--name", containerName,
			"--network=none",
			"--cpus=" + r.cfg.CPUs,
			"--memory=" + r.cfg.Memory,
			"--pids-limit=" + strconv.Itoa(r.cfg.PIDsLimit),
			"--read-only",
			"--tmpfs", "/tmp:rw,exec,size=256m",
			"--tmpfs", "/gocache:rw,size=256m",
			"--user", "65532:65532",
			"-e", "HOME=/tmp",
			"-e", "GOCACHE=/gocache",
			"-e", "GOTOOLCHAIN=local",
			"-e", "CGO_ENABLED=0",
			"-v", absWorkspace + ":/workspace:rw",
		}
		if absModCache != "" {
			args = append(args,
				"-v", absModCache+":/gomodcache:ro",
				"-e", "GOMODCACHE=/gomodcache",
			)
		}
		args = append(args,
			"-w", "/workspace",
			r.cfg.Image,
			"go", "test", "-count=1",
		)
		args = append(args, pkgs...)

		out, exitCode, runErr = execFn(runCtx, "docker", args...)
		timedOut = errors.Is(runCtx.Err(), context.DeadlineExceeded) || errors.Is(runErr, context.DeadlineExceeded)
		canceled = errors.Is(runCtx.Err(), context.Canceled) || errors.Is(runErr, context.Canceled)

		if timedOut || canceled {
			// Force-remove using a fresh bounded context so hung containers are never orphaned.
			forceRemoveContainer(containerName)
			break
		}
		if runErr != nil && isTransientDockerPipeEOF(string(out)) {
			// Clean up any container that reached `Created` before the daemon pipe dropped.
			forceRemoveContainer(containerName)
			if attempt == 0 && runCtx.Err() == nil {
				timer := time.NewTimer(250 * time.Millisecond)
				select {
				case <-runCtx.Done():
					timer.Stop()
					timedOut = errors.Is(runCtx.Err(), context.DeadlineExceeded)
					canceled = errors.Is(runCtx.Err(), context.Canceled)
					runErr = runCtx.Err()
				case <-timer.C:
					continue
				}
			}
			break
		}
		break
	}
	durationMs := time.Since(start).Milliseconds()

	if timedOut && exitCode == 0 {
		exitCode = -1
	}

	res := &TestRunResult{
		Passed:     !timedOut && !canceled && runErr == nil && exitCode == 0,
		TimedOut:   timedOut,
		ExitCode:   exitCode,
		Output:     truncateTestOutput(string(out), maxTestOutputBytes),
		Backend:    RunnerBackendDocker,
		DurationMs: durationMs,
	}

	if timedOut {
		return res, nil
	}
	if canceled {
		if err := runCtx.Err(); err != nil {
			return res, err
		}
		return res, context.Canceled
	}
	if runErr != nil && exitCode <= 0 {
		return res, fmt.Errorf("sandbox: run docker test: %w", runErr)
	}
	return res, nil
}

// LocalProcessRunner executes Go tests directly via `go test` inside the
// isolated workspace using a scrubbed environment and temporary Go caches.
type LocalProcessRunner struct {
	timeout time.Duration
}

// NewLocalProcessRunner creates a LocalProcessRunner with the given timeout
// (defaulting to DefaultTestTimeout if non-positive).
func NewLocalProcessRunner(timeout time.Duration) *LocalProcessRunner {
	if timeout <= 0 {
		timeout = DefaultTestTimeout
	}
	return &LocalProcessRunner{timeout: timeout}
}

// Backend returns the runner backend identifier ("local").
func (r *LocalProcessRunner) Backend() string {
	return RunnerBackendLocal
}

// RunTests executes `go test -count=1 <packages...>` in workspaceDir with
// isolated temp GOCACHE/GOTMPDIR directories and kills child process trees on
// timeout or cancellation.
func (r *LocalProcessRunner) RunTests(ctx context.Context, workspaceDir string, packages ...string) (*TestRunResult, error) {
	if r == nil {
		return nil, fmt.Errorf("sandbox: local runner is nil")
	}
	if strings.TrimSpace(workspaceDir) == "" {
		return nil, fmt.Errorf("sandbox: workspaceDir must not be empty")
	}
	absWorkspace, err := filepath.Abs(workspaceDir)
	if err != nil {
		return nil, fmt.Errorf("sandbox: resolve workspaceDir %q: %w", workspaceDir, err)
	}
	info, err := os.Stat(absWorkspace)
	if err != nil {
		return nil, fmt.Errorf("sandbox: stat workspaceDir %q: %w", absWorkspace, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("sandbox: workspaceDir %q is not a directory", absWorkspace)
	}
	pkgs, err := normalizePackages(packages)
	if err != nil {
		return nil, err
	}

	tmpRoot, err := os.MkdirTemp("", "airlock-local-go-*")
	if err != nil {
		return nil, fmt.Errorf("sandbox: create temp go cache dir: %w", err)
	}
	defer func() {
		_ = removeDirAllForce(tmpRoot)
	}()

	goCacheDir := filepath.Join(tmpRoot, "gocache")
	goTmpDir := filepath.Join(tmpRoot, "gotmp")
	if err := os.MkdirAll(goCacheDir, 0o700); err != nil {
		return nil, fmt.Errorf("sandbox: create temp GOCACHE: %w", err)
	}
	if err := os.MkdirAll(goTmpDir, 0o700); err != nil {
		return nil, fmt.Errorf("sandbox: create temp GOTMPDIR: %w", err)
	}

	cmdArgs := append([]string{"test", "-count=1"}, pkgs...)
	runCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "go", cmdArgs...)
	cmd.Dir = absWorkspace
	cmd.Env = buildLocalRunnerEnv(goCacheDir, goTmpDir)
	configureProcessGroup(cmd)
	cmd.WaitDelay = localWaitDelay
	cmd.Cancel = func() error {
		return killProcessTree(cmd.Process)
	}

	outBuf := newLimitedOutputWriter(maxTestOutputBytes)
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf

	start := time.Now()
	runErr := cmd.Run()
	durationMs := time.Since(start).Milliseconds()

	exitCode := extractExitCode(runErr)
	timedOut := errors.Is(runCtx.Err(), context.DeadlineExceeded) || errors.Is(runErr, context.DeadlineExceeded)
	canceled := errors.Is(runCtx.Err(), context.Canceled) || errors.Is(runErr, context.Canceled)

	if timedOut && exitCode == 0 {
		exitCode = -1
	}

	res := &TestRunResult{
		Passed:     !timedOut && !canceled && runErr == nil && exitCode == 0,
		TimedOut:   timedOut,
		ExitCode:   exitCode,
		Output:     outBuf.String(),
		Backend:    RunnerBackendLocal,
		DurationMs: durationMs,
	}

	if timedOut {
		return res, nil
	}
	if canceled {
		if err := runCtx.Err(); err != nil {
			return res, err
		}
		return res, context.Canceled
	}
	if runErr != nil && exitCode <= 0 {
		return res, fmt.Errorf("sandbox: run local go test: %w", runErr)
	}
	return res, nil
}

// NewRunner selects a TestRunner according to mode ("docker", "local", or "auto").
// "docker" is strict and never falls back; "auto" probes `docker info` with a
// 2-second timeout and falls back to LocalProcessRunner when unavailable.
func NewRunner(mode, image string, timeout time.Duration) (TestRunner, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case RunnerBackendDocker:
		return NewDockerRunner(DockerRunnerConfig{
			Image:   image,
			Timeout: timeout,
		}), nil
	case RunnerBackendLocal:
		return NewLocalProcessRunner(timeout), nil
	case "auto":
		probeCtx, cancel := context.WithTimeout(context.Background(), dockerProbeTimeout)
		err := probeDockerFn(probeCtx)
		cancel()
		if err == nil {
			return NewDockerRunner(DockerRunnerConfig{
				Image:   image,
				Timeout: timeout,
			}), nil
		}
		return NewLocalProcessRunner(timeout), nil
	default:
		return nil, fmt.Errorf("sandbox: unknown runner mode %q (expected docker, local, or auto)", mode)
	}
}

func normalizePackages(packages []string) ([]string, error) {
	if len(packages) == 0 {
		return []string{"./..."}, nil
	}
	normalized := make([]string, 0, len(packages))
	for _, raw := range packages {
		pkg := strings.TrimSpace(raw)
		if pkg == "" {
			return nil, fmt.Errorf("sandbox: package pattern must not be empty")
		}
		if strings.ContainsAny(pkg, " \t\r\n\x00") {
			return nil, fmt.Errorf("sandbox: package pattern %q contains whitespace or NUL", raw)
		}
		if strings.HasPrefix(pkg, "-") {
			return nil, fmt.Errorf("sandbox: package pattern %q must not start with '-'", raw)
		}
		if filepath.IsAbs(pkg) || strings.HasPrefix(pkg, "/") || strings.HasPrefix(pkg, `\`) || strings.Contains(pkg, ":") {
			return nil, fmt.Errorf("sandbox: package pattern %q must not be absolute or contain ':'", raw)
		}
		for _, seg := range strings.FieldsFunc(pkg, func(r rune) bool { return r == '/' || r == '\\' }) {
			if seg == ".." {
				return nil, fmt.Errorf("sandbox: package pattern %q must not contain '..' traversal", raw)
			}
		}
		normalized = append(normalized, pkg)
	}
	return normalized, nil
}

func validateDockerFlagValue(field, raw string) error {
	if raw == "" {
		return fmt.Errorf("sandbox: docker %s must not be empty", field)
	}
	if strings.HasPrefix(raw, "-") {
		return fmt.Errorf("sandbox: docker %s %q must not start with '-'", field, raw)
	}
	if strings.ContainsAny(raw, " \t\r\n\x00") {
		return fmt.Errorf("sandbox: docker %s %q must not contain whitespace or NUL", field, raw)
	}
	return nil
}

func isTransientDockerPipeEOF(output string) bool {
	return strings.Contains(strings.ToLower(output), "error during connect") &&
		strings.Contains(output, "EOF")
}

func generateContainerName() (string, error) {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("sandbox: generate container name: %w", err)
	}
	return "airlock-sbx-" + hex.EncodeToString(buf[:]), nil
}

var allowedLocalEnvKeys = map[string]bool{
	"PATH":                   true,
	"PATHEXT":                true,
	"SYSTEMROOT":             true,
	"SYSTEMDRIVE":            true,
	"WINDIR":                 true,
	"COMSPEC":                true,
	"PROCESSOR_ARCHITECTURE": true,
	"NUMBER_OF_PROCESSORS":   true,
	"OS":                     true,
	"GOROOT":                 true,
	"GOPATH":                 true,
	"GOMODCACHE":             true,
	"HOME":                   true,
	"USERPROFILE":            true,
}

func buildLocalRunnerEnv(goCacheDir, goTmpDir string) []string {
	env := make([]string, 0, len(allowedLocalEnvKeys)+8)
	for _, entry := range os.Environ() {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if allowedLocalEnvKeys[strings.ToUpper(key)] {
			env = append(env, entry)
		}
	}
	env = append(env,
		"GOTOOLCHAIN=local",
		"CGO_ENABLED=0",
		"GOPROXY=off",
		"GOCACHE="+goCacheDir,
		"GOTMPDIR="+goTmpDir,
		"TEMP="+goTmpDir,
		"TMP="+goTmpDir,
		"TMPDIR="+goTmpDir,
	)
	return env
}

func runCommandCapture(ctx context.Context, name string, args ...string) ([]byte, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = localWaitDelay
	outBuf := newLimitedOutputWriter(maxTestOutputBytes)
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	err := cmd.Run()
	return []byte(outBuf.String()), extractExitCode(err), err
}

func extractExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

// limitedOutputWriter bounds memory while retaining head and tail segments of
// combined stdout/stderr so noisy test panics cannot exhaust RAM or DB rows.
type limitedOutputWriter struct {
	mu       sync.Mutex
	maxBytes int
	tailCap  int
	head     []byte
	tail     []byte
	tailPos  int
	tailFull bool
	total    int
}

func newLimitedOutputWriter(maxBytes int) *limitedOutputWriter {
	tailCap := (maxBytes * outputTailPercent) / 100
	if tailCap < 0 {
		tailCap = 0
	}
	return &limitedOutputWriter{
		maxBytes: maxBytes,
		tailCap:  tailCap,
		tail:     make([]byte, tailCap),
	}
}

func (w *limitedOutputWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.total += len(p)
	if len(w.head) < w.maxBytes {
		remain := w.maxBytes - len(w.head)
		n := min(remain, len(p))
		w.head = append(w.head, p[:n]...)
	}
	w.appendTail(p)
	return len(p), nil
}

func (w *limitedOutputWriter) appendTail(p []byte) {
	if w.tailCap == 0 || len(p) == 0 {
		return
	}
	if len(p) >= w.tailCap {
		copy(w.tail, p[len(p)-w.tailCap:])
		w.tailPos = 0
		w.tailFull = true
		return
	}
	first := min(len(p), w.tailCap-w.tailPos)
	copy(w.tail[w.tailPos:], p[:first])
	if first < len(p) {
		copy(w.tail, p[first:])
	}
	w.tailPos += len(p)
	if w.tailPos >= w.tailCap {
		w.tailPos -= w.tailCap
		w.tailFull = true
	}
}

func (w *limitedOutputWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.total <= w.maxBytes {
		return string(w.head)
	}
	var tailBytes []byte
	if w.tailFull {
		tailBytes = make([]byte, w.tailCap)
		n := copy(tailBytes, w.tail[w.tailPos:])
		copy(tailBytes[n:], w.tail[:w.tailPos])
	} else {
		tailBytes = append([]byte(nil), w.tail[:w.tailPos]...)
	}
	return assembleTruncated(string(w.head), string(tailBytes), w.total, w.maxBytes)
}

func truncateTestOutput(raw string, maxBytes int) string {
	if maxBytes <= 0 || len(raw) <= maxBytes {
		return raw
	}
	return assembleTruncated(raw, raw, len(raw), maxBytes)
}

func assembleTruncated(headSrc, tailSrc string, totalBytes, maxBytes int) string {
	if maxBytes <= 0 || totalBytes <= maxBytes {
		return headSrc
	}
	headBudget := (maxBytes * outputHeadPercent) / 100
	tailBudget := (maxBytes * outputTailPercent) / 100
	marker := fmt.Sprintf("\n[... truncated %d bytes ...]\n", totalBytes-headBudget-tailBudget)

	if headBudget+tailBudget+len(marker) > maxBytes {
		usable := maxBytes - len(marker)
		if usable <= 0 {
			return trimValidUTF8Prefix(headSrc, maxBytes)
		}
		headBudget = (usable * outputHeadPercent) / (outputHeadPercent + outputTailPercent)
		tailBudget = usable - headBudget
		marker = fmt.Sprintf("\n[... truncated %d bytes ...]\n", totalBytes-headBudget-tailBudget)
	}

	head := trimValidUTF8Prefix(headSrc, headBudget)
	tail := trimValidUTF8Suffix(tailSrc, tailBudget)
	omitted := max(0, totalBytes-len(head)-len(tail))
	marker = fmt.Sprintf("\n[... truncated %d bytes ...]\n", omitted)

	out := head + marker + tail
	if len(out) > maxBytes {
		overflow := len(out) - maxBytes
		if len(tail) >= overflow {
			tail = trimValidUTF8Suffix(tail, len(tail)-overflow)
		} else {
			head = trimValidUTF8Prefix(head, max(0, len(head)-overflow))
		}
		omitted = max(0, totalBytes-len(head)-len(tail))
		marker = fmt.Sprintf("\n[... truncated %d bytes ...]\n", omitted)
		out = head + marker + tail
	}
	if len(out) > maxBytes {
		return trimValidUTF8Prefix(headSrc, maxBytes)
	}
	return out
}

func trimValidUTF8Prefix(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if maxBytes >= len(s) {
		return s
	}
	b := s[:maxBytes]
	for i := 0; i < utf8.UTFMax-1 && len(b) > 0; i++ {
		r, size := utf8.DecodeLastRuneInString(b)
		if r != utf8.RuneError || size != 1 {
			break
		}
		if !utf8.RuneStart(b[len(b)-1]) {
			b = b[:len(b)-1]
			continue
		}
		if b[len(b)-1] >= 0xC0 {
			b = b[:len(b)-1]
		}
		break
	}
	return b
}

func trimValidUTF8Suffix(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if maxBytes >= len(s) {
		return s
	}
	b := s[len(s)-maxBytes:]
	for i := 0; i < utf8.UTFMax-1 && len(b) > 0 && !utf8.RuneStart(b[0]); i++ {
		b = b[1:]
	}
	return b
}
