// Package config loads and validates Airlock runtime configuration from
// environment variables with safe local-first defaults for Demo Mode.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// ModeDemo runs against the self-contained demo fixture repository and
	// SQLite-backed mock GitHub provider without external credentials.
	ModeDemo = "demo"
	// ModeGitHub connects to a real GitHub repository via PAT and optional webhook.
	ModeGitHub = "github"

	// SandboxModeDocker runs patch verification tests inside an isolated Docker container.
	SandboxModeDocker = "docker"
	// SandboxModeLocal runs patch verification tests directly on the host machine.
	SandboxModeLocal = "local"
	// SandboxModeAuto prefers Docker and falls back to local execution when unavailable.
	SandboxModeAuto = "auto"
)

// Config holds all runtime, Temporal, LLM/Embedding, GitHub, security, and
// resource-budget settings for the Airlock server and CLI.
type Config struct {
	Mode              string
	HTTPAddr          string
	SQLitePath        string
	DataDir           string
	DemoFixtureDir    string
	TemporalAddr      string
	TemporalNamespace string
	TemporalTaskQueue string

	LLMBaseURL       string
	LLMAPIKey        string
	LLMModel         string
	LLMMock          bool
	EmbeddingBaseURL string
	EmbeddingAPIKey  string
	EmbeddingModel   string

	GitHubToken         string
	GitHubWebhookSecret string
	GitHubAPIBaseURL    string
	ApprovalTokenSecret string

	MaxInvestigationSteps int
	MaxTotalTokens        int
	MaxToolOutputBytes    int
	MaxContextTokens      int
	MaxAutoRepairs        int
	MaxRevisionRounds     int
	ApprovalTimeout       time.Duration

	EnableCodeFix  bool
	SandboxMode    string
	SandboxImage   string
	SandboxTimeout time.Duration
	MaxFixAttempts int
}

// LoadFromEnv reads configuration from OS environment variables, applies
// specification defaults, generates an ephemeral 32-byte hex ApprovalTokenSecret
// when unset, and validates mode credentials and positive loop budgets.
func LoadFromEnv() (*Config, error) {
	mode := envString("AIRLOCK_MODE", ModeDemo)
	if mode != ModeDemo && mode != ModeGitHub {
		return nil, fmt.Errorf("invalid AIRLOCK_MODE %q: must be %q or %q", mode, ModeDemo, ModeGitHub)
	}

	llmAPIKey := envString("LLM_API_KEY", "")
	llmMockSet, llmMockVal, err := envOptionalBool("LLM_MOCK")
	if err != nil {
		return nil, err
	}
	// In demo mode, default to deterministic offline mock reasoning when no
	// LLM API key is configured so local quickstart and Eval work out of the box.
	llmMock := mode == ModeDemo && llmAPIKey == ""
	if llmMockSet {
		llmMock = llmMockVal
	}

	githubToken := envString("GITHUB_TOKEN", "")
	if mode == ModeGitHub && githubToken == "" {
		return nil, fmt.Errorf("GITHUB_TOKEN is required when AIRLOCK_MODE=%q", ModeGitHub)
	}

	approvalSecret := envString("APPROVAL_TOKEN_SECRET", "")
	if approvalSecret == "" {
		approvalSecret, err = randomHexSecret(32)
		if err != nil {
			return nil, fmt.Errorf("generate ApprovalTokenSecret: %w", err)
		}
	}

	maxSteps, err := envPositiveInt("MAX_INVESTIGATION_STEPS", 8)
	if err != nil {
		return nil, err
	}
	maxTotalTokens, err := envPositiveInt("MAX_TOTAL_TOKENS", 32000)
	if err != nil {
		return nil, err
	}
	maxToolBytes, err := envPositiveInt("MAX_TOOL_OUTPUT_BYTES", 12000)
	if err != nil {
		return nil, err
	}
	maxContextTokens, err := envPositiveInt("MAX_CONTEXT_TOKENS", 16000)
	if err != nil {
		return nil, err
	}
	maxAutoRepairs, err := envPositiveInt("MAX_AUTO_REPAIRS", 2)
	if err != nil {
		return nil, err
	}
	maxRevisionRounds, err := envPositiveInt("MAX_REVISION_ROUNDS", 3)
	if err != nil {
		return nil, err
	}
	approvalTimeout, err := envPositiveDuration("APPROVAL_TIMEOUT", 72*time.Hour)
	if err != nil {
		return nil, err
	}

	enableCodeFixSet, enableCodeFixVal, err := envOptionalBool("ENABLE_CODE_FIX")
	if err != nil {
		return nil, err
	}
	enableCodeFix := false
	if enableCodeFixSet {
		enableCodeFix = enableCodeFixVal
	}

	sandboxMode := envString("SANDBOX_MODE", SandboxModeDocker)
	if sandboxMode != SandboxModeDocker && sandboxMode != SandboxModeLocal && sandboxMode != SandboxModeAuto {
		return nil, fmt.Errorf("invalid SANDBOX_MODE %q: must be %q, %q, or %q", sandboxMode, SandboxModeDocker, SandboxModeLocal, SandboxModeAuto)
	}
	sandboxTimeout, err := envPositiveDuration("SANDBOX_TIMEOUT", 60*time.Second)
	if err != nil {
		return nil, err
	}
	maxFixAttempts, err := envPositiveInt("MAX_FIX_ATTEMPTS", 3)
	if err != nil {
		return nil, err
	}

	return &Config{
		Mode:                  mode,
		HTTPAddr:              envString("AIRLOCK_HTTP_ADDR", ":8080"),
		SQLitePath:            envString("AIRLOCK_SQLITE_PATH", ".airlock/airlock.db"),
		DataDir:               envString("AIRLOCK_DATA_DIR", ".airlock"),
		DemoFixtureDir:        envString("AIRLOCK_DEMO_FIXTURE_DIR", "demo"),
		TemporalAddr:          envString("TEMPORAL_ADDR", "localhost:7233"),
		TemporalNamespace:     envString("TEMPORAL_NAMESPACE", "default"),
		TemporalTaskQueue:     envString("TEMPORAL_TASK_QUEUE", "AIRLOCK_ISSUE_QUEUE"),
		LLMBaseURL:            envString("LLM_BASE_URL", "https://api.openai.com/v1"),
		LLMAPIKey:             llmAPIKey,
		LLMModel:              envString("LLM_MODEL", "gpt-4o-mini"),
		LLMMock:               llmMock,
		EmbeddingBaseURL:      envString("EMBEDDING_BASE_URL", ""),
		EmbeddingAPIKey:       envString("EMBEDDING_API_KEY", ""),
		EmbeddingModel:        envString("EMBEDDING_MODEL", "text-embedding-3-small"),
		GitHubToken:           githubToken,
		GitHubWebhookSecret:   envString("GITHUB_WEBHOOK_SECRET", ""),
		GitHubAPIBaseURL:      envString("GITHUB_API_BASE_URL", "https://api.github.com"),
		ApprovalTokenSecret:   approvalSecret,
		MaxInvestigationSteps: maxSteps,
		MaxTotalTokens:        maxTotalTokens,
		MaxToolOutputBytes:    maxToolBytes,
		MaxContextTokens:      maxContextTokens,
		MaxAutoRepairs:        maxAutoRepairs,
		MaxRevisionRounds:     maxRevisionRounds,
		ApprovalTimeout:       approvalTimeout,
		EnableCodeFix:         enableCodeFix,
		SandboxMode:           sandboxMode,
		SandboxImage:          envString("SANDBOX_DOCKER_IMAGE", "golang:1.26-alpine"),
		SandboxTimeout:        sandboxTimeout,
		MaxFixAttempts:        maxFixAttempts,
	}, nil
}

func envString(key, fallback string) string {
	v, ok := os.LookupEnv(key)
	if !ok {
		return fallback
	}
	v = strings.TrimSpace(v)
	if v == "" {
		return fallback
	}
	return v
}

func envOptionalBool(key string) (set bool, val bool, err error) {
	raw, ok := os.LookupEnv(key)
	if !ok {
		return false, false, nil
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false, false, nil
	}
	parsed, err := strconv.ParseBool(raw)
	if err != nil {
		return true, false, fmt.Errorf("invalid %s %q: %w", key, raw, err)
	}
	return true, parsed, nil
}

func envPositiveInt(key string, fallback int) (int, error) {
	raw, ok := os.LookupEnv(key)
	if !ok {
		return fallback, nil
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback, nil
	}
	val, err := strconv.Atoi(raw)
	if err != nil || val <= 0 {
		return 0, fmt.Errorf("invalid %s %q: must be a positive integer", key, raw)
	}
	return val, nil
}

func envPositiveDuration(key string, fallback time.Duration) (time.Duration, error) {
	raw, ok := os.LookupEnv(key)
	if !ok {
		return fallback, nil
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid %s %q: must be a positive duration", key, raw)
	}
	return d, nil
}

func randomHexSecret(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
