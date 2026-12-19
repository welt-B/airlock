package config

import (
	"testing"
	"time"
)

func clearAirlockEnv(t *testing.T) {
	t.Helper()
	keys := []string{
		"AIRLOCK_MODE",
		"AIRLOCK_HTTP_ADDR",
		"AIRLOCK_SQLITE_PATH",
		"AIRLOCK_DATA_DIR",
		"AIRLOCK_DEMO_FIXTURE_DIR",
		"TEMPORAL_ADDR",
		"TEMPORAL_NAMESPACE",
		"TEMPORAL_TASK_QUEUE",
		"LLM_BASE_URL",
		"LLM_API_KEY",
		"LLM_MODEL",
		"LLM_MOCK",
		"EMBEDDING_BASE_URL",
		"EMBEDDING_API_KEY",
		"EMBEDDING_MODEL",
		"GITHUB_TOKEN",
		"GITHUB_WEBHOOK_SECRET",
		"GITHUB_API_BASE_URL",
		"APPROVAL_TOKEN_SECRET",
		"MAX_INVESTIGATION_STEPS",
		"MAX_TOTAL_TOKENS",
		"MAX_TOOL_OUTPUT_BYTES",
		"MAX_CONTEXT_TOKENS",
		"MAX_AUTO_REPAIRS",
		"MAX_REVISION_ROUNDS",
		"APPROVAL_TIMEOUT",
		"ENABLE_CODE_FIX",
		"SANDBOX_MODE",
		"SANDBOX_DOCKER_IMAGE",
		"SANDBOX_TIMEOUT",
		"MAX_FIX_ATTEMPTS",
	}
	for _, k := range keys {
		t.Setenv(k, "")
	}
}

func TestLoadFromEnv_DefaultsToDemoModeAndSpecBudgets(t *testing.T) {
	clearAirlockEnv(t)
	t.Setenv("AIRLOCK_MODE", "")
	t.Setenv("LLM_API_KEY", "")

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Mode != ModeDemo {
		t.Fatalf("got mode %q, want %q", cfg.Mode, ModeDemo)
	}
	if cfg.HTTPAddr != ":8080" || cfg.SQLitePath != ".airlock/airlock.db" || cfg.DataDir != ".airlock" || cfg.DemoFixtureDir != "demo" {
		t.Fatalf("unexpected runtime defaults: %+v", cfg)
	}
	if cfg.TemporalAddr != "localhost:7233" || cfg.TemporalNamespace != "default" || cfg.TemporalTaskQueue != "AIRLOCK_ISSUE_QUEUE" {
		t.Fatalf("unexpected temporal defaults: %+v", cfg)
	}
	if !cfg.LLMMock {
		t.Fatal("expected LLMMock=true automatically in demo mode when LLM_API_KEY is empty")
	}
	if len(cfg.ApprovalTokenSecret) != 64 {
		t.Fatalf("expected 64-char hex ApprovalTokenSecret, got len=%d", len(cfg.ApprovalTokenSecret))
	}
	if cfg.MaxInvestigationSteps != 8 || cfg.MaxTotalTokens != 32000 || cfg.MaxToolOutputBytes != 12000 || cfg.MaxContextTokens != 16000 || cfg.MaxAutoRepairs != 2 || cfg.MaxRevisionRounds != 3 {
		t.Fatalf("unexpected budget defaults: %+v", cfg)
	}
	if cfg.ApprovalTimeout != 72*time.Hour {
		t.Fatalf("got timeout %v, want 72h", cfg.ApprovalTimeout)
	}
	if cfg.EnableCodeFix {
		t.Fatal("expected EnableCodeFix=false by default")
	}
	if cfg.SandboxMode != SandboxModeDocker {
		t.Fatalf("got SandboxMode %q, want %q", cfg.SandboxMode, SandboxModeDocker)
	}
	if cfg.SandboxImage != "golang:1.26-alpine" {
		t.Fatalf("got SandboxImage %q, want %q", cfg.SandboxImage, "golang:1.26-alpine")
	}
	if cfg.SandboxTimeout != 60*time.Second {
		t.Fatalf("got SandboxTimeout %v, want 60s", cfg.SandboxTimeout)
	}
	if cfg.MaxFixAttempts != 3 {
		t.Fatalf("got MaxFixAttempts %d, want 3", cfg.MaxFixAttempts)
	}
}

func TestLoadFromEnv_SandboxOverridesAndValidation(t *testing.T) {
	for _, mode := range []string{SandboxModeDocker, SandboxModeLocal, SandboxModeAuto} {
		t.Run("mode_"+mode, func(t *testing.T) {
			clearAirlockEnv(t)
			t.Setenv("ENABLE_CODE_FIX", "true")
			t.Setenv("SANDBOX_MODE", mode)
			t.Setenv("SANDBOX_DOCKER_IMAGE", "golang:1.26-bookworm")
			t.Setenv("SANDBOX_TIMEOUT", "90s")
			t.Setenv("MAX_FIX_ATTEMPTS", "5")

			cfg, err := LoadFromEnv()
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !cfg.EnableCodeFix || cfg.SandboxMode != mode || cfg.SandboxImage != "golang:1.26-bookworm" || cfg.SandboxTimeout != 90*time.Second || cfg.MaxFixAttempts != 5 {
				t.Fatalf("unexpected sandbox config: %+v", cfg)
			}
		})
	}

	invalid := []struct {
		name string
		key  string
		val  string
	}{
		{"bad_enable_code_fix", "ENABLE_CODE_FIX", "yesplease"},
		{"bad_sandbox_mode", "SANDBOX_MODE", "kubernetes"},
		{"zero_sandbox_timeout", "SANDBOX_TIMEOUT", "0s"},
		{"bad_sandbox_timeout", "SANDBOX_TIMEOUT", "soon"},
		{"zero_max_fix_attempts", "MAX_FIX_ATTEMPTS", "0"},
		{"negative_max_fix_attempts", "MAX_FIX_ATTEMPTS", "-2"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			clearAirlockEnv(t)
			t.Setenv(tc.key, tc.val)
			if _, err := LoadFromEnv(); err == nil {
				t.Fatalf("expected error for %s=%q", tc.key, tc.val)
			}
		})
	}
}

func TestLoadFromEnv_RejectsInvalidModeAndMissingGitHubToken(t *testing.T) {
	clearAirlockEnv(t)
	t.Setenv("AIRLOCK_MODE", "invalid")
	if _, err := LoadFromEnv(); err == nil {
		t.Fatal("expected error for invalid mode")
	}
	t.Setenv("AIRLOCK_MODE", ModeGitHub)
	t.Setenv("GITHUB_TOKEN", "")
	if _, err := LoadFromEnv(); err == nil {
		t.Fatal("expected error when AIRLOCK_MODE=github without GITHUB_TOKEN")
	}
}

func TestLoadFromEnv_GitHubModeAndLLMMockOverrides(t *testing.T) {
	clearAirlockEnv(t)
	t.Setenv("AIRLOCK_MODE", ModeDemo)
	t.Setenv("LLM_API_KEY", "sk-demo-key")
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.LLMMock {
		t.Fatal("expected LLMMock=false when LLM_API_KEY is set and LLM_MOCK is unset")
	}

	t.Setenv("LLM_MOCK", "true")
	cfg, err = LoadFromEnv()
	if err != nil {
		t.Fatalf("unexpected error with explicit LLM_MOCK: %v", err)
	}
	if !cfg.LLMMock {
		t.Fatal("expected LLMMock=true when explicitly set")
	}

	clearAirlockEnv(t)
	t.Setenv("AIRLOCK_MODE", ModeGitHub)
	t.Setenv("GITHUB_TOKEN", "ghp_test_token")
	cfg, err = LoadFromEnv()
	if err != nil {
		t.Fatalf("unexpected error in valid github mode: %v", err)
	}
	if cfg.Mode != ModeGitHub || cfg.GitHubAPIBaseURL != "https://api.github.com" {
		t.Fatalf("unexpected github config: %+v", cfg)
	}
	if cfg.LLMMock {
		t.Fatal("expected LLMMock=false by default in github mode")
	}
}

func TestLoadFromEnv_RejectsInvalidBudgetsAndBooleans(t *testing.T) {
	cases := []struct {
		name string
		key  string
		val  string
	}{
		{"zero_steps", "MAX_INVESTIGATION_STEPS", "0"},
		{"negative_tokens", "MAX_TOTAL_TOKENS", "-100"},
		{"non_int_tool_bytes", "MAX_TOOL_OUTPUT_BYTES", "abc"},
		{"zero_context_tokens", "MAX_CONTEXT_TOKENS", "0"},
		{"zero_auto_repairs", "MAX_AUTO_REPAIRS", "0"},
		{"negative_revisions", "MAX_REVISION_ROUNDS", "-1"},
		{"zero_timeout", "APPROVAL_TIMEOUT", "0s"},
		{"bad_timeout", "APPROVAL_TIMEOUT", "forever"},
		{"bad_llm_mock", "LLM_MOCK", "maybe"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearAirlockEnv(t)
			t.Setenv(tc.key, tc.val)
			if _, err := LoadFromEnv(); err == nil {
				t.Fatalf("expected error for %s=%q", tc.key, tc.val)
			}
		})
	}
}
