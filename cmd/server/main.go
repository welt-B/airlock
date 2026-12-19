// Command server runs Airlock's unified HTTP API, GitHub webhook endpoint,
// embedded HITL Approval & Trace Console, Streamable HTTP MCP servers, and
// Temporal worker hosting IssueResolutionWorkflow and its activities.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"

	"github.com/airlock-dev/airlock/internal/agent"
	"github.com/airlock-dev/airlock/internal/api"
	"github.com/airlock-dev/airlock/internal/config"
	"github.com/airlock-dev/airlock/internal/github"
	"github.com/airlock-dev/airlock/internal/llm"
	"github.com/airlock-dev/airlock/internal/mcp"
	"github.com/airlock-dev/airlock/internal/rag"
	"github.com/airlock-dev/airlock/internal/sandbox"
	"github.com/airlock-dev/airlock/internal/store"
	"github.com/airlock-dev/airlock/internal/trace"
	"github.com/airlock-dev/airlock/internal/workflow"
)

func main() {
	if err := run(); err != nil {
		log.Fatalf("airlock-server: %v", err)
	}
}

func run() error {
	cfg, err := config.LoadFromEnv()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(cfg.SQLitePath)
	if err != nil {
		return fmt.Errorf("open sqlite %q: %w", cfg.SQLitePath, err)
	}
	defer func() { _ = st.Close() }()

	traceSvc := trace.NewService(st)

	var (
		provider   github.Provider
		demoIssues []api.DemoIssueSummary
		mcpRepo    string
		mcpPath    string
	)
	switch cfg.Mode {
	case config.ModeDemo:
		seedPath := filepath.Join(cfg.DemoFixtureDir, "issues", "seed_issues.json")
		runtimeRepoDir := filepath.Join(cfg.DataDir, "demo-repo")
		demoProv, err := github.NewDemoProvider(st, seedPath, cfg.DemoFixtureDir, runtimeRepoDir)
		if err != nil {
			return fmt.Errorf("init demo provider: %w", err)
		}
		provider = demoProv
		demoIssues = loadDemoIssueSummaries(seedPath)
		mcpRepo = github.DemoRepoName
		if resolved, err := provider.ResolveRepoPath(ctx, github.DemoRepoName); err == nil {
			mcpPath = resolved
		} else {
			log.Printf("warning: resolve demo repo path for /mcp/read: %v", err)
		}
	case config.ModeGitHub:
		reposCacheDir := filepath.Join(cfg.DataDir, "repos")
		provider = github.NewGitHubProvider(cfg.GitHubAPIBaseURL, cfg.GitHubToken, reposCacheDir, nil)
	default:
		return fmt.Errorf("unsupported AIRLOCK_MODE %q", cfg.Mode)
	}

	var (
		chatClient llm.ChatClient
		embedder   llm.Embedder
	)
	if cfg.LLMMock {
		chatClient = llm.NewRuleBasedDemoMock()
		log.Printf("llm: using deterministic offline rule-based mock (BM25-only RAG)")
	} else {
		openaiClient := llm.NewOpenAIClient(llm.OpenAIConfig{
			BaseURL:          cfg.LLMBaseURL,
			APIKey:           cfg.LLMAPIKey,
			Model:            cfg.LLMModel,
			EmbeddingBaseURL: cfg.EmbeddingBaseURL,
			EmbeddingAPIKey:  cfg.EmbeddingAPIKey,
			EmbeddingModel:   cfg.EmbeddingModel,
		})
		chatClient = openaiClient
		if cfg.EmbeddingModel != "" && cfg.EmbeddingAPIKey != "" {
			embedder = openaiClient
			log.Printf("llm: model=%s base=%s (Hybrid BM25+Vector RAG, embed=%s)", cfg.LLMModel, cfg.LLMBaseURL, cfg.EmbeddingModel)
		} else {
			log.Printf("llm: model=%s base=%s (BM25-only RAG; set EMBEDDING_API_KEY and EMBEDDING_MODEL to enable vectors)", cfg.LLMModel, cfg.LLMBaseURL)
		}
	}

	ragEngine := rag.NewEngine(st, embedder)
	tokenMgr := mcp.NewTokenManager(st, []byte(cfg.ApprovalTokenSecret))

	writeSrv := mcp.NewWriteServer(provider, tokenMgr)
	var readHandler http.Handler
	if mcpRepo != "" && mcpPath != "" {
		readSrv := mcp.NewReadServer(mcpRepo, mcpPath, ragEngine)
		readHandler, _ = mcp.NewStreamableHTTPHandlers(readSrv, nil)
	}
	_, writeHandler := mcp.NewStreamableHTTPHandlers(nil, writeSrv)

	investigator := agent.NewInvestigator(chatClient, traceSvc, agent.BudgetConfig{
		MaxSteps:           cfg.MaxInvestigationSteps,
		MaxTotalTokens:     cfg.MaxTotalTokens,
		MaxToolOutputBytes: cfg.MaxToolOutputBytes,
		MaxContextTokens:   cfg.MaxContextTokens,
		MaxAutoRepairs:     cfg.MaxAutoRepairs,
	})

	sandboxRunner, err := sandbox.NewRunner(cfg.SandboxMode, cfg.SandboxImage, cfg.SandboxTimeout)
	if err != nil {
		return fmt.Errorf("init sandbox runner: %w", err)
	}
	log.Printf("sandbox: mode=%s backend=%s image=%s timeout=%s max_fix_attempts=%d default_enabled=%v",
		cfg.SandboxMode, sandboxRunner.Backend(), cfg.SandboxImage, cfg.SandboxTimeout, cfg.MaxFixAttempts, cfg.EnableCodeFix)
	fixer := agent.NewFixer(chatClient, sandboxRunner, traceSvc)

	temporalClient, err := client.Dial(client.Options{
		HostPort:  cfg.TemporalAddr,
		Namespace: cfg.TemporalNamespace,
	})
	if err != nil {
		return fmt.Errorf("dial temporal %q: %w", cfg.TemporalAddr, err)
	}
	defer temporalClient.Close()

	activities := workflow.NewActivities(workflow.ActivityDeps{
		Provider:           provider,
		RAG:                ragEngine,
		Investigator:       investigator,
		Fixer:              fixer,
		TokenManager:       tokenMgr,
		Trace:              traceSvc,
		MaxFixAttempts:     cfg.MaxFixAttempts,
		MaxToolOutputBytes: cfg.MaxToolOutputBytes,
	})

	w := worker.New(temporalClient, cfg.TemporalTaskQueue, worker.Options{})
	w.RegisterWorkflow(workflow.IssueResolutionWorkflow)
	w.RegisterActivity(activities)
	if err := w.Start(); err != nil {
		return fmt.Errorf("start temporal worker: %w", err)
	}
	defer w.Stop()

	handler := api.NewServer(api.ServerDeps{
		Mode:              cfg.Mode,
		Trace:             traceSvc,
		Provider:          provider,
		Workflows:         api.NewTemporalStarterSignaler(temporalClient, cfg.TemporalTaskQueue),
		WebhookSecret:     cfg.GitHubWebhookSecret,
		ApprovalTimeout:   cfg.ApprovalTimeout,
		MaxRevisionRounds: cfg.MaxRevisionRounds,
		EnableCodeFix:     cfg.EnableCodeFix,
		MCPReadHandler:    readHandler,
		MCPWriteHandler:   writeHandler,
		DemoIssues:        demoIssues,
	})

	httpSrv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		// Leave WriteTimeout unset so Streamable HTTP MCP streams stay alive.
		IdleTimeout: 120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("airlock-server listening on %s (mode=%s, temporal=%s/%s, queue=%s)",
			cfg.HTTPAddr, cfg.Mode, cfg.TemporalAddr, cfg.TemporalNamespace, cfg.TemporalTaskQueue)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("http server: %w", err)
		}
	case <-ctx.Done():
		log.Printf("shutdown signal received; draining HTTP server and Temporal worker...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			log.Printf("warning: http shutdown error: %v", err)
		}
		if err := <-errCh; err != nil {
			return fmt.Errorf("http server exit: %w", err)
		}
	}
	return nil
}

type seedIssueManifest struct {
	Issues []struct {
		Number int      `json:"number"`
		Title  string   `json:"title"`
		State  string   `json:"state"`
		Labels []string `json:"labels"`
	} `json:"issues"`
}

func loadDemoIssueSummaries(seedPath string) []api.DemoIssueSummary {
	raw, err := os.ReadFile(seedPath)
	if err != nil {
		log.Printf("warning: read demo seed issues %q: %v", seedPath, err)
		return nil
	}
	var manifest seedIssueManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		log.Printf("warning: parse demo seed issues %q: %v", seedPath, err)
		return nil
	}
	out := make([]api.DemoIssueSummary, 0, len(manifest.Issues))
	for _, iss := range manifest.Issues {
		if iss.State != "open" {
			continue
		}
		out = append(out, api.DemoIssueSummary{
			Number: iss.Number,
			Title:  iss.Title,
			Labels: iss.Labels,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Number < out[j].Number
	})
	return out
}
