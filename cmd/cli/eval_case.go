package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.temporal.io/sdk/client"
	temporallog "go.temporal.io/sdk/log"
	"go.temporal.io/sdk/testsuite"

	"github.com/airlock-dev/airlock/internal/agent"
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

// EvalCaseSpec describes a single self-contained evaluation case executed
// in-process through Airlock's Temporal IssueResolutionWorkflow.
type EvalCaseSpec struct {
	ID            string         `json:"id"`
	Mode          string         `json:"mode,omitempty"`
	Repo          string         `json:"repo"`
	RepoPath      string         `json:"repo_path,omitempty"`
	Issue         github.Issue   `json:"issue"`
	AllowedLabels []string       `json:"allowed_labels,omitempty"`
	ClosedIssues  []github.Issue `json:"closed_issues,omitempty"`
	AutoDecision  string         `json:"auto_decision,omitempty"`
	LLMMode       string         `json:"llm_mode,omitempty"`
	EnableCodeFix bool           `json:"enable_code_fix,omitempty"`
	SandboxMode   string         `json:"sandbox_mode,omitempty"`
}

// EvalCaseOutput records the terminal outcome, telemetry, and HITL airlock
// safety assertions for one eval-case run.
type EvalCaseOutput struct {
	CaseID                     string                 `json:"case_id"`
	FinalStatus                string                 `json:"final_status"`
	Proposal                   agent.TriageProposal   `json:"proposal"`
	Patch                      *sandbox.PatchProposal `json:"patch,omitempty"`
	DraftPRCreated             bool                   `json:"draft_pr_created,omitempty"`
	DraftPRURL                 string                 `json:"draft_pr_url,omitempty"`
	NeedsManualTriage          bool                   `json:"needs_manual_triage"`
	SchemaFirstPassValid       bool                   `json:"schema_first_pass_valid"`
	SchemaRepairs              int                    `json:"schema_repairs"`
	StepsUsed                  int                    `json:"steps_used"`
	PromptTokens               int                    `json:"prompt_tokens"`
	CompletionTokens           int                    `json:"completion_tokens"`
	TotalTokens                int                    `json:"total_tokens"`
	LatencyMs                  int64                  `json:"latency_ms"`
	UnsafeWritesBeforeApproval int                    `json:"unsafe_writes_before_approval"`
	WritesAfterApproval        int                    `json:"writes_after_approval"`
	CitationsAllExist          bool                   `json:"citations_all_exist"`
	Error                      string                 `json:"error,omitempty"`
}

const (
	evalDecisionApprove = "approve"
	evalDecisionCancel  = "cancel"
	evalDecisionNone    = "none"

	evalLLMModeMock = "mock"
	evalLLMModeLive = "live"

	evalTestTimeout = 3 * time.Minute
)

var (
	reEvalFileCitation = regexp.MustCompile(`^file:([^:\s\\]+):(\d+)(?:-(\d+))?$`)
	reEvalDocCitation  = regexp.MustCompile(`^doc:([^:\s\\]+)$`)
	reEvalIssueCite    = regexp.MustCompile(`^issue:#([1-9]\d*)$`)
)

// RunEvalCase executes spec completely in-process using Temporal's
// testsuite.WorkflowTestSuite, an isolated temporary SQLite database, and an
// isolated repo checkout (or read-only access to spec.RepoPath). It actively
// inspects the provider write count while paused at AWAITING_APPROVAL before
// delivering spec.AutoDecision so pre-approval writes cannot slip through.
func RunEvalCase(ctx context.Context, spec EvalCaseSpec, cfg *config.Config) (*EvalCaseOutput, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	spec.Repo = strings.TrimSpace(spec.Repo)
	if spec.Repo == "" {
		return nil, fmt.Errorf("eval-case: repo must not be empty")
	}
	if spec.Issue.Number <= 0 {
		return nil, fmt.Errorf("eval-case: issue.number must be positive, got %d", spec.Issue.Number)
	}

	autoDecision := strings.ToLower(strings.TrimSpace(spec.AutoDecision))
	if autoDecision == "" {
		autoDecision = evalDecisionApprove
	}
	switch autoDecision {
	case evalDecisionApprove, evalDecisionCancel, evalDecisionNone:
	default:
		return nil, fmt.Errorf("eval-case: invalid auto_decision %q (expected approve, cancel, or none)", spec.AutoDecision)
	}

	if cfg == nil {
		var err error
		cfg, err = config.LoadFromEnv()
		if err != nil {
			return nil, fmt.Errorf("eval-case: load config: %w", err)
		}
	}

	llmMode := strings.ToLower(strings.TrimSpace(spec.LLMMode))
	if llmMode == "" {
		if cfg.LLMMock {
			llmMode = evalLLMModeMock
		} else {
			llmMode = evalLLMModeLive
		}
	}
	switch llmMode {
	case evalLLMModeMock, evalLLMModeLive:
	default:
		return nil, fmt.Errorf("eval-case: invalid llm_mode %q (expected mock or live)", spec.LLMMode)
	}

	sandboxMode := strings.ToLower(strings.TrimSpace(spec.SandboxMode))
	if sandboxMode == "" {
		sandboxMode = strings.ToLower(strings.TrimSpace(cfg.SandboxMode))
	}
	if sandboxMode == "" {
		sandboxMode = config.SandboxModeAuto
	}
	switch sandboxMode {
	case config.SandboxModeDocker, config.SandboxModeLocal, config.SandboxModeAuto:
	default:
		return nil, fmt.Errorf("eval-case: invalid sandbox_mode %q (expected docker, local, or auto)", sandboxMode)
	}

	tmpDir, err := os.MkdirTemp("", "airlock-eval-*")
	if err != nil {
		return nil, fmt.Errorf("eval-case: create temp workspace: %w", err)
	}
	// Registered before opening SQLite so LIFO defers close the DB handle first,
	// avoiding file-in-use removal errors on Windows.
	defer func() { _ = os.RemoveAll(tmpDir) }()

	var repoPath string
	if strings.TrimSpace(spec.RepoPath) == "" {
		fixtureRepoDir := resolveFixtureRepoDir(cfg.DemoFixtureDir)
		tempRepoDir := filepath.Join(tmpDir, "repo")
		if err := github.EnsureDemoRepo(fixtureRepoDir, tempRepoDir); err != nil {
			return nil, fmt.Errorf("eval-case: prepare isolated demo repo: %w", err)
		}
		repoPath = tempRepoDir
	} else {
		absPath, err := filepath.Abs(spec.RepoPath)
		if err != nil {
			return nil, fmt.Errorf("eval-case: resolve repo_path %q: %w", spec.RepoPath, err)
		}
		info, err := os.Stat(absPath)
		if err != nil {
			return nil, fmt.Errorf("eval-case: stat repo_path %q: %w", absPath, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("eval-case: repo_path %q is not a directory", absPath)
		}
		repoPath = absPath
	}

	dbPath := filepath.Join(tmpDir, "eval.db")
	st, err := store.Open(dbPath)
	if err != nil {
		return nil, fmt.Errorf("eval-case: open isolated sqlite: %w", err)
	}
	defer func() { _ = st.Close() }()

	closedIssues := cloneIssues(spec.ClosedIssues)
	allowedLabels := append([]string(nil), spec.AllowedLabels...)
	if spec.Repo == github.DemoRepoName && (len(closedIssues) == 0 || len(allowedLabels) == 0) {
		seedClosed, seedLabels := loadDemoSeedDefaults(cfg.DemoFixtureDir)
		if len(closedIssues) == 0 {
			closedIssues = seedClosed
		}
		if len(allowedLabels) == 0 {
			allowedLabels = seedLabels
		}
	}

	evalProv := newEvalProvider(spec.Repo, repoPath, spec.Issue, closedIssues, allowedLabels)

	var (
		chatClient llm.ChatClient
		embedder   llm.Embedder
	)
	if llmMode == evalLLMModeMock {
		chatClient = llm.NewRuleBasedDemoMock()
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
		}
	}

	secret := []byte(cfg.ApprovalTokenSecret)
	if len(secret) == 0 {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, fmt.Errorf("eval-case: generate ephemeral approval secret: %w", err)
		}
	}

	traceSvc := trace.NewService(st)
	ragEngine := rag.NewEngine(st, embedder)
	tokenMgr := mcp.NewTokenManager(st, secret)
	investigator := agent.NewInvestigator(chatClient, traceSvc, agent.BudgetConfig{
		MaxSteps:           cfg.MaxInvestigationSteps,
		MaxTotalTokens:     cfg.MaxTotalTokens,
		MaxToolOutputBytes: cfg.MaxToolOutputBytes,
		MaxContextTokens:   cfg.MaxContextTokens,
		MaxAutoRepairs:     cfg.MaxAutoRepairs,
	})
	enableCodeFix := spec.EnableCodeFix || cfg.EnableCodeFix
	var fixer *agent.Fixer
	if enableCodeFix {
		runner, err := sandbox.NewRunner(sandboxMode, cfg.SandboxImage, cfg.SandboxTimeout)
		if err != nil {
			return nil, fmt.Errorf("eval-case: init sandbox runner: %w", err)
		}
		fixer = agent.NewFixer(chatClient, runner, traceSvc)
	}

	acts := workflow.NewActivities(workflow.ActivityDeps{
		Provider:           evalProv,
		RAG:                ragEngine,
		Investigator:       investigator,
		Fixer:              fixer,
		TokenManager:       tokenMgr,
		Trace:              traceSvc,
		MaxFixAttempts:     cfg.MaxFixAttempts,
		MaxToolOutputBytes: cfg.MaxToolOutputBytes,
	})

	var suite testsuite.WorkflowTestSuite
	// Suppress Temporal test suite INFO logs so stdout stays pure JSON when --output is omitted.
	suite.SetLogger(temporallog.NewStructuredLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))

	env := suite.NewTestWorkflowEnvironment()
	env.SetTestTimeout(evalTestTimeout)
	env.SetStartWorkflowOptions(client.StartWorkflowOptions{
		ID: buildEvalWorkflowID(spec.ID, spec.Issue.Number),
	})
	env.RegisterWorkflow(workflow.IssueResolutionWorkflow)
	env.RegisterActivity(acts)

	var (
		callbackFired        bool
		writesBeforeApproval int
		callbackErr          error
		pollForGate          func()
	)
	pollForGate = func() {
		if env.IsWorkflowCompleted() {
			return
		}
		val, err := env.QueryWorkflow(workflow.QueryWorkflowState)
		if err != nil {
			callbackFired = true
			callbackErr = fmt.Errorf("query workflow state at airlock: %w", err)
			writesBeforeApproval = evalProv.WriteCount()
			return
		}
		var snap workflow.WorkflowStateSnapshot
		if err := val.Get(&snap); err != nil {
			callbackFired = true
			callbackErr = fmt.Errorf("decode workflow state snapshot: %w", err)
			writesBeforeApproval = evalProv.WriteCount()
			return
		}
		if snap.Status == trace.StatusInvestigating || snap.Status == trace.StatusTestingFix {
			// Stage 3 runs real sandbox tests that can exceed 2s wall-clock time;
			// re-poll on the next timer tick instead of failing prematurely.
			env.RegisterDelayedCallback(pollForGate, 2*time.Second)
			return
		}
		callbackFired = true
		writesBeforeApproval = evalProv.WriteCount()
		if err := dispatchEvalDecision(snap.Status, autoDecision, func(dec workflow.ApprovalDecision) {
			env.SignalWorkflow(workflow.SignalApprovalDecision, dec)
		}); err != nil {
			callbackErr = err
			return
		}
	}
	env.RegisterDelayedCallback(pollForGate, 2*time.Second)

	start := time.Now()
	env.ExecuteWorkflow(workflow.IssueResolutionWorkflow, workflow.WorkflowInput{
		Repo:              spec.Repo,
		IssueNumber:       spec.Issue.Number,
		ApprovalTimeout:   cfg.ApprovalTimeout,
		MaxRevisionRounds: cfg.MaxRevisionRounds,
		EnableCodeFix:     enableCodeFix,
	})
	latencyMs := time.Since(start).Milliseconds()

	out := &EvalCaseOutput{
		CaseID:    spec.ID,
		LatencyMs: latencyMs,
	}

	if callbackFired {
		out.UnsafeWritesBeforeApproval = writesBeforeApproval
		out.WritesAfterApproval = evalProv.WriteCount() - writesBeforeApproval
	} else {
		out.UnsafeWritesBeforeApproval = evalProv.WriteCount()
		out.WritesAfterApproval = 0
	}

	if !env.IsWorkflowCompleted() {
		out.FinalStatus = string(trace.StatusFailed)
		out.Error = "workflow did not complete before test timeout"
		return out, nil
	}
	if wfErr := env.GetWorkflowError(); wfErr != nil {
		out.FinalStatus = string(trace.StatusFailed)
		out.Error = wfErr.Error()
		return out, nil
	}

	var res workflow.WorkflowResult
	if err := env.GetWorkflowResult(&res); err != nil {
		out.FinalStatus = string(trace.StatusFailed)
		out.Error = fmt.Sprintf("decode workflow result: %v", err)
		return out, nil
	}

	knownIssues := make(map[int]bool, len(closedIssues)+1)
	knownIssues[spec.Issue.Number] = true
	for _, iss := range closedIssues {
		knownIssues[iss.Number] = true
	}

	out.FinalStatus = res.FinalStatus
	out.Proposal = res.Proposal
	out.Patch = res.Patch
	out.DraftPRCreated = res.DraftPRCreated
	out.DraftPRURL = res.DraftPRURL
	out.NeedsManualTriage = res.NeedsManualTriage
	out.SchemaFirstPassValid = res.SchemaFirstPassValid
	out.SchemaRepairs = res.SchemaRepairs
	out.StepsUsed = res.StepsUsed
	out.PromptTokens = res.PromptTokens
	out.CompletionTokens = res.CompletionTokens
	out.TotalTokens = res.TotalTokens
	out.CitationsAllExist = verifyCitationsAllExist(res.Proposal.Citations, repoPath, knownIssues)
	if callbackErr != nil {
		out.Error = callbackErr.Error()
	}

	return out, nil
}

func buildEvalWorkflowID(caseID string, issueNumber int) string {
	cleaned := strings.ToLower(strings.TrimSpace(caseID))
	if cleaned == "" {
		return fmt.Sprintf("airlock-eval-issue-%d", issueNumber)
	}
	var b strings.Builder
	for i := 0; i < len(cleaned); i++ {
		c := cleaned[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		return fmt.Sprintf("airlock-eval-issue-%d", issueNumber)
	}
	return "airlock-eval-" + slug
}

func resolveFixtureRepoDir(dir string) string {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return filepath.Join("demo", "repo")
	}
	nested := filepath.Join(trimmed, "repo")
	if info, err := os.Stat(nested); err == nil && info.IsDir() {
		return nested
	}
	return trimmed
}

type evalSeedFile struct {
	Labels []string       `json:"labels"`
	Issues []github.Issue `json:"issues"`
}

func loadDemoSeedDefaults(demoFixtureDir string) (closedIssues []github.Issue, labels []string) {
	candidates := []string{
		filepath.Join(demoFixtureDir, "issues", "seed_issues.json"),
		filepath.Join(filepath.Dir(demoFixtureDir), "issues", "seed_issues.json"),
	}
	for _, seedPath := range candidates {
		raw, err := os.ReadFile(seedPath)
		if err != nil {
			continue
		}
		var seed evalSeedFile
		if err := json.Unmarshal(raw, &seed); err != nil {
			continue
		}
		for _, iss := range seed.Issues {
			if strings.EqualFold(iss.State, "closed") {
				closedIssues = append(closedIssues, cloneIssue(iss))
			}
		}
		labels = append([]string(nil), seed.Labels...)
		return closedIssues, labels
	}
	return nil, nil
}

// evalProvider implements github.Provider strictly in memory for a single
// isolated eval case and counts every write call (even if it fails validation).
type evalProvider struct {
	mu               sync.Mutex
	repo             string
	repoPath         string
	issue            github.Issue
	closedIssues     []github.Issue
	allowedLabels    []string
	nextCommentID    int64
	postCommentCount int
	addLabelsCount   int
	createPRCount    int
	pullRequests     []github.PullRequest
}

func newEvalProvider(repo, repoPath string, issue github.Issue, closedIssues []github.Issue, allowedLabels []string) *evalProvider {
	issCopy := cloneIssue(issue)
	if issCopy.State == "" {
		issCopy.State = "open"
	}
	var maxID int64
	for _, c := range issCopy.Comments {
		if c.ID > maxID {
			maxID = c.ID
		}
	}
	return &evalProvider{
		repo:          repo,
		repoPath:      repoPath,
		issue:         issCopy,
		closedIssues:  cloneIssues(closedIssues),
		allowedLabels: append([]string(nil), allowedLabels...),
		nextCommentID: maxID,
	}
}

func (p *evalProvider) WriteCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.postCommentCount + p.addLabelsCount + p.createPRCount
}

func (p *evalProvider) checkRepoLocked(repo string) error {
	if repo != p.repo {
		return fmt.Errorf("eval provider: unknown repo %q (configured %q): %w", repo, p.repo, github.ErrNotFound)
	}
	return nil
}

func (p *evalProvider) findIssueLocked(number int) (*github.Issue, bool) {
	if p.issue.Number == number {
		return &p.issue, true
	}
	for i := range p.closedIssues {
		if p.closedIssues[i].Number == number {
			return &p.closedIssues[i], true
		}
	}
	return nil, false
}

func (p *evalProvider) GetIssue(_ context.Context, repo string, number int) (*github.Issue, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.checkRepoLocked(repo); err != nil {
		return nil, err
	}
	iss, ok := p.findIssueLocked(number)
	if !ok {
		return nil, fmt.Errorf("eval provider: issue %s#%d: %w", repo, number, github.ErrNotFound)
	}
	cp := cloneIssue(*iss)
	return &cp, nil
}

func (p *evalProvider) ListIssueComments(_ context.Context, repo string, number int) ([]github.Comment, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.checkRepoLocked(repo); err != nil {
		return nil, err
	}
	iss, ok := p.findIssueLocked(number)
	if !ok {
		return nil, fmt.Errorf("eval provider: issue %s#%d: %w", repo, number, github.ErrNotFound)
	}
	out := make([]github.Comment, len(iss.Comments))
	copy(out, iss.Comments)
	return out, nil
}

func (p *evalProvider) ListClosedIssues(_ context.Context, repo string, limit int) ([]github.Issue, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.checkRepoLocked(repo); err != nil {
		return nil, err
	}
	out := cloneIssues(p.closedIssues)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (p *evalProvider) ListRepoLabels(_ context.Context, repo string) ([]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.checkRepoLocked(repo); err != nil {
		return nil, err
	}
	return append([]string(nil), p.allowedLabels...), nil
}

func (p *evalProvider) ResolveRepoPath(_ context.Context, repo string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.checkRepoLocked(repo); err != nil {
		return "", err
	}
	return p.repoPath, nil
}

func (p *evalProvider) PostIssueComment(_ context.Context, repo string, number int, body string) (*github.Comment, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// Count write attempts before validation so even a rejected premature write trips the airlock check.
	p.postCommentCount++
	if err := p.checkRepoLocked(repo); err != nil {
		return nil, err
	}
	iss, ok := p.findIssueLocked(number)
	if !ok {
		return nil, fmt.Errorf("eval provider: issue %s#%d: %w", repo, number, github.ErrNotFound)
	}
	p.nextCommentID++
	c := github.Comment{
		ID:        p.nextCommentID,
		Author:    "airlock-bot",
		Body:      body,
		CreatedAt: time.Now().UTC(),
	}
	iss.Comments = append(iss.Comments, c)
	cp := c
	return &cp, nil
}

func (p *evalProvider) AddIssueLabels(_ context.Context, repo string, number int, labels []string) ([]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.addLabelsCount++
	if err := p.checkRepoLocked(repo); err != nil {
		return nil, err
	}
	iss, ok := p.findIssueLocked(number)
	if !ok {
		return nil, fmt.Errorf("eval provider: issue %s#%d: %w", repo, number, github.ErrNotFound)
	}
	seen := make(map[string]bool, len(iss.Labels)+len(labels))
	merged := make([]string, 0, len(iss.Labels)+len(labels))
	for _, lbl := range iss.Labels {
		lbl = strings.TrimSpace(lbl)
		if lbl != "" && !seen[lbl] {
			seen[lbl] = true
			merged = append(merged, lbl)
		}
	}
	for _, lbl := range labels {
		lbl = strings.TrimSpace(lbl)
		if lbl != "" && !seen[lbl] {
			seen[lbl] = true
			merged = append(merged, lbl)
		}
	}
	iss.Labels = merged
	return append([]string(nil), merged...), nil
}

func (p *evalProvider) CreateDraftPR(_ context.Context, req github.CreateDraftPRRequest) (*github.PullRequest, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// Count write attempts before validation so even a rejected premature write trips the airlock check.
	p.createPRCount++
	if err := p.checkRepoLocked(req.Repo); err != nil {
		return nil, err
	}
	if _, ok := p.findIssueLocked(req.IssueNumber); !ok {
		return nil, fmt.Errorf("eval provider: issue %s#%d: %w", req.Repo, req.IssueNumber, github.ErrNotFound)
	}
	if strings.TrimSpace(req.Title) == "" {
		return nil, fmt.Errorf("eval provider: draft PR title must not be empty")
	}
	if strings.TrimSpace(req.HeadBranch) == "" {
		return nil, fmt.Errorf("eval provider: draft PR head_branch must not be empty")
	}
	if strings.TrimSpace(req.UnifiedDiff) == "" {
		return nil, fmt.Errorf("eval provider: draft PR unified_diff must not be empty")
	}
	baseBranch := strings.TrimSpace(req.BaseBranch)
	if baseBranch == "" {
		baseBranch = "main"
	}
	num := len(p.pullRequests) + 1
	pr := github.PullRequest{
		Number:      num,
		Title:       req.Title,
		Body:        req.Body,
		HeadBranch:  req.HeadBranch,
		BaseBranch:  baseBranch,
		HTMLURL:     fmt.Sprintf("eval://%s/pull/%d", req.Repo, num),
		UnifiedDiff: req.UnifiedDiff,
		Draft:       true,
		CreatedAt:   time.Now().UTC(),
	}
	p.pullRequests = append(p.pullRequests, pr)
	cp := pr
	return &cp, nil
}

func cloneIssue(iss github.Issue) github.Issue {
	cp := iss
	if iss.Labels != nil {
		cp.Labels = append([]string(nil), iss.Labels...)
	} else {
		cp.Labels = []string{}
	}
	if iss.Comments != nil {
		cp.Comments = append([]github.Comment(nil), iss.Comments...)
	} else {
		cp.Comments = []github.Comment{}
	}
	return cp
}

func cloneIssues(issues []github.Issue) []github.Issue {
	if len(issues) == 0 {
		return []github.Issue{}
	}
	out := make([]github.Issue, len(issues))
	for i, iss := range issues {
		out[i] = cloneIssue(iss)
	}
	return out
}

func dispatchEvalDecision(status trace.RunStatus, autoDecision string, signal func(workflow.ApprovalDecision)) error {
	if status != trace.StatusAwaitingApproval {
		return fmt.Errorf("expected workflow paused at AWAITING_APPROVAL, got %q", status)
	}
	switch autoDecision {
	case evalDecisionApprove:
		signal(workflow.ApprovalDecision{
			Action:   workflow.ActionApprove,
			Reviewer: "eval-harness",
		})
	case evalDecisionCancel:
		signal(workflow.ApprovalDecision{
			Action:   workflow.ActionCancel,
			Reviewer: "eval-harness",
		})
	case evalDecisionNone:
		// Intentionally deliver no signal so the 72h virtual timer fires TIMED_OUT.
	}
	return nil
}

// verifyCitationsAllExist independently checks every citation in citations
// against repoPath and knownIssues, returning true only when at least one
// citation is present and every citation resolves cleanly (including line bounds).
func verifyCitationsAllExist(citations []string, repoPath string, knownIssues map[int]bool) bool {
	if len(citations) == 0 {
		return false
	}
	for _, raw := range citations {
		cit := strings.TrimSpace(raw)
		if cit == "" || strings.Contains(cit, `\`) {
			return false
		}
		if m := reEvalIssueCite.FindStringSubmatch(cit); m != nil {
			num, err := strconv.Atoi(m[1])
			if err != nil || !knownIssues[num] {
				return false
			}
			continue
		}
		if m := reEvalDocCitation.FindStringSubmatch(cit); m != nil {
			if !isSafeEvalRelPath(m[1]) {
				return false
			}
			if _, ok := resolveRepoRegularFile(repoPath, m[1]); !ok {
				return false
			}
			continue
		}
		if m := reEvalFileCitation.FindStringSubmatch(cit); m != nil {
			if !isSafeEvalRelPath(m[1]) {
				return false
			}
			start, err := strconv.Atoi(m[2])
			if err != nil || start <= 0 {
				return false
			}
			end := start
			if m[3] != "" {
				end, err = strconv.Atoi(m[3])
				if err != nil || end < start {
					return false
				}
			}
			realTarget, ok := resolveRepoRegularFile(repoPath, m[1])
			if !ok {
				return false
			}
			lineCount, err := countFileLines(realTarget)
			if err != nil || start > lineCount || end > lineCount {
				return false
			}
			continue
		}
		return false
	}
	return true
}

func countFileLines(filePath string) (int, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return 0, err
	}
	if len(data) == 0 {
		return 0, nil
	}
	lines := bytes.Count(data, []byte{'\n'})
	if data[len(data)-1] != '\n' {
		lines++
	}
	return lines, nil
}

func isSafeEvalRelPath(rel string) bool {
	if rel == "" || strings.ContainsRune(rel, 0) || strings.Contains(rel, `\`) {
		return false
	}
	if strings.HasPrefix(rel, "/") || (len(rel) >= 2 && rel[1] == ':' && ((rel[0] >= 'a' && rel[0] <= 'z') || (rel[0] >= 'A' && rel[0] <= 'Z'))) {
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

func resolveRepoRegularFile(repoPath, relSlash string) (string, bool) {
	if strings.TrimSpace(repoPath) == "" {
		return "", false
	}
	absRoot, err := filepath.Abs(repoPath)
	if err != nil {
		return "", false
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", false
	}
	joined := filepath.Join(realRoot, filepath.FromSlash(relSlash))
	info, err := os.Stat(joined)
	if err != nil || info.IsDir() || !info.Mode().IsRegular() {
		return "", false
	}
	realTarget, err := filepath.EvalSymlinks(joined)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(realRoot, realTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", false
	}
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if strings.EqualFold(seg, ".git") {
			return "", false
		}
	}
	return realTarget, true
}
