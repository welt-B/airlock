package github

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const defaultGitHubAPIBaseURL = "https://api.github.com"

// GitHubProvider implements Provider against the GitHub REST v3 HTTP API and
// manages shallow local git clones under reposCacheDir.
type GitHubProvider struct {
	apiBaseURL    string
	token         string
	reposCacheDir string
	httpClient    *http.Client
}

// NewGitHubProvider constructs a GitHubProvider targeting apiBaseURL. When
// apiBaseURL is empty it defaults to https://api.github.com; when httpClient is
// nil it defaults to a client with a 30s timeout.
func NewGitHubProvider(apiBaseURL, token, reposCacheDir string, httpClient *http.Client) *GitHubProvider {
	base := strings.TrimRight(strings.TrimSpace(apiBaseURL), "/")
	if base == "" {
		base = defaultGitHubAPIBaseURL
	}
	client := httpClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &GitHubProvider{
		apiBaseURL:    base,
		token:         token,
		reposCacheDir: reposCacheDir,
		httpClient:    client,
	}
}

type ghUser struct {
	Login string `json:"login"`
}

type ghLabel struct {
	Name string `json:"name"`
}

type ghIssue struct {
	Number      int            `json:"number"`
	Title       string         `json:"title"`
	Body        string         `json:"body"`
	State       string         `json:"state"`
	User        ghUser         `json:"user"`
	Labels      []ghLabel      `json:"labels"`
	UpdatedAt   time.Time      `json:"updated_at"`
	PullRequest map[string]any `json:"pull_request"`
}

type ghComment struct {
	ID        int64     `json:"id"`
	User      ghUser    `json:"user"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

// GetIssue fetches issue metadata, body, and labels from GitHub REST v3.
// Comments are fetched separately via ListIssueComments.
func (g *GitHubProvider) GetIssue(ctx context.Context, repo string, number int) (*Issue, error) {
	owner, name, err := parseOwnerRepo(repo)
	if err != nil {
		return nil, err
	}
	if number <= 0 {
		return nil, fmt.Errorf("github: issue number must be positive, got %d", number)
	}

	var raw ghIssue
	endpoint := fmt.Sprintf("/repos/%s/%s/issues/%d", url.PathEscape(owner), url.PathEscape(name), number)
	if err := g.doJSON(ctx, http.MethodGet, endpoint, nil, &raw); err != nil {
		return nil, err
	}
	iss := convertGHIssue(raw)
	return &iss, nil
}

// ListIssueComments fetches comments for repo#number from GitHub REST v3.
func (g *GitHubProvider) ListIssueComments(ctx context.Context, repo string, number int) ([]Comment, error) {
	owner, name, err := parseOwnerRepo(repo)
	if err != nil {
		return nil, err
	}
	if number <= 0 {
		return nil, fmt.Errorf("github: issue number must be positive, got %d", number)
	}

	var raw []ghComment
	endpoint := fmt.Sprintf("/repos/%s/%s/issues/%d/comments?per_page=100", url.PathEscape(owner), url.PathEscape(name), number)
	if err := g.doJSON(ctx, http.MethodGet, endpoint, nil, &raw); err != nil {
		return nil, err
	}
	out := make([]Comment, 0, len(raw))
	for _, c := range raw {
		out = append(out, Comment{
			ID:        c.ID,
			Author:    c.User.Login,
			Body:      c.Body,
			CreatedAt: c.CreatedAt,
		})
	}
	return out, nil
}

// ListClosedIssues fetches closed issues from GitHub REST v3, filtering out
// pull requests (items where pull_request != nil).
func (g *GitHubProvider) ListClosedIssues(ctx context.Context, repo string, limit int) ([]Issue, error) {
	owner, name, err := parseOwnerRepo(repo)
	if err != nil {
		return nil, err
	}

	target := limit
	if target <= 0 {
		target = 100
	}

	const perPage = 100
	const maxPages = 10
	out := make([]Issue, 0)
	for page := 1; page <= maxPages && len(out) < target; page++ {
		var raw []ghIssue
		endpoint := fmt.Sprintf(
			"/repos/%s/%s/issues?state=closed&per_page=%d&page=%d",
			url.PathEscape(owner),
			url.PathEscape(name),
			perPage,
			page,
		)
		if err := g.doJSON(ctx, http.MethodGet, endpoint, nil, &raw); err != nil {
			return nil, err
		}
		for _, item := range raw {
			if item.PullRequest != nil {
				continue
			}
			out = append(out, convertGHIssue(item))
			if len(out) >= target {
				break
			}
		}
		if len(raw) < perPage {
			break
		}
	}
	return out, nil
}

// ListRepoLabels fetches label names defined on the target GitHub repository.
func (g *GitHubProvider) ListRepoLabels(ctx context.Context, repo string) ([]string, error) {
	owner, name, err := parseOwnerRepo(repo)
	if err != nil {
		return nil, err
	}

	var raw []ghLabel
	endpoint := fmt.Sprintf("/repos/%s/%s/labels?per_page=100", url.PathEscape(owner), url.PathEscape(name))
	if err := g.doJSON(ctx, http.MethodGet, endpoint, nil, &raw); err != nil {
		return nil, err
	}
	labels := make([]string, 0, len(raw))
	for _, lbl := range raw {
		labels = append(labels, lbl.Name)
	}
	return labels, nil
}

// ResolveRepoPath ensures a shallow local clone exists under
// reposCacheDir/<owner>__<name>, refreshing existing clones with git fetch.
func (g *GitHubProvider) ResolveRepoPath(ctx context.Context, repo string) (string, error) {
	owner, name, err := parseOwnerRepo(repo)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(g.reposCacheDir) == "" {
		return "", fmt.Errorf("github: reposCacheDir is not configured")
	}

	absCache, err := filepath.Abs(g.reposCacheDir)
	if err != nil {
		return "", fmt.Errorf("github: resolve reposCacheDir: %w", err)
	}
	dest := filepath.Join(absCache, owner+"__"+name)
	if !strings.HasPrefix(dest, absCache+string(os.PathSeparator)) {
		return "", fmt.Errorf("github: repository destination escaped cache dir")
	}

	if err := os.MkdirAll(absCache, 0o755); err != nil {
		return "", fmt.Errorf("github: create reposCacheDir: %w", err)
	}

	if _, err := os.Stat(filepath.Join(dest, ".git")); err == nil {
		if err := g.runGitCtx(ctx, "-C", dest, "fetch", "--depth", "50", "origin"); err != nil {
			return "", fmt.Errorf("github: git fetch %s: %w", repo, err)
		}
		if err := g.runGitCtx(ctx, "-C", dest, "reset", "--hard", "FETCH_HEAD"); err != nil {
			return "", fmt.Errorf("github: git reset %s: %w", repo, err)
		}
		return dest, nil
	}

	cloneURL := g.cloneURL(owner, name)
	if err := g.runGitCtx(ctx, "clone", "--depth", "50", cloneURL, dest); err != nil {
		return "", fmt.Errorf("github: git clone %s: %w", repo, err)
	}
	return dest, nil
}

// PostIssueComment posts a new comment on repo#number via GitHub REST v3.
func (g *GitHubProvider) PostIssueComment(ctx context.Context, repo string, number int, body string) (*Comment, error) {
	owner, name, err := parseOwnerRepo(repo)
	if err != nil {
		return nil, err
	}
	if number <= 0 {
		return nil, fmt.Errorf("github: issue number must be positive, got %d", number)
	}

	var raw ghComment
	payload := map[string]string{"body": body}
	endpoint := fmt.Sprintf("/repos/%s/%s/issues/%d/comments", url.PathEscape(owner), url.PathEscape(name), number)
	if err := g.doJSON(ctx, http.MethodPost, endpoint, payload, &raw); err != nil {
		return nil, err
	}
	return &Comment{
		ID:        raw.ID,
		Author:    raw.User.Login,
		Body:      raw.Body,
		CreatedAt: raw.CreatedAt,
	}, nil
}

// AddIssueLabels appends labels to repo#number via GitHub REST v3 and returns
// the resulting full label set reported by GitHub.
func (g *GitHubProvider) AddIssueLabels(ctx context.Context, repo string, number int, labels []string) ([]string, error) {
	owner, name, err := parseOwnerRepo(repo)
	if err != nil {
		return nil, err
	}
	if number <= 0 {
		return nil, fmt.Errorf("github: issue number must be positive, got %d", number)
	}

	var raw []ghLabel
	payload := map[string][]string{"labels": labels}
	endpoint := fmt.Sprintf("/repos/%s/%s/issues/%d/labels", url.PathEscape(owner), url.PathEscape(name), number)
	if err := g.doJSON(ctx, http.MethodPost, endpoint, payload, &raw); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(raw))
	for _, lbl := range raw {
		out = append(out, lbl.Name)
	}
	return out, nil
}

func (g *GitHubProvider) doJSON(ctx context.Context, method, pathAndQuery string, body any, out any) error {
	var reqBody io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("github: marshal request: %w", err)
		}
		reqBody = bytes.NewReader(buf)
	}

	req, err := http.NewRequestWithContext(ctx, method, g.apiBaseURL+pathAndQuery, reqBody)
	if err != nil {
		return fmt.Errorf("github: build request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if g.token != "" {
		req.Header.Set("Authorization", "Bearer "+g.token)
	}

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("github: %s %s: %w", method, pathAndQuery, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("github: read response %s %s: %w", method, pathAndQuery, err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := strings.TrimSpace(string(respBytes))
		if len(snippet) > 512 {
			snippet = snippet[:512] + "..."
		}
		if g.token != "" {
			snippet = strings.ReplaceAll(snippet, g.token, "[REDACTED]")
		}
		if resp.StatusCode == http.StatusNotFound {
			return fmt.Errorf("github: %s %s returned %s: %s: %w", method, pathAndQuery, strconv.Itoa(resp.StatusCode), snippet, ErrNotFound)
		}
		return fmt.Errorf("github: %s %s returned %d: %s", method, pathAndQuery, resp.StatusCode, snippet)
	}

	if out != nil {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("github: decode response %s %s: %w", method, pathAndQuery, err)
		}
	}
	return nil
}

func (g *GitHubProvider) cloneURL(owner, name string) string {
	u, err := url.Parse(g.apiBaseURL)
	if err == nil && u.Host != "" && !strings.EqualFold(u.Host, "api.github.com") {
		return fmt.Sprintf("%s://%s/%s/%s.git", u.Scheme, u.Host, owner, name)
	}
	return fmt.Sprintf("https://github.com/%s/%s.git", owner, name)
}

func (g *GitHubProvider) gitAuthEnv() []string {
	if g.token == "" {
		return nil
	}
	// Pass credentials via GIT_CONFIG_* env vars so the token is never written
	// into .git/config or exposed in process command-line arguments.
	creds := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + g.token))
	return []string{
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http.extraheader",
		"GIT_CONFIG_VALUE_0=AUTHORIZATION: basic " + creds,
	}
}

func (g *GitHubProvider) gitCommand(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", args...)
	if authEnv := g.gitAuthEnv(); len(authEnv) > 0 {
		cmd.Env = append(os.Environ(), authEnv...)
	}
	return cmd
}

func (g *GitHubProvider) runGitCtx(ctx context.Context, args ...string) error {
	cmd := g.gitCommand(ctx, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if g.token != "" {
			msg = strings.ReplaceAll(msg, g.token, "[REDACTED]")
			creds := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + g.token))
			msg = strings.ReplaceAll(msg, creds, "[REDACTED]")
		}
		return fmt.Errorf("%w: %s", err, msg)
	}
	return nil
}

func convertGHIssue(raw ghIssue) Issue {
	labels := make([]string, 0, len(raw.Labels))
	for _, lbl := range raw.Labels {
		labels = append(labels, lbl.Name)
	}
	return Issue{
		Number:    raw.Number,
		Title:     raw.Title,
		Body:      raw.Body,
		State:     raw.State,
		Author:    raw.User.Login,
		Labels:    labels,
		Comments:  []Comment{},
		UpdatedAt: raw.UpdatedAt,
	}
}
