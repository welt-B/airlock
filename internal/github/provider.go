// Package github defines the repository and issue Provider boundary used by
// Airlock's workflow, RAG indexer, and Write-Tier MCP server.
//
// Decoupling issue/repository operations behind Provider keeps Airlock portable:
// DemoProvider runs offline against SQLite and a local fixture repo, while
// GitHubProvider targets GitHub REST v3 (and the same interface can be
// implemented for internal GitLab or GitHub Enterprise deployments without
// changing agent, workflow, or MCP airlock code).
package github

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// DemoRepoName is the default repository identifier served by DemoProvider.
const DemoRepoName = "demo/ordergate"

// ErrNotFound indicates a requested repository or issue does not exist.
var ErrNotFound = errors.New("github: resource not found")

// Comment represents an issue comment returned or created by a Provider.
type Comment struct {
	ID        int64     `json:"id"`
	Author    string    `json:"author"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

// Issue represents an issue along with its metadata, labels, and optional comments.
type Issue struct {
	Number    int       `json:"number"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	State     string    `json:"state"`
	Author    string    `json:"author"`
	Labels    []string  `json:"labels"`
	Comments  []Comment `json:"comments"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CreateDraftPRRequest defines the inputs required to open a draft pull request.
type CreateDraftPRRequest struct {
	Repo        string `json:"repo"`
	IssueNumber int    `json:"issue_number"`
	Title       string `json:"title"`
	Body        string `json:"body"`
	HeadBranch  string `json:"head_branch"`
	BaseBranch  string `json:"base_branch"`
	UnifiedDiff string `json:"unified_diff"`
}

// PullRequest represents a pull request returned or created by a Provider.
type PullRequest struct {
	Number      int       `json:"number"`
	Title       string    `json:"title"`
	Body        string    `json:"body"`
	HeadBranch  string    `json:"head_branch"`
	BaseBranch  string    `json:"base_branch"`
	HTMLURL     string    `json:"html_url"`
	UnifiedDiff string    `json:"unified_diff,omitempty"`
	Draft       bool      `json:"draft"`
	CreatedAt   time.Time `json:"created_at"`
}

// Provider abstracts read and write operations against an issue tracker and
// its local git checkout.
type Provider interface {
	GetIssue(ctx context.Context, repo string, number int) (*Issue, error)
	ListIssueComments(ctx context.Context, repo string, number int) ([]Comment, error)
	ListClosedIssues(ctx context.Context, repo string, limit int) ([]Issue, error)
	ListRepoLabels(ctx context.Context, repo string) ([]string, error)
	ResolveRepoPath(ctx context.Context, repo string) (string, error)
	PostIssueComment(ctx context.Context, repo string, number int, body string) (*Comment, error)
	AddIssueLabels(ctx context.Context, repo string, number int, labels []string) ([]string, error)
	CreateDraftPR(ctx context.Context, req CreateDraftPRRequest) (*PullRequest, error)
}

// parseOwnerRepo validates an "owner/name" repository slug and rejects path
// traversal, empty segments, whitespace, or extra path separators.
func parseOwnerRepo(repo string) (owner, name string, err error) {
	parts := strings.Split(repo, "/")
	if len(parts) != 2 {
		return "", "", fmt.Errorf("invalid repository %q: expected owner/name", repo)
	}
	owner, name = parts[0], parts[1]
	if !isSafeSlugSegment(owner) || !isSafeSlugSegment(name) {
		return "", "", fmt.Errorf("invalid repository %q: unsafe owner or name segment", repo)
	}
	return owner, name, nil
}

func isSafeSlugSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." || strings.Contains(seg, "..") {
		return false
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// isSafeBranchName validates a git branch name against ref syntax rules and
// command-line flag injection.
func isSafeBranchName(branch string) bool {
	if branch == "" || strings.HasPrefix(branch, "-") {
		return false
	}
	if strings.HasPrefix(branch, "/") || strings.HasSuffix(branch, "/") || strings.HasSuffix(branch, ".") {
		return false
	}
	if strings.Contains(branch, "..") || strings.Contains(branch, "//") || strings.Contains(branch, "@{") {
		return false
	}
	for i := 0; i < len(branch); i++ {
		c := branch[i]
		if c <= 0x20 || c == 0x7f {
			return false
		}
		switch c {
		case '~', '^', ':', '?', '*', '[', '\\':
			return false
		}
	}
	for _, seg := range strings.Split(branch, "/") {
		if seg == "" || strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".lock") {
			return false
		}
	}
	return true
}
