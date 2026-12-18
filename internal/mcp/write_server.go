package mcp

import (
	"context"
	"fmt"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/airlock-dev/airlock/internal/github"
)

// PostIssueCommentInput defines arguments for the Write-Tier post_issue_comment tool.
type PostIssueCommentInput struct {
	WorkflowID    string `json:"workflow_id" jsonschema:"Workflow run ID that received human approval"`
	Repo          string `json:"repo" jsonschema:"Target repository in owner/name format"`
	IssueNumber   int    `json:"issue_number" jsonschema:"Target issue number"`
	Body          string `json:"body" jsonschema:"Exact human-approved comment body"`
	ApprovalToken string `json:"approval_token" jsonschema:"Single-use HMAC capability token bound to this exact workflow, issue, action, and body"`
}

// PostIssueCommentOutput defines the structured response of post_issue_comment.
type PostIssueCommentOutput struct {
	CommentID int64  `json:"comment_id"`
	Author    string `json:"author"`
	Body      string `json:"body"`
	CreatedAt string `json:"created_at"`
}

// AddIssueLabelsInput defines arguments for the Write-Tier add_issue_labels tool.
type AddIssueLabelsInput struct {
	WorkflowID    string   `json:"workflow_id" jsonschema:"Workflow run ID that received human approval"`
	Repo          string   `json:"repo" jsonschema:"Target repository in owner/name format"`
	IssueNumber   int      `json:"issue_number" jsonschema:"Target issue number"`
	Labels        []string `json:"labels" jsonschema:"Exact human-approved labels to add"`
	ApprovalToken string   `json:"approval_token" jsonschema:"Single-use HMAC capability token bound to this exact workflow, issue, action, and normalized labels"`
}

// AddIssueLabelsOutput defines the structured response of add_issue_labels.
type AddIssueLabelsOutput struct {
	Labels []string `json:"labels"`
}

// NewWriteServer creates the Write-Tier MCP server exposing strictly
// post_issue_comment and add_issue_labels. Every call verifies and atomically
// consumes a payload-bound single-use capability token via tokens before
// invoking github.Provider.
func NewWriteServer(provider github.Provider, tokens *TokenManager) *sdkmcp.Server {
	srv := sdkmcp.NewServer(&sdkmcp.Implementation{
		Name:        "airlock-write",
		Version:     "0.1.0",
		Description: "Write-tier MCP server gated by payload-bound single-use HMAC capability tokens.",
	}, nil)

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        ActionPostIssueComment,
		Description: "Post a comment to an issue. Requires a single-use HMAC approval_token bound to the exact workflow, repo, issue_number, and body.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, input PostIssueCommentInput) (*sdkmcp.CallToolResult, PostIssueCommentOutput, error) {
		if provider == nil {
			return nil, PostIssueCommentOutput{}, fmt.Errorf("post_issue_comment: github provider is nil")
		}
		if tokens == nil {
			return nil, PostIssueCommentOutput{}, fmt.Errorf("post_issue_comment: token manager is nil")
		}

		expected := ActionClaim{
			WorkflowID:  input.WorkflowID,
			Repo:        input.Repo,
			IssueNumber: input.IssueNumber,
			Action:      ActionPostIssueComment,
			PayloadSHA256: HashPayload(PostCommentPayload{
				Repo:        input.Repo,
				IssueNumber: input.IssueNumber,
				Body:        input.Body,
			}),
		}
		if err := tokens.VerifyAndConsume(ctx, input.ApprovalToken, expected); err != nil {
			return nil, PostIssueCommentOutput{}, fmt.Errorf("post_issue_comment: %w", err)
		}

		comment, err := provider.PostIssueComment(ctx, input.Repo, input.IssueNumber, input.Body)
		if err != nil {
			return nil, PostIssueCommentOutput{}, fmt.Errorf("post_issue_comment: %w", err)
		}
		return nil, PostIssueCommentOutput{
			CommentID: comment.ID,
			Author:    comment.Author,
			Body:      comment.Body,
			CreatedAt: comment.CreatedAt.UTC().Format(time.RFC3339Nano),
		}, nil
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        ActionAddIssueLabels,
		Description: "Add labels to an issue. Requires a single-use HMAC approval_token bound to the exact workflow, repo, issue_number, and normalized labels.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, input AddIssueLabelsInput) (*sdkmcp.CallToolResult, AddIssueLabelsOutput, error) {
		if provider == nil {
			return nil, AddIssueLabelsOutput{}, fmt.Errorf("add_issue_labels: github provider is nil")
		}
		if tokens == nil {
			return nil, AddIssueLabelsOutput{}, fmt.Errorf("add_issue_labels: token manager is nil")
		}

		normalized := NormalizeLabels(input.Labels)
		expected := ActionClaim{
			WorkflowID:  input.WorkflowID,
			Repo:        input.Repo,
			IssueNumber: input.IssueNumber,
			Action:      ActionAddIssueLabels,
			PayloadSHA256: HashPayload(AddLabelsPayload{
				Repo:        input.Repo,
				IssueNumber: input.IssueNumber,
				Labels:      normalized,
			}),
		}
		if err := tokens.VerifyAndConsume(ctx, input.ApprovalToken, expected); err != nil {
			return nil, AddIssueLabelsOutput{}, fmt.Errorf("add_issue_labels: %w", err)
		}

		merged, err := provider.AddIssueLabels(ctx, input.Repo, input.IssueNumber, normalized)
		if err != nil {
			return nil, AddIssueLabelsOutput{}, fmt.Errorf("add_issue_labels: %w", err)
		}
		if merged == nil {
			merged = []string{}
		}
		return nil, AddIssueLabelsOutput{Labels: merged}, nil
	})

	return srv
}
