// Package mcp implements Airlock's physically separated Read-Tier and
// Write-Tier MCP servers along with payload-bound, single-use HMAC-SHA256
// capability tokens.
//
// Architectural boundary:
//   - Read-Tier (NewReadServer) exposes strictly read-only repository and
//     knowledge-base tools to the untrusted triage agent loop. It never
//     registers write tools or holds a github.Provider handle.
//   - Write-Tier (NewWriteServer) exposes only post_issue_comment,
//     add_issue_labels, and create_draft_pr. Every invocation must present a
//     valid, unexpired, unconsumed capability token whose HMAC covers the exact
//     WorkflowID, Repo, IssueNumber, Action, and canonical payload SHA-256 hash.
//
// Splitting servers physically and backing nonces with a SQLite PRIMARY KEY
// table (used_approval_nonces) ensures that even a completely prompt-injected
// agent loop cannot mutate external state, forge approval, alter an approved
// payload, or replay an approval token across retries.
package mcp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/airlock-dev/airlock/internal/store"
)

const (
	// ActionPostIssueComment is the canonical Write-Tier action name for posting an issue comment.
	ActionPostIssueComment = "post_issue_comment"
	// ActionAddIssueLabels is the canonical Write-Tier action name for adding issue labels.
	ActionAddIssueLabels = "add_issue_labels"
	// ActionCreateDraftPR is the canonical Write-Tier action name for creating a draft pull request.
	ActionCreateDraftPR = "create_draft_pr"

	nonceByteLen = 16
)

var (
	// ErrNonceConsumed is returned when a capability token's nonce was already used.
	ErrNonceConsumed = errors.New("mcp: nonce already consumed")
	// ErrInvalidToken is returned when a capability token is missing, malformed, or fails HMAC verification.
	ErrInvalidToken = errors.New("mcp: invalid approval token")
	// ErrTokenExpired is returned when a capability token has passed its expiration timestamp.
	ErrTokenExpired = errors.New("mcp: approval token expired")
	// ErrClaimMismatch is returned when a capability token does not match the requested action claim or payload hash.
	ErrClaimMismatch = errors.New("mcp: approval token claim mismatch")
	// ErrEmptySecret is returned when TokenManager is configured without an HMAC signing secret.
	ErrEmptySecret = errors.New("mcp: token signing secret must not be empty")
)

// ActionClaim binds a capability token to one exact workflow run, repository,
// issue, Write-Tier action name, and canonical JSON payload digest.
type ActionClaim struct {
	WorkflowID    string `json:"workflow_id"`
	Repo          string `json:"repo"`
	IssueNumber   int    `json:"issue_number"`
	Action        string `json:"action"`
	PayloadSHA256 string `json:"payload_sha256"`
}

// PostCommentPayload is the canonical payload hashed for ActionPostIssueComment.
// Both the approval minter (Task 8) and Write-Tier server must hash this exact struct.
type PostCommentPayload struct {
	Repo        string `json:"repo"`
	IssueNumber int    `json:"issue_number"`
	Body        string `json:"body"`
}

// AddLabelsPayload is the canonical payload hashed for ActionAddIssueLabels.
// Labels should be normalized via NormalizeLabels before hashing so both the
// minter and Write-Tier server agree on whitespace, duplicates, and ordering.
type AddLabelsPayload struct {
	Repo        string   `json:"repo"`
	IssueNumber int      `json:"issue_number"`
	Labels      []string `json:"labels"`
}

// CreateDraftPRPayload is the canonical payload hashed for ActionCreateDraftPR.
// Both the approval minter and Write-Tier server must hash this exact struct
// with DiffSHA256 set to HashStringSHA256(unifiedDiff).
type CreateDraftPRPayload struct {
	Repo        string `json:"repo"`
	IssueNumber int    `json:"issue_number"`
	Title       string `json:"title"`
	Body        string `json:"body"`
	HeadBranch  string `json:"head_branch"`
	BaseBranch  string `json:"base_branch"`
	DiffSHA256  string `json:"diff_sha256"`
}

// NormalizeLabels trims whitespace, drops empty values, deduplicates exact label
// strings, and returns a sorted non-nil slice for deterministic hashing.
func NormalizeLabels(labels []string) []string {
	seen := make(map[string]bool, len(labels))
	out := make([]string, 0, len(labels))
	for _, lbl := range labels {
		trimmed := strings.TrimSpace(lbl)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out
}

// HashPayload returns the lowercase hex SHA-256 digest of the canonical JSON
// encoding of v.
func HashPayload(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("mcp: HashPayload: marshal %T: %v", v, err))
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// HashStringSHA256 returns the lowercase hex SHA-256 digest of s.
func HashStringSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

type tokenEnvelope struct {
	WorkflowID    string    `json:"workflow_id"`
	Repo          string    `json:"repo"`
	IssueNumber   int       `json:"issue_number"`
	Action        string    `json:"action"`
	PayloadSHA256 string    `json:"payload_sha256"`
	Nonce         string    `json:"nonce"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// TokenManager mints and atomically consumes payload-bound single-use HMAC-SHA256
// capability tokens backed by SQLite's used_approval_nonces table.
type TokenManager struct {
	store  *store.Store
	secret []byte
}

// NewTokenManager constructs a TokenManager backed by st using a defensive copy
// of secret for HMAC-SHA256 signing and verification.
func NewTokenManager(st *store.Store, secret []byte) *TokenManager {
	var key []byte
	if len(secret) > 0 {
		key = append([]byte(nil), secret...)
	}
	return &TokenManager{
		store:  st,
		secret: key,
	}
}

// Mint issues a compact signed token (base64url(jsonPayload).base64url(hmacSHA256))
// bound to claim and expiring after ttl.
func (tm *TokenManager) Mint(ctx context.Context, claim ActionClaim, ttl time.Duration) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if tm == nil || tm.store == nil || tm.store.DB() == nil {
		return "", fmt.Errorf("mcp: token manager store is nil")
	}
	if len(tm.secret) == 0 {
		return "", ErrEmptySecret
	}
	if err := validateClaim(claim); err != nil {
		return "", err
	}
	if ttl <= 0 {
		return "", fmt.Errorf("mcp: token ttl must be positive")
	}

	nonceBytes := make([]byte, nonceByteLen)
	if _, err := rand.Read(nonceBytes); err != nil {
		return "", fmt.Errorf("mcp: generate nonce: %w", err)
	}

	env := tokenEnvelope{
		WorkflowID:    claim.WorkflowID,
		Repo:          claim.Repo,
		IssueNumber:   claim.IssueNumber,
		Action:        claim.Action,
		PayloadSHA256: claim.PayloadSHA256,
		Nonce:         hex.EncodeToString(nonceBytes),
		ExpiresAt:     time.Now().UTC().Add(ttl),
	}

	payloadJSON, err := json.Marshal(env)
	if err != nil {
		return "", fmt.Errorf("mcp: marshal token payload: %w", err)
	}
	encodedPayload := base64.RawURLEncoding.EncodeToString(payloadJSON)
	sig := computeHMAC(tm.secret, encodedPayload)
	encodedSig := base64.RawURLEncoding.EncodeToString(sig)
	return encodedPayload + "." + encodedSig, nil
}

// VerifyAndConsume verifies token's signature, expiration, and exact equality
// against every field of expected, and only then atomically records the nonce
// in used_approval_nonces so mismatched probes never burn valid tokens while
// concurrent replays are guaranteed to fail with ErrNonceConsumed.
func (tm *TokenManager) VerifyAndConsume(ctx context.Context, token string, expected ActionClaim) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if tm == nil || tm.store == nil || tm.store.DB() == nil {
		return fmt.Errorf("mcp: token manager store is nil")
	}
	if len(tm.secret) == 0 {
		return ErrEmptySecret
	}
	if token == "" {
		return fmt.Errorf("%w: missing token", ErrInvalidToken)
	}

	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return fmt.Errorf("%w: expected two dot-separated segments", ErrInvalidToken)
	}

	gotSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("%w: decode signature: %v", ErrInvalidToken, err)
	}
	// Sign/verify the exact transmitted base64url segment to prevent encoding malleability.
	wantSig := computeHMAC(tm.secret, parts[0])
	if !hmac.Equal(wantSig, gotSig) {
		return fmt.Errorf("%w: signature verification failed", ErrInvalidToken)
	}

	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("%w: decode payload: %v", ErrInvalidToken, err)
	}
	var env tokenEnvelope
	if err := json.Unmarshal(payloadJSON, &env); err != nil {
		return fmt.Errorf("%w: unmarshal payload: %v", ErrInvalidToken, err)
	}
	if env.Nonce == "" {
		return fmt.Errorf("%w: empty nonce", ErrInvalidToken)
	}
	if env.ExpiresAt.IsZero() || !time.Now().UTC().Before(env.ExpiresAt) {
		return ErrTokenExpired
	}

	if env.WorkflowID != expected.WorkflowID ||
		env.Repo != expected.Repo ||
		env.IssueNumber != expected.IssueNumber ||
		env.Action != expected.Action ||
		!hmac.Equal([]byte(env.PayloadSHA256), []byte(expected.PayloadSHA256)) {
		return ErrClaimMismatch
	}

	_, err = tm.store.DB().ExecContext(
		ctx,
		`INSERT INTO used_approval_nonces (nonce, workflow_id, action, consumed_at)
		 VALUES (?, ?, ?, ?)`,
		env.Nonce, env.WorkflowID, env.Action, time.Now().UTC(),
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return fmt.Errorf("%w: %s", ErrNonceConsumed, env.Nonce)
		}
		return fmt.Errorf("mcp: record approval nonce: %w", err)
	}
	return nil
}

func validateClaim(claim ActionClaim) error {
	switch {
	case strings.TrimSpace(claim.WorkflowID) == "":
		return fmt.Errorf("mcp: claim workflow_id must not be empty")
	case strings.TrimSpace(claim.Repo) == "":
		return fmt.Errorf("mcp: claim repo must not be empty")
	case claim.IssueNumber <= 0:
		return fmt.Errorf("mcp: claim issue_number must be positive")
	case strings.TrimSpace(claim.Action) == "":
		return fmt.Errorf("mcp: claim action must not be empty")
	case strings.TrimSpace(claim.PayloadSHA256) == "":
		return fmt.Errorf("mcp: claim payload_sha256 must not be empty")
	default:
		return nil
	}
}

func computeHMAC(secret []byte, encodedPayload string) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(encodedPayload))
	return mac.Sum(nil)
}

func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "unique constraint failed") ||
		strings.Contains(lower, "primary key constraint failed") ||
		strings.Contains(lower, "sqlite_constraint_primarykey") ||
		strings.Contains(lower, "sqlite_constraint_unique")
}
