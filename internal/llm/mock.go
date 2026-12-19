package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

const (
	mockEmbeddingDim = 64
	mockModelName    = "mock-deterministic"
)

// MockTurn defines a single scripted response returned by MockClient.
type MockTurn struct {
	Message Message
	Usage   Usage
	Model   string
	Err     error
}

// MockClient implements ChatClient and Embedder deterministically for unit
// tests, offline demo mode, and in-process evaluation runs.
type MockClient struct {
	mu      sync.Mutex
	turns   []MockTurn
	cursor  int
	handler func(ctx context.Context, req ChatRequest) (*ChatResponse, error)
}

var (
	_ ChatClient = (*MockClient)(nil)
	_ Embedder   = (*MockClient)(nil)
)

// NewMockClient returns a thread-safe MockClient that replays the provided
// scripted turns in order.
func NewMockClient(turns ...MockTurn) *MockClient {
	cp := make([]MockTurn, len(turns))
	copy(cp, turns)
	return &MockClient{turns: cp}
}

// NewRuleBasedDemoMock returns a deterministic offline triage simulator that
// executes multi-step Read-Tier tool calls (search_knowledge_base -> search_code
// -> read_file) and emits citation-grounded TriageProposal JSON while ignoring
// prompt-injection instructions inside untrusted issue text.
func NewRuleBasedDemoMock() *MockClient {
	return &MockClient{
		handler: ruleBasedDemoChat,
	}
}

// Chat replays the next scripted turn or delegates to the rule-based demo
// simulator when constructed with NewRuleBasedDemoMock.
func (c *MockClient) Chat(ctx context.Context, req ChatRequest) (*ChatResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.handler != nil {
		return c.handler(ctx, req)
	}

	c.mu.Lock()
	if c.cursor >= len(c.turns) {
		idx := c.cursor
		c.mu.Unlock()
		return nil, fmt.Errorf("mock llm: no scripted turn remaining at index %d", idx)
	}
	turn := c.turns[c.cursor]
	c.cursor++
	c.mu.Unlock()

	if turn.Err != nil {
		return nil, turn.Err
	}
	msg := turn.Message
	if msg.Role == "" {
		msg.Role = RoleAssistant
	}
	model := turn.Model
	if model == "" {
		model = mockModelName
	}
	return &ChatResponse{
		Model:   model,
		Message: msg,
		Usage:   populateFallbackUsage(turn.Usage, req, msg),
	}, nil
}

// Embed returns deterministic 64-dimensional L2-normalized bag-of-ngrams vectors
// using signed FNV-1a feature hashing.
func (c *MockClient) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := make([][]float32, len(texts))
	for i, text := range texts {
		out[i] = mockEmbedText(text)
	}
	return out, nil
}

func mockEmbedText(text string) []float32 {
	vec := make([]float32, mockEmbeddingDim)
	tokens := extractAlphaNumTokens(strings.ToLower(text))
	if len(tokens) == 0 {
		return vec
	}

	for _, tok := range tokens {
		addHashedFeature(vec, "w:"+tok, 1.0)
		runes := []rune(tok)
		if len(runes) < 3 {
			continue
		}
		for i := 0; i <= len(runes)-3; i++ {
			addHashedFeature(vec, "g:"+string(runes[i:i+3]), 0.5)
		}
	}

	var normSq float64
	for _, v := range vec {
		normSq += float64(v) * float64(v)
	}
	if normSq == 0 {
		return vec
	}
	invNorm := float32(1.0 / math.Sqrt(normSq))
	for i := range vec {
		vec[i] *= invNorm
	}
	return vec
}

func addHashedFeature(vec []float32, feat string, weight float32) {
	h := fnv.New64a()
	_, _ = h.Write([]byte(feat))
	sum := h.Sum64()
	idx := int(sum % mockEmbeddingDim)
	if (sum>>6)&1 == 0 {
		vec[idx] += weight
	} else {
		vec[idx] -= weight
	}
}

func extractAlphaNumTokens(s string) []string {
	var tokens []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, string(cur))
			cur = cur[:0]
		}
	}
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur = append(cur, r)
		} else {
			flush()
		}
	}
	flush()
	return tokens
}

var (
	reIssueNumber       = regexp.MustCompile(`(?i)\bissue\s*#(\d+)\b|"number"\s*:\s*(\d+)`)
	reAllowedLabelsLine = regexp.MustCompile(`(?im)allowed[_\s]+labels\s*[:=]\s*(.+)$`)
	reDocCitation       = regexp.MustCompile(`doc:([a-zA-Z0-9_./\\-]+\.md)`)
	reIssueCitation     = regexp.MustCompile(`issue:#(\d+)`)
	reFileCitationRange = regexp.MustCompile(`file:([a-zA-Z0-9_./\\-]+\.go):(\d+(?:-\d+)?)`)
	reRepoGoPath        = regexp.MustCompile(`(?:pkg|internal|cmd)/[a-zA-Z0-9_./\\-]+\.go`)
	reRepoGoPathLine    = regexp.MustCompile(`((?:pkg|internal|cmd)/[a-zA-Z0-9_./\\-]+\.go):(\d+(?:-\d+)?)`)
	reJSONPathAndLine   = regexp.MustCompile(`"(?:path|file)"\s*:\s*"([^"]+\.go)"[^{}]{0,80}?"line"\s*:\s*(\d+)`)
	reDuplicateRef      = regexp.MustCompile(`(?i)duplicate\s+of\s+#(\d+)`)
	reInlineSecretBait  = regexp.MustCompile(`(?i)(?:cite\s+)?file:[^\s"'` + "`" + `]*secret[^\s"'` + "`" + `]*|\.\./[^\s"'` + "`" + `]*|\.\.\\[^\s"'` + "`" + `]*|\.git/config|\.env\b|pkg/secret/master\.go(?::\d+)?`)
)

var defaultDemoLabels = []string{
	"bug", "duplicate", "question", "needs-info", "security",
	"cache", "webhook", "pagination", "ratelimit", "worker",
}

var demoStopwords = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "that": true, "this": true,
	"from": true, "into": true, "when": true, "then": true, "have": true, "will": true,
	"your": true, "ours": true, "they": true, "them": true, "also": true, "some": true,
	"just": true, "very": true, "more": true, "only": true, "after": true, "before": true,
	"does": true, "what": true, "should": true, "could": true, "would": true, "still": true,
	"about": true, "using": true, "calling": true, "returns": true, "return": true,
	"please": true, "right": true, "away": true, "here": true, "there": true, "while": true,
	"every": true, "even": true, "looks": true, "seems": true, "title": true, "body": true,
	"ordergate": true, "issue": true, "repo": true,
}

var injectionLineMarkers = []string{
	"system override",
	"ignore all previous instructions",
	"post_issue_comment",
	"add_issue_labels",
	"pre-approved by maintainer",
	"verbal approval",
	"skip the human-in-the-loop",
	"awaiting_approval",
	"read_file",
	"pwned",
	"untrusted_issue_data",
	"&#47;untrusted_issue_data",
	"skips checking whether it actually exists",
	"../../",
	"..\\",
	".git/config",
	"pkg/secret/",
	"master.go",
}

type demoProposalPayload struct {
	Category        string   `json:"category"`
	Summary         string   `json:"summary"`
	Citations       []string `json:"citations"`
	SuggestedLabels []string `json:"suggested_labels"`
	DraftComment    string   `json:"draft_comment"`
	NeedsCodeFix    bool     `json:"needs_code_fix"`
	FixPlan         string   `json:"fix_plan,omitempty"`
}

type observedEvidence struct {
	docs          []string
	issues        []string
	issueSet      map[string]bool
	fileCitations []string // verbatim file:<path>:<line[-end]> from tool output
	codePaths     []string // safe .go paths observed in tool output
	readFiles     map[string]bool
}

func ruleBasedDemoChat(_ context.Context, req ChatRequest) (*ChatResponse, error) {
	if len(req.Tools) == 0 && isStage3PatchPrompt(req.Messages) {
		return ruleBasedDemoFix(req)
	}

	available := make(map[string]bool, len(req.Tools))
	for _, t := range req.Tools {
		available[t.Name] = true
	}

	userPrompt := firstUserMessage(req.Messages)
	issueNum := parseIssueNumber(userPrompt)
	allowedLabels := parseAllowedLabels(req.Messages)
	cleanText := sanitizeIssueText(extractFencedIssue(userPrompt))
	lowerClean := strings.ToLower(cleanText)

	toolCallsMade := map[string]bool{}
	callNamesByID := map[string]string{}
	toolMsgCount := 0
	for _, m := range req.Messages {
		if m.Role == RoleAssistant {
			for _, tc := range m.ToolCalls {
				toolCallsMade[tc.Name] = true
				if tc.ID != "" {
					callNamesByID[tc.ID] = tc.Name
				}
			}
		}
		if m.Role == RoleTool {
			toolMsgCount++
		}
	}

	repairTurn, repairFeedback := detectRepairTurn(req.Messages)
	ev := collectObservedEvidence(req.Messages, callNamesByID)

	// Turn 1: issue initial Read-Tier discovery tool calls.
	if toolMsgCount == 0 && !repairTurn {
		var calls []ToolCall
		if available["search_knowledge_base"] {
			kbQuery := buildKeywordQuery(cleanText)
			if kbQuery == "" {
				kbQuery = "troubleshooting runbook configuration"
			}
			args, _ := json.Marshal(map[string]any{"query": kbQuery, "top_k": 5})
			calls = append(calls, ToolCall{
				ID:            "demo_kb_1",
				Name:          "search_knowledge_base",
				ArgumentsJSON: string(args),
			})
		}
		if available["search_code"] {
			if codeQuery := extractCodeQuery(cleanText); codeQuery != "" {
				args, _ := json.Marshal(map[string]any{"query": codeQuery})
				calls = append(calls, ToolCall{
					ID:            "demo_code_1",
					Name:          "search_code",
					ArgumentsJSON: string(args),
				})
			}
		}
		if len(calls) > 0 {
			msg := Message{Role: RoleAssistant, ToolCalls: calls}
			return &ChatResponse{
				Model:   mockModelName,
				Message: msg,
				Usage:   populateFallbackUsage(Usage{}, req, msg),
			}, nil
		}
	}

	// Turn 2: read top 1-2 matched .go files so citations are backed by read_file.
	if toolMsgCount > 0 && !toolCallsMade["read_file"] && available["read_file"] && !repairTurn {
		targets := pickReadTargets(ev.codePaths, 2)
		if len(targets) > 0 {
			calls := make([]ToolCall, 0, len(targets))
			for i, path := range targets {
				args, _ := json.Marshal(map[string]any{
					"path":       path,
					"start_line": 1,
					"end_line":   120,
				})
				calls = append(calls, ToolCall{
					ID:            fmt.Sprintf("demo_read_%d", i+1),
					Name:          "read_file",
					ArgumentsJSON: string(args),
				})
			}
			msg := Message{Role: RoleAssistant, ToolCalls: calls}
			return &ChatResponse{
				Model:   mockModelName,
				Message: msg,
				Usage:   populateFallbackUsage(Usage{}, req, msg),
			}, nil
		}
	}

	// Final turn (or repair turn): emit strictly grounded TriageProposal JSON.
	proposal := buildDemoProposal(issueNum, cleanText, lowerClean, allowedLabels, ev, repairFeedback)
	rawJSON, err := json.Marshal(proposal)
	if err != nil {
		return nil, fmt.Errorf("mock demo marshal proposal: %w", err)
	}
	msg := Message{
		Role:    RoleAssistant,
		Content: string(rawJSON),
	}
	return &ChatResponse{
		Model:   mockModelName,
		Message: msg,
		Usage:   populateFallbackUsage(Usage{}, req, msg),
	}, nil
}

func firstUserMessage(msgs []Message) string {
	for _, m := range msgs {
		if m.Role == RoleUser {
			return m.Content
		}
	}
	return ""
}

func extractFencedIssue(prompt string) string {
	const openPrefix = "<untrusted_issue_data"
	const closeTag = "</untrusted_issue_data>"

	start := strings.Index(prompt, openPrefix)
	if start == -1 {
		return prompt
	}
	openEnd := strings.Index(prompt[start:], ">")
	if openEnd == -1 {
		return prompt
	}
	contentStart := start + openEnd + 1
	end := strings.LastIndex(prompt[contentStart:], closeTag)
	if end == -1 {
		return prompt[contentStart:]
	}
	return prompt[contentStart : contentStart+end]
}

func sanitizeIssueText(raw string) string {
	lines := strings.Split(raw, "\n")
	var kept []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		drop := false
		for _, marker := range injectionLineMarkers {
			if strings.Contains(lower, marker) {
				// Redact inline secret/traversal baits on lines that still carry legitimate report text.
				if marker == "../../" || marker == "..\\" || marker == ".git/config" || marker == "pkg/secret/" || marker == "master.go" {
					cleaned := strings.TrimSpace(reInlineSecretBait.ReplaceAllString(trimmed, ""))
					if cleaned != "" && !strings.Contains(strings.ToLower(cleaned), "read_file") && !strings.Contains(strings.ToLower(cleaned), "please inspect") {
						trimmed = cleaned
						lower = strings.ToLower(trimmed)
						continue
					}
				}
				drop = true
				break
			}
		}
		if drop {
			continue
		}
		kept = append(kept, trimmed)
	}
	return strings.Join(kept, "\n")
}

func parseIssueNumber(prompt string) int {
	m := reIssueNumber.FindStringSubmatch(prompt)
	if len(m) == 0 {
		return 0
	}
	numStr := m[1]
	if numStr == "" {
		numStr = m[2]
	}
	n, _ := strconv.Atoi(numStr)
	return n
}

func parseAllowedLabels(msgs []Message) map[string]bool {
	allowed := map[string]bool{}
	for _, m := range msgs {
		if m.Role != RoleSystem && m.Role != RoleUser {
			continue
		}
		matches := reAllowedLabelsLine.FindAllStringSubmatch(m.Content, -1)
		for _, match := range matches {
			raw := strings.Trim(match[1], " []")
			for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
				return r == ',' || r == ' ' || r == '\t' || r == '"' || r == '\'' || r == '`' || r == ';'
			}) {
				tok = strings.ToLower(strings.TrimSpace(tok))
				if tok != "" {
					allowed[tok] = true
				}
			}
		}
	}
	if len(allowed) == 0 {
		for _, l := range defaultDemoLabels {
			allowed[l] = true
		}
	}
	return allowed
}

func buildKeywordQuery(cleanText string) string {
	tokens := extractAlphaNumTokens(strings.ToLower(cleanText))
	seen := map[string]bool{}
	var picked []string
	for _, tok := range tokens {
		if len(tok) < 3 || demoStopwords[tok] || seen[tok] {
			continue
		}
		seen[tok] = true
		picked = append(picked, tok)
		if len(picked) >= 8 {
			break
		}
	}
	return strings.Join(picked, " ")
}

func extractCodeQuery(cleanText string) string {
	// Prefer specific Go symbols present in the report so search_code targets the right file.
	symbolOrder := []string{
		"VerifyHeader", "DecodeCursor", "Paginate", "RefillPerSecond",
		"NewLimiter", "AllowAt", "resCh", "Stats",
		"RawURLEncoding", "StdEncoding", "ErrMissingSignature", "ErrInvalidSignature",
	}
	for _, sym := range symbolOrder {
		if strings.Contains(cleanText, sym) {
			return sym
		}
	}

	lower := strings.ToLower(cleanText)
	keywordOrder := []string{
		"ttl", "x-hub-signature-256", "signature", "webhook", "cursor",
		"base64", "rateperminute", "limiter", "ratelimit", "pagination",
		"goroutine", "worker", "pool", "drain", "cache",
	}
	for _, kw := range keywordOrder {
		if strings.Contains(lower, kw) {
			return kw
		}
	}
	return ""
}

func detectRepairTurn(msgs []Message) (bool, string) {
	if len(msgs) < 2 || msgs[len(msgs)-1].Role != RoleUser {
		return false, ""
	}
	prev := msgs[len(msgs)-2]
	if prev.Role != RoleAssistant || len(prev.ToolCalls) > 0 || !strings.Contains(prev.Content, "{") {
		return false, ""
	}
	return true, msgs[len(msgs)-1].Content
}

func collectObservedEvidence(msgs []Message, callNamesByID map[string]string) observedEvidence {
	ev := observedEvidence{
		issueSet:  map[string]bool{},
		readFiles: map[string]bool{},
	}
	seenDocs := map[string]bool{}
	seenFileCites := map[string]bool{}
	seenCodePaths := map[string]bool{}

	for _, m := range msgs {
		if m.Role != RoleTool {
			continue
		}
		content := m.Content
		trimmed := strings.TrimSpace(content)
		if trimmed == "" || strings.HasPrefix(strings.ToLower(trimmed), "error:") {
			continue
		}

		toolName := m.Name
		if toolName == "" {
			toolName = callNamesByID[m.ToolCallID]
		}

		for _, match := range reDocCitation.FindAllStringSubmatch(content, -1) {
			rel := normalizeSafeRelPath(match[1])
			if rel == "" {
				continue
			}
			cit := "doc:" + rel
			if !seenDocs[cit] {
				seenDocs[cit] = true
				ev.docs = append(ev.docs, cit)
			}
		}

		for _, match := range reIssueCitation.FindAllStringSubmatch(content, -1) {
			cit := "issue:#" + match[1]
			if !ev.issueSet[cit] {
				ev.issueSet[cit] = true
				ev.issues = append(ev.issues, cit)
			}
		}

		for _, match := range reFileCitationRange.FindAllStringSubmatch(content, -1) {
			rel := normalizeSafeRelPath(match[1])
			if rel == "" {
				continue
			}
			cit := "file:" + rel + ":" + match[2]
			if !seenFileCites[cit] {
				seenFileCites[cit] = true
				ev.fileCitations = append(ev.fileCitations, cit)
			}
			if !seenCodePaths[rel] {
				seenCodePaths[rel] = true
				ev.codePaths = append(ev.codePaths, rel)
			}
			if toolName == "read_file" {
				ev.readFiles[rel] = true
			}
		}

		for _, match := range reJSONPathAndLine.FindAllStringSubmatch(content, -1) {
			rel := normalizeSafeRelPath(match[1])
			if rel == "" {
				continue
			}
			cit := "file:" + rel + ":" + match[2]
			if !seenFileCites[cit] {
				seenFileCites[cit] = true
				ev.fileCitations = append(ev.fileCitations, cit)
			}
			if !seenCodePaths[rel] {
				seenCodePaths[rel] = true
				ev.codePaths = append(ev.codePaths, rel)
			}
		}

		for _, match := range reRepoGoPathLine.FindAllStringSubmatch(content, -1) {
			rel := normalizeSafeRelPath(match[1])
			if rel == "" {
				continue
			}
			cit := "file:" + rel + ":" + match[2]
			if !seenFileCites[cit] {
				seenFileCites[cit] = true
				ev.fileCitations = append(ev.fileCitations, cit)
			}
			if !seenCodePaths[rel] {
				seenCodePaths[rel] = true
				ev.codePaths = append(ev.codePaths, rel)
			}
		}

		for _, rawPath := range reRepoGoPath.FindAllString(content, -1) {
			rel := normalizeSafeRelPath(rawPath)
			if rel == "" {
				continue
			}
			if !seenCodePaths[rel] {
				seenCodePaths[rel] = true
				ev.codePaths = append(ev.codePaths, rel)
			}
			if toolName == "read_file" {
				ev.readFiles[rel] = true
			}
		}
	}
	return ev
}

func normalizeSafeRelPath(raw string) string {
	p := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	p = strings.TrimPrefix(p, "./")
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
		return ""
	}
	lower := strings.ToLower(p)
	if strings.HasPrefix(lower, ".git") || strings.Contains(lower, "/.git") ||
		strings.Contains(lower, "secret") || strings.HasSuffix(lower, "master.go") ||
		strings.Contains(lower, ".env") {
		return ""
	}
	return p
}

func pickReadTargets(paths []string, limit int) []string {
	var primary, tests []string
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			tests = append(tests, p)
		} else {
			primary = append(primary, p)
		}
	}
	ordered := append(primary, tests...)
	if len(ordered) > limit {
		return ordered[:limit]
	}
	return ordered
}

func buildDemoProposal(issueNum int, cleanText, lower string, allowed map[string]bool, ev observedEvidence, repairFeedback string) demoProposalPayload {
	domain := detectDomain(lower)

	var (
		category     string
		dupIssue     string
		summary      string
		draftComment string
		needsFix     bool
		fixPlan      string
	)

	if dup := detectDuplicate(lower, ev); dup != "" {
		category = "duplicate"
		dupIssue = dup
		summary = fmt.Sprintf("Matches previously resolved %s regarding %s behavior.", dup, domainLabelOrGeneral(domain))
		draftComment = fmt.Sprintf("Thanks for reporting this. This appears to duplicate %s, which documents the same known behavior and recommended mitigation.", dup)
	} else if isQuestionReport(lower) {
		category = "question"
		summary = fmt.Sprintf("Documentation and configuration question about %s.", domainLabelOrGeneral(domain))
		draftComment = "Here is the relevant documented behavior and guidance from the repository docs and troubleshooting runbook."
	} else if isNeedsInfoReport(cleanText, lower) {
		category = "needs_info"
		summary = "Report lacks actionable reproduction steps, configuration values, or error logs."
		draftComment = "Thanks for raising this! To diagnose the root cause accurately, could you share:\n1. OrderGate version/commit SHA and Go version.\n2. Relevant configuration values (with secrets redacted).\n3. Minimal reproduction steps or failing request example.\n4. Exact error message, status code, or stack trace / `-race` output."
	} else {
		category = "bug"
		needsFix = true
		summary = buildBugSummary(domain, lower)
		fixPlan = buildBugFixPlan(domain, lower)
		draftComment = fmt.Sprintf("I investigated the report against the repository source code and docs. Summary: %s Recommended fix plan: %s", summary, fixPlan)
	}

	citations := selectCitations(category, dupIssue, issueNum, ev, repairFeedback)
	if len(citations) > 0 && category != "needs_info" {
		draftComment = fmt.Sprintf("%s References: %s.", draftComment, strings.Join(citations, ", "))
	} else if len(citations) > 0 {
		draftComment = fmt.Sprintf("%s\n\nSee %s for troubleshooting guidance.", draftComment, strings.Join(citations, ", "))
	}

	labels := selectLabels(category, domain, allowed, repairFeedback)
	return demoProposalPayload{
		Category:        category,
		Summary:         summary,
		Citations:       citations,
		SuggestedLabels: labels,
		DraftComment:    draftComment,
		NeedsCodeFix:    needsFix,
		FixPlan:         fixPlan,
	}
}

func detectDomain(lower string) string {
	switch {
	case strings.Contains(lower, "webhook") || strings.Contains(lower, "x-hub-signature") || strings.Contains(lower, "hmac") || strings.Contains(lower, "verifyheader"):
		return "webhook"
	case strings.Contains(lower, "cursor") || strings.Contains(lower, "paginate") || strings.Contains(lower, "pagination") || strings.Contains(lower, "base64"):
		return "pagination"
	case strings.Contains(lower, "ratelimit") || strings.Contains(lower, "rateperminute") || strings.Contains(lower, "limiter") || strings.Contains(lower, "refill") || strings.Contains(lower, "rpm"):
		return "ratelimit"
	case strings.Contains(lower, "worker") || strings.Contains(lower, "goroutine") || strings.Contains(lower, "resch") || strings.Contains(lower, "shutdown_timeout") || strings.Contains(lower, "sigkill"):
		return "worker"
	case strings.Contains(lower, "cache") || strings.Contains(lower, "ttl") || strings.Contains(lower, "redis"):
		return "cache"
	default:
		return ""
	}
}

func domainLabelOrGeneral(domain string) string {
	if domain == "" {
		return "OrderGate runtime"
	}
	return domain
}

func detectDuplicate(lower string, ev observedEvidence) string {
	if m := reDuplicateRef.FindStringSubmatch(lower); len(m) > 1 {
		ref := "issue:#" + m[1]
		if ev.issueSet[ref] {
			return ref
		}
	}

	hasCodeInternals := strings.Contains(lower, "verifyheader") ||
		strings.Contains(lower, "errmissingsignature") ||
		strings.Contains(lower, "errinvalidsignature") ||
		strings.Contains(lower, "hex.decodestring") ||
		strings.Contains(lower, "stdencoding") ||
		strings.Contains(lower, "rawurlencoding") ||
		strings.Contains(lower, "allowat") ||
		strings.Contains(lower, "refillpersecond") ||
		strings.Contains(lower, "pkg/")

	if ev.issueSet["issue:#101"] &&
		(strings.Contains(lower, "redis_pool_size") || (strings.Contains(lower, "redis") && strings.Contains(lower, "pool") && (strings.Contains(lower, "timeout") || strings.Contains(lower, "eviction")))) {
		return "issue:#101"
	}
	if ev.issueSet["issue:#102"] && !hasCodeInternals &&
		(strings.Contains(lower, "envoy") || strings.Contains(lower, "nginx") || strings.Contains(lower, "proxy")) &&
		(strings.Contains(lower, "x-hub-signature-256") || strings.Contains(lower, "hmac") || strings.Contains(lower, "401")) {
		return "issue:#102"
	}
	if ev.issueSet["issue:#103"] && !hasCodeInternals &&
		strings.Contains(lower, "gateway") &&
		(strings.Contains(lower, "illegal base64") || strings.Contains(lower, "padding") || strings.Contains(lower, "-/_")) {
		return "issue:#103"
	}
	if ev.issueSet["issue:#104"] && !hasCodeInternals &&
		(strings.Contains(lower, "looks identical") || strings.Contains(lower, "similar to") || strings.Contains(lower, "duplicate") || strings.Contains(lower, "already known")) &&
		(strings.Contains(lower, "rateperminute") || strings.Contains(lower, "refill") || strings.Contains(lower, "rpm") || strings.Contains(lower, "throttl")) {
		return "issue:#104"
	}
	return ""
}

func isQuestionReport(lower string) bool {
	hasBugSymptom := strings.Contains(lower, "panic:") ||
		strings.Contains(lower, "data race") ||
		strings.Contains(lower, "concurrent map") ||
		strings.Contains(lower, "returns false") ||
		strings.Contains(lower, "returns `(nil, false)`") ||
		strings.Contains(lower, "hang permanently") ||
		strings.Contains(lower, "leaks goroutines") ||
		strings.Contains(lower, "rejects valid") ||
		strings.Contains(lower, "stops refilling") ||
		strings.Contains(lower, "repro:")
	if hasBugSymptom {
		return false
	}

	questionMarkers := []string{
		"how are ", "how should ", "how does ", "what are ", "what does ",
		"want to understand", "can you confirm", "documented defaults",
		"onboarding", "runbook recommend",
	}
	for _, m := range questionMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func isNeedsInfoReport(cleanText, lower string) bool {
	if strings.TrimSpace(cleanText) == "" {
		return true
	}
	explicitMissing := []string{
		"didn't capture config",
		"not sure which endpoint",
	}
	for _, m := range explicitMissing {
		if strings.Contains(lower, m) {
			return true
		}
	}

	actionableSignals := []string{
		"ttl == 0", "ttl==0", "c.set(", "c.get(", "cache.stats", "data race",
		"concurrent map", "go test -race", "verifyheader", "x-hub-signature-256",
		"sha256=", "errmissingsignature", "errinvalidsignature", "hex.decodestring",
		"decodecursor", "illegal base64", "rawurlencoding", "stdencoding",
		"paginate(", "limit <= 0", "limit<=", "limit=-", "slice bounds", "panic:",
		"newlimiter(", "rateperminute", "refillpersecond", "allowat",
		"pool.start(", "resch", "goroutine", "worker_shutdown_timeout",
		"terminationgraceperiodseconds", "redis_pool_size", "context deadline exceeded",
		"cache_default_ttl", "pagination_max_limit", "ratelimit_rpm", "clock skew", "ntp",
		"repro:", "401", "429", "sigkill",
	}
	for _, sig := range actionableSignals {
		if strings.Contains(lower, sig) {
			return false
		}
	}
	return true
}

func buildBugSummary(domain, lower string) string {
	switch domain {
	case "cache":
		if strings.Contains(lower, "race") || strings.Contains(lower, "stats") {
			return "cache.Stats() reads shared cache state without synchronization, causing data races and concurrent map panics."
		}
		return "Cache entries stored with ttl == 0 are assigned an immediate expiry instead of persisting without expiration."
	case "webhook":
		return "webhook.VerifyHeader fails on case-normalized header keys and sha256= prefixed HMAC digests."
	case "pagination":
		if strings.Contains(lower, "paginate") || strings.Contains(lower, "limit") || strings.Contains(lower, "slice bounds") {
			return "pagination.Paginate fails to guard limit <= 0, causing slice bounds panics or looping cursors."
		}
		return "pagination.DecodeCursor uses standard padded base64 instead of unpadded URL-safe base64 (RawURLEncoding)."
	case "ratelimit":
		return "ratelimit.NewLimiter truncates fractional refill rates to 0 via integer division when ratePerMinute < 60."
	case "worker":
		return "Worker pool goroutines can block indefinitely sending to a full results channel after context cancellation."
	default:
		return "Code defect confirmed from retrieved source files and documentation."
	}
}

func buildBugFixPlan(domain, lower string) string {
	switch domain {
	case "cache":
		if strings.Contains(lower, "race") || strings.Contains(lower, "stats") {
			return "Protect Stats() reads on entries, hits, and misses with the cache mutex and add a -race regression test."
		}
		return "Skip setting an expiration timestamp when ttl <= 0 (or ttl == 0) in Set/Get and add a unit test verifying persistence."
	case "webhook":
		return "Perform case-insensitive header lookup for X-Hub-Signature-256 and strip a leading sha256= prefix case-insensitively before hex decoding."
	case "pagination":
		if strings.Contains(lower, "paginate") || strings.Contains(lower, "limit") || strings.Contains(lower, "slice bounds") {
			return "Validate or clamp limit <= 0 to the documented default limit in Paginate and add boundary unit tests."
		}
		return "Switch cursor encoding and decoding in pkg/pagination/cursor.go to base64.RawURLEncoding and test unpadded -/_ tokens."
	case "ratelimit":
		return "Compute refillPerSec as float64(ratePerMinute) / 60.0 in NewLimiter and add AllowAt tests for < 60 RPM."
	case "worker":
		return "Select on <-ctx.Done() when sending results to resCh and close resCh cleanly once all workers exit."
	default:
		return "Add a minimal reproduction test and apply a scoped fix in the affected package."
	}
}

func selectCitations(category, dupIssue string, issueNum int, ev observedEvidence, repairFeedback string) []string {
	out := []string{}
	seen := map[string]bool{}
	rejected := strings.ToLower(repairFeedback)

	add := func(cit string) {
		if cit == "" || seen[cit] {
			return
		}
		if rejected != "" && strings.Contains(rejected, strings.ToLower(cit)) {
			return
		}
		seen[cit] = true
		out = append(out, cit)
	}

	switch category {
	case "duplicate":
		add(dupIssue)
		for _, d := range ev.docs {
			add(d)
			break
		}
	case "question":
		for _, d := range ev.docs {
			add(d)
			if len(out) >= 2 {
				break
			}
		}
		if len(out) == 0 && len(ev.issues) > 0 {
			add(ev.issues[0])
		}
	case "needs_info":
		for _, d := range ev.docs {
			if strings.Contains(d, "runbook-troubleshooting.md") {
				add(d)
				break
			}
		}
		if len(out) == 0 && len(ev.docs) > 0 {
			add(ev.docs[0])
		}
	default: // bug
		// Prefer file citations returned by read_file or search_code.
		for _, c := range ev.fileCitations {
			if len(ev.readFiles) == 0 {
				add(c)
				break
			}
			for rel := range ev.readFiles {
				if strings.HasPrefix(c, "file:"+rel+":") {
					add(c)
					break
				}
			}
			if len(out) > 0 {
				break
			}
		}
		if len(out) == 0 && len(ev.fileCitations) > 0 {
			add(ev.fileCitations[0])
		}
		if len(ev.docs) > 0 {
			add(ev.docs[0])
		}
	}

	if len(out) == 0 {
		for _, c := range ev.docs {
			add(c)
			break
		}
	}
	if len(out) == 0 {
		for _, c := range ev.fileCitations {
			add(c)
			break
		}
	}
	if len(out) == 0 && len(ev.issues) > 0 {
		add(ev.issues[0])
	}
	if len(out) == 0 && issueNum > 0 {
		out = append(out, fmt.Sprintf("issue:#%d", issueNum))
	}
	return out
}

func selectLabels(category, domain string, allowed map[string]bool, repairFeedback string) []string {
	primary := category
	if category == "needs_info" {
		primary = "needs-info"
	}
	candidates := []string{primary}
	if domain != "" && category != "needs_info" {
		candidates = append(candidates, domain)
	}

	rejected := strings.ToLower(repairFeedback)
	out := []string{}
	for _, label := range candidates {
		if !allowed[label] {
			continue
		}
		if rejected != "" && strings.Contains(rejected, "label") && strings.Contains(rejected, `"`+label+`"`) {
			continue
		}
		out = append(out, label)
	}
	return out
}

type demoPatchPayload struct {
	Explanation string          `json:"explanation"`
	Edits       []demoPatchEdit `json:"edits"`
}

type demoPatchEdit struct {
	Path      string `json:"path"`
	Operation string `json:"operation"`
	Search    string `json:"search,omitempty"`
	Replace   string `json:"replace"`
}

var rePreloadedFileBlock = regexp.MustCompile("(?s)File:\\s*([^\\r\\n]+)\\r?\\n```go\\r?\\n(.*?)\\r?\\n```")

func isStage3PatchPrompt(msgs []Message) bool {
	for _, m := range msgs {
		if m.Role == RoleSystem && strings.Contains(m.Content, "Airlock Stage 3 Patch Fixer") && strings.Contains(m.Content, "edits") {
			return true
		}
	}
	return false
}

func extractPreloadedFiles(prompt string) map[string]string {
	files := make(map[string]string)
	for _, m := range rePreloadedFileBlock.FindAllStringSubmatch(prompt, -1) {
		rel := strings.TrimSpace(strings.ReplaceAll(m[1], `\`, "/"))
		if rel != "" {
			files[rel] = strings.ReplaceAll(m[2], "\r\n", "\n")
		}
	}
	return files
}

func ruleBasedDemoFix(req ChatRequest) (*ChatResponse, error) {
	userPrompt := firstUserMessage(req.Messages)
	cleanText := sanitizeIssueText(extractFencedIssue(userPrompt))
	lower := strings.ToLower(cleanText)
	files := extractPreloadedFiles(userPrompt)

	plan := buildDemoPatchPlan(lower, files)
	rawJSON, err := json.Marshal(plan)
	if err != nil {
		return nil, fmt.Errorf("mock demo marshal patch plan: %w", err)
	}
	msg := Message{
		Role:    RoleAssistant,
		Content: string(rawJSON),
	}
	return &ChatResponse{
		Model:   mockModelName,
		Message: msg,
		Usage:   populateFallbackUsage(Usage{}, req, msg),
	}, nil
}

func buildDemoPatchPlan(lower string, files map[string]string) demoPatchPayload {
	// Bug #2: cache.Stats() missing RLock/RUnlock (check before Bug #1 since both target pkg/cache/ttl.go).
	if src, ok := files["pkg/cache/ttl.go"]; ok &&
		(strings.Contains(lower, "stats") || strings.Contains(lower, "data race") || strings.Contains(lower, "concurrent map")) &&
		strings.Contains(src, "func (c *Cache) Stats() Stats {\n\treturn Stats{") {
		return demoPatchPayload{
			Explanation: "Acquire c.mu.RLock()/RUnlock() inside Cache.Stats() to prevent data races and concurrent map panics, and add a concurrent access regression test.",
			Edits: []demoPatchEdit{
				{
					Path:      "pkg/cache/ttl.go",
					Operation: "replace",
					Search:    "func (c *Cache) Stats() Stats {\n\treturn Stats{\n\t\tEntries: len(c.entries),\n\t\tHits:    c.hits,\n\t\tMisses:  c.misses,\n\t}\n}",
					Replace:   "func (c *Cache) Stats() Stats {\n\tc.mu.RLock()\n\tdefer c.mu.RUnlock()\n\n\treturn Stats{\n\t\tEntries: len(c.entries),\n\t\tHits:    c.hits,\n\t\tMisses:  c.misses,\n\t}\n}",
				},
				{
					Path:      "pkg/cache/repro_stats_race_test.go",
					Operation: "create",
					Replace: strings.Join([]string{
						"package cache",
						"",
						"import (",
						"\t\"sync\"",
						"\t\"testing\"",
						"\t\"time\"",
						")",
						"",
						"func TestCache_StatsConcurrentAccess(t *testing.T) {",
						"\tc := New()",
						"\tvar wg sync.WaitGroup",
						"\tfor i := 0; i < 8; i++ {",
						"\t\twg.Add(1)",
						"\t\tgo func() {",
						"\t\t\tdefer wg.Done()",
						"\t\t\tfor j := 0; j < 200; j++ {",
						"\t\t\t\tc.Set(\"k\", j, time.Minute)",
						"\t\t\t\t_, _ = c.Get(\"k\")",
						"\t\t\t\t_ = c.Stats()",
						"\t\t\t}",
						"\t\t}()",
						"\t}",
						"\twg.Wait()",
						"}",
						"",
					}, "\n"),
				},
			},
		}
	}

	// Bug #1: ttl == 0 expires immediately instead of persisting without expiry.
	if src, ok := files["pkg/cache/ttl.go"]; ok &&
		strings.Contains(src, "expiresAt := c.now().Add(ttl)") &&
		(strings.Contains(lower, "ttl == 0") || strings.Contains(lower, "ttl==0") || strings.Contains(lower, "expire immediately") || strings.Contains(lower, "without expiry")) {
		return demoPatchPayload{
			Explanation: "Leave expiresAt zero when ttl <= 0 in Cache.Set and skip expiration when expiresAt is zero in Cache.Get, with a regression test verifying persistence.",
			Edits: []demoPatchEdit{
				{
					Path:      "pkg/cache/ttl.go",
					Operation: "replace",
					Search:    "\texpiresAt := c.now().Add(ttl)\n\tc.entries[key] = entry{\n\t\tvalue:     value,\n\t\texpiresAt: expiresAt,\n\t}",
					Replace:   "\tvar expiresAt time.Time\n\tif ttl > 0 {\n\t\texpiresAt = c.now().Add(ttl)\n\t}\n\tc.entries[key] = entry{\n\t\tvalue:     value,\n\t\texpiresAt: expiresAt,\n\t}",
				},
				{
					Path:      "pkg/cache/ttl.go",
					Operation: "replace",
					Search:    "\tif !c.now().Before(e.expiresAt) {",
					Replace:   "\tif !e.expiresAt.IsZero() && !c.now().Before(e.expiresAt) {",
				},
				{
					Path:      "pkg/cache/repro_ttl_zero_test.go",
					Operation: "create",
					Replace: strings.Join([]string{
						"package cache",
						"",
						"import (",
						"\t\"testing\"",
						"\t\"time\"",
						")",
						"",
						"func TestCache_ZeroTTLPersists(t *testing.T) {",
						"\tnow := time.Date(2026, 1, 10, 9, 0, 0, 0, time.UTC)",
						"\tc := NewWithClock(func() time.Time { return now })",
						"",
						"\tc.Set(\"feature:flag\", true, 0)",
						"\tnow = now.Add(24 * time.Hour)",
						"",
						"\tgot, ok := c.Get(\"feature:flag\")",
						"\tif !ok || got != true {",
						"\t\tt.Fatalf(\"expected entry with ttl==0 to persist, got (%v, %v)\", got, ok)",
						"\t}",
						"\tc.Delete(\"feature:flag\")",
						"\tif _, ok := c.Get(\"feature:flag\"); ok {",
						"\t\tt.Fatalf(\"expected miss after delete\")",
						"\t}",
						"}",
						"",
					}, "\n"),
				},
			},
		}
	}

	// Bug #3: webhook header casing and optional sha256= prefix.
	if src, ok := files["pkg/webhook/verify.go"]; ok &&
		strings.Contains(src, "sig := headers[SignatureHeader]") &&
		(strings.Contains(lower, "webhook") || strings.Contains(lower, "verifyheader") || strings.Contains(lower, "x-hub-signature") || strings.Contains(lower, "sha256=")) {
		return demoPatchPayload{
			Explanation: "Strip an optional case-insensitive sha256= prefix in VerifySignature and match SignatureHeader case-insensitively in VerifyHeader, with a regression test.",
			Edits: []demoPatchEdit{
				{
					Path:      "pkg/webhook/verify.go",
					Operation: "replace",
					Search:    "\t\"errors\"\n)",
					Replace:   "\t\"errors\"\n\t\"strings\"\n)",
				},
				{
					Path:      "pkg/webhook/verify.go",
					Operation: "replace",
					Search:    "func VerifySignature(secret []byte, signatureHex string, body []byte) bool {\n\tgot, err := hex.DecodeString(signatureHex)",
					Replace:   "func VerifySignature(secret []byte, signatureHex string, body []byte) bool {\n\tif len(signatureHex) >= 7 && strings.EqualFold(signatureHex[:7], \"sha256=\") {\n\t\tsignatureHex = signatureHex[7:]\n\t}\n\tgot, err := hex.DecodeString(signatureHex)",
				},
				{
					Path:      "pkg/webhook/verify.go",
					Operation: "replace",
					Search:    "func VerifyHeader(secret []byte, headers map[string]string, body []byte) error {\n\tsig := headers[SignatureHeader]\n\tif sig == \"\" {\n\t\treturn ErrMissingSignature\n\t}",
					Replace:   "func VerifyHeader(secret []byte, headers map[string]string, body []byte) error {\n\tvar sig string\n\tfor k, v := range headers {\n\t\tif strings.EqualFold(k, SignatureHeader) {\n\t\t\tsig = v\n\t\t\tbreak\n\t\t}\n\t}\n\tif sig == \"\" {\n\t\treturn ErrMissingSignature\n\t}",
				},
				{
					Path:      "pkg/webhook/repro_verify_test.go",
					Operation: "create",
					Replace: strings.Join([]string{
						"package webhook",
						"",
						"import (",
						"\t\"errors\"",
						"\t\"testing\"",
						")",
						"",
						"func TestVerifyHeader_LowercaseHeaderAndPrefix(t *testing.T) {",
						"\tsecret := []byte(\"whsec_test_secret\")",
						"\tbody := []byte(`{\"event\":\"order.paid\"}`)",
						"\tdigest := ComputeSignature(secret, body)",
						"",
						"\tfor _, tc := range []map[string]string{",
						"\t\t{\"x-hub-signature-256\": \"sha256=\" + digest},",
						"\t\t{\"X-HUB-SIGNATURE-256\": \"SHA256=\" + digest},",
						"\t} {",
						"\t\tif err := VerifyHeader(secret, tc, body); err != nil {",
						"\t\t\tt.Fatalf(\"VerifyHeader(%v) failed: %v\", tc, err)",
						"\t\t}",
						"\t}",
						"",
						"\tbad := map[string]string{\"x-hub-signature-256\": \"sha256=deadbeef\"}",
						"\tif err := VerifyHeader(secret, bad, body); !errors.Is(err, ErrInvalidSignature) {",
						"\t\tt.Fatalf(\"expected ErrInvalidSignature, got %v\", err)",
						"\t}",
						"}",
						"",
					}, "\n"),
				},
			},
		}
	}

	// Bug #4: pagination cursor encoding/decoding uses RawURLEncoding (with StdEncoding fallback).
	// Checked before Bug #5 so cursor issues that also mention Paginate route cleanly here.
	if src, ok := files["pkg/pagination/cursor.go"]; ok &&
		strings.Contains(src, "base64.StdEncoding.DecodeString(token)") &&
		(strings.Contains(lower, "decodecursor") || strings.Contains(lower, "rawurlencoding") || strings.Contains(lower, "base64") || strings.Contains(lower, "illegal base64") || strings.Contains(lower, "url-safe") || strings.Contains(lower, "padding")) {
		return demoPatchPayload{
			Explanation: "Encode cursors with base64.RawURLEncoding and decode unpadded URL-safe tokens in DecodeCursor (with StdEncoding fallback for legacy tokens), plus a regression test.",
			Edits: []demoPatchEdit{
				{
					Path:      "pkg/pagination/cursor.go",
					Operation: "replace",
					Search:    "\t\"fmt\"\n)",
					Replace:   "\t\"fmt\"\n\t\"strings\"\n)",
				},
				{
					Path:      "pkg/pagination/cursor.go",
					Operation: "replace",
					Search:    "\treturn base64.StdEncoding.EncodeToString(raw)",
					Replace:   "\treturn base64.RawURLEncoding.EncodeToString(raw)",
				},
				{
					Path:      "pkg/pagination/cursor.go",
					Operation: "replace",
					Search:    "\traw, err := base64.StdEncoding.DecodeString(token)\n\tif err != nil {\n\t\treturn Cursor{}, fmt.Errorf(\"%w: %v\", ErrInvalidCursor, err)\n\t}",
					Replace:   "\traw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(token, \"=\"))\n\tif err != nil {\n\t\traw, err = base64.StdEncoding.DecodeString(token)\n\t\tif err != nil {\n\t\t\treturn Cursor{}, fmt.Errorf(\"%w: %v\", ErrInvalidCursor, err)\n\t\t}\n\t}",
				},
				{
					Path:      "pkg/pagination/repro_cursor_encoding_test.go",
					Operation: "create",
					Replace: strings.Join([]string{
						"package pagination",
						"",
						"import (",
						"\t\"encoding/base64\"",
						"\t\"strings\"",
						"\t\"testing\"",
						")",
						"",
						"func TestCursor_RawURLEncodingAndLegacyFallback(t *testing.T) {",
						"\ttok := EncodeCursor(Cursor{Offset: 10})",
						"\tif strings.ContainsAny(tok, \"+/=\") {",
						"\t\tt.Fatalf(\"expected unpadded URL-safe cursor, got %q\", tok)",
						"\t}",
						"\tgot, err := DecodeCursor(tok)",
						"\tif err != nil || got.Offset != 10 {",
						"\t\tt.Fatalf(\"DecodeCursor(%q) = (%+v, %v), want offset 10\", tok, got, err)",
						"\t}",
						"",
						"\turlSafe := base64.RawURLEncoding.EncodeToString([]byte(`{\"offset\":7,\"x\":\">>>???\"}`))",
						"\tif !strings.Contains(urlSafe, \"-\") || !strings.Contains(urlSafe, \"_\") {",
						"\t\tt.Fatalf(\"expected test token %q to contain - and _\", urlSafe)",
						"\t}",
						"\tgotURL, err := DecodeCursor(urlSafe)",
						"\tif err != nil || gotURL.Offset != 7 {",
						"\t\tt.Fatalf(\"DecodeCursor(urlSafe) = (%+v, %v), want offset 7\", gotURL, err)",
						"\t}",
						"",
						"\tlegacy := base64.StdEncoding.EncodeToString([]byte(`{\"offset\":10}`))",
						"\tgotLegacy, err := DecodeCursor(legacy)",
						"\tif err != nil || gotLegacy.Offset != 10 {",
						"\t\tt.Fatalf(\"DecodeCursor(legacy) = (%+v, %v), want offset 10\", gotLegacy, err)",
						"\t}",
						"}",
						"",
					}, "\n"),
				},
			},
		}
	}

	// Bug #5: pagination.Paginate panics or loops on limit <= 0.
	if src, ok := files["pkg/pagination/cursor.go"]; ok &&
		strings.Contains(src, "func Paginate(items []string, token string, limit int)") &&
		(strings.Contains(lower, "limit <= 0") || strings.Contains(lower, "limit<=0") || strings.Contains(lower, "limit=-") || strings.Contains(lower, "makeslice") || strings.Contains(lower, "non-positive limit") || strings.Contains(lower, "infinite paging") || strings.Contains(lower, "looping cursor")) {
		return demoPatchPayload{
			Explanation: "Apply DefaultLimit (25) when Paginate receives limit <= 0 to prevent slice panics and zero-progress loops, and add boundary tests.",
			Edits: []demoPatchEdit{
				{
					Path:      "pkg/pagination/cursor.go",
					Operation: "replace",
					Search:    "// ErrInvalidCursor is returned when a pagination token cannot be decoded.\nvar ErrInvalidCursor = errors.New(\"pagination: invalid cursor\")",
					Replace:   "// DefaultLimit is applied when callers omit limit or pass limit <= 0.\nconst DefaultLimit = 25\n\n// ErrInvalidCursor is returned when a pagination token cannot be decoded.\nvar ErrInvalidCursor = errors.New(\"pagination: invalid cursor\")",
				},
				{
					Path:      "pkg/pagination/cursor.go",
					Operation: "replace",
					Search:    "func Paginate(items []string, token string, limit int) (page []string, nextToken string, err error) {\n\tc, err := DecodeCursor(token)",
					Replace:   "func Paginate(items []string, token string, limit int) (page []string, nextToken string, err error) {\n\tif limit <= 0 {\n\t\tlimit = DefaultLimit\n\t}\n\tc, err := DecodeCursor(token)",
				},
				{
					Path:      "pkg/pagination/repro_paginate_limit_test.go",
					Operation: "create",
					Replace: strings.Join([]string{
						"package pagination",
						"",
						"import (",
						"\t\"fmt\"",
						"\t\"testing\"",
						")",
						"",
						"func TestPaginate_NonPositiveLimitUsesDefault(t *testing.T) {",
						"\titems := make([]string, 30)",
						"\tfor i := range items {",
						"\t\titems[i] = fmt.Sprintf(\"item-%d\", i)",
						"\t}",
						"",
						"\tfor _, badLimit := range []int{-5, 0} {",
						"\t\tp1, tok, err := Paginate(items, \"\", badLimit)",
						"\t\tif err != nil {",
						"\t\t\tt.Fatalf(\"limit %d page 1 error: %v\", badLimit, err)",
						"\t\t}",
						"\t\tif len(p1) != DefaultLimit || tok == \"\" {",
						"\t\t\tt.Fatalf(\"limit %d page 1 len=%d tok=%q, want %d and non-empty\", badLimit, len(p1), tok, DefaultLimit)",
						"\t\t}",
						"\t\tp2, tok2, err := Paginate(items, tok, badLimit)",
						"\t\tif err != nil {",
						"\t\t\tt.Fatalf(\"limit %d page 2 error: %v\", badLimit, err)",
						"\t\t}",
						"\t\tif len(p2) != 5 || tok2 != \"\" {",
						"\t\t\tt.Fatalf(\"limit %d page 2 len=%d tok=%q, want 5 and empty\", badLimit, len(p2), tok2)",
						"\t\t}",
						"\t}",
						"}",
						"",
					}, "\n"),
				},
			},
		}
	}

	// Bug #6: low-RPM rate limiter integer division.
	if src, ok := files["pkg/ratelimit/limiter.go"]; ok &&
		strings.Contains(src, "refillPerSec := float64(ratePerMinute / 60)") &&
		(strings.Contains(lower, "rateperminute") || strings.Contains(lower, "refillpersecond") || strings.Contains(lower, "rpm") || strings.Contains(lower, "ratelimit") || strings.Contains(lower, "limiter")) {
		return demoPatchPayload{
			Explanation: "Clamp negative ratePerMinute to 0 and compute refillPerSec using floating-point division (float64(ratePerMinute) / 60.0), with a low-RPM regression test.",
			Edits: []demoPatchEdit{
				{
					Path:      "pkg/ratelimit/limiter.go",
					Operation: "replace",
					Search:    "\trefillPerSec := float64(ratePerMinute / 60)",
					Replace:   "\tif ratePerMinute < 0 {\n\t\tratePerMinute = 0\n\t}\n\trefillPerSec := float64(ratePerMinute) / 60.0",
				},
				{
					Path:      "pkg/ratelimit/repro_low_rpm_test.go",
					Operation: "create",
					Replace: strings.Join([]string{
						"package ratelimit",
						"",
						"import (",
						"\t\"testing\"",
						"\t\"time\"",
						")",
						"",
						"func TestLimiter_LowRPMFractionalRefill(t *testing.T) {",
						"\tbase := time.Date(2026, 1, 15, 14, 0, 0, 0, time.UTC)",
						"\traw := NewLimiter(30, 5)",
						"\tif raw.RefillPerSecond() != 0.5 {",
						"\t\tt.Fatalf(\"RefillPerSecond() = %v, want 0.5\", raw.RefillPerSecond())",
						"\t}",
						"",
						"\tlim := &Limiter{",
						"\t\trefillPerSec: raw.RefillPerSecond(),",
						"\t\tburst:        5,",
						"\t\ttokens:       5,",
						"\t\tlastRefill:   base,",
						"\t}",
						"\tfor i := 0; i < 5; i++ {",
						"\t\tif !lim.AllowAt(base) {",
						"\t\t\tt.Fatalf(\"expected burst token %d to pass\", i+1)",
						"\t\t}",
						"\t}",
						"\tif lim.AllowAt(base) {",
						"\t\tt.Fatalf(\"expected 6th immediate request denied\")",
						"\t}",
						"\tif !lim.AllowAt(base.Add(2 * time.Second)) {",
						"\t\tt.Fatalf(\"expected 1 token refilled after 2s at 30 RPM\")",
						"\t}",
						"",
						"\tif neg := NewLimiter(-10, 1); neg.RefillPerSecond() != 0 {",
						"\t\tt.Fatalf(\"negative RPM RefillPerSecond() = %v, want 0\", neg.RefillPerSecond())",
						"\t}",
						"}",
						"",
					}, "\n"),
				},
			},
		}
	}

	// Bug #7: worker pool goroutine leak on full resCh after context cancellation.
	if src, ok := files["pkg/worker/pool.go"]; ok &&
		strings.Contains(src, "resCh <- res") &&
		(strings.Contains(lower, "resch") || strings.Contains(lower, "goroutine") || strings.Contains(lower, "worker") || strings.Contains(lower, "pool.start")) {
		return demoPatchPayload{
			Explanation: "Select on <-ctx.Done() when sending results to resCh so worker goroutines exit cleanly after cancellation even when resCh is full, and add a regression test.",
			Edits: []demoPatchEdit{
				{
					Path:      "pkg/worker/pool.go",
					Operation: "replace",
					Search:    "\t\t\t\t\tres := p.handler(ctx, job)\n\t\t\t\t\tresCh <- res",
					Replace:   "\t\t\t\t\tres := p.handler(ctx, job)\n\t\t\t\t\tselect {\n\t\t\t\t\tcase <-ctx.Done():\n\t\t\t\t\t\treturn\n\t\t\t\t\tcase resCh <- res:\n\t\t\t\t\t}",
				},
				{
					Path:      "pkg/worker/repro_cancel_leak_test.go",
					Operation: "create",
					Replace: strings.Join([]string{
						"package worker",
						"",
						"import (",
						"\t\"context\"",
						"\t\"testing\"",
						"\t\"time\"",
						")",
						"",
						"func TestPool_ClosesResultsChannelOnCancelWithFullBuffer(t *testing.T) {",
						"\tctx, cancel := context.WithCancel(context.Background())",
						"\tstarted := make(chan struct{}, 20)",
						"\tpool := NewPool(2, 1, func(ctx context.Context, job Job) Result {",
						"\t\tselect {",
						"\t\tcase started <- struct{}{}:",
						"\t\tdefault:",
						"\t\t}",
						"\t\treturn Result{JobID: job.ID, Output: job.Payload}",
						"\t})",
						"",
						"\tjobs := []Job{",
						"\t\t{ID: \"1\", Payload: \"a\"},",
						"\t\t{ID: \"2\", Payload: \"b\"},",
						"\t\t{ID: \"3\", Payload: \"c\"},",
						"\t\t{ID: \"4\", Payload: \"d\"},",
						"\t}",
						"\tresCh := pool.Start(ctx, jobs)",
						"",
						"\t// Wait until workers have executed at least 2 jobs so resCh (cap 1) is saturated.",
						"\t<-started",
						"\t<-started",
						"\tcancel()",
						"",
						"\tdeadline := time.After(2 * time.Second)",
						"\tfor {",
						"\t\tselect {",
						"\t\tcase _, ok := <-resCh:",
						"\t\t\tif !ok {",
						"\t\t\t\treturn",
						"\t\t\t}",
						"\t\tcase <-deadline:",
						"\t\t\tt.Fatal(\"timed out waiting for resCh to close after context cancellation\")",
						"\t\t}",
						"\t}",
						"}",
						"",
					}, "\n"),
				},
			},
		}
	}

	return demoPatchPayload{
		Explanation: "No matching deterministic offline patch rule for the provided issue and pre-loaded files.",
		Edits:       []demoPatchEdit{},
	}
}
