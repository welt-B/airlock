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
	seenAssistantJSON := false
	for i := len(msgs) - 1; i >= 0; i-- {
		m := msgs[i]
		if m.Role == RoleUser && seenAssistantJSON {
			return true, m.Content
		}
		if m.Role == RoleAssistant && len(m.ToolCalls) == 0 && strings.Contains(m.Content, "{") {
			seenAssistantJSON = true
			continue
		}
		if m.Role == RoleTool {
			return false, ""
		}
	}
	return false, ""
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
	var out []string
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
	var out []string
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
