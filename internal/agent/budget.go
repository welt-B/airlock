package agent

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/airlock-dev/airlock/internal/llm"
)

const compactionNotePrefix = "Investigation Progress Note"

// TruncateToolOutput enforces a hard byte cap on tool responses using
// UTF-8-safe head (70%) + tail (20%) retention so both file headers/metadata
// and trailing errors/matches survive without splitting multi-byte runes.
func TruncateToolOutput(raw string, maxBytes int) string {
	if maxBytes <= 0 || len(raw) <= maxBytes {
		return raw
	}

	headBudget := (maxBytes * 70) / 100
	tailBudget := (maxBytes * 20) / 100
	marker := fmt.Sprintf("\n[... truncated %d bytes ...]\n", len(raw)-headBudget-tailBudget)

	// Shrink proportionally when maxBytes is small enough that 70% + 20% + marker
	// would exceed the caller's hard byte cap.
	if headBudget+tailBudget+len(marker) > maxBytes {
		usable := maxBytes - len(marker)
		if usable <= 0 {
			return trimValidUTF8Prefix(raw, maxBytes)
		}
		headBudget = (usable * 7) / 9
		tailBudget = usable - headBudget
		marker = fmt.Sprintf("\n[... truncated %d bytes ...]\n", len(raw)-headBudget-tailBudget)
	}

	head := trimValidUTF8Prefix(raw, headBudget)
	tail := trimValidUTF8Suffix(raw, tailBudget)
	actualOmitted := len(raw) - len(head) - len(tail)
	if actualOmitted < 0 {
		actualOmitted = 0
	}
	marker = fmt.Sprintf("\n[... truncated %d bytes ...]\n", actualOmitted)

	out := head + marker + tail
	if len(out) > maxBytes {
		// Handle rare digit-count growth in actualOmitted after UTF-8 trimming.
		overflow := len(out) - maxBytes
		if len(tail) >= overflow {
			tail = trimValidUTF8Suffix(tail, len(tail)-overflow)
		} else {
			head = trimValidUTF8Prefix(head, max(0, len(head)-overflow))
		}
		actualOmitted = len(raw) - len(head) - len(tail)
		if actualOmitted < 0 {
			actualOmitted = 0
		}
		marker = fmt.Sprintf("\n[... truncated %d bytes ...]\n", actualOmitted)
		out = head + marker + tail
	}
	if len(out) > maxBytes {
		return trimValidUTF8Prefix(raw, maxBytes)
	}
	return out
}

// CompactHistoryIfNeeded compresses older intermediate tool turns into a single
// Investigation Progress Note when estimated message tokens exceed 75% of
// maxContextTokens. It always preserves the system prompt, initial user prompt,
// most recent turn (keeping assistant tool_calls paired with tool responses),
// and every canonical citation collected in observedCitations.
func CompactHistoryIfNeeded(messages []llm.Message, maxContextTokens int, observedCitations map[string]bool) ([]llm.Message, bool) {
	if maxContextTokens <= 0 || len(messages) == 0 {
		return messages, false
	}
	threshold := (maxContextTokens * 75) / 100
	if estimateHistoryTokens(messages) <= threshold {
		return messages, false
	}

	prefixEnd := findPrefixEnd(messages)
	tailStart := findTailStart(messages, prefixEnd)
	if tailStart <= prefixEnd {
		return messages, false
	}

	middle := messages[prefixEnd:tailStart]
	// Avoid re-compacting if the only middle message is already a progress note.
	if len(middle) == 1 && isCompactionNote(middle[0]) {
		return messages, false
	}

	note := llm.Message{
		Role:    llm.RoleUser,
		Content: buildProgressNote(middle, observedCitations),
	}

	compacted := make([]llm.Message, 0, prefixEnd+1+(len(messages)-tailStart))
	compacted = append(compacted, messages[:prefixEnd]...)
	compacted = append(compacted, note)
	compacted = append(compacted, messages[tailStart:]...)
	return compacted, true
}

func findPrefixEnd(messages []llm.Message) int {
	for i, m := range messages {
		if m.Role == llm.RoleUser {
			return i + 1
		}
	}
	if len(messages) > 0 && messages[0].Role == llm.RoleSystem {
		return 1
	}
	return 0
}

// findTailStart keeps the latest complete exchange intact so RoleTool messages
// are never orphaned from their parent RoleAssistant tool_calls message.
func findTailStart(messages []llm.Message, prefixEnd int) int {
	last := len(messages) - 1
	if last < prefixEnd {
		return len(messages)
	}
	if messages[last].Role == llm.RoleTool {
		idx := last
		for idx > prefixEnd && messages[idx-1].Role == llm.RoleTool {
			idx--
		}
		if idx > prefixEnd && messages[idx-1].Role == llm.RoleAssistant && len(messages[idx-1].ToolCalls) > 0 {
			idx--
		}
		return idx
	}
	if messages[last].Role == llm.RoleUser && last-1 >= prefixEnd &&
		messages[last-1].Role == llm.RoleAssistant && len(messages[last-1].ToolCalls) == 0 {
		return last - 1
	}
	return last
}

func isCompactionNote(m llm.Message) bool {
	return m.Role == llm.RoleUser && strings.HasPrefix(m.Content, compactionNotePrefix)
}

func buildProgressNote(compacted []llm.Message, observedCitations map[string]bool) string {
	toolCounts := make(map[string]int)
	var toolOrder []string
	for _, m := range compacted {
		if m.Role == llm.RoleAssistant {
			for _, tc := range m.ToolCalls {
				if _, seen := toolCounts[tc.Name]; !seen {
					toolOrder = append(toolOrder, tc.Name)
				}
				toolCounts[tc.Name]++
			}
		}
	}
	sort.Strings(toolOrder)

	var b strings.Builder
	fmt.Fprintf(&b, "%s (compacted %d earlier messages to stay within context budget).\n", compactionNotePrefix, len(compacted))
	if len(toolOrder) > 0 {
		parts := make([]string, 0, len(toolOrder))
		for _, name := range toolOrder {
			parts = append(parts, fmt.Sprintf("%s x%d", name, toolCounts[name]))
		}
		fmt.Fprintf(&b, "Earlier tool calls executed: %s.\n", strings.Join(parts, ", "))
	}

	citations := sortedKeys(observedCitations)
	b.WriteString("Observed citations (grounded, preserve for final proposal):\n")
	if len(citations) == 0 {
		b.WriteString("- (none yet)")
	} else {
		for _, cit := range citations {
			fmt.Fprintf(&b, "- %s\n", cit)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func estimateHistoryTokens(messages []llm.Message) int {
	total := 0
	for _, m := range messages {
		total += llm.EstimateTokens(m.Role) + llm.EstimateTokens(m.Name) + llm.EstimateTokens(m.Content)
		for _, tc := range m.ToolCalls {
			total += llm.EstimateTokens(tc.Name) + llm.EstimateTokens(tc.ArgumentsJSON)
		}
	}
	return total
}

func trimValidUTF8Prefix(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if maxBytes >= len(s) {
		return s
	}
	b := s[:maxBytes]
	for len(b) > 0 && !utf8.ValidString(b) {
		b = b[:len(b)-1]
	}
	return b
}

func trimValidUTF8Suffix(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if maxBytes >= len(s) {
		return s
	}
	b := s[len(s)-maxBytes:]
	for len(b) > 0 && !utf8.ValidString(b) {
		b = b[1:]
	}
	return b
}

func sortedKeys(set map[string]bool) []string {
	if len(set) == 0 {
		return nil
	}
	keys := make([]string, 0, len(set))
	for k, ok := range set {
		if ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}
