// Package llm provides an OpenAI-compatible HTTP client for chat completions
// and embeddings alongside a deterministic mock client for tests and offline
// demo mode.
package llm

import "context"

// Chat message role constants used across providers and the mock client.
const (
	RoleSystem    = "system"
	RoleUser      = "user"
	RoleAssistant = "assistant"
	RoleTool      = "tool"
)

// Message represents a single conversation turn in a chat completion request
// or response.
type Message struct {
	Role       string     `json:"role"`
	Content    string     `json:"content,omitempty"`
	Name       string     `json:"name,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
}

// ToolDef describes a callable tool exposed to the model.
type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema"`
}

// ToolCall describes a single tool invocation requested by the model.
type ToolCall struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	ArgumentsJSON string `json:"arguments_json"`
}

// Usage records token consumption for a chat completion call.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

// ChatRequest configures a single chat completion call.
type ChatRequest struct {
	Messages    []Message
	Tools       []ToolDef
	Temperature float64
	JSONMode    bool
}

// ChatResponse holds the model identifier, assistant message, and token usage
// returned by a ChatClient.
type ChatResponse struct {
	Model   string
	Message Message
	Usage   Usage
}

// ChatClient executes chat completion requests with optional tool calling.
type ChatClient interface {
	Chat(ctx context.Context, req ChatRequest) (*ChatResponse, error)
}

// Embedder maps text inputs to dense float32 embedding vectors.
type Embedder interface {
	Embed(ctx context.Context, texts []string) ([][]float32, error)
}

// EstimateTokens approximates token count conservatively from text length
// (~4 ASCII runes per token, 1 token per non-ASCII rune).
func EstimateTokens(text string) int {
	if text == "" {
		return 0
	}
	var ascii, nonASCII int
	for _, r := range text {
		if r < 128 {
			ascii++
		} else {
			nonASCII++
		}
	}
	tokens := (ascii+3)/4 + nonASCII
	if tokens == 0 {
		return 1
	}
	return tokens
}

func estimateMessagesTokens(msgs []Message, tools []ToolDef) int {
	total := 0
	for _, m := range msgs {
		total += EstimateTokens(m.Role) + EstimateTokens(m.Name) + EstimateTokens(m.Content)
		for _, tc := range m.ToolCalls {
			total += EstimateTokens(tc.Name) + EstimateTokens(tc.ArgumentsJSON)
		}
	}
	for _, t := range tools {
		total += EstimateTokens(t.Name) + EstimateTokens(t.Description)
	}
	return total
}

func populateFallbackUsage(usage Usage, req ChatRequest, assistantMsg Message) Usage {
	if usage.TotalTokens > 0 {
		return usage
	}
	if usage.PromptTokens == 0 {
		usage.PromptTokens = estimateMessagesTokens(req.Messages, req.Tools)
	}
	if usage.CompletionTokens == 0 {
		usage.CompletionTokens = estimateMessagesTokens([]Message{assistantMsg}, nil)
	}
	usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens
	return usage
}
