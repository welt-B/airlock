package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultOpenAIBaseURL        = "https://api.openai.com/v1"
	defaultOpenAIModel          = "gpt-4o-mini"
	defaultOpenAIEmbeddingModel = "text-embedding-3-small"
	defaultMaxRetries           = 3
	defaultRetryBaseDelay       = 200 * time.Millisecond
	maxResponseBodyBytes        = 16 << 20
	maxErrorBodyBytes           = 512
	maxRetryAfterSeconds        = 5
)

// OpenAIConfig configures an OpenAI-compatible HTTP client supporting DeepSeek,
// Qwen (DashScope), Gemini OpenAI-compatible endpoints, OpenAI, vLLM, and Ollama.
type OpenAIConfig struct {
	BaseURL          string
	APIKey           string
	Model            string
	EmbeddingBaseURL string
	EmbeddingAPIKey  string
	EmbeddingModel   string
	HTTPClient       *http.Client
	MaxRetries       int
	RetryBaseDelay   time.Duration
}

// OpenAIClient implements ChatClient and Embedder over standard OpenAI-compatible
// HTTP JSON endpoints using only the Go standard library.
type OpenAIClient struct {
	baseURL          string
	apiKey           string
	model            string
	embeddingBaseURL string
	embeddingAPIKey  string
	embeddingModel   string
	httpClient       *http.Client
	maxRetries       int
	retryBaseDelay   time.Duration
}

var (
	_ ChatClient = (*OpenAIClient)(nil)
	_ Embedder   = (*OpenAIClient)(nil)
)

// NewOpenAIClient creates an OpenAI-compatible client with normalized /v1 base
// URLs and safe retry/timeout defaults.
func NewOpenAIClient(cfg OpenAIConfig) *OpenAIClient {
	baseURL := normalizeV1BaseURL(cfg.BaseURL)
	embedBaseURL := baseURL
	if strings.TrimSpace(cfg.EmbeddingBaseURL) != "" {
		embedBaseURL = normalizeV1BaseURL(cfg.EmbeddingBaseURL)
	}
	embedAPIKey := cfg.EmbeddingAPIKey
	if embedAPIKey == "" {
		embedAPIKey = cfg.APIKey
	}
	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		model = defaultOpenAIModel
	}
	embedModel := strings.TrimSpace(cfg.EmbeddingModel)
	if embedModel == "" {
		embedModel = defaultOpenAIEmbeddingModel
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}
	maxRetries := cfg.MaxRetries
	if maxRetries <= 0 {
		maxRetries = defaultMaxRetries
	}
	retryBaseDelay := cfg.RetryBaseDelay
	if retryBaseDelay <= 0 {
		retryBaseDelay = defaultRetryBaseDelay
	}

	return &OpenAIClient{
		baseURL:          baseURL,
		apiKey:           cfg.APIKey,
		model:            model,
		embeddingBaseURL: embedBaseURL,
		embeddingAPIKey:  embedAPIKey,
		embeddingModel:   embedModel,
		httpClient:       httpClient,
		maxRetries:       maxRetries,
		retryBaseDelay:   retryBaseDelay,
	}
}

var reVersionedPath = regexp.MustCompile(`(?i)/(?:v\d+(?:alpha|beta)?(?:/|$)|openai$)`)

func normalizeV1BaseURL(raw string) string {
	u := strings.TrimRight(strings.TrimSpace(raw), "/")
	if u == "" {
		return defaultOpenAIBaseURL
	}
	path := u
	if parsed, err := url.Parse(u); err == nil {
		path = parsed.Path
	}
	if reVersionedPath.MatchString(path) {
		return u
	}
	return u + "/v1"
}

type openAIChatRequest struct {
	Model          string                `json:"model"`
	Messages       []openAIMessage       `json:"messages"`
	Tools          []openAITool          `json:"tools,omitempty"`
	Temperature    float64               `json:"temperature"`
	ResponseFormat *openAIResponseFormat `json:"response_format,omitempty"`
}

type openAIResponseFormat struct {
	Type string `json:"type"`
}

type openAIMessage struct {
	Role       string           `json:"role"`
	Content    string           `json:"content,omitempty"`
	Name       string           `json:"name,omitempty"`
	ToolCallID string           `json:"tool_call_id,omitempty"`
	ToolCalls  []openAIToolCall `json:"tool_calls,omitempty"`
}

type openAITool struct {
	Type     string             `json:"type"`
	Function openAIFunctionSpec `json:"function"`
}

type openAIFunctionSpec struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Parameters  map[string]any `json:"parameters,omitempty"`
}

type openAIToolCall struct {
	ID       string             `json:"id"`
	Type     string             `json:"type"`
	Function openAIFunctionCall `json:"function"`
}

type openAIFunctionCall struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type openAIChatResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message openAIMessage `json:"message"`
	} `json:"choices"`
	Usage Usage `json:"usage"`
}

type openAIEmbedRequest struct {
	Model string   `json:"model"`
	Input []string `json:"input"`
}

type openAIEmbedResponse struct {
	Data []struct {
		Index     int       `json:"index"`
		Embedding []float32 `json:"embedding"`
	} `json:"data"`
}

// Chat sends a chat completion request to /v1/chat/completions, retrying
// transient HTTP 429/5xx failures and estimating token usage if omitted.
func (c *OpenAIClient) Chat(ctx context.Context, req ChatRequest) (*ChatResponse, error) {
	wireMsgs := make([]openAIMessage, len(req.Messages))
	for i, m := range req.Messages {
		wm := openAIMessage{
			Role:       m.Role,
			Content:    m.Content,
			Name:       m.Name,
			ToolCallID: m.ToolCallID,
		}
		if len(m.ToolCalls) > 0 {
			wm.ToolCalls = make([]openAIToolCall, len(m.ToolCalls))
			for j, tc := range m.ToolCalls {
				wm.ToolCalls[j] = openAIToolCall{
					ID:   tc.ID,
					Type: "function",
					Function: openAIFunctionCall{
						Name:      tc.Name,
						Arguments: tc.ArgumentsJSON,
					},
				}
			}
		}
		wireMsgs[i] = wm
	}

	wireReq := openAIChatRequest{
		Model:       c.model,
		Messages:    wireMsgs,
		Temperature: req.Temperature,
	}
	if len(req.Tools) > 0 {
		wireReq.Tools = make([]openAITool, len(req.Tools))
		for i, t := range req.Tools {
			wireReq.Tools[i] = openAITool{
				Type: "function",
				Function: openAIFunctionSpec{
					Name:        t.Name,
					Description: t.Description,
					Parameters:  t.InputSchema,
				},
			}
		}
	}
	if req.JSONMode {
		wireReq.ResponseFormat = &openAIResponseFormat{Type: "json_object"}
	}

	var wireResp openAIChatResponse
	if err := c.doJSONWithRetry(ctx, c.baseURL+"/chat/completions", c.apiKey, wireReq, &wireResp); err != nil {
		return nil, fmt.Errorf("llm chat: %w", err)
	}
	if len(wireResp.Choices) == 0 {
		return nil, errors.New("llm chat: empty choices in response")
	}

	choiceMsg := wireResp.Choices[0].Message
	role := choiceMsg.Role
	if role == "" {
		role = RoleAssistant
	}
	outMsg := Message{
		Role:       role,
		Content:    choiceMsg.Content,
		Name:       choiceMsg.Name,
		ToolCallID: choiceMsg.ToolCallID,
	}
	if len(choiceMsg.ToolCalls) > 0 {
		outMsg.ToolCalls = make([]ToolCall, len(choiceMsg.ToolCalls))
		for i, tc := range choiceMsg.ToolCalls {
			outMsg.ToolCalls[i] = ToolCall{
				ID:            tc.ID,
				Name:          tc.Function.Name,
				ArgumentsJSON: tc.Function.Arguments,
			}
		}
	}

	model := wireResp.Model
	if model == "" {
		model = c.model
	}

	return &ChatResponse{
		Model:   model,
		Message: outMsg,
		Usage:   populateFallbackUsage(wireResp.Usage, req, outMsg),
	}, nil
}

// Embed requests batch embeddings from /v1/embeddings and returns vectors
// ordered to match the input slice regardless of server response order.
func (c *OpenAIClient) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	if len(texts) == 0 {
		return [][]float32{}, nil
	}

	wireReq := openAIEmbedRequest{
		Model: c.embeddingModel,
		Input: texts,
	}
	var wireResp openAIEmbedResponse
	if err := c.doJSONWithRetry(ctx, c.embeddingBaseURL+"/embeddings", c.embeddingAPIKey, wireReq, &wireResp); err != nil {
		return nil, fmt.Errorf("llm embed: %w", err)
	}
	if len(wireResp.Data) != len(texts) {
		return nil, fmt.Errorf("llm embed: expected %d embeddings, got %d", len(texts), len(wireResp.Data))
	}

	out := make([][]float32, len(texts))
	seen := make([]bool, len(texts))
	for _, item := range wireResp.Data {
		if item.Index < 0 || item.Index >= len(texts) {
			return nil, fmt.Errorf("llm embed: out-of-range embedding index %d", item.Index)
		}
		if seen[item.Index] {
			return nil, fmt.Errorf("llm embed: duplicate embedding index %d", item.Index)
		}
		seen[item.Index] = true
		out[item.Index] = item.Embedding
	}
	return out, nil
}

func (c *OpenAIClient) doJSONWithRetry(ctx context.Context, endpoint, apiKey string, body any, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal request: %w", err)
	}

	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		if apiKey != "" {
			req.Header.Set("Authorization", "Bearer "+apiKey)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			lastErr = err
			if attempt == c.maxRetries {
				break
			}
			if waitErr := sleepWithContext(ctx, c.backoffDelay(attempt, "")); waitErr != nil {
				return waitErr
			}
			continue
		}

		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("read response: %w", readErr)
			if attempt == c.maxRetries {
				break
			}
			if waitErr := sleepWithContext(ctx, c.backoffDelay(attempt, "")); waitErr != nil {
				return waitErr
			}
			continue
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if err := json.Unmarshal(respBytes, out); err != nil {
				return fmt.Errorf("decode response: %w", err)
			}
			return nil
		}

		snippet := strings.TrimSpace(string(respBytes))
		if len(snippet) > maxErrorBodyBytes {
			snippet = snippet[:maxErrorBodyBytes]
		}
		lastErr = fmt.Errorf("http %d: %s", resp.StatusCode, snippet)
		if !isRetryableStatus(resp.StatusCode) || attempt == c.maxRetries {
			return lastErr
		}
		if waitErr := sleepWithContext(ctx, c.backoffDelay(attempt, resp.Header.Get("Retry-After"))); waitErr != nil {
			return waitErr
		}
	}

	return lastErr
}

func isRetryableStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func (c *OpenAIClient) backoffDelay(attempt int, retryAfterHeader string) time.Duration {
	if retryAfterHeader != "" {
		if secs, err := strconv.Atoi(strings.TrimSpace(retryAfterHeader)); err == nil && secs >= 0 {
			if secs > maxRetryAfterSeconds {
				secs = maxRetryAfterSeconds
			}
			return time.Duration(secs) * time.Second
		}
	}
	return c.retryBaseDelay << attempt
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
