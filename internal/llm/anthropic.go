package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/netshield"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

const (
	defaultAnthropicBaseURL = "https://api.anthropic.com/v1"
	anthropicAPIVersion     = "2023-06-01"
)

// AnthropicAdapter implements StructuredDecider over the Anthropic Messages API
// using forced tool_choice and temperature=0 without external SDK bloat.
type AnthropicAdapter struct {
	baseURL         string
	model           string
	apiKeySecretRef string
	httpClient      *netshield.HTTPClient
	secrets         SecretResolver
	validator       *StrictSchemaValidator
}

// NewAnthropicAdapter builds an Anthropic adapter. Rejected under AirgapMode.
func NewAnthropicAdapter(
	cfg config.CognitiveConfig,
	airgapMode bool,
	secrets SecretResolver,
	dialerOpts ...netshield.DialerOption,
) (*AnthropicAdapter, error) {
	if airgapMode {
		return nil, kernel.WrapError(kernel.ErrAirgapViolation, "NewAnthropicAdapter", "remote Anthropic provider forbidden under AirgapMode")
	}
	if strings.TrimSpace(cfg.APIKeySecretRef) == "" {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewAnthropicAdapter", "api_key_secret_ref is required")
	}
	baseURL := strings.TrimSpace(cfg.BaseURL)
	if baseURL == "" {
		baseURL = defaultAnthropicBaseURL
	}
	httpClient, cleanURL, err := newCloudNetshieldHTTPClient(baseURL, cfg.RequestTimeout, dialerOpts...)
	if err != nil {
		return nil, err
	}
	validator, err := NewStrictSchemaValidator()
	if err != nil {
		return nil, err
	}
	return &AnthropicAdapter{
		baseURL:         cleanURL,
		model:           strings.TrimSpace(cfg.Model),
		apiKeySecretRef: strings.TrimSpace(cfg.APIKeySecretRef),
		httpClient:      httpClient,
		secrets:         secrets,
		validator:       validator,
	}, nil
}

type anthropicResponse struct {
	Content []struct {
		Type  string          `json:"type"`
		Name  string          `json:"name"`
		Input json.RawMessage `json:"input"`
	} `json:"content"`
	Usage struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
}

// Decide invokes Anthropic Messages API with forced tool_choice and validates
// the emitted proposals locally via StrictSchemaValidator.
func (a *AnthropicAdapter) Decide(ctx context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	if a.secrets == nil {
		return kernel.CognitiveResponse{}, kernel.WrapError(kernel.ErrSecretNotFound, "AnthropicAdapter.Decide", "SecretResolver not configured")
	}
	start := time.Now()
	messages, err := buildStructuredMessages(req)
	if err != nil {
		return kernel.CognitiveResponse{}, err
	}
	maxTok := req.MaxTokens
	if maxTok <= 0 {
		maxTok = 1024
	}
	wireMessages := make([]map[string]string, 0, len(messages)-1)
	for _, m := range messages[1:] {
		wireMessages = append(wireMessages, map[string]string{
			"role":    m.Role,
			"content": m.Content,
		})
	}
	wireReq := map[string]any{
		"model":       a.model,
		"max_tokens":  maxTok,
		"temperature": 0,
		"system":      messages[0].Content,
		"messages":    wireMessages,
		"tools": []map[string]any{
			{
				"name":         decisionSchemaName,
				"description":  "Emit strictly validated Vraxter ActionProposals.",
				"input_schema": DecisionJSONSchemaFor(req),
			},
		},
		"tool_choice": map[string]string{
			"type": "tool",
			"name": decisionSchemaName,
		},
	}
	bodyBytes, err := json.Marshal(wireReq)
	if err != nil {
		return kernel.CognitiveResponse{}, kernel.WrapError(kernel.ErrInvalidInput, "AnthropicAdapter.Decide", "marshal failed")
	}

	keyBytes, err := a.secrets.Get(ctx, req.TenantID, req.VerticalID, a.apiKeySecretRef)
	if err != nil {
		return kernel.CognitiveResponse{}, err
	}
	headers := map[string]string{
		"Content-Type":      "application/json",
		"x-api-key":         strings.TrimSpace(string(keyBytes)),
		"anthropic-version": anthropicAPIVersion,
	}
	crypto.Zeroize(keyBytes)

	resp, err := a.httpClient.DoBounded(ctx, netshield.HTTPRequest{
		Method:  http.MethodPost,
		URL:     a.baseURL + "/messages",
		Headers: headers,
		Body:    bodyBytes,
	})
	if err != nil {
		return kernel.CognitiveResponse{}, err
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return kernel.CognitiveResponse{}, &RetryableError{Err: fmt.Errorf("anthropic upstream HTTP %d", resp.StatusCode)}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return kernel.CognitiveResponse{}, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, "AnthropicAdapter.Decide", fmt.Sprintf("HTTP %d", resp.StatusCode))
	}

	var parsed anthropicResponse
	if err := json.Unmarshal(resp.Body, &parsed); err != nil {
		return kernel.CognitiveResponse{}, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, "AnthropicAdapter.Decide", "malformed JSON response")
	}
	var rawInput json.RawMessage
	for _, block := range parsed.Content {
		if block.Type == "tool_use" && block.Name == decisionSchemaName {
			rawInput = block.Input
			break
		}
	}
	if len(rawInput) == 0 {
		return kernel.CognitiveResponse{}, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, "AnthropicAdapter.Decide", "missing forced tool_use block")
	}
	decision, err := a.validator.ParseAndValidateDecision(rawInput, req)
	if err != nil {
		return kernel.CognitiveResponse{}, err
	}

	total := parsed.Usage.InputTokens + parsed.Usage.OutputTokens
	return kernel.CognitiveResponse{
		Proposals:         decision.Proposals,
		Artifacts:         decision.Artifacts,
		AssistantMessage:  decision.AssistantMessage,
		RequiresSynthesis: decision.RequiresSynthesis,
		Usage: kernel.TokenUsage{
			PromptTokens:     parsed.Usage.InputTokens,
			CompletionTokens: parsed.Usage.OutputTokens,
			TotalTokens:      total,
		},
		Provider: string(config.LLMProviderAnthropic),
		Model:    a.model,
		Latency:  time.Since(start),
	}, nil
}
