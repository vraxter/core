package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/netshield"
	"github.com/vraxter/core/pkg/kernel"
)

const maxSchemaRepairAttempts = 2

// SecretResolver fetches an encrypted API key lazily scoped by (TenantID, VerticalID, Name).
// Satisfied directly by *storage.SecretStore without coupling internal/llm to internal/storage.
type SecretResolver interface {
	Get(ctx context.Context, tenantID, verticalID, name string) ([]byte, error)
}

// StructuredOutputMode selects between OpenAI Native Tool Calling and Guided
// Decoding JSON Schema response_format (used by vLLM and Ollama).
type StructuredOutputMode int

const (
	StructuredModeGuidedJSON StructuredOutputMode = iota
	StructuredModeToolCalling
)

type openAICompatConfig struct {
	Provider        string
	BaseURL         string
	Model           string
	APIKeySecretRef string
	RequireAPIKey   bool
	Mode            StructuredOutputMode
	Seed            *int64
	TopP            *float64
	HTTPClient      *netshield.HTTPClient
	Secrets         SecretResolver
	Validator       *StrictSchemaValidator
}

type openAICompatClient struct {
	cfg openAICompatConfig
}

func newOpenAICompatClient(cfg openAICompatConfig) (*openAICompatClient, error) {
	if cfg.HTTPClient == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "newOpenAICompatClient", "netshield HTTPClient is required")
	}
	if strings.TrimSpace(cfg.BaseURL) == "" || strings.TrimSpace(cfg.Model) == "" {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "newOpenAICompatClient", "base_url and model are required")
	}
	if cfg.RequireAPIKey && strings.TrimSpace(cfg.APIKeySecretRef) == "" {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "newOpenAICompatClient", "api_key_secret_ref is required for "+cfg.Provider)
	}
	if cfg.Validator == nil {
		v, err := NewStrictSchemaValidator()
		if err != nil {
			return nil, err
		}
		cfg.Validator = v
	}
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if parsedURL, err := url.Parse(cfg.BaseURL); err == nil && (parsedURL.Path == "" || parsedURL.Path == "/") {
		cfg.BaseURL += "/v1"
	}
	return &openAICompatClient{cfg: cfg}, nil
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatCompletionRequest struct {
	Model          string          `json:"model"`
	Messages       []chatMessage   `json:"messages"`
	Temperature    float64         `json:"temperature"`
	MaxTokens      int             `json:"max_tokens,omitempty"`
	Seed           *int64          `json:"seed,omitempty"`
	TopP           *float64        `json:"top_p,omitempty"`
	ResponseFormat map[string]any  `json:"response_format,omitempty"`
	Tools          []any           `json:"tools,omitempty"`
	ToolChoice     any             `json:"tool_choice,omitempty"`
}

type chatCompletionResponse struct {
	Choices []struct {
		Message struct {
			Content   string `json:"content"`
			ToolCalls []struct {
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
}

func (c *openAICompatClient) Decide(ctx context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	start := time.Now()
	messages, err := buildStructuredMessages(req)
	if err != nil {
		return kernel.CognitiveResponse{}, err
	}

	wireReq := chatCompletionRequest{
		Model:       c.cfg.Model,
		Messages:    messages,
		Temperature: 0, // Deterministic sampling invariant
		MaxTokens:   req.MaxTokens,
		Seed:        c.cfg.Seed,
		TopP:        c.cfg.TopP,
	}

	decisionSchema := DecisionJSONSchemaFor(req)
	switch c.cfg.Mode {
	case StructuredModeGuidedJSON:
		wireReq.ResponseFormat = map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   decisionSchemaName,
				"strict": true,
				"schema": decisionSchema,
			},
		}
	case StructuredModeToolCalling:
		wireReq.Tools = []any{
			map[string]any{
				"type": "function",
				"function": map[string]any{
					"name":        decisionSchemaName,
					"description": "Emit strictly validated Vraxter ActionProposals.",
					"strict":      true,
					"parameters":  decisionSchema,
				},
			},
		}
		wireReq.ToolChoice = map[string]any{
			"type": "function",
			"function": map[string]any{
				"name": decisionSchemaName,
			},
		}
	}

	headers := map[string]string{
		"Content-Type": "application/json",
		"Accept":       "application/json",
	}
	if err := c.attachOptionalAuth(ctx, req.TenantID, req.VerticalID, headers); err != nil {
		return kernel.CognitiveResponse{}, err
	}

	endpoint := c.cfg.BaseURL + "/chat/completions"
	var totalUsage kernel.TokenUsage

	for attempt := 0; attempt < maxSchemaRepairAttempts; attempt++ {
		bodyBytes, err := json.Marshal(wireReq)
		if err != nil {
			return kernel.CognitiveResponse{}, kernel.WrapError(kernel.ErrInvalidInput, "openAICompatClient.Decide", "marshal request failed")
		}

		resp, err := c.cfg.HTTPClient.DoBounded(ctx, netshield.HTTPRequest{
			Method:  http.MethodPost,
			URL:     endpoint,
			Headers: headers,
			Body:    bodyBytes,
		})
		if err != nil {
			return kernel.CognitiveResponse{}, err
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			return kernel.CognitiveResponse{}, &RetryableError{
				Err: fmt.Errorf("%s upstream HTTP %d", c.cfg.Provider, resp.StatusCode),
			}
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return kernel.CognitiveResponse{}, kernel.WrapError(
				kernel.ErrCognitiveInvalidOutput,
				c.cfg.Provider+".Decide",
				fmt.Sprintf("HTTP %d from cognitive endpoint", resp.StatusCode),
			)
		}

		var parsed chatCompletionResponse
		if err := json.Unmarshal(resp.Body, &parsed); err != nil {
			return kernel.CognitiveResponse{}, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, c.cfg.Provider+".Decide", "malformed provider JSON response")
		}
		totalUsage.PromptTokens += parsed.Usage.PromptTokens
		totalUsage.CompletionTokens += parsed.Usage.CompletionTokens
		totalUsage.TotalTokens += parsed.Usage.TotalTokens
		if len(parsed.Choices) == 0 {
			return kernel.CognitiveResponse{}, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, c.cfg.Provider+".Decide", "provider returned zero choices")
		}

		rawDecision, err := extractCompatDecisionPayload(parsed, c.cfg.Mode)
		if err != nil {
			return kernel.CognitiveResponse{}, err
		}
		decision, err := c.cfg.Validator.ParseAndValidateDecision(rawDecision, req)
		if err == nil {
			return kernel.CognitiveResponse{
				Proposals:         decision.Proposals,
				Artifacts:         decision.Artifacts,
				AssistantMessage:  decision.AssistantMessage,
				RequiresSynthesis: decision.RequiresSynthesis,
				Usage:             totalUsage,
				Provider:          c.cfg.Provider,
				Model:             c.cfg.Model,
				Latency:           time.Since(start),
			}, nil
		}

		// Allow at most 1 guided self-correction retry when a model emits a
		// schema violation (e.g. small local 3B models injecting envelope fields
		// like tenant_id/vertical_id into proposal parameters). Strict validation
		// remains 100% fail-closed on the retry.
		if attempt+1 < maxSchemaRepairAttempts && errors.Is(err, kernel.ErrCognitiveInvalidOutput) {
			wireReq.Messages = append(wireReq.Messages,
				chatMessage{Role: "assistant", Content: string(rawDecision)},
				chatMessage{Role: "user", Content: buildSchemaRepairPrompt(err)},
			)
			continue
		}
		return kernel.CognitiveResponse{}, err
	}

	return kernel.CognitiveResponse{}, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, c.cfg.Provider+".Decide", "cognitive decision failed schema validation")
}

func buildSchemaRepairPrompt(validationErr error) string {
	return "Your previous JSON decision failed strict schema validation: " + validationErr.Error() +
		". Return ONLY a corrected strict JSON object conforming to the schema. " +
		"Do NOT include envelope fields (such as tenant_id or vertical_id) inside proposal parameters unless explicitly declared in the target input_schema, " +
		"and only use declared targets, parameter properties, and secret_refs."
}

func (c *openAICompatClient) attachOptionalAuth(ctx context.Context, tenantID, verticalID string, headers map[string]string) error {
	ref := strings.TrimSpace(c.cfg.APIKeySecretRef)
	if ref == "" {
		if c.cfg.RequireAPIKey {
			return kernel.WrapError(kernel.ErrSecretNotFound, c.cfg.Provider+".Decide", "api_key_secret_ref required")
		}
		return nil
	}
	if c.cfg.Secrets == nil {
		return kernel.WrapError(kernel.ErrSecretNotFound, c.cfg.Provider+".Decide", "SecretResolver not configured")
	}
	keyBytes, err := c.cfg.Secrets.Get(ctx, tenantID, verticalID, ref)
	if err != nil {
		return err
	}
	defer crypto.Zeroize(keyBytes)
	headers["Authorization"] = "Bearer " + strings.TrimSpace(string(keyBytes))
	return nil
}

func extractCompatDecisionPayload(parsed chatCompletionResponse, mode StructuredOutputMode) ([]byte, error) {
	msg := parsed.Choices[0].Message
	if mode == StructuredModeToolCalling {
		for _, tc := range msg.ToolCalls {
			if tc.Function.Name == decisionSchemaName {
				return []byte(tc.Function.Arguments), nil
			}
		}
		return nil, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, "extractCompatDecisionPayload", "missing required tool call "+decisionSchemaName)
	}
	if strings.TrimSpace(msg.Content) == "" {
		return nil, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, "extractCompatDecisionPayload", "empty structured JSON content")
	}
	return []byte(msg.Content), nil
}
