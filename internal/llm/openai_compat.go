package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/netshield"
	"github.com/vraxter/core/pkg/kernel"
)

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

	switch c.cfg.Mode {
	case StructuredModeGuidedJSON:
		wireReq.ResponseFormat = map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   decisionSchemaName,
				"strict": true,
				"schema": DecisionJSONSchema(),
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
					"parameters":  DecisionJSONSchema(),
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

	bodyBytes, err := json.Marshal(wireReq)
	if err != nil {
		return kernel.CognitiveResponse{}, kernel.WrapError(kernel.ErrInvalidInput, "openAICompatClient.Decide", "marshal request failed")
	}

	headers := map[string]string{
		"Content-Type": "application/json",
		"Accept":       "application/json",
	}
	if err := c.attachOptionalAuth(ctx, req.TenantID, req.VerticalID, headers); err != nil {
		return kernel.CognitiveResponse{}, err
	}

	endpoint := c.cfg.BaseURL + "/chat/completions"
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
	if len(parsed.Choices) == 0 {
		return kernel.CognitiveResponse{}, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, c.cfg.Provider+".Decide", "provider returned zero choices")
	}

	rawDecision, err := extractCompatDecisionPayload(parsed, c.cfg.Mode)
	if err != nil {
		return kernel.CognitiveResponse{}, err
	}
	decision, err := c.cfg.Validator.ParseAndValidateDecision(rawDecision, req)
	if err != nil {
		return kernel.CognitiveResponse{}, err
	}

	return kernel.CognitiveResponse{
		Proposals:         decision.Proposals,
		Artifacts:         decision.Artifacts,
		AssistantMessage:  decision.AssistantMessage,
		RequiresSynthesis: decision.RequiresSynthesis,
		Usage: kernel.TokenUsage{
			PromptTokens:     parsed.Usage.PromptTokens,
			CompletionTokens: parsed.Usage.CompletionTokens,
			TotalTokens:      parsed.Usage.TotalTokens,
		},
		Provider: c.cfg.Provider,
		Model:    c.cfg.Model,
		Latency:  time.Since(start),
	}, nil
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

func buildStructuredMessages(req kernel.CognitiveRequest) ([]chatMessage, error) {
	payload := map[string]any{
		"tenant_id":         kernel.NormalizeTenantID(req.TenantID),
		"vertical_id":       req.VerticalID,
		"event":             req.Event,
		"state_snapshot":    req.Snapshot,
		"fast_path_summary": req.FastPathSummary,
		"available_targets": req.AvailableTargets,
	}
	if strings.TrimSpace(req.SessionID) != "" {
		payload["session_id"] = strings.TrimSpace(req.SessionID)
	}
	if len(req.SessionHistory) > 0 {
		payload["session_history"] = req.SessionHistory
	}
	if len(req.Specialists) > 0 {
		payload["specialists"] = req.Specialists
	}
	if len(req.RelevantPlaybooks) > 0 {
		payload["relevant_playbooks"] = req.RelevantPlaybooks
	}
	if strings.TrimSpace(req.ModelProfileOverride) != "" {
		payload["model_profile_override"] = strings.TrimSpace(req.ModelProfileOverride)
	}
	if len(req.SynthesisResults) > 0 {
		payload["synthesis_results"] = req.SynthesisResults
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidInput, "buildStructuredMessages", "failed to marshal cognitive request")
	}
	return []chatMessage{
		{
			Role: "system",
			Content: "You are a deterministic Vraxter security decision and synthesis module. Emit ONLY valid JSON conforming strictly to the vraxter_decision schema. " +
				"RULES: (1) If synthesis_results is NOT present and the operator asks to run, audit, probe, scan, check, or remediate something covered by available_targets, you MUST emit one or more concrete items in proposals (NEVER claim an action was initiated with proposals=[]) using the exact action_kind and target from available_targets, filling parameters strictly according to that target's input_schema, and set requires_synthesis=true for read-only audit skills. " +
				"(2) When synthesis_results IS present, emit proposals=[] and write a clear, accurate consolidated assistant_message summarizing the real execution outputs. " +
				"(3) Only use targets explicitly listed in available_targets; never invent targets or parameters outside input_schema, and always set secret_refs=[] (or omit it) unless the target explicitly lists allowed_secret_refs.",
		},
		{
			Role:    "user",
			Content: string(encoded),
		},
	}, nil
}
