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
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

const defaultGeminiBaseURL = "https://generativelanguage.googleapis.com/v1beta"

// GeminiAdapter implements StructuredDecider over the Gemini generateContent
// API using forced Function Calling (mode=ANY), temperature=0, and header-based
// authentication (never putting API keys in query parameters).
type GeminiAdapter struct {
	baseURL         string
	model           string
	apiKeySecretRef string
	httpClient      *netshield.HTTPClient
	secrets         SecretResolver
	validator       *StrictSchemaValidator
}

// NewGeminiAdapter builds a Gemini adapter. Unconditionally rejected under AirgapMode.
func NewGeminiAdapter(
	cfg config.CognitiveConfig,
	airgapMode bool,
	secrets SecretResolver,
	dialerOpts ...netshield.DialerOption,
) (*GeminiAdapter, error) {
	if airgapMode {
		return nil, kernel.WrapError(kernel.ErrAirgapViolation, "NewGeminiAdapter", "remote Gemini provider forbidden under AirgapMode")
	}
	if strings.TrimSpace(cfg.APIKeySecretRef) == "" {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewGeminiAdapter", "api_key_secret_ref is required")
	}
	baseURL := strings.TrimSpace(cfg.BaseURL)
	if baseURL == "" {
		baseURL = defaultGeminiBaseURL
	}
	httpClient, cleanURL, err := newCloudNetshieldHTTPClient(baseURL, cfg.RequestTimeout, dialerOpts...)
	if err != nil {
		return nil, err
	}
	validator, err := NewStrictSchemaValidator()
	if err != nil {
		return nil, err
	}
	return &GeminiAdapter{
		baseURL:         cleanURL,
		model:           strings.TrimSpace(cfg.Model),
		apiKeySecretRef: strings.TrimSpace(cfg.APIKeySecretRef),
		httpClient:      httpClient,
		secrets:         secrets,
		validator:       validator,
	}, nil
}

type geminiResponse struct {
	Candidates []struct {
		Content struct {
			Parts []struct {
				FunctionCall *struct {
					Name string          `json:"name"`
					Args json.RawMessage `json:"args"`
				} `json:"functionCall,omitempty"`
			} `json:"parts"`
		} `json:"content"`
	} `json:"candidates"`
	UsageMetadata struct {
		PromptTokenCount     int `json:"promptTokenCount"`
		CandidatesTokenCount int `json:"candidatesTokenCount"`
		TotalTokenCount      int `json:"totalTokenCount"`
	} `json:"usageMetadata"`
}

// Decide invokes Gemini generateContent with forced function calling and
// locally validates the response via StrictSchemaValidator.
func (g *GeminiAdapter) Decide(ctx context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	if g.secrets == nil {
		return kernel.CognitiveResponse{}, kernel.WrapError(kernel.ErrSecretNotFound, "GeminiAdapter.Decide", "SecretResolver not configured")
	}
	start := time.Now()
	messages, err := buildStructuredMessages(req)
	if err != nil {
		return kernel.CognitiveResponse{}, err
	}

	genCfg := map[string]any{"temperature": 0}
	if req.MaxTokens > 0 {
		genCfg["maxOutputTokens"] = req.MaxTokens
	}
	contents := make([]map[string]any, 0, len(messages)-1)
	for _, m := range messages[1:] {
		role := "user"
		if m.Role == "assistant" {
			role = "model"
		}
		contents = append(contents, map[string]any{
			"role":  role,
			"parts": []map[string]string{{"text": m.Content}},
		})
	}
	wireReq := map[string]any{
		"systemInstruction": map[string]any{
			"parts": []map[string]string{{"text": messages[0].Content}},
		},
		"contents": contents,
		"tools": []map[string]any{
			{
				"functionDeclarations": []map[string]any{
					{
						"name":        decisionSchemaName,
						"description": "Emit strictly validated Vraxter ActionProposals.",
						"parameters":  geminiCompatibleSchemaFor(req),
					},
				},
			},
		},
		"toolConfig": map[string]any{
			"functionCallingConfig": map[string]any{
				"mode":                 "ANY",
				"allowedFunctionNames": []string{decisionSchemaName},
			},
		},
		"generationConfig": genCfg,
	}
	bodyBytes, err := json.Marshal(wireReq)
	if err != nil {
		return kernel.CognitiveResponse{}, kernel.WrapError(kernel.ErrInvalidInput, "GeminiAdapter.Decide", "marshal failed")
	}

	keyBytes, err := g.secrets.Get(ctx, req.TenantID, req.VerticalID, g.apiKeySecretRef)
	if err != nil {
		return kernel.CognitiveResponse{}, err
	}
	headers := map[string]string{
		"Content-Type":   "application/json",
		"x-goog-api-key": strings.TrimSpace(string(keyBytes)),
	}
	crypto.Zeroize(keyBytes)

	endpoint := fmt.Sprintf("%s/models/%s:generateContent", g.baseURL, url.PathEscape(g.model))
	resp, err := g.httpClient.DoBounded(ctx, netshield.HTTPRequest{
		Method:  http.MethodPost,
		URL:     endpoint,
		Headers: headers,
		Body:    bodyBytes,
	})
	if err != nil {
		return kernel.CognitiveResponse{}, err
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return kernel.CognitiveResponse{}, &RetryableError{Err: fmt.Errorf("gemini upstream HTTP %d", resp.StatusCode)}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return kernel.CognitiveResponse{}, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, "GeminiAdapter.Decide", fmt.Sprintf("HTTP %d", resp.StatusCode))
	}

	var parsed geminiResponse
	if err := json.Unmarshal(resp.Body, &parsed); err != nil {
		return kernel.CognitiveResponse{}, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, "GeminiAdapter.Decide", "malformed JSON response")
	}
	var rawArgs json.RawMessage
	for _, cand := range parsed.Candidates {
		for _, part := range cand.Content.Parts {
			if part.FunctionCall != nil && part.FunctionCall.Name == decisionSchemaName {
				rawArgs = part.FunctionCall.Args
				break
			}
		}
	}
	if len(rawArgs) == 0 {
		return kernel.CognitiveResponse{}, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, "GeminiAdapter.Decide", "missing forced functionCall part")
	}
	decision, err := g.validator.ParseAndValidateDecision(rawArgs, req)
	if err != nil {
		return kernel.CognitiveResponse{}, err
	}

	return kernel.CognitiveResponse{
		Proposals:         decision.Proposals,
		Artifacts:         decision.Artifacts,
		AssistantMessage:  decision.AssistantMessage,
		RequiresSynthesis: decision.RequiresSynthesis,
		Usage: kernel.TokenUsage{
			PromptTokens:     parsed.UsageMetadata.PromptTokenCount,
			CompletionTokens: parsed.UsageMetadata.CandidatesTokenCount,
			TotalTokens:      parsed.UsageMetadata.TotalTokenCount,
		},
		Provider: string(config.LLMProviderGemini),
		Model:    g.model,
		Latency:  time.Since(start),
	}, nil
}

// geminiCompatibleSchemaFor mirrors DecisionJSONSchemaFor without Draft-07 $schema/additionalProperties keywords.
func geminiCompatibleSchemaFor(req kernel.CognitiveRequest) map[string]any {
	requiredTop := []string{"proposals"}
	requiredProp := []string{"action_kind", "target", "parameters"}
	if len(req.SynthesisResults) > 0 || req.Event.Kind == "converse_message" {
		requiredTop = []string{"proposals", "assistant_message"}
	}
	if req.Event.Kind == "converse_message" && len(req.SynthesisResults) == 0 {
		requiredProp = []string{"action_kind", "target", "parameters", "rationale"}
	}
	return map[string]any{
		"type":     "OBJECT",
		"required": requiredTop,
		"properties": map[string]any{
			"proposals": map[string]any{
				"type": "ARRAY",
				"items": map[string]any{
					"type":     "OBJECT",
					"required": requiredProp,
					"properties": map[string]any{
						"action_kind": map[string]any{"type": "STRING", "enum": []string{string(kernel.ActionKindWASMSkill), string(kernel.ActionKindNativeActuator)}},
						"target":      map[string]any{"type": "STRING"},
						"parameters":  map[string]any{"type": "OBJECT"},
						"secret_refs": map[string]any{"type": "ARRAY", "items": map[string]any{"type": "STRING"}},
						"rationale":   map[string]any{"type": "STRING"},
					},
				},
			},
			"assistant_message":  map[string]any{"type": "STRING"},
			"requires_synthesis": map[string]any{"type": "BOOLEAN"},
			"artifacts": map[string]any{
				"type": "ARRAY",
				"items": map[string]any{
					"type":     "OBJECT",
					"required": []string{"filename", "media_type", "content"},
					"properties": map[string]any{
						"filename":    map[string]any{"type": "STRING"},
						"media_type":  map[string]any{"type": "STRING"},
						"content":     map[string]any{"type": "STRING"},
						"description": map[string]any{"type": "STRING"},
					},
				},
			},
		},
	}
}
