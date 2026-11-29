package llm

import (
	"context"
	"time"

	"github.com/vraxter/core/internal/netshield"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// OllamaAdapter invokes a local or LAN Ollama server via its OpenAI-compatible
// endpoint using strict JSON Schema output, optional API key, and a surgical
// single-endpoint netshield policy.
type OllamaAdapter struct {
	compat   *openAICompatClient
	endpoint netshield.Endpoint
}

// NewOllamaAdapter builds an Ollama adapter restricted solely to its configured host:port.
func NewOllamaAdapter(
	cfg config.CognitiveConfig,
	airgapMode bool,
	secrets SecretResolver,
	dialerOpts ...netshield.DialerOption,
) (*OllamaAdapter, error) {
	ep, cleanBaseURL, err := parseScopedEndpoint(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	dialer, err := netshield.NewDialer(netshield.Policy{
		AirgapMode:           airgapMode,
		Mode:                 kernel.NetworkModeNone,
		ExplicitEndpoints:    []netshield.Endpoint{ep},
		AllowPrivateExplicit: cfg.AllowPrivateEndpoint,
		RejectRedirects:      true,
		MaxRequestBytes:      4 << 20,
		MaxResponseBytes:     4 << 20,
	}, dialerOpts...)
	if err != nil {
		return nil, err
	}
	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	httpClient, err := netshield.NewHTTPClient(dialer, timeout, nil)
	if err != nil {
		return nil, err
	}
	compat, err := newOpenAICompatClient(openAICompatConfig{
		Provider:        string(config.LLMProviderOllama),
		BaseURL:         cleanBaseURL,
		Model:           cfg.Model,
		APIKeySecretRef: cfg.APIKeySecretRef,
		RequireAPIKey:   false,
		Mode:            StructuredModeGuidedJSON,
		HTTPClient:      httpClient,
		Secrets:         secrets,
	})
	if err != nil {
		return nil, err
	}
	return &OllamaAdapter{compat: compat, endpoint: ep}, nil
}

// Decide executes a structured decision call against the scoped Ollama server.
func (o *OllamaAdapter) Decide(ctx context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	return o.compat.Decide(ctx, req)
}
