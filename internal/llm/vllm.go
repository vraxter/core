package llm

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/vraxter/core/internal/netshield"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// VLLMAdapter invokes a self-hosted vLLM server via OpenAI-compatible Chat
// Completions using explicit Guided Decoding (response_format.json_schema
// with strict=true and temperature=0), local StrictSchemaValidator verification,
// and an isolated netshield HTTP client allowing ONLY the exact host:port.
type VLLMAdapter struct {
	compat     *openAICompatClient
	httpClient *netshield.HTTPClient
	endpoint   netshield.Endpoint
}

// NewVLLMAdapter constructs a dedicated vLLM StructuredDecider with a surgical
// single-endpoint netshield policy (redirects disabled, Cloud IMDS blocked,
// all other private/loopback/public endpoints closed).
func NewVLLMAdapter(
	cfg config.CognitiveConfig,
	airgapMode bool,
	secrets SecretResolver,
	dialerOpts ...netshield.DialerOption,
) (*VLLMAdapter, error) {
	if !cfg.VLLM.GuidedDecoding {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewVLLMAdapter", "vllm requires guided_decoding=true")
	}
	ep, cleanBaseURL, err := parseScopedEndpoint(cfg.BaseURL)
	if err != nil {
		return nil, err
	}

	netPol := netshield.Policy{
		AirgapMode:           airgapMode,
		Mode:                 kernel.NetworkModeNone, // Deny everything except the single pinned host:port
		ExplicitEndpoints:    []netshield.Endpoint{ep},
		AllowPrivateExplicit: cfg.AllowPrivateEndpoint,
		RejectRedirects:      true, // Never follow 302 redirects from an LLM endpoint
		MaxRequestBytes:      4 << 20,
		MaxResponseBytes:     4 << 20,
	}
	dialer, err := netshield.NewDialer(netPol, dialerOpts...)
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
		Provider:        string(config.LLMProviderVLLM),
		BaseURL:         cleanBaseURL,
		Model:           cfg.Model,
		APIKeySecretRef: cfg.APIKeySecretRef,
		RequireAPIKey:   false, // Optional for local/VPC vLLM deployments
		Mode:            StructuredModeGuidedJSON,
		Seed:            cfg.VLLM.Seed,
		TopP:            cfg.VLLM.TopP,
		HTTPClient:      httpClient,
		Secrets:         secrets,
	})
	if err != nil {
		return nil, err
	}
	return &VLLMAdapter{
		compat:     compat,
		httpClient: httpClient,
		endpoint:   ep,
	}, nil
}

// Decide executes a Guided Decoding decision call against the pinned vLLM server.
func (v *VLLMAdapter) Decide(ctx context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	return v.compat.Decide(ctx, req)
}

// Endpoint returns the single scoped host:port authorized for this vLLM adapter.
func (v *VLLMAdapter) Endpoint() netshield.Endpoint {
	return v.endpoint
}

// HTTPClient returns this adapter's isolated netshield HTTPClient (for testing
// surgical anti-SSRF boundaries; never shared with internal/sandbox).
func (v *VLLMAdapter) HTTPClient() *netshield.HTTPClient {
	return v.httpClient
}

func parseScopedEndpoint(rawBaseURL string) (netshield.Endpoint, string, error) {
	u, err := url.Parse(strings.TrimSpace(rawBaseURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return netshield.Endpoint{}, "", kernel.WrapError(kernel.ErrInvalidConfig, "parseScopedEndpoint", "valid http(s) base_url is required")
	}
	if u.User != nil {
		return netshield.Endpoint{}, "", kernel.WrapError(kernel.ErrInvalidConfig, "parseScopedEndpoint", "URL userinfo credentials are forbidden")
	}
	host := u.Hostname()
	portStr := u.Port()
	if portStr == "" {
		return netshield.Endpoint{}, "", kernel.WrapError(kernel.ErrInvalidConfig, "parseScopedEndpoint", "explicit host:port is required for local/LAN LLM endpoint")
	}
	port64, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port64 == 0 {
		return netshield.Endpoint{}, "", kernel.WrapError(kernel.ErrInvalidConfig, "parseScopedEndpoint", "invalid port on base_url")
	}
	return netshield.Endpoint{Host: host, Port: uint16(port64)}, strings.TrimRight(u.String(), "/"), nil
}
