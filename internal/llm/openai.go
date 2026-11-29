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

const defaultOpenAIBaseURL = "https://api.openai.com/v1"

// OpenAIAdapter implements StructuredDecider for OpenAI using Native Tool
// Calling (strict: true, temperature: 0) over netshield.
type OpenAIAdapter struct {
	compat *openAICompatClient
}

// NewOpenAIAdapter builds an OpenAI adapter. Unconditionally rejected under AirgapMode.
func NewOpenAIAdapter(
	cfg config.CognitiveConfig,
	airgapMode bool,
	secrets SecretResolver,
	dialerOpts ...netshield.DialerOption,
) (*OpenAIAdapter, error) {
	if airgapMode {
		return nil, kernel.WrapError(kernel.ErrAirgapViolation, "NewOpenAIAdapter", "remote OpenAI provider forbidden under AirgapMode")
	}
	baseURL := strings.TrimSpace(cfg.BaseURL)
	if baseURL == "" {
		baseURL = defaultOpenAIBaseURL
	}
	httpClient, cleanURL, err := newCloudNetshieldHTTPClient(baseURL, cfg.RequestTimeout, dialerOpts...)
	if err != nil {
		return nil, err
	}
	compat, err := newOpenAICompatClient(openAICompatConfig{
		Provider:        string(config.LLMProviderOpenAI),
		BaseURL:         cleanURL,
		Model:           cfg.Model,
		APIKeySecretRef: cfg.APIKeySecretRef,
		RequireAPIKey:   true,
		Mode:            StructuredModeToolCalling,
		HTTPClient:      httpClient,
		Secrets:         secrets,
	})
	if err != nil {
		return nil, err
	}
	return &OpenAIAdapter{compat: compat}, nil
}

// Decide invokes OpenAI Native Tool Calling and validates the structured proposals.
func (o *OpenAIAdapter) Decide(ctx context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	return o.compat.Decide(ctx, req)
}

func newCloudNetshieldHTTPClient(rawBaseURL string, timeout time.Duration, dialerOpts ...netshield.DialerOption) (*netshield.HTTPClient, string, error) {
	u, err := url.Parse(strings.TrimSpace(rawBaseURL))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, "", kernel.WrapError(kernel.ErrInvalidConfig, "newCloudNetshieldHTTPClient", "remote cloud provider requires https base_url")
	}
	if u.User != nil {
		return nil, "", kernel.WrapError(kernel.ErrInvalidConfig, "newCloudNetshieldHTTPClient", "URL userinfo credentials are forbidden")
	}
	port := uint16(443)
	if pStr := u.Port(); pStr != "" {
		parsed, pErr := strconv.ParseUint(pStr, 10, 16)
		if pErr != nil || parsed == 0 {
			return nil, "", kernel.WrapError(kernel.ErrInvalidConfig, "newCloudNetshieldHTTPClient", "invalid port in cloud base_url")
		}
		port = uint16(parsed)
	}
	dialer, err := netshield.NewDialer(netshield.Policy{
		AirgapMode:           false,
		Mode:                 kernel.NetworkModeAllowlist,
		AllowedDomains:       []string{u.Hostname()},
		AllowedPorts:         []uint16{port},
		AllowPrivateExplicit: false,
		RejectRedirects:      true,
		MaxRequestBytes:      4 << 20,
		MaxResponseBytes:     4 << 20,
	}, dialerOpts...)
	if err != nil {
		return nil, "", err
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	hc, err := netshield.NewHTTPClient(dialer, timeout, nil)
	if err != nil {
		return nil, "", err
	}
	return hc, strings.TrimRight(u.String(), "/"), nil
}
