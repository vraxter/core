package bootstrap

import (
	"net/netip"
	"net/url"
	"strconv"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

func defaultModelForProvider(p config.LLMProvider) string {
	switch p {
	case config.LLMProviderVLLM:
		return "Qwen/Qwen2.5-7B-Instruct"
	case config.LLMProviderOllama:
		return "llama3.2"
	case config.LLMProviderOpenAI:
		return "gpt-4.1-mini"
	case config.LLMProviderAnthropic:
		return "claude-3-5-sonnet-latest"
	case config.LLMProviderGemini:
		return "gemini-2.5-flash"
	default:
		return ""
	}
}

func defaultBaseURLForProvider(p config.LLMProvider) string {
	switch p {
	case config.LLMProviderVLLM:
		return "http://127.0.0.1:8000"
	case config.LLMProviderOllama:
		return "http://127.0.0.1:11434"
	default:
		return ""
	}
}

func validateStepBaseURL(profile Profile, provider config.LLMProvider, raw string) error {
	if raw == "" {
		if provider.IsLocalCapable() {
			return kernel.WrapError(kernel.ErrInvalidConfig, "bootstrap.validateBaseURL", "base_url with explicit host:port is required for "+string(provider))
		}
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return kernel.WrapError(kernel.ErrInvalidConfig, "bootstrap.validateBaseURL", "invalid base_url or forbidden userinfo")
	}
	if provider.IsRemoteCloud() && u.Scheme != "https" {
		return kernel.WrapError(kernel.ErrInvalidConfig, "bootstrap.validateBaseURL", "remote cloud base_url must use https")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return kernel.WrapError(kernel.ErrInvalidConfig, "bootstrap.validateBaseURL", "base_url scheme must be http or https")
	}
	if provider.IsLocalCapable() {
		portStr := u.Port()
		if portStr == "" {
			return kernel.WrapError(kernel.ErrInvalidConfig, "bootstrap.validateBaseURL", "explicit port is required in base_url for "+string(provider))
		}
		if p, convErr := strconv.ParseUint(portStr, 10, 16); convErr != nil || p == 0 {
			return kernel.WrapError(kernel.ErrInvalidConfig, "bootstrap.validateBaseURL", "invalid TCP port in base_url")
		}
	}
	host := u.Hostname()
	if profile == ProfileAirgap {
		addr, parseErr := netip.ParseAddr(host)
		if parseErr != nil {
			return kernel.WrapError(kernel.ErrAirgapViolation, "bootstrap.validateBaseURL", "airgap profile requires a literal IP address (zero-DNS): "+host)
		}
		addr = addr.Unmap()
		if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() ||
			netip.MustParsePrefix("fd00:ec2::254/128").Contains(addr) ||
			netip.MustParsePrefix("100.100.100.200/32").Contains(addr) {
			return kernel.WrapError(kernel.ErrSSRFBlocked, "bootstrap.validateBaseURL", "IMDS or link-local IP is unconditionally forbidden")
		}
		if !addr.IsLoopback() && !addr.IsPrivate() {
			return kernel.WrapError(kernel.ErrAirgapViolation, "bootstrap.validateBaseURL", "public IP is forbidden under airgap profile")
		}
	}
	return nil
}
