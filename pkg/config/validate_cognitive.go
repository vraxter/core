package config

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/vraxter/core/pkg/kernel"
)

func validateCognitive(c CognitiveConfig, airgap bool) error {
	if !c.Enabled {
		return nil
	}
	if !c.Provider.Valid() {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateCognitive", "unsupported cognitive LLM provider")
	}
	if airgap && c.Provider.IsRemoteCloud() {
		return kernel.WrapError(
			kernel.ErrAirgapViolation,
			"validateCognitive",
			"remote cloud LLM provider "+string(c.Provider)+" is forbidden when airgap_mode=true",
		)
	}
	if strings.TrimSpace(c.Model) == "" {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateCognitive", "cognitive model is required")
	}
	if c.RequestTimeout <= 0 || c.MaxTokensPerCycle <= 0 || c.TokenWindowBudget < c.MaxTokensPerCycle || c.TokenWindowDuration <= 0 {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateCognitive", "cognitive timeout and token budgets must be strictly positive")
	}
	if err := validateCircuitBreaker(c.CircuitBreaker); err != nil {
		return err
	}
	if c.Provider.IsRemoteCloud() {
		return validateRemoteCloudCognitive(c)
	}
	return validateLocalCapableCognitive(c, airgap)
}

func validateCircuitBreaker(cb CircuitBreakerConfig) error {
	if cb.FailureThreshold < 0 || cb.HalfOpenProbes < 0 || cb.MaxRetries < 0 || cb.ResetTimeout < 0 || cb.BaseBackoff < 0 || cb.MaxBackoff < 0 {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateCircuitBreaker", "circuit breaker settings cannot be negative")
	}
	if cb.MaxBackoff > 0 && cb.BaseBackoff > cb.MaxBackoff {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateCircuitBreaker", "base_backoff cannot exceed max_backoff")
	}
	return nil
}

func validateRemoteCloudCognitive(c CognitiveConfig) error {
	if strings.TrimSpace(c.APIKeySecretRef) == "" {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateRemoteCloudCognitive", "api_key_secret_ref is required for remote cloud LLM providers")
	}
	if c.AllowPrivateEndpoint {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateRemoteCloudCognitive", "allow_private_endpoint cannot be enabled for remote cloud providers")
	}
	if c.BaseURL == "" {
		return nil
	}
	u, host, _, err := parseValidatedURL(c.BaseURL, false)
	if err != nil {
		return err
	}
	if u.Scheme != "https" {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateRemoteCloudCognitive", "remote cloud base_url must use https")
	}
	if isCloudIMDSHost(host) {
		return kernel.WrapError(kernel.ErrSSRFBlocked, "validateRemoteCloudCognitive", "cloud metadata host is forbidden")
	}
	if addr, ok := parseUnmappedAddr(host); ok {
		if isCloudIMDSAddr(addr) || isPrivateOrLoopbackAddr(addr) || addr.IsUnspecified() || addr.IsMulticast() {
			return kernel.WrapError(kernel.ErrSSRFBlocked, "validateRemoteCloudCognitive", "private or loopback IP forbidden for remote cloud provider")
		}
	} else if isAirgapLocalHost(host) {
		return kernel.WrapError(kernel.ErrSSRFBlocked, "validateRemoteCloudCognitive", "local hostname forbidden for remote cloud provider")
	}
	return nil
}

func validateLocalCapableCognitive(c CognitiveConfig, airgap bool) error {
	if c.Provider == LLMProviderVLLM && !c.VLLM.GuidedDecoding {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateLocalCapableCognitive", "vllm provider requires vllm.guided_decoding=true")
	}
	if c.VLLM.TopP != nil && (*c.VLLM.TopP <= 0 || *c.VLLM.TopP > 1) {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateLocalCapableCognitive", "vllm.top_p must be in (0, 1]")
	}
	if c.BaseURL == "" {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateLocalCapableCognitive", "base_url with explicit host:port is required for "+string(c.Provider))
	}
	u, host, _, err := parseValidatedURL(c.BaseURL, true)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateLocalCapableCognitive", "base_url scheme must be http or https")
	}
	if isCloudIMDSHost(host) {
		return kernel.WrapError(kernel.ErrSSRFBlocked, "validateLocalCapableCognitive", "cloud metadata endpoint is unconditionally forbidden")
	}

	if addr, ok := parseUnmappedAddr(host); ok {
		if isCloudIMDSAddr(addr) || addr.IsUnspecified() || addr.IsMulticast() {
			return kernel.WrapError(kernel.ErrSSRFBlocked, "validateLocalCapableCognitive", "cloud IMDS, unspecified, or multicast IP is forbidden")
		}
		if isPrivateOrLoopbackAddr(addr) {
			if !c.AllowPrivateEndpoint {
				return kernel.WrapError(kernel.ErrSSRFBlocked, "validateLocalCapableCognitive", "private/loopback endpoint requires explicit allow_private_endpoint=true")
			}
			return nil
		}
		if airgap {
			return kernel.WrapError(kernel.ErrAirgapViolation, "validateLocalCapableCognitive", "public IP endpoint forbidden under airgap_mode=true")
		}
		return nil
	}

	if airgap {
		return kernel.WrapError(kernel.ErrAirgapViolation, "validateLocalCapableCognitive", "airgap_mode requires literal IP address; hostnames/DNS are forbidden: "+host)
	}
	if isAirgapLocalHost(host) {
		if !c.AllowPrivateEndpoint {
			return kernel.WrapError(kernel.ErrSSRFBlocked, "validateLocalCapableCognitive", "local hostname endpoint requires explicit allow_private_endpoint=true")
		}
		return nil
	}
	return nil
}

func validatePinnedLocalEndpoint(ep ExplicitEndpointConfig) error {
	scheme := strings.ToLower(strings.TrimSpace(ep.Scheme))
	if scheme != "http" && scheme != "https" && scheme != "tcp" && scheme != "tls" {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validatePinnedLocalEndpoint", "unsupported scheme on pinned_local endpoint")
	}
	host := strings.TrimSpace(ep.Host)
	if host == "" || ep.Port == 0 {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validatePinnedLocalEndpoint", "pinned_local endpoint requires explicit host and non-zero port")
	}
	if isCloudIMDSHost(host) {
		return kernel.WrapError(kernel.ErrSSRFBlocked, "validatePinnedLocalEndpoint", "cloud metadata host cannot be pinned")
	}
	if rawAddr, err := netip.ParseAddr(host); err == nil && rawAddr.Zone() != "" {
		return kernel.WrapError(kernel.ErrSSRFBlocked, "validatePinnedLocalEndpoint", "IPv6 zone identifiers are forbidden on pinned_local endpoints")
	}
	addr, ok := parseUnmappedAddr(host)
	if !ok {
		return kernel.WrapError(kernel.ErrAirgapViolation, "validatePinnedLocalEndpoint", "pinned_local endpoint requires literal IP address (zero-DNS)")
	}
	if isCloudIMDSAddr(addr) || !isPrivateOrLoopbackAddr(addr) {
		return kernel.WrapError(kernel.ErrAirgapViolation, "validatePinnedLocalEndpoint", "pinned_local IP must be loopback or RFC1918/ULA private")
	}
	return nil
}

func parseValidatedURL(raw string, requirePort bool) (*url.URL, string, uint16, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, "", 0, kernel.WrapError(kernel.ErrInvalidConfig, "parseValidatedURL", "invalid URL")
	}
	if u.User != nil {
		return nil, "", 0, kernel.WrapError(kernel.ErrInvalidConfig, "parseValidatedURL", "embedded credentials in URL userinfo are forbidden")
	}
	host := u.Hostname()
	if host == "" {
		return nil, "", 0, kernel.WrapError(kernel.ErrInvalidConfig, "parseValidatedURL", "URL hostname is empty")
	}
	var portNum uint16
	if portStr := u.Port(); portStr != "" {
		parsed, convErr := strconv.ParseUint(portStr, 10, 16)
		if convErr != nil || parsed == 0 {
			return nil, "", 0, kernel.WrapError(kernel.ErrInvalidConfig, "parseValidatedURL", "invalid TCP port in URL")
		}
		portNum = uint16(parsed)
	} else if requirePort {
		return nil, "", 0, kernel.WrapError(kernel.ErrInvalidConfig, "parseValidatedURL", "explicit host:port is required")
	}
	return u, host, portNum, nil
}

func parseUnmappedAddr(host string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap().WithZone(""), true
}

func isCloudIMDSAddr(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true
	}
	imdsPrefixes := []string{
		"169.254.0.0/16",
		"fe80::/10",
		"fd00:ec2::254/128",
		"100.100.100.200/32",
	}
	for _, raw := range imdsPrefixes {
		if netip.MustParsePrefix(raw).Contains(addr) {
			return true
		}
	}
	return false
}

func isCloudIMDSPrefix(pfx netip.Prefix) bool {
	if isCloudIMDSAddr(pfx.Addr()) {
		return true
	}
	imdsPrefixes := []string{"169.254.0.0/16", "fe80::/10", "fd00:ec2::254/128", "100.100.100.200/32"}
	for _, raw := range imdsPrefixes {
		if pfx.Overlaps(netip.MustParsePrefix(raw)) {
			return true
		}
	}
	return false
}

func isCloudIMDSHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if idx := strings.IndexByte(h, '%'); idx >= 0 {
		h = h[:idx]
	}
	switch h {
	case "metadata.google.internal", "metadata.goog", "instance-data", "metadata", "169.254.169.254", "100.100.100.200", "fd00:ec2::254":
		return true
	default:
		return strings.HasSuffix(h, ".metadata.google.internal")
	}
}

func isPrivateOrLoopbackAddr(addr netip.Addr) bool {
	if addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap().WithZone("")
	if isCloudIMDSAddr(addr) {
		return false
	}
	return addr.IsLoopback() || addr.IsPrivate()
}

func isPrivateOrLoopbackPrefix(pfx netip.Prefix) bool {
	if isCloudIMDSPrefix(pfx) {
		return false
	}
	allowed := []string{
		"127.0.0.0/8",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"::1/128",
		"fc00::/7",
	}
	for _, raw := range allowed {
		container := netip.MustParsePrefix(raw)
		if container.Contains(pfx.Addr()) && pfx.Bits() >= container.Bits() {
			return true
		}
	}
	return false
}

func isAirgapLocalHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "localhost" {
		return true
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".lan", ".home.arpa"} {
		if strings.HasSuffix(h, suffix) && len(h) > len(suffix) {
			return true
		}
	}
	return false
}
