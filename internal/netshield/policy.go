// Package netshield implements the unified anti-SSRF, DNS-pinning, and
// zero-DNS AirgapMode network enforcement engine shared by internal/sandbox
// and internal/llm.
package netshield

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/vraxter/core/pkg/kernel"
)

const (
	// DefaultMaxRequestBytes caps outbound HTTP request bodies to 4 MiB.
	DefaultMaxRequestBytes int64 = 4 << 20
	// DefaultMaxResponseBytes caps inbound HTTP response bodies to 8 MiB.
	DefaultMaxResponseBytes int64 = 8 << 20
	// DefaultMaxRedirects caps redirect hops when redirects are permitted.
	DefaultMaxRedirects = 5
)

// Endpoint defines a surgical host:port allowance (for example a configured
// vLLM or Ollama inference server). Under AirgapMode, Host must be a literal IP.
type Endpoint struct {
	Host string
	Port uint16
}

// Policy defines fail-closed network boundaries for a single Dialer/HTTPClient.
type Policy struct {
	AirgapMode           bool
	Mode                 kernel.NetworkMode
	AllowedDomains       []string
	AllowedCIDRs         []netip.Prefix
	AllowedPorts         []uint16
	ExplicitEndpoints    []Endpoint
	AllowPrivateExplicit bool
	RejectRedirects      bool
	MaxRedirects         int
	MaxRequestBytes      int64
	MaxResponseBytes     int64
	AllowTCPProbe        bool
}

// Validate enforces fail-closed policy invariants before constructing a Dialer.
func (p Policy) Validate() error {
	if p.Mode != "" && p.Mode != kernel.NetworkModeNone && p.Mode != kernel.NetworkModeAllowlist {
		return kernel.WrapError(kernel.ErrInvalidConfig, "netshield.Policy.Validate", "unsupported network mode")
	}
	if p.AirgapMode {
		if len(p.AllowedDomains) > 0 {
			return kernel.WrapError(kernel.ErrAirgapViolation, "netshield.Policy.Validate", "DNS domains are forbidden under AirgapMode")
		}
		for _, pfx := range p.AllowedCIDRs {
			if pfx.Addr().Is4In6() || IsCloudIMDSPrefix(pfx) {
				return kernel.WrapError(kernel.ErrSSRFBlocked, "netshield.Policy.Validate", "forbidden CIDR in AirgapMode policy")
			}
			if !isPrivateOrLoopbackPrefix(pfx) {
				return kernel.WrapError(kernel.ErrAirgapViolation, "netshield.Policy.Validate", "public CIDR forbidden under AirgapMode")
			}
		}
	}
	for _, d := range p.AllowedDomains {
		clean := strings.ToLower(strings.TrimSpace(d))
		if clean == "" || strings.Contains(clean, "*") {
			return kernel.WrapError(kernel.ErrInvalidConfig, "netshield.Policy.Validate", "empty or wildcard domain forbidden")
		}
		if IsCloudIMDSHost(clean) {
			return kernel.WrapError(kernel.ErrSSRFBlocked, "netshield.Policy.Validate", "cloud metadata host forbidden")
		}
	}
	for _, pfx := range p.AllowedCIDRs {
		if pfx.Bits() == 0 {
			return kernel.WrapError(kernel.ErrInvalidConfig, "netshield.Policy.Validate", "catch-all /0 CIDR forbidden")
		}
		if pfx.Addr().Is4In6() || IsCloudIMDSPrefix(pfx) {
			return kernel.WrapError(kernel.ErrSSRFBlocked, "netshield.Policy.Validate", "cloud IMDS or IPv4-mapped CIDR forbidden")
		}
	}
	for _, ep := range p.ExplicitEndpoints {
		host := strings.TrimSpace(ep.Host)
		if host == "" || ep.Port == 0 {
			return kernel.WrapError(kernel.ErrInvalidConfig, "netshield.Policy.Validate", "explicit endpoint requires host and non-zero port")
		}
		if IsCloudIMDSHost(host) {
			return kernel.WrapError(kernel.ErrSSRFBlocked, "netshield.Policy.Validate", "cloud metadata host cannot be an explicit endpoint")
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if addr.Zone() != "" {
				return kernel.WrapError(kernel.ErrSSRFBlocked, "netshield.Policy.Validate", "IPv6 zone identifiers are forbidden in explicit endpoints")
			}
			unmapped := addr.Unmap().WithZone("")
			if IsCloudIMDS(unmapped) || unmapped.IsUnspecified() || unmapped.IsMulticast() {
				return kernel.WrapError(kernel.ErrSSRFBlocked, "netshield.Policy.Validate", "forbidden IP in explicit endpoint")
			}
			if p.AirgapMode && !IsPrivateOrLoopback(unmapped) {
				return kernel.WrapError(kernel.ErrAirgapViolation, "netshield.Policy.Validate", "public IP explicit endpoint forbidden under AirgapMode")
			}
		} else if p.AirgapMode {
			return kernel.WrapError(kernel.ErrAirgapViolation, "netshield.Policy.Validate", "AirgapMode requires literal IP on explicit endpoints (zero-DNS)")
		}
	}
	return nil
}

// ValidateAirgapTarget enforces the zero-DNS, literal-IP-only AirgapMode
// invariant entirely in memory using netip.ParseAddrPort before any syscall.
func (p Policy) ValidateAirgapTarget(address string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(address))
	if err != nil {
		return netip.AddrPort{}, kernel.WrapError(
			kernel.ErrAirgapViolation,
			"ValidateAirgapTarget",
			"airgap_mode requires literal ip:port; hostnames and DNS resolution are forbidden",
		)
	}
	if ap.Addr().Zone() != "" {
		return netip.AddrPort{}, kernel.WrapError(kernel.ErrSSRFBlocked, "ValidateAirgapTarget", "IPv6 zone identifiers are unconditionally blocked")
	}
	addr := ap.Addr().Unmap().WithZone("")
	port := ap.Port()
	if port == 0 {
		return netip.AddrPort{}, kernel.WrapError(kernel.ErrAirgapViolation, "ValidateAirgapTarget", "port must be non-zero")
	}
	if IsCloudIMDS(addr) || addr.IsUnspecified() || addr.IsMulticast() {
		return netip.AddrPort{}, kernel.WrapError(kernel.ErrSSRFBlocked, "ValidateAirgapTarget", "cloud IMDS/link-local address unconditionally blocked")
	}
	if !IsPrivateOrLoopback(addr) {
		return netip.AddrPort{}, kernel.WrapError(kernel.ErrAirgapViolation, "ValidateAirgapTarget", "public routable IP unconditionally blocked in AirgapMode")
	}
	if p.matchesExplicitAddrPort(addr, port) {
		return netip.AddrPortFrom(addr, port), nil
	}
	return netip.AddrPort{}, kernel.WrapError(
		kernel.ErrAirgapViolation,
		"ValidateAirgapTarget",
		fmt.Sprintf("local target %s:%d is not in explicit airgap endpoint allowlist", addr.String(), port),
	)
}

// AuthorizeHostPort validates host and port in standard (non-airgap) mode prior
// to DNS resolution.
func (p Policy) AuthorizeHostPort(host string, port uint16) (isExplicit bool, err error) {
	cleanHost := normalizeHost(host)
	if cleanHost == "" || port == 0 {
		return false, kernel.WrapError(kernel.ErrNetworkDenied, "AuthorizeHostPort", "host and non-zero port are required")
	}
	if IsCloudIMDSHost(cleanHost) {
		return false, kernel.WrapError(kernel.ErrSSRFBlocked, "AuthorizeHostPort", "cloud metadata host blocked")
	}
	if addr, parseErr := netip.ParseAddr(cleanHost); parseErr == nil && addr.Zone() != "" {
		return false, kernel.WrapError(kernel.ErrSSRFBlocked, "AuthorizeHostPort", "IPv6 zone identifiers are blocked")
	}
	if p.matchesExplicitHostPort(cleanHost, port) {
		return true, nil
	}
	if p.Mode != kernel.NetworkModeAllowlist {
		return false, kernel.WrapError(kernel.ErrNetworkDenied, "AuthorizeHostPort", "outbound network disabled (mode=none)")
	}
	if len(p.AllowedPorts) > 0 && !containsPort(p.AllowedPorts, port) {
		return false, kernel.WrapError(kernel.ErrNetworkDenied, "AuthorizeHostPort", fmt.Sprintf("port %d not in allowlist", port))
	}
	if addr, parseErr := netip.ParseAddr(cleanHost); parseErr == nil {
		unmapped := addr.Unmap().WithZone("")
		if IsForbiddenByDefault(unmapped) {
			return false, kernel.WrapError(kernel.ErrSSRFBlocked, "AuthorizeHostPort", "private, loopback, or IMDS IP blocked by default")
		}
		if !p.matchesAllowedCIDR(unmapped) {
			return false, kernel.WrapError(kernel.ErrNetworkDenied, "AuthorizeHostPort", "IP not in allowed_cidrs")
		}
		return false, nil
	}
	if !p.matchesAllowedDomain(cleanHost) {
		return false, kernel.WrapError(kernel.ErrNetworkDenied, "AuthorizeHostPort", "domain not in allowed_domains: "+cleanHost)
	}
	return false, nil
}

// ValidateResolvedIPs verifies EVERY resolved IP (unmapped) against anti-SSRF
// and allowlist rules and returns the pinned IP to pass to connect().
func (p Policy) ValidateResolvedIPs(host string, port uint16, ips []netip.Addr, isExplicit bool) (netip.Addr, error) {
	if len(ips) == 0 {
		return netip.Addr{}, kernel.WrapError(kernel.ErrNetworkDenied, "ValidateResolvedIPs", "DNS returned no IP addresses")
	}
	var pinned netip.Addr
	for i, raw := range ips {
		if raw.Zone() != "" {
			return netip.Addr{}, kernel.WrapError(kernel.ErrSSRFBlocked, "ValidateResolvedIPs", "IPv6 zone identifiers are forbidden")
		}
		addr := raw.Unmap().WithZone("")
		if IsCloudIMDS(addr) || addr.IsUnspecified() || addr.IsMulticast() || addr == netip.MustParseAddr("255.255.255.255") {
			return netip.Addr{}, kernel.WrapError(kernel.ErrSSRFBlocked, "ValidateResolvedIPs", "resolved cloud IMDS or invalid address: "+addr.String())
		}
		if isExplicit {
			if IsForbiddenByDefault(addr) && !p.AllowPrivateExplicit {
				return netip.Addr{}, kernel.WrapError(kernel.ErrSSRFBlocked, "ValidateResolvedIPs", "private explicit endpoint not opted in")
			}
		} else {
			if IsForbiddenByDefault(addr) {
				return netip.Addr{}, kernel.WrapError(kernel.ErrSSRFBlocked, "ValidateResolvedIPs", "resolved forbidden private/loopback/IMDS IP: "+addr.String())
			}
		}
		if i == 0 {
			pinned = addr
		}
	}
	return pinned, nil
}

func (p Policy) matchesExplicitAddrPort(addr netip.Addr, port uint16) bool {
	if !p.AllowPrivateExplicit && IsPrivateOrLoopback(addr) {
		return false
	}
	for _, ep := range p.ExplicitEndpoints {
		if ep.Port != port {
			continue
		}
		if epAddr, err := netip.ParseAddr(strings.TrimSpace(ep.Host)); err == nil && epAddr.Unmap() == addr {
			return true
		}
	}
	return false
}

func (p Policy) matchesExplicitHostPort(cleanHost string, port uint16) bool {
	targetAddr, targetIsIP := netip.ParseAddr(cleanHost)
	if targetIsIP == nil {
		targetAddr = targetAddr.Unmap()
	}
	for _, ep := range p.ExplicitEndpoints {
		if ep.Port != port {
			continue
		}
		epHost := normalizeHost(ep.Host)
		if targetIsIP == nil {
			if epAddr, err := netip.ParseAddr(epHost); err == nil && epAddr.Unmap() == targetAddr {
				return true
			}
			continue
		}
		if epHost == cleanHost {
			return true
		}
	}
	return false
}

func (p Policy) matchesAllowedDomain(cleanHost string) bool {
	for _, d := range p.AllowedDomains {
		if normalizeHost(d) == cleanHost {
			return true
		}
	}
	return false
}

func (p Policy) matchesAllowedCIDR(addr netip.Addr) bool {
	for _, pfx := range p.AllowedCIDRs {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}
