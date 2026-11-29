package netshield

import (
	"net/netip"
	"strings"
)

// IsCloudIMDS reports whether addr (after Unmap and zone stripping) belongs to
// link-local or cloud instance metadata ranges, which are blocked unconditionally.
func IsCloudIMDS(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true
	}
	for _, raw := range []string{"169.254.0.0/16", "fe80::/10", "fd00:ec2::254/128", "100.100.100.200/32"} {
		if netip.MustParsePrefix(raw).Contains(addr) {
			return true
		}
	}
	return false
}

// IsCloudIMDSPrefix reports whether pfx overlaps any Cloud IMDS/link-local range.
func IsCloudIMDSPrefix(pfx netip.Prefix) bool {
	if IsCloudIMDS(pfx.Addr()) {
		return true
	}
	for _, raw := range []string{"169.254.0.0/16", "fe80::/10", "fd00:ec2::254/128", "100.100.100.200/32"} {
		if pfx.Overlaps(netip.MustParsePrefix(raw)) {
			return true
		}
	}
	return false
}

// IsCloudIMDSHost reports well-known cloud metadata hostnames and IPs.
func IsCloudIMDSHost(host string) bool {
	h := normalizeHost(host)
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

// IsPrivateOrLoopback reports RFC 1918, IPv6 ULA, or loopback addresses
// excluding IMDS and rejecting any IPv6 zone-qualified address.
func IsPrivateOrLoopback(addr netip.Addr) bool {
	if addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap().WithZone("")
	if IsCloudIMDS(addr) {
		return false
	}
	return addr.IsLoopback() || addr.IsPrivate()
}

// IsForbiddenByDefault reports all non-public/SSRF-sensitive addresses blocked
// by default when no explicit private endpoint exception applies.
func IsForbiddenByDefault(addr netip.Addr) bool {
	if addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap().WithZone("")
	if IsCloudIMDS(addr) || addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() || addr.IsMulticast() {
		return true
	}
	for _, raw := range []string{
		"0.0.0.0/8",
		"100.64.0.0/10",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"240.0.0.0/4",
		"255.255.255.255/32",
		"2001:db8::/32",
		"64:ff9b::/96",
		"64:ff9b:1::/48",
		"::ffff:0:0:0/96",
		"2002::/16",
		"2001::/32",
		"100::/64",
		"fec0::/10",
	} {
		if netip.MustParsePrefix(raw).Contains(addr) {
			return true
		}
	}
	return false
}

func isPrivateOrLoopbackPrefix(pfx netip.Prefix) bool {
	if IsCloudIMDSPrefix(pfx) {
		return false
	}
	for _, raw := range []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7"} {
		c := netip.MustParsePrefix(raw)
		if c.Contains(pfx.Addr()) && pfx.Bits() >= c.Bits() {
			return true
		}
	}
	return false
}

func normalizeHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

func containsPort(ports []uint16, target uint16) bool {
	for _, p := range ports {
		if p == target {
			return true
		}
	}
	return false
}
