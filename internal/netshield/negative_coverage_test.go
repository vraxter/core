package netshield

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

type stubResolver struct {
	calls atomic.Int64
	fn    func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

func (r *stubResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.calls.Add(1)
	if r.fn == nil {
		return nil, errors.New("resolver should not be called")
	}
	return r.fn(ctx, network, host)
}

type closeErrConn struct {
	net.Conn
	closeErr error
}

func (c *closeErrConn) Close() error {
	_ = c.Conn.Close()
	return c.closeErr
}

func splitServerHostPort(t *testing.T, srv *httptest.Server) (string, uint16) {
	t.Helper()
	h, pStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	p, err := strconv.ParseUint(pStr, 10, 16)
	if err != nil {
		t.Fatalf("ParseUint: %v", err)
	}
	return h, uint16(p)
}

func TestIPClassificationAdversarial(t *testing.T) {
	// IsCloudIMDS (including IPv4-mapped IPv6, link-local unicast/multicast, AWS/Alibaba IMDS).
	imdsAddrs := []string{
		"169.254.169.254",
		"169.254.0.1",
		"::ffff:169.254.169.254",
		"::ffff:100.100.100.200",
		"fe80::1",
		"ff02::1",
		"fd00:ec2::254",
		"100.100.100.200",
	}
	for _, s := range imdsAddrs {
		addr := netip.MustParseAddr(s)
		if !IsCloudIMDS(addr) {
			t.Fatalf("IsCloudIMDS(%s) = false, want true", s)
		}
		if IsPrivateOrLoopback(addr) {
			t.Fatalf("IsPrivateOrLoopback(%s) = true, want false for IMDS", s)
		}
		if !IsForbiddenByDefault(addr) {
			t.Fatalf("IsForbiddenByDefault(%s) = false, want true", s)
		}
	}

	// IsCloudIMDSPrefix (direct match + broader overlapping prefix + non-overlapping).
	for _, p := range []string{"169.254.169.254/32", "169.254.0.0/16", "169.0.0.0/8", "fe80::/10", "fe00::/7", "fd00:ec2::254/128", "fd00::/8", "100.100.100.200/32", "100.64.0.0/10"} {
		if !IsCloudIMDSPrefix(netip.MustParsePrefix(p)) {
			t.Fatalf("IsCloudIMDSPrefix(%s) = false, want true", p)
		}
	}
	for _, p := range []string{"10.0.0.0/8", "192.168.1.0/24", "93.184.216.0/24", "2606:4700::/32"} {
		if IsCloudIMDSPrefix(netip.MustParsePrefix(p)) {
			t.Fatalf("IsCloudIMDSPrefix(%s) = true, want false", p)
		}
	}

	// IsCloudIMDSHost.
	for _, h := range []string{"metadata.google.internal", "METADATA.GOOGLE.INTERNAL.", "sub.metadata.google.internal", "metadata.goog", "instance-data", "metadata", "169.254.169.254", "100.100.100.200"} {
		if !IsCloudIMDSHost(h) {
			t.Fatalf("IsCloudIMDSHost(%q) = false, want true", h)
		}
	}
	if IsCloudIMDSHost("api.example.org") {
		t.Fatal("IsCloudIMDSHost(api.example.org) = true, want false")
	}

	// IsPrivateOrLoopback (including IPv4-in-IPv6 mapped loopback/private).
	for _, s := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "::ffff:10.1.2.3", "fc00::1"} {
		if !IsPrivateOrLoopback(netip.MustParseAddr(s)) {
			t.Fatalf("IsPrivateOrLoopback(%s) = false, want true", s)
		}
	}
	if IsPrivateOrLoopback(netip.MustParseAddr("93.184.216.34")) {
		t.Fatal("public IP must not be private/loopback")
	}

	// IsForbiddenByDefault on every special-use / documentation / CGNAT / multicast / unspecified range.
	for _, s := range []string{
		"0.0.0.0", "0.1.2.3", "100.64.0.1", "::ffff:100.64.0.1",
		"192.0.0.1", "192.0.2.1", "198.18.0.1", "198.51.100.1",
		"203.0.113.1", "240.0.0.1", "255.255.255.255", "224.0.0.1",
		"::", "2001:db8::1", "ff05::1",
	} {
		if !IsForbiddenByDefault(netip.MustParseAddr(s)) {
			t.Fatalf("IsForbiddenByDefault(%s) = false, want true", s)
		}
	}
	for _, s := range []string{"93.184.216.34", "1.1.1.1", "2606:4700:4700::1111"} {
		if IsForbiddenByDefault(netip.MustParseAddr(s)) {
			t.Fatalf("IsForbiddenByDefault(%s) = true, want false", s)
		}
	}

	// isPrivateOrLoopbackPrefix boundaries.
	for _, p := range []string{"127.0.0.1/32", "10.1.0.0/16", "172.16.0.0/12", "192.168.1.0/24", "::1/128", "fc00::/16"} {
		if !isPrivateOrLoopbackPrefix(netip.MustParsePrefix(p)) {
			t.Fatalf("isPrivateOrLoopbackPrefix(%s) = false, want true", p)
		}
	}
	for _, p := range []string{"169.254.0.0/16", "10.0.0.0/7", "93.184.216.0/24", "fd00::/8"} {
		if isPrivateOrLoopbackPrefix(netip.MustParsePrefix(p)) {
			t.Fatalf("isPrivateOrLoopbackPrefix(%s) = true, want false", p)
		}
	}
}

func TestPolicyValidationAndAuthorizationAdversarial(t *testing.T) {
	// Policy.Validate negative cases.
	validateCases := []struct {
		name string
		pol  Policy
		want error
	}{
		{"unsupported_mode", Policy{Mode: kernel.NetworkMode("open")}, kernel.ErrInvalidConfig},
		{"airgap_domains", Policy{AirgapMode: true, AllowedDomains: []string{"example.com"}}, kernel.ErrAirgapViolation},
		{"airgap_v4in6_cidr", Policy{AirgapMode: true, AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("::ffff:10.0.0.1/128")}}, kernel.ErrSSRFBlocked},
		{"airgap_imds_cidr", Policy{AirgapMode: true, AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("169.254.0.0/16")}}, kernel.ErrSSRFBlocked},
		{"airgap_public_cidr", Policy{AirgapMode: true, AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")}}, kernel.ErrAirgapViolation},
		{"airgap_public_explicit", Policy{AirgapMode: true, ExplicitEndpoints: []Endpoint{{Host: "93.184.216.34", Port: 443}}}, kernel.ErrAirgapViolation},
		{"airgap_hostname_explicit", Policy{AirgapMode: true, ExplicitEndpoints: []Endpoint{{Host: "vllm.local", Port: 8000}}}, kernel.ErrAirgapViolation},
		{"empty_domain", Policy{Mode: kernel.NetworkModeAllowlist, AllowedDomains: []string{"   "}}, kernel.ErrInvalidConfig},
		{"wildcard_domain", Policy{Mode: kernel.NetworkModeAllowlist, AllowedDomains: []string{"*.example.com"}}, kernel.ErrInvalidConfig},
		{"imds_domain", Policy{Mode: kernel.NetworkModeAllowlist, AllowedDomains: []string{"metadata.google.internal"}}, kernel.ErrSSRFBlocked},
		{"catchall_cidr_v4", Policy{Mode: kernel.NetworkModeAllowlist, AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}, kernel.ErrInvalidConfig},
		{"catchall_cidr_v6", Policy{Mode: kernel.NetworkModeAllowlist, AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("::/0")}}, kernel.ErrInvalidConfig},
		{"v4in6_cidr_standard", Policy{Mode: kernel.NetworkModeAllowlist, AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("::ffff:93.184.216.34/128")}}, kernel.ErrSSRFBlocked},
		{"imds_overlap_cidr_standard", Policy{Mode: kernel.NetworkModeAllowlist, AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("169.0.0.0/8")}}, kernel.ErrSSRFBlocked},
		{"explicit_empty_host", Policy{ExplicitEndpoints: []Endpoint{{Host: "", Port: 443}}}, kernel.ErrInvalidConfig},
		{"explicit_zero_port", Policy{ExplicitEndpoints: []Endpoint{{Host: "127.0.0.1", Port: 0}}}, kernel.ErrInvalidConfig},
		{"explicit_imds_host", Policy{ExplicitEndpoints: []Endpoint{{Host: "metadata.goog", Port: 80}}}, kernel.ErrSSRFBlocked},
		{"explicit_imds_v4in6", Policy{ExplicitEndpoints: []Endpoint{{Host: "::ffff:169.254.169.254", Port: 80}}}, kernel.ErrSSRFBlocked},
		{"explicit_unspecified", Policy{ExplicitEndpoints: []Endpoint{{Host: "0.0.0.0", Port: 80}}}, kernel.ErrSSRFBlocked},
		{"explicit_multicast", Policy{ExplicitEndpoints: []Endpoint{{Host: "224.0.0.1", Port: 80}}}, kernel.ErrSSRFBlocked},
	}
	for _, tc := range validateCases {
		t.Run("Validate_"+tc.name, func(t *testing.T) {
			if err := tc.pol.Validate(); !errors.Is(err, tc.want) {
				t.Fatalf("Validate() = %v, want %v", err, tc.want)
			}
		})
	}

	// Valid policies (airgap with private CIDR + standard with public CIDR & hostname explicit endpoint).
	if err := (Policy{
		AirgapMode:        true,
		AllowedCIDRs:      []netip.Prefix{netip.MustParsePrefix("10.10.0.0/16")},
		ExplicitEndpoints: []Endpoint{{Host: "127.0.0.1", Port: 8000}},
	}).Validate(); err != nil {
		t.Fatalf("valid airgap policy rejected: %v", err)
	}
	if err := (Policy{
		Mode:              kernel.NetworkModeAllowlist,
		AllowedDomains:    []string{"api.example.org"},
		AllowedCIDRs:      []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")},
		ExplicitEndpoints: []Endpoint{{Host: "llm.internal", Port: 8443}},
	}).Validate(); err != nil {
		t.Fatalf("valid standard policy rejected: %v", err)
	}

	// ValidateAirgapTarget edge cases.
	airgapNoPrivate := Policy{
		AirgapMode:           true,
		AllowPrivateExplicit: false,
		ExplicitEndpoints:    []Endpoint{{Host: "127.0.0.1", Port: 8000}},
	}
	if _, err := airgapNoPrivate.ValidateAirgapTarget("127.0.0.1:0"); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("port 0 in airgap: expected ErrAirgapViolation, got %v", err)
	}
	if _, err := airgapNoPrivate.ValidateAirgapTarget("0.0.0.0:8000"); !errors.Is(err, kernel.ErrSSRFBlocked) {
		t.Fatalf("unspecified IP in airgap: expected ErrSSRFBlocked, got %v", err)
	}
	if _, err := airgapNoPrivate.ValidateAirgapTarget("224.0.0.1:8000"); !errors.Is(err, kernel.ErrSSRFBlocked) {
		t.Fatalf("multicast IP in airgap: expected ErrSSRFBlocked, got %v", err)
	}
	if _, err := airgapNoPrivate.ValidateAirgapTarget("127.0.0.1:8000"); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("AllowPrivateExplicit=false must reject loopback in airgap: got %v", err)
	}

	airgapWithPrivate := airgapNoPrivate
	airgapWithPrivate.AllowPrivateExplicit = true
	pinned, err := airgapWithPrivate.ValidateAirgapTarget("[::ffff:127.0.0.1]:8000")
	if err != nil || pinned.String() != "127.0.0.1:8000" {
		t.Fatalf("unmapped IPv4-in-IPv6 explicit endpoint failed: pinned=%v err=%v", pinned, err)
	}

	// AuthorizeHostPort comprehensive cases.
	pol := Policy{
		Mode:           kernel.NetworkModeAllowlist,
		AllowedDomains: []string{"api.example.org"},
		AllowedCIDRs:   []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")},
		AllowedPorts:   []uint16{443, 8443},
		ExplicitEndpoints: []Endpoint{
			{Host: "llm.internal", Port: 11434},
			{Host: "127.0.0.1", Port: 8000},
		},
	}

	if _, err := pol.AuthorizeHostPort("", 443); !errors.Is(err, kernel.ErrNetworkDenied) {
		t.Fatalf("empty host: expected ErrNetworkDenied, got %v", err)
	}
	if _, err := pol.AuthorizeHostPort("api.example.org", 0); !errors.Is(err, kernel.ErrNetworkDenied) {
		t.Fatalf("port 0: expected ErrNetworkDenied, got %v", err)
	}
	if _, err := pol.AuthorizeHostPort("metadata.google.internal", 80); !errors.Is(err, kernel.ErrSSRFBlocked) {
		t.Fatalf("IMDS host: expected ErrSSRFBlocked, got %v", err)
	}
	// Explicit hostname match vs port mismatch.
	if isExp, err := pol.AuthorizeHostPort("LLM.INTERNAL.", 11434); err != nil || !isExp {
		t.Fatalf("explicit hostname match failed: isExp=%v err=%v", isExp, err)
	}
	if _, err := pol.AuthorizeHostPort("llm.internal", 11435); !errors.Is(err, kernel.ErrNetworkDenied) {
		t.Fatalf("explicit hostname port mismatch: expected ErrNetworkDenied, got %v", err)
	}
	// Explicit IPv4-mapped IPv6 match.
	if isExp, err := pol.AuthorizeHostPort("::ffff:127.0.0.1", 8000); err != nil || !isExp {
		t.Fatalf("explicit IPv4-in-IPv6 match failed: isExp=%v err=%v", isExp, err)
	}
	// Disallowed port under Allowlist.
	if _, err := pol.AuthorizeHostPort("api.example.org", 80); !errors.Is(err, kernel.ErrNetworkDenied) {
		t.Fatalf("disallowed port 80: expected ErrNetworkDenied, got %v", err)
	}
	// Forbidden literal private/loopback/CGNAT IPs.
	for _, ip := range []string{"127.0.0.1", "::ffff:127.0.0.1", "10.0.0.1", "100.64.0.1"} {
		if _, err := pol.AuthorizeHostPort(ip, 443); !errors.Is(err, kernel.ErrSSRFBlocked) {
			t.Fatalf("forbidden literal IP %s: expected ErrSSRFBlocked, got %v", ip, err)
		}
	}
	// Public literal IP: allowed in CIDR vs denied outside CIDR.
	if isExp, err := pol.AuthorizeHostPort("93.184.216.34", 443); err != nil || isExp {
		t.Fatalf("allowed CIDR IP failed: isExp=%v err=%v", isExp, err)
	}
	if _, err := pol.AuthorizeHostPort("1.1.1.1", 443); !errors.Is(err, kernel.ErrNetworkDenied) {
		t.Fatalf("non-allowlisted public IP: expected ErrNetworkDenied, got %v", err)
	}
	// Domain allowlist match & mismatch.
	if isExp, err := pol.AuthorizeHostPort("API.EXAMPLE.ORG.", 8443); err != nil || isExp {
		t.Fatalf("allowed domain failed: isExp=%v err=%v", isExp, err)
	}
	if _, err := pol.AuthorizeHostPort("evil.example.org", 443); !errors.Is(err, kernel.ErrNetworkDenied) {
		t.Fatalf("unlisted domain: expected ErrNetworkDenied, got %v", err)
	}

	// ValidateResolvedIPs edge cases.
	if _, err := pol.ValidateResolvedIPs("api.example.org", 443, nil, false); !errors.Is(err, kernel.ErrNetworkDenied) {
		t.Fatalf("empty resolved IPs: expected ErrNetworkDenied, got %v", err)
	}
	for _, bad := range []string{"255.255.255.255", "0.0.0.0", "224.0.0.1", "::ffff:169.254.169.254"} {
		if _, err := pol.ValidateResolvedIPs("llm.internal", 11434, []netip.Addr{netip.MustParseAddr(bad)}, true); !errors.Is(err, kernel.ErrSSRFBlocked) {
			t.Fatalf("ValidateResolvedIPs(%s): expected ErrSSRFBlocked, got %v", bad, err)
		}
	}
	// Explicit private endpoint without AllowPrivateExplicit=true must fail closed.
	if _, err := pol.ValidateResolvedIPs("127.0.0.1", 8000, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, true); !errors.Is(err, kernel.ErrSSRFBlocked) {
		t.Fatalf("explicit private without opt-in: expected ErrSSRFBlocked, got %v", err)
	}
}

func TestDialerNegativeAndDNSPinning(t *testing.T) {
	ctx := context.Background()

	// Invalid policy fails NewDialer.
	if _, err := NewDialer(Policy{Mode: kernel.NetworkMode("invalid")}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewDialer(invalid policy): expected ErrInvalidConfig, got %v", err)
	}

	var dialedAddr string
	res := &stubResolver{}
	dialer, err := NewDialer(Policy{
		Mode:           kernel.NetworkModeAllowlist,
		AllowedDomains: []string{"api.example.org"},
		AllowedCIDRs:   []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")},
		AllowedPorts:   []uint16{443},
		ExplicitEndpoints: []Endpoint{
			{Host: "127.0.0.1", Port: 9000},
		},
		AllowPrivateExplicit: false,
	},
		WithDialTimeout(2*time.Second),
		WithDialTimeout(0), // ignored
		WithResolver(nil),  // ignored
		WithResolver(res),
		nil,
		WithRawDialFunc(func(callCtx context.Context, _, addr string) (net.Conn, error) {
			if err := callCtx.Err(); err != nil {
				return nil, err
			}
			dialedAddr = addr
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}),
	)
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	if dialer.baseDialer.Timeout != 2*time.Second {
		t.Fatalf("WithDialTimeout not applied: got %v", dialer.baseDialer.Timeout)
	}

	// Malformed host:port and invalid port values.
	for _, addr := range []string{"", "example.com", "[::1]", "api.example.org:0", "api.example.org:abc", "api.example.org:70000"} {
		if _, err := dialer.DialContext(ctx, "tcp", addr); !errors.Is(err, kernel.ErrNetworkDenied) {
			t.Fatalf("DialContext(%q): expected ErrNetworkDenied, got %v", addr, err)
		}
	}

	// Literal IP in AllowedCIDRs dials directly without invoking DNS.
	conn, err := dialer.DialContext(ctx, "tcp", "93.184.216.34:443")
	if err != nil {
		t.Fatalf("literal allowed CIDR dial failed: %v", err)
	}
	_ = conn.Close()
	if dialedAddr != "93.184.216.34:443" || res.calls.Load() != 0 {
		t.Fatalf("expected direct literal dial with 0 DNS calls, addr=%q calls=%d", dialedAddr, res.calls.Load())
	}

	// Literal explicit private endpoint rejected when AllowPrivateExplicit=false.
	if _, err := dialer.DialContext(ctx, "tcp", "127.0.0.1:9000"); !errors.Is(err, kernel.ErrSSRFBlocked) {
		t.Fatalf("explicit private without opt-in: expected ErrSSRFBlocked, got %v", err)
	}

	// Custom resolver returns lookup error -> ErrNetworkDenied.
	res.fn = func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, errors.New("NXDOMAIN")
	}
	if _, err := dialer.DialContext(ctx, "tcp", "api.example.org:443"); !errors.Is(err, kernel.ErrNetworkDenied) {
		t.Fatalf("resolver error: expected ErrNetworkDenied, got %v", err)
	}

	// Custom resolver returns IMDS / private / IPv4-mapped IPv6 -> ErrSSRFBlocked.
	for _, badIP := range []string{"169.254.169.254", "::ffff:169.254.169.254", "10.0.0.5", "::ffff:127.0.0.1"} {
		ip := netip.MustParseAddr(badIP)
		res.fn = func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{ip}, nil
		}
		if _, err := dialer.DialContext(ctx, "tcp", "api.example.org:443"); !errors.Is(err, kernel.ErrSSRFBlocked) {
			t.Fatalf("resolver returned %s: expected ErrSSRFBlocked, got %v", badIP, err)
		}
	}

	// Canceled context propagates cleanly through resolver and raw dialer.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	res.fn = func(callCtx context.Context, _, _ string) ([]netip.Addr, error) {
		return nil, callCtx.Err()
	}
	if _, err := dialer.DialContext(canceledCtx, "tcp", "api.example.org:443"); !errors.Is(err, kernel.ErrNetworkDenied) {
		t.Fatalf("canceled ctx during DNS lookup: expected ErrNetworkDenied, got %v", err)
	}
	if _, err := dialer.DialContext(canceledCtx, "tcp", "93.184.216.34:443"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx during raw dial: expected context.Canceled, got %v", err)
	}
}

func TestHTTPClientNegativeRedirectsHeadersAndBodyLimits(t *testing.T) {
	ctx := context.Background()

	// NewHTTPClient nil dialer.
	if _, err := NewHTTPClient(nil, time.Second, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewHTTPClient(nil): expected ErrInvalidConfig, got %v", err)
	}

	// Server B receives cross-port redirects and echoes sensitive vs non-sensitive headers.
	var srvBHeaders http.Header
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvBHeaders = r.Header.Clone()
		w.Header().Set("X-Server", "B")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("reached-B"))
	}))
	defer srvB.Close()

	var srvARedirectTarget string
	var srvAReceivedBody string
	var srvAHeaders http.Header
	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			srvAHeaders = r.Header.Clone()
			buf := make([]byte, 64)
			n, _ := r.Body.Read(buf)
			srvAReceivedBody = string(buf[:n])
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/same-host-hop":
			http.Redirect(w, r, "/echo", http.StatusFound)
		case "/redir":
			http.Redirect(w, r, srvARedirectTarget, http.StatusFound)
		case "/broken-body":
			// Advertise 100 bytes then abruptly drop the TCP connection mid-body.
			hj, ok := w.(http.Hijacker)
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
			_ = rw.Flush()
			_ = conn.Close()
		}
	}))
	defer srvA.Close()

	hostA, portA := splitServerHostPort(t, srvA)
	hostB, portB := splitServerHostPort(t, srvB)

	dialer, err := NewDialer(Policy{
		Mode:                 kernel.NetworkModeNone,
		AllowPrivateExplicit: true,
		ExplicitEndpoints: []Endpoint{
			{Host: hostA, Port: portA},
			{Host: hostB, Port: portB},
		},
		RejectRedirects:  false,
		MaxRedirects:     2,
		MaxRequestBytes:  16,
		MaxResponseBytes: 64,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify timeout<=0 default, TLS MinVersion clamping (TLS 1.0 -> TLS 1.2), and StandardClient().
	client, err := NewHTTPClient(dialer, 0, &tls.Config{MinVersion: tls.VersionTLS10})
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	stdClient := client.StandardClient()
	if stdClient == nil {
		t.Fatal("StandardClient returned nil")
	}
	tr := stdClient.Transport.(*http.Transport)
	if tr.Proxy != nil {
		t.Fatal("http.Transport.Proxy must be nil to prevent proxy bypasses")
	}
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("TLS MinVersion not clamped to TLS 1.2: got 0x%x", tr.TLSClientConfig.MinVersion)
	}

	// Disallowed HTTP methods.
	for _, m := range []string{"", "CONNECT", "TRACE", "INVALID"} {
		if _, err := client.DoBounded(ctx, HTTPRequest{Method: m, URL: srvA.URL + "/echo"}); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("method %q: expected ErrInvalidInput, got %v", m, err)
		}
	}

	// Request body exceeding MaxRequestBytes.
	if _, err := client.DoBounded(ctx, HTTPRequest{
		Method: http.MethodPost,
		URL:    srvA.URL + "/echo",
		Body:   []byte(strings.Repeat("x", 17)),
	}); !errors.Is(err, kernel.ErrQuotaExceeded) {
		t.Fatalf("oversized request body: expected ErrQuotaExceeded, got %v", err)
	}

	// Valid POST with headers and body.
	resp, err := client.DoBounded(ctx, HTTPRequest{
		Method:  http.MethodPost,
		URL:     srvA.URL + "/echo",
		Headers: map[string]string{"X-Trace": "t-1"},
		Body:    []byte("hello"),
	})
	if err != nil || resp.StatusCode != http.StatusOK || srvAReceivedBody != "hello" || srvAHeaders.Get("X-Trace") != "t-1" {
		t.Fatalf("POST /echo failed: resp=%+v body=%q err=%v", resp, srvAReceivedBody, err)
	}

	// Malformed URLs, disallowed schemes, userinfo credentials, and invalid ports.
	urlCases := []struct {
		raw  string
		want error
	}{
		{"", kernel.ErrInvalidInput},
		{"://bad", kernel.ErrInvalidInput},
		{"http://", kernel.ErrInvalidInput},
		{"ftp://127.0.0.1:21/file", kernel.ErrNetworkDenied},
		{"file:///etc/passwd", kernel.ErrInvalidInput},
		{"http://user:pass@" + net.JoinHostPort(hostA, strconv.Itoa(int(portA))) + "/echo", kernel.ErrInvalidInput},
		{"http://127.0.0.1:0/echo", kernel.ErrInvalidInput},
		{"http://127.0.0.1:70000/echo", kernel.ErrInvalidInput},
	}
	for _, tc := range urlCases {
		if _, err := client.DoBounded(ctx, HTTPRequest{Method: http.MethodGet, URL: tc.raw}); !errors.Is(err, tc.want) {
			t.Fatalf("URL %q: got %v, want %v", tc.raw, err, tc.want)
		}
	}

	// urlHostPort default port resolution and missing hostname.
	if _, port, err := urlHostPort(&url.URL{Scheme: "https", Host: "example.org"}); err != nil || port != 443 {
		t.Fatalf("https default port: port=%d err=%v", port, err)
	}
	if _, port, err := urlHostPort(&url.URL{Scheme: "http", Host: "example.org"}); err != nil || port != 80 {
		t.Fatalf("http default port: port=%d err=%v", port, err)
	}
	if _, _, err := urlHostPort(&url.URL{Scheme: "http", Host: ":80"}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("missing hostname: expected ErrInvalidInput, got %v", err)
	}

	// Broken response body mid-stream triggers ErrNetworkDenied.
	if _, err := client.DoBounded(ctx, HTTPRequest{Method: http.MethodGet, URL: srvA.URL + "/broken-body"}); !errors.Is(err, kernel.ErrNetworkDenied) {
		t.Fatalf("truncated TCP body: expected ErrNetworkDenied, got %v", err)
	}

	// Redirect hop cap exceeded (MaxRedirects=2).
	if _, err := client.DoBounded(ctx, HTTPRequest{Method: http.MethodGet, URL: srvA.URL + "/loop"}); !errors.Is(err, kernel.ErrRedirectBlocked) {
		t.Fatalf("redirect loop: expected ErrRedirectBlocked, got %v", err)
	}

	// Redirect to forbidden scheme / URL with userinfo -> ErrRedirectBlocked.
	srvARedirectTarget = "ftp://127.0.0.1:21/secret"
	if _, err := client.DoBounded(ctx, HTTPRequest{Method: http.MethodGet, URL: srvA.URL + "/redir"}); !errors.Is(err, kernel.ErrRedirectBlocked) {
		t.Fatalf("redirect to ftp scheme: expected ErrRedirectBlocked, got %v", err)
	}
	srvARedirectTarget = "http://admin:pass@" + net.JoinHostPort(hostB, strconv.Itoa(int(portB))) + "/"
	if _, err := client.DoBounded(ctx, HTTPRequest{Method: http.MethodGet, URL: srvA.URL + "/redir"}); !errors.Is(err, kernel.ErrRedirectBlocked) {
		t.Fatalf("redirect with userinfo: expected ErrRedirectBlocked, got %v", err)
	}

	// Same-host redirect preserves headers and succeeds.
	sameResp, err := client.DoBounded(ctx, HTTPRequest{
		Method:  http.MethodGet,
		URL:     srvA.URL + "/same-host-hop",
		Headers: map[string]string{"Authorization": "Bearer same-host", "X-Trace": "same"},
	})
	if err != nil || sameResp.StatusCode != http.StatusOK || srvAHeaders.Get("Authorization") != "Bearer same-host" {
		t.Fatalf("same-host redirect failed: resp=%+v hdr=%+v err=%v", sameResp, srvAHeaders, err)
	}

	// Cross-port redirect to explicitly allowed server B MUST strip all sensitive credential headers.
	srvARedirectTarget = srvB.URL + "/landing"
	crossResp, err := client.DoBounded(ctx, HTTPRequest{
		Method: http.MethodGet,
		URL:    srvA.URL + "/redir",
		Headers: map[string]string{
			"Authorization":       "Bearer leak-me-not",
			"Proxy-Authorization": "Basic leak-me-not",
			"Cookie":              "sid=secret",
			"X-Api-Key":           "secret-key",
			"X-Trace":             "keep-me",
		},
	})
	if err != nil || crossResp.StatusCode != http.StatusOK || string(crossResp.Body) != "reached-B" {
		t.Fatalf("cross-port allowed redirect failed: resp=%+v err=%v", crossResp, err)
	}
	for _, sensitive := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key"} {
		if got := srvBHeaders.Get(sensitive); got != "" {
			t.Fatalf("cross-origin redirect leaked header %s=%q", sensitive, got)
		}
	}
	if srvBHeaders.Get("X-Trace") != "keep-me" {
		t.Fatalf("non-sensitive header X-Trace was lost: %+v", srvBHeaders)
	}
}

func TestProbeNegativePaths(t *testing.T) {
	ctx := context.Background()

	// Nil dialer fails closed.
	if _, err := TCPProbe(ctx, nil, "127.0.0.1", 80, time.Second); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("TCPProbe(nil): expected ErrInvalidConfig, got %v", err)
	}
	if _, err := TLSProbe(ctx, nil, "127.0.0.1", 443, time.Second, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("TLSProbe(nil): expected ErrInvalidConfig, got %v", err)
	}

	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer plainSrv.Close()
	host, port := splitServerHostPort(t, plainSrv)

	// Disabled TLSProbe fails closed.
	dDisabled, err := NewDialer(Policy{
		AirgapMode:           true,
		AllowPrivateExplicit: true,
		ExplicitEndpoints:    []Endpoint{{Host: host, Port: port}},
		AllowTCPProbe:        false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TLSProbe(ctx, dDisabled, host, port, time.Second, nil); !errors.Is(err, kernel.ErrNetworkDenied) {
		t.Fatalf("disabled TLSProbe: expected ErrNetworkDenied, got %v", err)
	}

	// Enabled dialer: test timeout<=0 defaults, dial error, and TLS handshake failure on plain HTTP server.
	dEnabled, err := NewDialer(Policy{
		AirgapMode:           true,
		AllowPrivateExplicit: true,
		ExplicitEndpoints:    []Endpoint{{Host: host, Port: port}},
		AllowTCPProbe:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := TCPProbe(ctx, dEnabled, host, port, 0); err != nil || !res.Reachable {
		t.Fatalf("TCPProbe(default timeout): res=%+v err=%v", res, err)
	}
	if _, err := TLSProbe(ctx, dEnabled, host, port+1, 0, nil); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("TLSProbe on non-allowlisted port: expected ErrAirgapViolation, got %v", err)
	}
	if res, err := TLSProbe(ctx, dEnabled, host, port, 0, nil); err == nil || res.Reachable {
		t.Fatalf("TLSProbe against plain HTTP server must fail handshake: res=%+v err=%v", res, err)
	}

	// TCPProbe propagating conn.Close error.
	closeBoom := errors.New("simulated close failure")
	dCloseErr, err := NewDialer(Policy{
		AirgapMode:           true,
		AllowPrivateExplicit: true,
		ExplicitEndpoints:    []Endpoint{{Host: "127.0.0.1", Port: 9999}},
		AllowTCPProbe:        true,
	}, WithRawDialFunc(func(context.Context, string, string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return &closeErrConn{Conn: c1, closeErr: closeBoom}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	res, err := TCPProbe(ctx, dCloseErr, "127.0.0.1", 9999, time.Second)
	if !errors.Is(err, closeBoom) || !res.Reachable {
		t.Fatalf("TCPProbe close error mismatch: res=%+v err=%v", res, err)
	}
}
