package netshield_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vraxter/core/internal/netshield"
	"github.com/vraxter/core/pkg/kernel"
)

type spyResolver struct {
	calls atomic.Int64
	mu    sync.Mutex
	seq   [][]netip.Addr
	idx   int
}

func (r *spyResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	r.calls.Add(1)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.seq) == 0 {
		return nil, errors.New("unexpected DNS lookup")
	}
	pos := r.idx
	if pos >= len(r.seq) {
		pos = len(r.seq) - 1
	}
	r.idx++
	return r.seq[pos], nil
}

func hostAndPortFromServer(t *testing.T, srv *httptest.Server) (string, uint16) {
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

func TestAdversarialAirgapZeroDNSAndExplicitLocalEndpoint(t *testing.T) {
	ctx := context.Background()

	allowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer allowedSrv.Close()

	neighborSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"secret":"neighbor"}`))
	}))
	defer neighborSrv.Close()

	hostA, portA := hostAndPortFromServer(t, allowedSrv)
	hostB, portB := hostAndPortFromServer(t, neighborSrv)

	spyDNS := &spyResolver{}
	dialer, err := netshield.NewDialer(netshield.Policy{
		AirgapMode:           true,
		Mode:                 kernel.NetworkModeNone,
		AllowPrivateExplicit: true,
		ExplicitEndpoints:    []netshield.Endpoint{{Host: hostA, Port: portA}},
		RejectRedirects:      true,
		MaxResponseBytes:     1024,
	}, netshield.WithResolver(spyDNS))
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	client, err := netshield.NewHTTPClient(dialer, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}

	// Allowed exact literal ip:port works with 0 DNS calls.
	resp, err := client.DoBounded(ctx, netshield.HTTPRequest{
		Method: http.MethodGet,
		URL:    allowedSrv.URL + "/v1/models",
	})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("explicit airgap endpoint failed: status=%d err=%v", resp.StatusCode, err)
	}
	if spyDNS.calls.Load() != 0 {
		t.Fatalf("expected 0 DNS calls on explicit literal IP, got %d", spyDNS.calls.Load())
	}

	// Domain attempt (external OR localhost hostname) must fail in memory with 0 DNS calls.
	domainCases := []string{
		"https://example.com:443/data",
		"http://localhost:" + strconv.Itoa(int(portA)) + "/v1/models",
		"http://vllm.local:" + strconv.Itoa(int(portA)) + "/v1/models",
	}
	for _, u := range domainCases {
		if _, err := client.DoBounded(ctx, netshield.HTTPRequest{Method: http.MethodGet, URL: u}); !errors.Is(err, kernel.ErrAirgapViolation) {
			t.Fatalf("domain %q in AirgapMode must fail with ErrAirgapViolation, got %v", u, err)
		}
	}

	// Public routable IP blocked in memory with 0 DNS calls.
	if _, err := dialer.DialContext(ctx, "tcp", "1.1.1.1:443"); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("public IP in AirgapMode must fail with ErrAirgapViolation, got %v", err)
	}

	// Neighbor loopback port blocked with 0 DNS calls.
	if _, err := client.DoBounded(ctx, netshield.HTTPRequest{
		Method: http.MethodGet,
		URL:    "http://" + net.JoinHostPort(hostB, strconv.Itoa(int(portB))) + "/",
	}); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("neighbor loopback port must fail with ErrAirgapViolation, got %v", err)
	}

	// Cloud IMDS (IPv4 and IPv4-mapped IPv6) unconditionally blocked.
	for _, imds := range []string{"169.254.169.254:80", "[::ffff:169.254.169.254]:80", "[fd00:ec2::254]:80", "100.100.100.200:80"} {
		if _, err := dialer.DialContext(ctx, "tcp", imds); !errors.Is(err, kernel.ErrSSRFBlocked) {
			t.Fatalf("Cloud IMDS %q must fail with ErrSSRFBlocked, got %v", imds, err)
		}
	}

	if spyDNS.calls.Load() != 0 {
		t.Fatalf("AirgapMode MUST invoke DNS resolver 0 times, got %d calls", spyDNS.calls.Load())
	}
}

func TestAdversarialProcessAirgapLockdown(t *testing.T) {
	restore := netshield.EnforceProcessAirgap()
	defer restore()

	if _, err := http.Get("https://example.com"); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("http.Get after EnforceProcessAirgap must fail with ErrAirgapViolation, got %v", err)
	}
	if _, err := http.DefaultClient.Get("http://127.0.0.1:8080"); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("http.DefaultClient.Get after EnforceProcessAirgap must fail with ErrAirgapViolation, got %v", err)
	}
}

func TestAdversarialSSRFAndDNSRebinding(t *testing.T) {
	ctx := context.Background()

	t.Run("dns_rebinding_alternating_public_to_private_imds_v4in6", func(t *testing.T) {
		rebindingDNS := &spyResolver{
			seq: [][]netip.Addr{
				{netip.MustParseAddr("93.184.216.34")},
				{netip.MustParseAddr("127.0.0.1")},
				{netip.MustParseAddr("169.254.169.254")},
				{netip.MustParseAddr("::ffff:127.0.0.1")},
			},
		}
		var dialedAddrs []string
		dialer, err := netshield.NewDialer(netshield.Policy{
			Mode:           kernel.NetworkModeAllowlist,
			AllowedDomains: []string{"rebind.example.org"},
			AllowedPorts:   []uint16{443},
		},
			netshield.WithResolver(rebindingDNS),
			netshield.WithRawDialFunc(func(_ context.Context, _, addr string) (net.Conn, error) {
				dialedAddrs = append(dialedAddrs, addr)
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			}),
		)
		if err != nil {
			t.Fatalf("NewDialer: %v", err)
		}

		// 1st dial resolves public IP and dials the exact pinned literal IP.
		conn, err := dialer.DialContext(ctx, "tcp", "rebind.example.org:443")
		if err != nil {
			t.Fatalf("1st legitimate dial failed: %v", err)
		}
		_ = conn.Close()
		if len(dialedAddrs) != 1 || dialedAddrs[0] != "93.184.216.34:443" {
			t.Fatalf("expected pinned dial to 93.184.216.34:443, got %v", dialedAddrs)
		}

		// 2nd, 3rd, and 4th dials flip to loopback, IMDS, and IPv4-mapped IPv6 loopback -> all blocked!
		for attempt := 2; attempt <= 4; attempt++ {
			if _, err := dialer.DialContext(ctx, "tcp", "rebind.example.org:443"); !errors.Is(err, kernel.ErrDNSRebindingDetected) {
				t.Fatalf("rebinding attempt #%d must fail with ErrDNSRebindingDetected, got %v", attempt, err)
			}
		}
		if len(dialedAddrs) != 1 {
			t.Fatalf("raw dialer must NEVER be invoked on rebinding attempts; dialed=%v", dialedAddrs)
		}
	})

	t.Run("dual_A_record_smuggling_blocked", func(t *testing.T) {
		smuggleDNS := &spyResolver{
			seq: [][]netip.Addr{
				{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("127.0.0.1")},
			},
		}
		dialCount := 0
		dialer, err := netshield.NewDialer(netshield.Policy{
			Mode:           kernel.NetworkModeAllowlist,
			AllowedDomains: []string{"dual.example.org"},
			AllowedPorts:   []uint16{443},
		},
			netshield.WithResolver(smuggleDNS),
			netshield.WithRawDialFunc(func(_ context.Context, _, _ string) (net.Conn, error) {
				dialCount++
				return nil, errors.New("must never dial")
			}),
		)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dialer.DialContext(ctx, "tcp", "dual.example.org:443"); !errors.Is(err, kernel.ErrSSRFBlocked) {
			t.Fatalf("dual A-record containing 127.0.0.1 must fail with ErrSSRFBlocked, got %v", err)
		}
		if dialCount != 0 {
			t.Fatal("raw dial must not be invoked when any resolved IP is forbidden")
		}
	})
}

func TestAdversarialRedirectSSRFAndResponseQuota(t *testing.T) {
	ctx := context.Background()

	neighborSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("should-never-reach-neighbor"))
	}))
	defer neighborSrv.Close()

	var redirectTarget string
	vllmMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			_, _ = w.Write([]byte(strings.Repeat("A", 2048)))
			return
		}
		http.Redirect(w, r, redirectTarget, http.StatusFound)
	}))
	defer vllmMock.Close()

	hostA, portA := hostAndPortFromServer(t, vllmMock)

	// 1. RejectRedirects=true blocks any 302 from the mock vLLM endpoint.
	dStrict, err := netshield.NewDialer(netshield.Policy{
		Mode:                 kernel.NetworkModeNone,
		AllowPrivateExplicit: true,
		ExplicitEndpoints:    []netshield.Endpoint{{Host: hostA, Port: portA}},
		RejectRedirects:      true,
		MaxResponseBytes:     512,
	})
	if err != nil {
		t.Fatal(err)
	}
	cStrict, err := netshield.NewHTTPClient(dStrict, 5*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}

	redirectTarget = "http://169.254.169.254/latest/meta-data/"
	if _, err := cStrict.DoBounded(ctx, netshield.HTTPRequest{Method: http.MethodGet, URL: vllmMock.URL + "/redir"}); !errors.Is(err, kernel.ErrRedirectBlocked) {
		t.Fatalf("expected ErrRedirectBlocked with RejectRedirects=true, got %v", err)
	}

	// Response body quota cap enforced.
	if _, err := cStrict.DoBounded(ctx, netshield.HTTPRequest{Method: http.MethodGet, URL: vllmMock.URL + "/big"}); !errors.Is(err, kernel.ErrQuotaExceeded) {
		t.Fatalf("oversized HTTP response must fail with ErrQuotaExceeded, got %v", err)
	}

	// 2. Even with RejectRedirects=false, revalidation blocks 302 -> IMDS and 302 -> neighbor loopback port.
	dFollow, err := netshield.NewDialer(netshield.Policy{
		Mode:                 kernel.NetworkModeNone,
		AllowPrivateExplicit: true,
		ExplicitEndpoints:    []netshield.Endpoint{{Host: hostA, Port: portA}},
		RejectRedirects:      false,
	})
	if err != nil {
		t.Fatal(err)
	}
	cFollow, err := netshield.NewHTTPClient(dFollow, 5*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}

	redirectTarget = "http://169.254.169.254/latest/meta-data/"
	if _, err := cFollow.DoBounded(ctx, netshield.HTTPRequest{Method: http.MethodGet, URL: vllmMock.URL + "/redir"}); !errors.Is(err, kernel.ErrSSRFBlocked) {
		t.Fatalf("302 redirect to IMDS must fail with ErrSSRFBlocked, got %v", err)
	}
	redirectTarget = neighborSrv.URL + "/secret"
	if _, err := cFollow.DoBounded(ctx, netshield.HTTPRequest{Method: http.MethodGet, URL: vllmMock.URL + "/redir"}); !errors.Is(err, kernel.ErrNetworkDenied) {
		t.Fatalf("302 redirect to neighbor loopback port must fail with ErrNetworkDenied, got %v", err)
	}
}

func TestTCPAndTLSProbeBounded(t *testing.T) {
	ctx := context.Background()

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	host, port := hostAndPortFromServer(t, tlsSrv)

	// Disabled probe fails closed.
	dDisabled, err := netshield.NewDialer(netshield.Policy{
		AirgapMode:           true,
		AllowPrivateExplicit: true,
		ExplicitEndpoints:    []netshield.Endpoint{{Host: host, Port: port}},
		AllowTCPProbe:        false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := netshield.TCPProbe(ctx, dDisabled, host, port, time.Second); !errors.Is(err, kernel.ErrNetworkDenied) {
		t.Fatalf("disabled TCPProbe must fail with ErrNetworkDenied, got %v", err)
	}

	// Enabled probe succeeds on explicit endpoint and fails on neighbor port.
	dEnabled, err := netshield.NewDialer(netshield.Policy{
		AirgapMode:           true,
		AllowPrivateExplicit: true,
		ExplicitEndpoints:    []netshield.Endpoint{{Host: host, Port: port}},
		AllowTCPProbe:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	tcpRes, err := netshield.TCPProbe(ctx, dEnabled, host, port, 2*time.Second)
	if err != nil || !tcpRes.Reachable {
		t.Fatalf("expected reachable TCPProbe, got res=%+v err=%v", tcpRes, err)
	}
	tlsRes, err := netshield.TLSProbe(ctx, dEnabled, host, port, 2*time.Second, tlsSrv.Client().Transport.(*http.Transport).TLSClientConfig)
	if err != nil || !tlsRes.Reachable || tlsRes.TLSVersion == "" {
		t.Fatalf("expected reachable TLSProbe, got res=%+v err=%v", tlsRes, err)
	}
	if _, err := netshield.TCPProbe(ctx, dEnabled, host, port+1, time.Second); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("probe to non-allowlisted port must fail with ErrAirgapViolation, got %v", err)
	}
}

func TestHardeningIPv6ZoneIDAndTransitionRangeSSRFBlocked(t *testing.T) {
	imdsZone := netip.MustParseAddr("fd00:ec2::254%eth0")
	if !netshield.IsCloudIMDS(imdsZone) {
		t.Fatal("IsCloudIMDS must classify zone-qualified AWS IPv6 IMDS")
	}
	if !netshield.IsCloudIMDSHost("fd00:ec2::254%eth0") || !netshield.IsCloudIMDSHost("fd00:ec2::254") {
		t.Fatal("IsCloudIMDSHost must block fd00:ec2::254 with or without zone")
	}
	if netshield.IsPrivateOrLoopback(imdsZone) {
		t.Fatal("IsPrivateOrLoopback must reject zone-qualified IMDS address")
	}
	if !netshield.IsForbiddenByDefault(imdsZone) {
		t.Fatal("IsForbiddenByDefault must reject zone-qualified addresses")
	}
	if netshield.IsPrivateOrLoopback(netip.MustParseAddr("fe80::1%eth0")) || netshield.IsPrivateOrLoopback(netip.MustParseAddr("fd12::1%eth0")) {
		t.Fatal("IsPrivateOrLoopback must reject any IPv6 zone-qualified address")
	}

	// Policy.Validate, ValidateAirgapTarget, AuthorizeHostPort, ValidateResolvedIPs MUST all reject zone IDs fail-closed.
	polBad := netshield.Policy{
		AirgapMode:           true,
		Mode:                 kernel.NetworkModeNone,
		ExplicitEndpoints:    []netshield.Endpoint{{Host: "fd00:ec2::254%eth0", Port: 80}},
		AllowPrivateExplicit: true,
	}
	if err := polBad.Validate(); !errors.Is(err, kernel.ErrSSRFBlocked) {
		t.Fatalf("Policy.Validate zone IMDS expected ErrSSRFBlocked, got %v", err)
	}
	polBadULA := netshield.Policy{
		AirgapMode:           true,
		Mode:                 kernel.NetworkModeNone,
		ExplicitEndpoints:    []netshield.Endpoint{{Host: "fd12::1%eth0", Port: 80}},
		AllowPrivateExplicit: true,
	}
	if err := polBadULA.Validate(); !errors.Is(err, kernel.ErrSSRFBlocked) {
		t.Fatalf("Policy.Validate zone ULA expected ErrSSRFBlocked, got %v", err)
	}
	polAirgap := netshield.Policy{AirgapMode: true, Mode: kernel.NetworkModeNone, AllowPrivateExplicit: true}
	if _, err := polAirgap.ValidateAirgapTarget("[fd00:ec2::254%eth0]:80"); !errors.Is(err, kernel.ErrSSRFBlocked) {
		t.Fatalf("ValidateAirgapTarget zone IMDS expected ErrSSRFBlocked, got %v", err)
	}
	polStd := netshield.Policy{Mode: kernel.NetworkModeAllowlist, AllowedPorts: []uint16{80}}
	if _, err := polStd.AuthorizeHostPort("fd12::1%eth0", 80); !errors.Is(err, kernel.ErrSSRFBlocked) {
		t.Fatalf("AuthorizeHostPort zone IPv6 expected ErrSSRFBlocked, got %v", err)
	}
	if _, err := polStd.ValidateResolvedIPs("example.com", 443, []netip.Addr{imdsZone}, false); !errors.Is(err, kernel.ErrSSRFBlocked) {
		t.Fatalf("ValidateResolvedIPs zone IPv6 expected ErrSSRFBlocked, got %v", err)
	}

	// IPv6 transition, tunneling, and deprecated ranges must be blocked by default.
	for _, raw := range []string{
		"64:ff9b::169.254.169.254",
		"64:ff9b:1::1",
		"::ffff:0:127.0.0.1",
		"2002:a00:1::1",
		"2001:0::1",
		"100::1",
		"fec0::1",
	} {
		addr := netip.MustParseAddr(raw)
		if !netshield.IsForbiddenByDefault(addr) {
			t.Fatalf("IsForbiddenByDefault(%s) = false, want true", raw)
		}
	}
}
