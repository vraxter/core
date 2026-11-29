package netshield

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

const defaultDialTimeout = 10 * time.Second

// Resolver abstracts DNS IP resolution so adversarial tests can inject spy or
// rebinding resolvers without touching global state.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// DialFunc abstracts raw socket dialing to support deterministic unit testing
// of pinned IP dialing without external network access.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// DialerOption customizes a Dialer instance cleanly at construction time.
type DialerOption func(*Dialer)

// WithResolver injects a custom DNS resolver (never invoked under AirgapMode).
func WithResolver(r Resolver) DialerOption {
	return func(d *Dialer) {
		if r != nil {
			d.resolver = r
		}
	}
}

// WithDialTimeout overrides the underlying TCP connection timeout.
func WithDialTimeout(timeout time.Duration) DialerOption {
	return func(d *Dialer) {
		if timeout > 0 {
			d.baseDialer.Timeout = timeout
		}
	}
}

// WithRawDialFunc replaces the underlying socket dialer (for deterministic tests).
func WithRawDialFunc(fn DialFunc) DialerOption {
	return func(d *Dialer) {
		d.rawDialFn = fn
	}
}

// Dialer enforces AirgapMode (zero-DNS literal-IP-only), anti-SSRF filtering,
// and single-resolution DNS pinning before invoking connect().
type Dialer struct {
	policy     Policy
	resolver   Resolver
	baseDialer *net.Dialer
	rawDialFn  DialFunc

	mu        sync.Mutex
	seenHosts map[string]netip.Addr
}

// NewDialer validates policy and builds a hardened Dialer.
func NewDialer(policy Policy, opts ...DialerOption) (*Dialer, error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	d := &Dialer{
		policy:   policy,
		resolver: net.DefaultResolver,
		baseDialer: &net.Dialer{
			Timeout:   defaultDialTimeout,
			KeepAlive: 30 * time.Second,
		},
		seenHosts: make(map[string]netip.Addr),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(d)
		}
	}
	return d, nil
}

// Policy returns a copy of the immutable Dialer policy.
func (d *Dialer) Policy() Policy {
	return d.policy
}

// DialContext validates the destination and connects strictly to the pinned IP.
// Under AirgapMode, DNS resolution is never invoked and hostnames are rejected
// in memory prior to any connect() syscall.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if d.policy.AirgapMode {
		pinned, err := d.policy.ValidateAirgapTarget(address)
		if err != nil {
			return nil, err
		}
		return d.dialRaw(ctx, network, pinned.String())
	}

	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrNetworkDenied, "Dialer.DialContext", "invalid host:port address")
	}
	port64, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port64 == 0 {
		return nil, kernel.WrapError(kernel.ErrNetworkDenied, "Dialer.DialContext", "invalid target port")
	}
	port := uint16(port64)

	isExplicit, err := d.policy.AuthorizeHostPort(host, port)
	if err != nil {
		return nil, err
	}

	// Literal IP path: validate directly without touching DNS.
	if literalAddr, parseErr := netip.ParseAddr(host); parseErr == nil {
		pinnedIP, valErr := d.policy.ValidateResolvedIPs(host, port, []netip.Addr{literalAddr}, isExplicit)
		if valErr != nil {
			return nil, valErr
		}
		return d.dialRaw(ctx, network, net.JoinHostPort(pinnedIP.String(), portStr))
	}

	// Hostname path: resolve ONCE, validate EVERY IP, then dial the pinned literal IP.
	addrs, err := d.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrNetworkDenied, "Dialer.DialContext", "DNS resolution failed: "+err.Error())
	}
	pinnedIP, valErr := d.policy.ValidateResolvedIPs(host, port, addrs, isExplicit)
	if valErr != nil {
		if d.hasSeenHost(host) {
			return nil, kernel.WrapError(
				kernel.ErrDNSRebindingDetected,
				"Dialer.DialContext",
				"hostname "+normalizeHost(host)+" rebound to forbidden IP",
			)
		}
		return nil, valErr
	}
	d.recordSeenHost(host, pinnedIP)
	return d.dialRaw(ctx, network, net.JoinHostPort(pinnedIP.String(), portStr))
}

func (d *Dialer) dialRaw(ctx context.Context, network, pinnedAddress string) (net.Conn, error) {
	if d.rawDialFn != nil {
		return d.rawDialFn(ctx, network, pinnedAddress)
	}
	return d.baseDialer.DialContext(ctx, network, pinnedAddress)
}

func (d *Dialer) hasSeenHost(host string) bool {
	key := normalizeHost(host)
	d.mu.Lock()
	_, ok := d.seenHosts[key]
	d.mu.Unlock()
	return ok
}

func (d *Dialer) recordSeenHost(host string, ip netip.Addr) {
	key := normalizeHost(host)
	d.mu.Lock()
	d.seenHosts[key] = ip
	d.mu.Unlock()
}
