package netshield

import (
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

const defaultProbeTimeout = 5 * time.Second

// ProbeResult captures sanitized metadata from a bounded TCP or TLS probe.
type ProbeResult struct {
	Reachable   bool          `json:"reachable"`
	RemoteAddr  string        `json:"remote_addr,omitempty"`
	Latency     time.Duration `json:"latency"`
	TLSVersion  string        `json:"tls_version,omitempty"`
	PeerSubject string        `json:"peer_subject,omitempty"`
	NotAfter    *time.Time    `json:"not_after,omitempty"`
}

// TCPProbe tests TCP reachability strictly through the netshield Dialer.
func TCPProbe(ctx context.Context, dialer *Dialer, host string, port uint16, timeout time.Duration) (ProbeResult, error) {
	if dialer == nil {
		return ProbeResult{}, kernel.WrapError(kernel.ErrInvalidConfig, "TCPProbe", "dialer is required")
	}
	if !dialer.Policy().AllowTCPProbe {
		return ProbeResult{}, kernel.WrapError(kernel.ErrNetworkDenied, "TCPProbe", "tcp_probe is disabled by policy")
	}
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	conn, err := dialer.DialContext(probeCtx, "tcp", target)
	if err != nil {
		return ProbeResult{Latency: time.Since(start)}, err
	}
	remote := ""
	if conn.RemoteAddr() != nil {
		remote = conn.RemoteAddr().String()
	}
	closeErr := conn.Close()
	if closeErr != nil {
		return ProbeResult{Reachable: true, RemoteAddr: remote, Latency: time.Since(start)}, closeErr
	}
	return ProbeResult{
		Reachable:  true,
		RemoteAddr: remote,
		Latency:    time.Since(start),
	}, nil
}

// TLSProbe performs a bounded TCP dial + TLS handshake through netshield,
// returning sanitized certificate metadata without reading application payloads.
func TLSProbe(ctx context.Context, dialer *Dialer, host string, port uint16, timeout time.Duration, tlsCfg *tls.Config) (ProbeResult, error) {
	if dialer == nil {
		return ProbeResult{}, kernel.WrapError(kernel.ErrInvalidConfig, "TLSProbe", "dialer is required")
	}
	if !dialer.Policy().AllowTCPProbe {
		return ProbeResult{}, kernel.WrapError(kernel.ErrNetworkDenied, "TLSProbe", "tls_probe is disabled by policy")
	}
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	rawConn, err := dialer.DialContext(probeCtx, "tcp", target)
	if err != nil {
		return ProbeResult{Latency: time.Since(start)}, err
	}
	defer rawConn.Close()

	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if tlsCfg != nil {
		cfg = tlsCfg.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
	}

	tlsConn := tls.Client(rawConn, cfg)
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		return ProbeResult{Latency: time.Since(start)}, err
	}
	state := tlsConn.ConnectionState()
	res := ProbeResult{
		Reachable:  true,
		Latency:    time.Since(start),
		TLSVersion: tls.VersionName(state.Version),
	}
	if rawConn.RemoteAddr() != nil {
		res.RemoteAddr = rawConn.RemoteAddr().String()
	}
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		res.PeerSubject = leaf.Subject.CommonName
		exp := leaf.NotAfter.UTC()
		res.NotAfter = &exp
	}
	return res, nil
}
