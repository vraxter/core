package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"

	"github.com/vraxter/core/internal/netshield"
	"github.com/vraxter/core/pkg/kernel"
)

const (
	hostErrInvalidArgs   int32 = -1
	hostErrMemoryBounds  int32 = -2
	hostErrPolicyDenied  int32 = -3
	hostErrBufferTooSmall int32 = -4
	hostErrNetworkFailed int32 = -5
	maxHostRequestBytes  uint32 = 1 << 20
)

// SecretHeaderInjection binds an outbound HTTP header to a declared secret_ref
// so the host injects the secret directly into the wire request without ever
// exposing the plaintext secret to the WASM guest.
type SecretHeaderInjection struct {
	Ref    string `json:"ref"`
	Prefix string `json:"prefix,omitempty"`
}

// HostHTTPRequest is the JSON contract passed from a WASM skill to vraxter_host.http_request.
type HostHTTPRequest struct {
	Method        string                           `json:"method"`
	URL           string                           `json:"url"`
	Headers       map[string]string                `json:"headers,omitempty"`
	SecretHeaders map[string]SecretHeaderInjection `json:"secret_headers,omitempty"`
	Body          string                           `json:"body,omitempty"`
}

// HostHTTPResponse is the sanitized JSON response returned to the WASM guest.
type HostHTTPResponse struct {
	StatusCode int               `json:"status_code"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
}

// HostProbeRequest is the JSON contract for vraxter_host.tcp_probe and tls_probe.
type HostProbeRequest struct {
	Host      string `json:"host"`
	Port      uint16 `json:"port"`
	TimeoutMS int    `json:"timeout_ms,omitempty"`
}

// HostBridge routes WASM hostcalls exclusively through netshield and SecretBroker.
type HostBridge struct {
	dialer     *netshield.Dialer
	httpClient *netshield.HTTPClient
	secrets    *InvocationSecrets
}

// NewHostBridge constructs an invocation-scoped hostcall bridge.
func NewHostBridge(dialer *netshield.Dialer, httpClient *netshield.HTTPClient, secrets *InvocationSecrets) *HostBridge {
	return &HostBridge{
		dialer:     dialer,
		httpClient: httpClient,
		secrets:    secrets,
	}
}

// ExecHTTPRequest injects domain-bound secrets into outbound headers, executes
// the HTTP request via netshield, and scrubs echoed secrets from the response.
func (b *HostBridge) ExecHTTPRequest(ctx context.Context, req HostHTTPRequest) (HostHTTPResponse, error) {
	if b == nil || b.httpClient == nil {
		return HostHTTPResponse{}, kernel.WrapError(kernel.ErrNetworkDenied, "HostBridge.ExecHTTPRequest", "HTTP hostcall unavailable")
	}
	parsedURL, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || parsedURL.Hostname() == "" {
		return HostHTTPResponse{}, kernel.WrapError(kernel.ErrInvalidInput, "HostBridge.ExecHTTPRequest", "invalid request URL")
	}
	targetHost := parsedURL.Hostname()

	headers := make(map[string]string, len(req.Headers)+len(req.SecretHeaders))
	for k, v := range req.Headers {
		norm := strings.ToLower(strings.TrimSpace(k))
		if norm == "" {
			continue
		}
		headers[norm] = v
	}
	if len(req.SecretHeaders) > 0 && !strings.EqualFold(parsedURL.Scheme, "https") && !isLoopbackHost(targetHost) {
		return HostHTTPResponse{}, kernel.WrapError(kernel.ErrSecretAccessDenied, "HostBridge.ExecHTTPRequest", "secret headers require https:// for non-loopback targets")
	}
	for headerName, inj := range req.SecretHeaders {
		norm := strings.ToLower(strings.TrimSpace(headerName))
		if norm == "" {
			return HostHTTPResponse{}, kernel.WrapError(kernel.ErrInvalidInput, "HostBridge.ExecHTTPRequest", "secret header name cannot be empty")
		}
		if b.secrets == nil {
			return HostHTTPResponse{}, kernel.WrapError(kernel.ErrSecretAccessDenied, "HostBridge.ExecHTTPRequest", "SecretBroker not configured")
		}
		secretVal, zeroize, err := b.secrets.ResolveForHTTPHeader(ctx, inj.Ref, targetHost)
		if err != nil {
			return HostHTTPResponse{}, err
		}
		headers[norm] = inj.Prefix + string(secretVal)
		zeroize()
	}

	resp, err := b.httpClient.DoBounded(ctx, netshield.HTTPRequest{
		Method:  req.Method,
		URL:     req.URL,
		Headers: headers,
		Body:    []byte(req.Body),
	})
	if err != nil {
		return HostHTTPResponse{}, err
	}

	cleanBody := resp.Body
	cleanHeaders := make(map[string]string, len(resp.Headers))
	if b.secrets != nil {
		cleanBody = b.secrets.ScrubBytes(cleanBody)
		for k, v := range resp.Headers {
			cleanHeaders[k] = string(b.secrets.ScrubBytes([]byte(v)))
		}
	} else {
		for k, v := range resp.Headers {
			cleanHeaders[k] = v
		}
	}
	return HostHTTPResponse{
		StatusCode: resp.StatusCode,
		Headers:    cleanHeaders,
		Body:       string(cleanBody),
	}, nil
}

// ExecTCPProbe runs a bounded TCP probe strictly through netshield.
func (b *HostBridge) ExecTCPProbe(ctx context.Context, req HostProbeRequest) (netshield.ProbeResult, error) {
	if b == nil || b.dialer == nil {
		return netshield.ProbeResult{}, kernel.WrapError(kernel.ErrNetworkDenied, "HostBridge.ExecTCPProbe", "TCP probe unavailable")
	}
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	return netshield.TCPProbe(ctx, b.dialer, req.Host, req.Port, timeout)
}

// ExecTLSProbe runs a bounded TLS probe strictly through netshield.
func (b *HostBridge) ExecTLSProbe(ctx context.Context, req HostProbeRequest) (netshield.ProbeResult, error) {
	if b == nil || b.dialer == nil {
		return netshield.ProbeResult{}, kernel.WrapError(kernel.ErrNetworkDenied, "HostBridge.ExecTLSProbe", "TLS probe unavailable")
	}
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	return netshield.TLSProbe(ctx, b.dialer, req.Host, req.Port, timeout, nil)
}

// InstantiateHostModule exports the vraxter_host module into a wazero runtime.
func (b *HostBridge) InstantiateHostModule(ctx context.Context, rt wazero.Runtime) error {
	_, err := rt.NewHostModuleBuilder(vraxterHostModuleName).
		NewFunctionBuilder().WithFunc(b.wasmHTTPRequest).Export("http_request").
		NewFunctionBuilder().WithFunc(b.wasmTCPProbe).Export("tcp_probe").
		NewFunctionBuilder().WithFunc(b.wasmTLSProbe).Export("tls_probe").
		Instantiate(ctx)
	return err
}

func (b *HostBridge) wasmHTTPRequest(ctx context.Context, mod api.Module, reqPtr, reqLen, respPtr, respCap uint32) int32 {
	raw, code := readGuestJSON(mod, reqPtr, reqLen)
	if code < 0 {
		return code
	}
	var req HostHTTPRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return hostErrInvalidArgs
	}
	resp, err := b.ExecHTTPRequest(ctx, req)
	if err != nil {
		return classifyHostError(err)
	}
	return writeGuestJSON(mod, respPtr, respCap, resp)
}

func (b *HostBridge) wasmTCPProbe(ctx context.Context, mod api.Module, reqPtr, reqLen, respPtr, respCap uint32) int32 {
	raw, code := readGuestJSON(mod, reqPtr, reqLen)
	if code < 0 {
		return code
	}
	var req HostProbeRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return hostErrInvalidArgs
	}
	res, err := b.ExecTCPProbe(ctx, req)
	if err != nil {
		return classifyHostError(err)
	}
	return writeGuestJSON(mod, respPtr, respCap, res)
}

func (b *HostBridge) wasmTLSProbe(ctx context.Context, mod api.Module, reqPtr, reqLen, respPtr, respCap uint32) int32 {
	raw, code := readGuestJSON(mod, reqPtr, reqLen)
	if code < 0 {
		return code
	}
	var req HostProbeRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return hostErrInvalidArgs
	}
	res, err := b.ExecTLSProbe(ctx, req)
	if err != nil {
		if res.Reachable && res.VerifyError != "" {
			return writeGuestJSON(mod, respPtr, respCap, res)
		}
		return classifyHostError(err)
	}
	return writeGuestJSON(mod, respPtr, respCap, res)
}

func classifyHostError(err error) int32 {
	switch {
	case errors.Is(err, kernel.ErrInvalidInput):
		return hostErrInvalidArgs
	case errors.Is(err, kernel.ErrNetworkDenied),
		errors.Is(err, kernel.ErrAirgapViolation),
		errors.Is(err, kernel.ErrSSRFBlocked),
		errors.Is(err, kernel.ErrSecretAccessDenied):
		return hostErrPolicyDenied
	default:
		return hostErrNetworkFailed
	}
}

func readGuestJSON(mod api.Module, ptr, length uint32) ([]byte, int32) {
	if mod == nil || mod.Memory() == nil || length == 0 || length > maxHostRequestBytes {
		return nil, hostErrInvalidArgs
	}
	buf, ok := mod.Memory().Read(ptr, length)
	if !ok {
		return nil, hostErrMemoryBounds
	}
	return buf, 0
}

func writeGuestJSON(mod api.Module, ptr, capacity uint32, v any) int32 {
	data, err := json.Marshal(v)
	if err != nil {
		return hostErrNetworkFailed
	}
	if uint32(len(data)) > capacity {
		return hostErrBufferTooSmall
	}
	if !mod.Memory().Write(ptr, data) {
		return hostErrMemoryBounds
	}
	return int32(len(data))
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if strings.EqualFold(h, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.Zone() == "" && addr.Unmap().IsLoopback()
}
