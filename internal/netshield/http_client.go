package netshield

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

const defaultHTTPTimeout = 15 * time.Second

// HTTPRequest defines a bounded outbound HTTP request executed through netshield.
type HTTPRequest struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    []byte
}

// HTTPResponse captures a size-bounded outbound HTTP response.
type HTTPResponse struct {
	StatusCode int
	Headers    map[string]string
	Body       []byte
}

// HTTPClient wraps a hardened *http.Client backed strictly by a netshield Dialer.
type HTTPClient struct {
	policy Policy
	dialer *Dialer
	client *http.Client
}

// NewHTTPClient constructs an anti-SSRF HTTP client with Proxy disabled,
// DNS-pinned dialing, TLS >= 1.2 (or custom TLS config), and redirect controls.
func NewHTTPClient(dialer *Dialer, timeout time.Duration, tlsCfg *tls.Config) (*HTTPClient, error) {
	if dialer == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewHTTPClient", "netshield dialer is required")
	}
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	pol := dialer.Policy()
	if pol.MaxRequestBytes <= 0 {
		pol.MaxRequestBytes = DefaultMaxRequestBytes
	}
	if pol.MaxResponseBytes <= 0 {
		pol.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if pol.MaxRedirects <= 0 {
		pol.MaxRedirects = DefaultMaxRedirects
	}

	effectiveTLS := &tls.Config{MinVersion: tls.VersionTLS12}
	if tlsCfg != nil {
		effectiveTLS = tlsCfg.Clone()
		if effectiveTLS.MinVersion < tls.VersionTLS12 {
			effectiveTLS.MinVersion = tls.VersionTLS12
		}
	}

	transport := &http.Transport{
		Proxy:                 nil, // Prevent HTTP_PROXY/HTTPS_PROXY bypasses.
		DialContext:           dialer.DialContext,
		TLSClientConfig:       effectiveTLS,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: time.Second,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
	}

	hc := &HTTPClient{
		policy: pol,
		dialer: dialer,
	}
	hc.client = &http.Client{
		Transport:     transport,
		Timeout:       timeout,
		CheckRedirect: hc.checkRedirect,
	}
	return hc, nil
}

// StandardClient returns the underlying hardened *http.Client (used by internal/llm).
func (c *HTTPClient) StandardClient() *http.Client {
	return c.client
}

// DoBounded executes an HTTP request enforcing request/response byte limits,
// URL validation, DNS pinning, and redirect safety.
func (c *HTTPClient) DoBounded(ctx context.Context, req HTTPRequest) (HTTPResponse, error) {
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if !isAllowedHTTPMethod(method) {
		return HTTPResponse{}, kernel.WrapError(kernel.ErrInvalidInput, "HTTPClient.DoBounded", "unsupported HTTP method: "+method)
	}
	if int64(len(req.Body)) > c.policy.MaxRequestBytes {
		return HTTPResponse{}, kernel.WrapError(kernel.ErrQuotaExceeded, "HTTPClient.DoBounded", "request body exceeds max_request_bytes")
	}
	parsedURL, err := validateHTTPURL(req.URL)
	if err != nil {
		return HTTPResponse{}, err
	}
	if err := c.precheckURL(parsedURL); err != nil {
		return HTTPResponse{}, err
	}

	var bodyReader io.Reader
	if len(req.Body) > 0 {
		bodyReader = bytes.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, parsedURL.String(), bodyReader)
	if err != nil {
		return HTTPResponse{}, kernel.WrapError(kernel.ErrInvalidInput, "HTTPClient.DoBounded", "failed to construct HTTP request")
	}
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}

	resp, err := c.client.Do(httpReq)
	if err != nil {
		return HTTPResponse{}, err
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, c.policy.MaxResponseBytes+1)
	bodyBytes, err := io.ReadAll(limited)
	if err != nil {
		return HTTPResponse{}, kernel.WrapError(kernel.ErrNetworkDenied, "HTTPClient.DoBounded", "failed reading HTTP response")
	}
	if int64(len(bodyBytes)) > c.policy.MaxResponseBytes {
		return HTTPResponse{}, kernel.WrapError(kernel.ErrQuotaExceeded, "HTTPClient.DoBounded", "response body exceeded max_response_bytes")
	}

	headers := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		if len(vals) > 0 {
			headers[k] = strings.Join(vals, ", ")
		}
	}
	return HTTPResponse{
		StatusCode: resp.StatusCode,
		Headers:    headers,
		Body:       bodyBytes,
	}, nil
}

func (c *HTTPClient) checkRedirect(req *http.Request, via []*http.Request) error {
	if c.policy.RejectRedirects {
		return kernel.WrapError(kernel.ErrRedirectBlocked, "HTTPClient.checkRedirect", "HTTP redirects are disabled by policy")
	}
	if len(via) >= c.policy.MaxRedirects {
		return kernel.WrapError(kernel.ErrRedirectBlocked, "HTTPClient.checkRedirect", "maximum redirect hops exceeded")
	}
	if _, err := validateHTTPURL(req.URL.String()); err != nil {
		return kernel.WrapError(kernel.ErrRedirectBlocked, "HTTPClient.checkRedirect", err.Error())
	}
	if err := c.precheckURL(req.URL); err != nil {
		return err
	}
	// Strip sensitive credentials whenever a redirect crosses scheme or host:port.
	if len(via) > 0 {
		prev := via[len(via)-1].URL
		if !strings.EqualFold(prev.Scheme, req.URL.Scheme) || !strings.EqualFold(prev.Host, req.URL.Host) {
			req.Header.Del("Authorization")
			req.Header.Del("Proxy-Authorization")
			req.Header.Del("Cookie")
			req.Header.Del("X-Api-Key")
		}
	}
	return nil
}

func (c *HTTPClient) precheckURL(u *url.URL) error {
	addr, port, err := urlHostPort(u)
	if err != nil {
		return err
	}
	if c.policy.AirgapMode {
		_, err = c.policy.ValidateAirgapTarget(net.JoinHostPort(addr, strconv.Itoa(int(port))))
		return err
	}
	_, err = c.policy.AuthorizeHostPort(addr, port)
	return err
}

func validateHTTPURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, kernel.WrapError(kernel.ErrInvalidInput, "validateHTTPURL", "invalid HTTP URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, kernel.WrapError(kernel.ErrNetworkDenied, "validateHTTPURL", "only http and https schemes are permitted")
	}
	if u.User != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidInput, "validateHTTPURL", "URL userinfo credentials are forbidden")
	}
	return u, nil
}

func urlHostPort(u *url.URL) (string, uint16, error) {
	host := u.Hostname()
	if host == "" {
		return "", 0, kernel.WrapError(kernel.ErrInvalidInput, "urlHostPort", "missing hostname")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return "", 0, kernel.WrapError(kernel.ErrInvalidInput, "urlHostPort", fmt.Sprintf("invalid port %q", p))
		}
		return host, uint16(n), nil
	}
	if strings.EqualFold(u.Scheme, "https") {
		return host, 443, nil
	}
	return host, 80, nil
}

func isAllowedHTTPMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return true
	default:
		return false
	}
}
