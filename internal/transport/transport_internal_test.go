package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type stubAuditAppender struct {
	entries []kernel.AuditEntryInput
	err     error
}

func (s *stubAuditAppender) AppendAudit(_ context.Context, input kernel.AuditEntryInput) (kernel.AuditEntry, error) {
	s.entries = append(s.entries, input)
	if s.err != nil {
		return kernel.AuditEntry{}, s.err
	}
	return kernel.AuditEntry{Seq: uint64(len(s.entries))}, nil
}

type fakeAuthInfo struct{}

func (fakeAuthInfo) AuthType() string { return "unsupported" }

type fakeServerStream struct {
	ctx context.Context
}

func (f *fakeServerStream) SetHeader(metadata.MD) error  { return nil }
func (f *fakeServerStream) SendHeader(metadata.MD) error { return nil }
func (f *fakeServerStream) SetTrailer(metadata.MD)       {}
func (f *fakeServerStream) Context() context.Context     { return f.ctx }
func (f *fakeServerStream) SendMsg(any) error            { return nil }
func (f *fakeServerStream) RecvMsg(any) error            { return nil }

type failingConverseStream struct {
	fakeServerStream
	sendErr   error
	sendCount int
}

func (f *failingConverseStream) Send(*vraxterv1.ConverseProgressEvent) error {
	f.sendCount++
	return f.sendErr
}

type failingTelemetryStream struct {
	fakeServerStream
	sendErr error
}

func (f *failingTelemetryStream) Send(*vraxterv1.SubscribeTelemetryResponse) error {
	return f.sendErr
}

type minimalInternalBackend struct {
	Backend
	auditEntries   []kernel.AuditEntryInput
	auditErr       error
	converseEvents []kernel.ConverseProgressEvent
	converseErr    error
	resolveEvents  []kernel.ConverseProgressEvent
	resolveErr     error
}

func (b *minimalInternalBackend) AppendAudit(_ context.Context, in kernel.AuditEntryInput) (kernel.AuditEntry, error) {
	b.auditEntries = append(b.auditEntries, in)
	if b.auditErr != nil {
		return kernel.AuditEntry{}, b.auditErr
	}
	return kernel.AuditEntry{Seq: uint64(len(b.auditEntries))}, nil
}

func (b *minimalInternalBackend) ConverseStream(_ context.Context, _ kernel.ConverseRequest, sink func(kernel.ConverseProgressEvent)) (*kernel.ConverseResponse, error) {
	for _, ev := range b.converseEvents {
		if sink != nil {
			sink(ev)
		}
	}
	if b.converseErr != nil {
		return nil, b.converseErr
	}
	return &kernel.ConverseResponse{SessionID: "s1"}, nil
}

func (b *minimalInternalBackend) ResolvePlan(_ context.Context, _ kernel.ResolvePlanRequest, sink func(kernel.ConverseProgressEvent)) (*kernel.ConverseResponse, error) {
	for _, ev := range b.resolveEvents {
		if sink != nil {
			sink(ev)
		}
	}
	if b.resolveErr != nil {
		return nil, b.resolveErr
	}
	return &kernel.ConverseResponse{SessionID: "s1"}, nil
}

func TestMapKernelErrorAllSentinels(t *testing.T) {
	if err := mapKernelError(nil); err != nil {
		t.Fatalf("expected nil, got %v", err)
	}

	cases := []struct {
		name string
		err  error
		want codes.Code
	}{
		{"ErrPermissionDenied", kernel.ErrPermissionDenied, codes.PermissionDenied},
		{"ErrDenied", kernel.ErrDenied, codes.PermissionDenied},
		{"ErrAirgapViolation", kernel.ErrAirgapViolation, codes.PermissionDenied},
		{"ErrInvalidInput", kernel.ErrInvalidInput, codes.InvalidArgument},
		{"ErrInvalidConfig", kernel.ErrInvalidConfig, codes.InvalidArgument},
		{"ErrInvalidTenant", kernel.ErrInvalidTenant, codes.InvalidArgument},
		{"ErrInvalidVertical", kernel.ErrInvalidVertical, codes.InvalidArgument},
		{"ErrSchemaViolation", kernel.ErrSchemaViolation, codes.InvalidArgument},
		{"ErrApprovalInvalidNonce", kernel.ErrApprovalInvalidNonce, codes.InvalidArgument},
		{"ErrApprovalNotFound", kernel.ErrApprovalNotFound, codes.NotFound},
		{"ErrSecretNotFound", kernel.ErrSecretNotFound, codes.NotFound},
		{"ErrSessionNotFound", kernel.ErrSessionNotFound, codes.NotFound},
		{"ErrPlanNotFound", kernel.ErrPlanNotFound, codes.NotFound},
		{"ErrSessionConflict", kernel.ErrSessionConflict, codes.Aborted},
		{"ErrApprovalExpired", kernel.ErrApprovalExpired, codes.FailedPrecondition},
		{"ErrApprovalAlreadyConsumed", kernel.ErrApprovalAlreadyConsumed, codes.FailedPrecondition},
		{"ErrApprovalTampered", kernel.ErrApprovalTampered, codes.FailedPrecondition},
		{"ErrSkillSignatureInvalid", kernel.ErrSkillSignatureInvalid, codes.FailedPrecondition},
		{"ErrSkillHashMismatch", kernel.ErrSkillHashMismatch, codes.FailedPrecondition},
		{"ErrForbiddenImport", kernel.ErrForbiddenImport, codes.FailedPrecondition},
		{"ErrSessionClosed", kernel.ErrSessionClosed, codes.FailedPrecondition},
		{"ErrSessionExpired", kernel.ErrSessionExpired, codes.FailedPrecondition},
		{"ErrPlanTampered", kernel.ErrPlanTampered, codes.FailedPrecondition},
		{"ErrPlanAlreadyResolved", kernel.ErrPlanAlreadyResolved, codes.FailedPrecondition},
		{"ErrRateLimited", kernel.ErrRateLimited, codes.ResourceExhausted},
		{"ErrConcurrencyLimit", kernel.ErrConcurrencyLimit, codes.ResourceExhausted},
		{"ErrAuditFailure", kernel.ErrAuditFailure, codes.Internal},
		{"ErrAuditTampered", kernel.ErrAuditTampered, codes.Internal},
		{"WrappedErr", kernel.WrapError(kernel.ErrPlanTampered, "op", "hash"), codes.FailedPrecondition},
		{"UnknownErr", errors.New("boom"), codes.Internal},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := mapKernelError(tc.err)
			if status.Code(got) != tc.want {
				t.Fatalf("mapKernelError(%v) code = %v, want %v", tc.err, status.Code(got), tc.want)
			}
		})
	}
}

func TestAuthHelpersAndPeerMapperEdgeCases(t *testing.T) {
	// PeerIdentityFromContext with nil and empty context.
	if _, ok := PeerIdentityFromContext(nil); ok {
		t.Fatal("nil context should not return PeerIdentity")
	}
	if _, ok := PeerIdentityFromContext(context.Background()); ok {
		t.Fatal("empty context should not return PeerIdentity")
	}

	// CanAccessTenant without AllowedTenants falls back to Principal.TenantID.
	id := PeerIdentity{
		Principal: kernel.Principal{ID: "u1", TenantID: "acme", VerticalID: "v1", Role: kernel.RoleViewer},
	}
	if !id.CanAccessTenant("acme") || id.CanAccessTenant("other") {
		t.Fatalf("unexpected fallback CanAccessTenant result for %+v", id)
	}
	ctx := WithPeerIdentity(context.Background(), id)
	got, ok := PeerIdentityFromContext(ctx)
	if !ok || got.Principal.ID != "u1" {
		t.Fatalf("unexpected context identity: ok=%v got=%+v", ok, got)
	}

	// Nil and empty PeerMapper fail closed.
	var nilMapper *PeerMapper
	if _, err := nilMapper.Resolve(RawPeerCred{WindowsSID: "S-1"}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("nil mapper should fail with ErrPermissionDenied, got %v", err)
	}
	emptyMapper := NewPeerMapper(nil)
	if _, err := emptyMapper.Resolve(RawPeerCred{WindowsSID: "S-1"}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("empty mapper should fail with ErrPermissionDenied, got %v", err)
	}

	// Unix mapping edge cases: rule without UID/GID, GID mismatch, UID-only match, invalid mapped principal.
	uid1 := uint32(100)
	gid1 := uint32(200)
	gid2 := uint32(201)
	m := NewPeerMapper([]PeerCredMapping{
		{WindowsSID: "S-1-5-1", PrincipalID: "win-only", TenantID: "acme", VerticalID: "v1", Role: kernel.RoleViewer},
		{UID: &uid1, GID: &gid2, PrincipalID: "wrong-gid", TenantID: "acme", VerticalID: "v1", Role: kernel.RoleViewer},
		{UID: &uid1, PrincipalID: "", TenantID: "acme", VerticalID: "v1", Role: kernel.RoleViewer}, // invalid principal!
	})
	if _, err := m.Resolve(RawPeerCred{HasUnix: true, UID: 100, GID: 200}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for invalid mapped principal, got %v", err)
	}

	// Non-matching cred with neither HasUnix nor WindowsSID.
	if _, err := m.Resolve(RawPeerCred{}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for empty RawPeerCred, got %v", err)
	}

	// GID-only match.
	gidMapper := NewPeerMapper([]PeerCredMapping{
		{GID: &gid1, PrincipalID: "gid-user", TenantID: "acme", VerticalID: "v1", Role: kernel.RoleOperator},
	})
	gidID, err := gidMapper.Resolve(RawPeerCred{HasUnix: true, UID: 999, GID: 200})
	if err != nil || gidID.Principal.ID != "gid-user" {
		t.Fatalf("GID-only match failed: id=%+v err=%v", gidID, err)
	}
}

func TestUDSCredentialsAndPeerCredWindows(t *testing.T) {
	if _, err := NewUDSTransportCredentials(nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil mapper, got %v", err)
	}

	mapping, err := CurrentLocalPeerMapping("local-admin", "acme", "sentinel", kernel.RoleSecurityAdmin, []string{"acme"})
	if err != nil || mapping.PrincipalID != "local-admin" {
		t.Fatalf("CurrentLocalPeerMapping failed: mapping=%+v err=%v", mapping, err)
	}

	creds, err := NewUDSTransportCredentials(NewPeerMapper([]PeerCredMapping{mapping}))
	if err != nil {
		t.Fatal(err)
	}
	if (UDSAuthInfo{}).AuthType() != "uds_peercred" {
		t.Fatalf("unexpected AuthType: %s", (UDSAuthInfo{}).AuthType())
	}
	if creds.Info().SecurityProtocol != "uds_peercred" {
		t.Fatalf("unexpected Info: %+v", creds.Info())
	}
	if creds.Clone() == nil {
		t.Fatal("Clone returned nil")
	}
	if err := creds.OverrideServerName("ignored"); err != nil {
		t.Fatalf("OverrideServerName returned error: %v", err)
	}

	// ClientHandshake + non-AF_UNIX ServerHandshake failure.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	connOut, authInfo, err := creds.ClientHandshake(context.Background(), "unix", c1)
	if err != nil || connOut != c1 || authInfo.AuthType() != "uds_peercred" {
		t.Fatalf("ClientHandshake unexpected: conn=%v info=%v err=%v", connOut, authInfo, err)
	}
	if _, _, err := creds.ServerHandshake(c2); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("non-UnixConn ServerHandshake must fail with ErrPermissionDenied, got %v", err)
	}

	// Real UnixConn with unmapped SID -> ServerHandshake fails via mapper.Resolve.
	dir, err := os.MkdirTemp("", "vx-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	// listenUDS negative cases: empty path and invalid parent (file as dir).
	if _, err := listenUDS(config.UDSConfig{SocketPath: "   "}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("empty socket_path should fail with ErrInvalidConfig, got %v", err)
	}
	blocker := filepath.Join(dir, "file-not-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenUDS(config.UDSConfig{SocketPath: filepath.Join(blocker, "s.sock")}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("parent dir under file should fail with ErrInvalidConfig, got %v", err)
	}

	// Stale socket file is cleaned up by listenUDS.
	sockPath := filepath.Join(dir, "t.sock")
	if err := os.WriteFile(sockPath, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := listenUDS(config.UDSConfig{Enabled: true, SocketPath: sockPath})
	if err != nil {
		t.Fatalf("listenUDS with stale file failed: %v", err)
	}
	defer ln.Close()

	errCh := make(chan error, 1)
	unmappedCreds, _ := NewUDSTransportCredentials(NewPeerMapper([]PeerCredMapping{
		{WindowsSID: "S-1-5-21-000000000", PrincipalID: "other", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleViewer},
	}))
	go func() {
		srvConn, aErr := ln.Accept()
		if aErr != nil {
			errCh <- aErr
			return
		}
		defer srvConn.Close()
		_, _, hErr := unmappedCreds.ServerHandshake(srvConn)
		errCh <- hErr
	}()

	cliConn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Dial unix failed: %v", err)
	}
	defer cliConn.Close()
	if hErr := <-errCh; !errors.Is(hErr, kernel.ErrPermissionDenied) {
		t.Fatalf("unmapped Windows SID ServerHandshake must fail with ErrPermissionDenied, got %v", hErr)
	}
}

func TestAuthInterceptorUnaryStreamAndAuditFailClosed(t *testing.T) {
	audit := &stubAuditAppender{}
	ai := newAuthInterceptor(audit, "acme", "sentinel")

	// 1. Missing peer -> Unauthenticated + audit entry.
	unary := ai.unary()
	_, err := unary(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/vraxter.v1.ConfigService/GetHealth"}, func(context.Context, any) (any, error) {
		return "ok", nil
	})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated, got %v", err)
	}
	if len(audit.entries) != 1 || audit.entries[0].Kind != kernel.AuditAccessDenied {
		t.Fatalf("expected AuditAccessDenied recorded, got %+v", audit.entries)
	}

	// 2. Unsupported AuthInfo type -> Unauthenticated.
	badPeerCtx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: fakeAuthInfo{}})
	if _, err := unary(badPeerCtx, nil, &grpc.UnaryServerInfo{FullMethod: "/vraxter.v1.ConfigService/GetHealth"}, func(context.Context, any) (any, error) {
		return "ok", nil
	}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated for unsupported AuthInfo, got %v", err)
	}

	// 3. Invalid UDSAuthInfo principal -> Unauthenticated.
	badUDSCtx := peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: UDSAuthInfo{Identity: PeerIdentity{Principal: kernel.Principal{ID: ""}}},
	})
	if _, err := unary(badUDSCtx, nil, &grpc.UnaryServerInfo{FullMethod: "/vraxter.v1.ConfigService/GetHealth"}, func(context.Context, any) (any, error) {
		return "ok", nil
	}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated for invalid UDS principal, got %v", err)
	}

	// 4. Valid viewer calling unknown method -> PermissionDenied (default deny).
	viewerID := PeerIdentity{
		Principal: kernel.Principal{ID: "v1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleViewer, AuthMethod: "uds_peercred"},
	}
	viewerCtx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: UDSAuthInfo{Identity: viewerID}})
	if _, err := unary(viewerCtx, nil, &grpc.UnaryServerInfo{FullMethod: "/unknown.Service/Method"}, func(context.Context, any) (any, error) {
		return "ok", nil
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for unknown method, got %v", err)
	}

	// 5. Panic recovery in unary handler.
	_, err = unary(viewerCtx, nil, &grpc.UnaryServerInfo{FullMethod: "/vraxter.v1.ConfigService/GetHealth"}, func(context.Context, any) (any, error) {
		panic("boom unary")
	})
	if status.Code(err) != codes.Internal {
		t.Fatalf("expected Internal from recovered unary panic, got %v", err)
	}

	// 6. Stream interceptor: unauthenticated, role denied, panic recovery, and authorized stream context wrapping.
	streamFn := ai.stream()
	if err := streamFn(nil, &fakeServerStream{ctx: context.Background()}, &grpc.StreamServerInfo{FullMethod: "/vraxter.v1.EventService/SubscribeTelemetry"}, func(any, grpc.ServerStream) error {
		return nil
	}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected stream Unauthenticated, got %v", err)
	}
	if err := streamFn(nil, &fakeServerStream{ctx: viewerCtx}, &grpc.StreamServerInfo{FullMethod: "/vraxter.v1.SessionService/ConverseStream"}, func(any, grpc.ServerStream) error {
		return nil
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected stream PermissionDenied for viewer ConverseStream, got %v", err)
	}
	if err := streamFn(nil, &fakeServerStream{ctx: viewerCtx}, &grpc.StreamServerInfo{FullMethod: "/vraxter.v1.EventService/SubscribeTelemetry"}, func(any, grpc.ServerStream) error {
		panic("boom stream")
	}); status.Code(err) != codes.Internal {
		t.Fatalf("expected Internal from recovered stream panic, got %v", err)
	}
	var seenID PeerIdentity
	if err := streamFn(nil, &fakeServerStream{ctx: viewerCtx}, &grpc.StreamServerInfo{FullMethod: "/vraxter.v1.EventService/SubscribeTelemetry"}, func(_ any, ss grpc.ServerStream) error {
		seenID, _ = PeerIdentityFromContext(ss.Context())
		return nil
	}); err != nil || seenID.Principal.ID != "v1" {
		t.Fatalf("expected wrapped stream PeerIdentity, got id=%+v err=%v", seenID, err)
	}

	// 7. Fail-closed audit failure on unauthenticated AND on role denied.
	failAudit := &stubAuditAppender{err: kernel.ErrAuditFailure}
	failAI := newAuthInterceptor(failAudit, "acme", "sentinel")
	if _, err := failAI.authenticateAndAuthorize(context.Background(), "/vraxter.v1.ConfigService/GetHealth"); status.Code(err) != codes.Internal {
		t.Fatalf("expected fail-closed Internal on unauthenticated audit failure, got %v", err)
	}
	if _, err := failAI.authenticateAndAuthorize(viewerCtx, "/vraxter.v1.ConfigService/UpdateConfig"); status.Code(err) != codes.Internal {
		t.Fatalf("expected fail-closed Internal on role-denied audit failure, got %v", err)
	}

	// 8. recordAccessDenied with nil audit and empty tenant/vertical defaults.
	nilAuditAI := newAuthInterceptor(nil, "acme", "sentinel")
	if err := nilAuditAI.recordAccessDenied(context.Background(), PeerIdentity{}, "/m", "r"); err != nil {
		t.Fatalf("expected nil with nil audit, got %v", err)
	}
	if err := ai.recordAccessDenied(context.Background(), PeerIdentity{Principal: kernel.Principal{ID: "anon"}}, "/m", "r"); err != nil {
		t.Fatalf("recordAccessDenied with default tenant/vertical failed: %v", err)
	}

	// 9. authorizeScope missing identity and fail-closed audit error.
	if _, _, _, err := authorizeScope(context.Background(), audit, "/m", "acme", "sentinel"); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated from authorizeScope without identity, got %v", err)
	}
	authedCtx := WithPeerIdentity(context.Background(), viewerID)
	if _, _, _, err := authorizeScope(authedCtx, failAudit, "/m", "other-tenant", "sentinel"); status.Code(err) != codes.Internal {
		t.Fatalf("expected fail-closed Internal from authorizeScope audit failure, got %v", err)
	}
}

func TestExtractMTLSIdentityEdgeCasesAndCertErrors(t *testing.T) {
	// Empty VerifiedChains.
	if _, err := ExtractMTLSIdentity(credentials.TLSInfo{State: tls.ConnectionState{Version: tls.VersionTLS13}}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("empty VerifiedChains must fail, got %v", err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	makeLeaf := func(tmpl x509.Certificate) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}

	// Invalid SPIFFE URIs (wrong scheme, wrong host, wrong parts, invalid principal) fall through to Subject.
	uWrongScheme, _ := url.Parse("https://vraxter/acme/sentinel/operator/u1")
	uWrongParts, _ := url.Parse("spiffe://vraxter/acme/sentinel/operator")
	uBadRole, _ := url.Parse("spiffe://vraxter/acme/sentinel/bogus_role/u1")
	cert := makeLeaf(x509.Certificate{
		SerialNumber: big.NewInt(10),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		URIs:         []*url.URL{uWrongScheme, uWrongParts, uBadRole},
		Subject: pkix.Name{
			CommonName:         "fallback-user",
			Organization:       []string{"bare-org", "   "},
			OrganizationalUnit: []string{"tenant:beta", "vertical:sentinel", "viewer"},
		},
	})
	id, err := ExtractMTLSIdentity(credentials.TLSInfo{
		State: tls.ConnectionState{Version: tls.VersionTLS13, VerifiedChains: [][]*x509.Certificate{{cert}}},
	})
	if err != nil {
		t.Fatalf("expected Subject fallback success, got %v", err)
	}
	if id.Principal.ID != "fallback-user" || id.Principal.Role != kernel.RoleViewer || !id.CanAccessTenant("bare-org") || !id.CanAccessTenant("beta") {
		t.Fatalf("unexpected fallback identity: %+v", id)
	}

	// Subject with no Organization defaults to "default" tenant.
	defaultOrgCert := makeLeaf(x509.Certificate{
		SerialNumber: big.NewInt(11),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		Subject: pkix.Name{
			CommonName:         "default-org-user",
			OrganizationalUnit: []string{"role:operator", "vertical:sentinel"},
		},
	})
	defID, err := ExtractMTLSIdentity(credentials.TLSInfo{
		State: tls.ConnectionState{Version: tls.VersionTLS13, VerifiedChains: [][]*x509.Certificate{{defaultOrgCert}}},
	})
	if err != nil || defID.Principal.TenantID != kernel.DefaultTenantID {
		t.Fatalf("expected default tenant, got id=%+v err=%v", defID, err)
	}

	// Subject missing role/vertical fails closed.
	badCert := makeLeaf(x509.Certificate{
		SerialNumber: big.NewInt(12),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		Subject:      pkix.Name{CommonName: "no-role"},
	})
	if _, err := ExtractMTLSIdentity(credentials.TLSInfo{
		State: tls.ConnectionState{Version: tls.VersionTLS13, VerifiedChains: [][]*x509.Certificate{{badCert}}},
	}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("cert lacking role/vertical must fail with ErrPermissionDenied, got %v", err)
	}

	// NewMTLSServerCredentials & NewMTLSClientCredentials error paths.
	if _, err := NewMTLSServerCredentials(config.MTLSConfig{MinTLSVersion: tls.VersionTLS12}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("TLS 1.2 MinTLSVersion must fail, got %v", err)
	}
	if _, err := NewMTLSServerCredentials(config.MTLSConfig{ServerCertPath: "missing.crt", ServerKeyPath: "missing.key"}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("missing server cert must fail, got %v", err)
	}
	if _, err := NewMTLSClientCredentials("missing.crt", "missing.key", "missing.ca", "localhost"); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("missing client cert must fail, got %v", err)
	}

	// extractFromSPIFFE directly with nil entry.
	if _, ok := extractFromSPIFFE([]*url.URL{nil}); ok {
		t.Fatal("nil URL should not match SPIFFE")
	}
}

func TestStreamSendErrorsAndNilProtoHelpers(t *testing.T) {
	if converseResponseToProto(nil, true) != nil {
		t.Fatal("expected nil converseResponseToProto for nil input")
	}
	if planToProto(nil) != nil {
		t.Fatal("expected nil planToProto for nil input")
	}

	// EventService SubscribeTelemetry send error path.
	hub := NewTelemetryHub()
	be := &minimalInternalBackend{}
	evSrv := &eventService{backend: be, hub: hub}
	opID := PeerIdentity{
		Principal: kernel.Principal{ID: "op1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator},
	}
	ctx, cancel := context.WithCancel(WithPeerIdentity(context.Background(), opID))
	defer cancel()

	sendErr := errors.New("broken stream")
	errCh := make(chan error, 1)
	go func() {
		errCh <- evSrv.SubscribeTelemetry(&vraxterv1.SubscribeTelemetryRequest{TenantId: "acme", VerticalId: "sentinel"}, &failingTelemetryStream{
			fakeServerStream: fakeServerStream{ctx: ctx},
			sendErr:          sendErr,
		})
	}()
	// Wait briefly until subscribed, then publish.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		hub.Publish(context.Background(), kernel.TelemetryEvent{
			ID:         "t1",
			TenantID:   "acme",
			VerticalID: "sentinel",
			Kind:       kernel.TelemetryEventObserved,
			Timestamp:  time.Now().UTC(),
		})
		select {
		case err := <-errCh:
			if !errors.Is(err, sendErr) {
				t.Fatalf("expected stream send error, got %v", err)
			}
			goto doneTelemetry
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Fatal("timed out waiting for SubscribeTelemetry send error")
doneTelemetry:

	// SessionService ConverseStream & ResolvePlan send error ignores subsequent events.
	be.converseEvents = []kernel.ConverseProgressEvent{
		{SessionID: "s1", Stage: kernel.StageResolvingIntent},
		{SessionID: "s1", Stage: kernel.StageCompleted},
	}
	be.resolveEvents = []kernel.ConverseProgressEvent{
		{SessionID: "s1", Stage: kernel.StageStepStarted},
		{SessionID: "s1", Stage: kernel.StageCompleted},
	}
	sessSrv := &sessionService{backend: be}
	cs := &failingConverseStream{fakeServerStream: fakeServerStream{ctx: ctx}, sendErr: sendErr}
	if err := sessSrv.ConverseStream(&vraxterv1.ConverseRequest{Message: "hi"}, cs); !errors.Is(err, sendErr) || cs.sendCount != 1 {
		t.Fatalf("ConverseStream sendErr=%v count=%d, want err=%v count=1", err, cs.sendCount, sendErr)
	}
	rs := &failingConverseStream{fakeServerStream: fakeServerStream{ctx: ctx}, sendErr: sendErr}
	if err := sessSrv.ResolvePlan(&vraxterv1.ResolvePlanRequest{SessionId: "s1", PlanId: "p1", Approved: true}, rs); !errors.Is(err, sendErr) || rs.sendCount != 1 {
		t.Fatalf("ResolvePlan sendErr=%v count=%d, want err=%v count=1", err, rs.sendCount, sendErr)
	}
}
