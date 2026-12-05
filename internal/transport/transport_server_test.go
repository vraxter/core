package transport_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/vraxter/core/internal/transport"
	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type mockBackend struct {
	mu           sync.Mutex
	cfg          config.VerticalConfig
	health       transport.HealthSnapshot
	sinks        []kernel.TelemetrySink
	auditEntries []kernel.AuditEntryInput

	submitErr      error
	syncResults    []kernel.ActionResult
	syncErr        error
	pendingTickets []kernel.ApprovalTicket
	listPendingErr error
	approvalTicket kernel.ApprovalTicket
	getApprovalErr error
	resolveRes     kernel.ApprovalResolutionResult
	resolveActRes  *kernel.ActionResult
	resolveErr     error
	skillInfo      kernel.SkillInfo
	inspectErr     error
	verifySkillErr error
	loadSkillInfo  kernel.SkillInfo
	loadSkillErr   error
	queryEntries   []kernel.AuditEntry
	queryAuditErr  error
	verifyReport   kernel.VerificationReport
	verifyAuditErr error
	updateCfgErr   error

	session        kernel.Session
	createSessErr  error
	getSessErr     error
	listSessions   []kernel.Session
	listSessErr    error
	turn           kernel.SessionTurn
	appendTurnErr  error
	participant    kernel.SessionParticipant
	shareSessErr   error
	revokeErr      error
	closeSessErr   error
	converseResp   *kernel.ConverseResponse
	converseEvents []kernel.ConverseProgressEvent
	converseErr    error
	resolvePlanRes *kernel.ConverseResponse
	resolvePlanEvs []kernel.ConverseProgressEvent
	resolvePlanErr error
	lastShareInput kernel.ShareSessionInput

	listSkills    []kernel.SkillInfo
	listSkillsErr error
	driftDelta    kernel.DriftDelta
	upsertTopoErr error
	blastRes      kernel.BlastRadiusResult
	blastErr      error
	topoNode      kernel.AssetNode
	getNodeErr    error
	playbook      kernel.Playbook
	savePBErr     error
	promotePBErr  error
	playbooks     []kernel.Playbook
	searchPBErr   error
}

func newDefaultMockBackend() *mockBackend {
	now := time.Now().UTC()
	resolvedAt := now.Add(time.Second)
	cfg := config.VerticalConfig{
		TenantID:   "acme",
		VerticalID: "sentinel",
		Security:   config.SecurityConfig{AirgapMode: true},
	}
	cfg.Normalize()
	return &mockBackend{
		cfg: cfg,
		health: transport.HealthSnapshot{
			Running:          true,
			TenantID:         "acme",
			VerticalID:       "sentinel",
			AirgapMode:       true,
			AuditValid:       true,
			AuditEntries:     7,
			CognitiveCircuit: "closed",
		},
		syncResults: []kernel.ActionResult{
			{
				ProposalID:  "prop-1",
				DecisionID:  "dec-1",
				Status:      kernel.ActionStatusSucceeded,
				Output:      json.RawMessage(`{"ok":true}`),
				Usage:       kernel.ResourceUsage{FuelConsumed: 42, PeakMemoryBytes: 1024, DiskBytesWritten: 64, Duration: 5 * time.Millisecond},
				CompletedAt: now,
			},
		},
		pendingTickets: []kernel.ApprovalTicket{
			{
				ApprovalID:  "apr-1",
				TenantID:    "acme",
				VerticalID:  "sentinel",
				DecisionID:  "dec-1",
				ActionHash:  "deadbeef",
				Nonce:       "secret-nonce-1",
				State:       kernel.ApprovalStatePending,
				RequestedBy: "ooda",
				Proposal: kernel.ActionProposal{
					ProposalID: "prop-1",
					TenantID:   "acme",
					VerticalID: "sentinel",
					EventID:    "ev-1",
					Origin:     kernel.OriginFastPath,
					ActionKind: kernel.ActionKindWASMSkill,
					Target:     "quarantine",
					Parameters: json.RawMessage(`{"host":"h1"}`),
				},
				CreatedAt: now,
				ExpiresAt: now.Add(5 * time.Minute),
			},
		},
		approvalTicket: kernel.ApprovalTicket{
			ApprovalID:  "apr-1",
			TenantID:    "acme",
			VerticalID:  "sentinel",
			DecisionID:  "dec-1",
			ActionHash:  "deadbeef",
			Nonce:       "secret-nonce-1",
			State:       kernel.ApprovalStateConsumed,
			RequestedBy: "ooda",
			ResolvedBy:  "ops-user",
			Reason:      "verified",
			CreatedAt:   now,
			ExpiresAt:   now.Add(5 * time.Minute),
			ResolvedAt:  &resolvedAt,
		},
		resolveRes: kernel.ApprovalResolutionResult{
			Ticket: kernel.ApprovalTicket{
				ApprovalID: "apr-1",
				TenantID:   "acme",
				VerticalID: "sentinel",
				Nonce:      "secret-nonce-1",
				State:      kernel.ApprovalStateConsumed,
				ResolvedBy: "ops-user",
				ResolvedAt: &resolvedAt,
			},
		},
		resolveActRes: &kernel.ActionResult{
			ProposalID: "prop-1",
			DecisionID: "dec-1",
			ApprovalID: "apr-1",
			Status:     kernel.ActionStatusSucceeded,
			Output:     json.RawMessage(`{"done":true}`),
		},
		skillInfo: kernel.SkillInfo{
			Name:       "quarantine",
			Version:    "1.0.0",
			TenantID:   "acme",
			VerticalID: "sentinel",
			TrustTier:  kernel.TrustTierCorporate,
			WasmSHA256: "abc123",
			LoadedAt:   now,
		},
		loadSkillInfo: kernel.SkillInfo{
			Name:       "quarantine",
			Version:    "1.0.0",
			TenantID:   "acme",
			VerticalID: "sentinel",
			TrustTier:  kernel.TrustTierCorporate,
			WasmSHA256: "abc123",
			LoadedAt:   now,
		},
		queryEntries: []kernel.AuditEntry{
			{
				Seq:           1,
				ID:            "aud-1",
				Timestamp:     now,
				PrevHash:      "0000",
				EntryHash:     "1111",
				Signature:     "sig1",
				TenantID:      "acme",
				VerticalID:    "sentinel",
				PrincipalID:   "sec-admin",
				PrincipalRole: kernel.RoleSecurityAdmin,
				Kind:          kernel.AuditConfigChanged,
				Summary:       "updated",
				Payload:       json.RawMessage(`{}`),
			},
		},
		verifyReport: kernel.VerificationReport{
			Valid:              true,
			EntriesChecked:     10,
			FirstSeq:           1,
			LastSeq:            10,
			LastHash:           "abcd",
			DualSinkConsistent: true,
		},
		session: kernel.Session{
			SessionID:      "sess-1",
			TenantID:       "acme",
			VerticalID:     "sentinel",
			CorrelationID:  "corr-1",
			Title:          "Incident 1",
			OwnerPrincipal: "ops-user",
			Status:         kernel.SessionStatusOpen,
			NextSeq:        2,
			MaxTurns:       50,
			ExpiresAt:      now.Add(time.Hour),
			CreatedAt:      now,
			UpdatedAt:      now,
			Participants: []kernel.SessionParticipant{
				{SessionID: "sess-1", Principal: "ops-user", AccessLevel: kernel.SessionAccessOwner, GrantedBy: "ops-user", GrantedAt: now},
			},
			Turns: []kernel.SessionTurn{
				{SessionID: "sess-1", TurnSeq: 1, AuthorPrincipal: "ops-user", AuthorRole: kernel.RoleOperator, Kind: kernel.TurnKindUser, Content: "hello", CreatedAt: now},
			},
		},
		turn: kernel.SessionTurn{
			SessionID:       "sess-1",
			TurnSeq:         2,
			AuthorPrincipal: "ops-user",
			AuthorRole:      kernel.RoleOperator,
			Kind:            kernel.TurnKindUser,
			Content:         "next",
			CreatedAt:       now,
		},
		participant: kernel.SessionParticipant{
			SessionID:   "sess-1",
			Principal:   "bob",
			AccessLevel: kernel.SessionAccessCollaborator,
			GrantedBy:   "ops-user",
			GrantedAt:   now,
		},
	}
}

func (m *mockBackend) Config() config.VerticalConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg
}
func (m *mockBackend) Health(context.Context) transport.HealthSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health
}
func (m *mockBackend) SubmitEvent(context.Context, kernel.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.submitErr
}
func (m *mockBackend) ProcessEventSync(context.Context, kernel.Event) ([]kernel.ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.syncResults, m.syncErr
}
func (m *mockBackend) ListPendingApprovals(context.Context, kernel.Principal, string, string) ([]kernel.ApprovalTicket, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pendingTickets, m.listPendingErr
}
func (m *mockBackend) GetApproval(context.Context, kernel.Principal, string) (kernel.ApprovalTicket, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.approvalTicket, m.getApprovalErr
}
func (m *mockBackend) ResolveApproval(context.Context, kernel.ApprovalResolution) (kernel.ApprovalResolutionResult, *kernel.ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.resolveRes, m.resolveActRes, m.resolveErr
}
func (m *mockBackend) InspectSkill(context.Context, string, string, string) (kernel.SkillInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.skillInfo, m.inspectErr
}
func (m *mockBackend) ListSkills(context.Context, string, string) ([]kernel.SkillInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.listSkillsErr != nil {
		return nil, m.listSkillsErr
	}
	if m.listSkills != nil {
		return m.listSkills, nil
	}
	return []kernel.SkillInfo{m.skillInfo}, nil
}
func (m *mockBackend) VerifySkill(context.Context, kernel.SkillBundle) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.verifySkillErr
}
func (m *mockBackend) LoadSkill(context.Context, kernel.Principal, kernel.SkillBundle) (kernel.SkillInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.loadSkillInfo, m.loadSkillErr
}
func (m *mockBackend) QueryAudit(context.Context, kernel.AuditFilter) ([]kernel.AuditEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.queryEntries, m.queryAuditErr
}
func (m *mockBackend) VerifyAudit(context.Context) (kernel.VerificationReport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.verifyReport, m.verifyAuditErr
}
func (m *mockBackend) AppendAudit(_ context.Context, input kernel.AuditEntryInput) (kernel.AuditEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.auditEntries = append(m.auditEntries, input)
	return kernel.AuditEntry{Seq: uint64(len(m.auditEntries))}, nil
}
func (m *mockBackend) UpdateConfig(_ context.Context, _ kernel.Principal, nextCfg config.VerticalConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.updateCfgErr != nil {
		return m.updateCfgErr
	}
	m.cfg = nextCfg
	return nil
}
func (m *mockBackend) RegisterTelemetrySink(sink kernel.TelemetrySink) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sinks = append(m.sinks, sink)
}
func (m *mockBackend) publishTelemetry(ev kernel.TelemetryEvent) {
	m.mu.Lock()
	sinks := append([]kernel.TelemetrySink(nil), m.sinks...)
	m.mu.Unlock()
	for _, s := range sinks {
		s.Publish(context.Background(), ev)
	}
}
func (m *mockBackend) CreateSession(context.Context, kernel.Principal, kernel.CreateSessionInput) (kernel.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.session, m.createSessErr
}
func (m *mockBackend) GetSession(context.Context, kernel.Principal, string, int) (kernel.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.session, m.getSessErr
}
func (m *mockBackend) ListSessions(context.Context, kernel.Principal, string, string) ([]kernel.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.listSessErr != nil {
		return nil, m.listSessErr
	}
	if m.listSessions != nil {
		return m.listSessions, nil
	}
	return []kernel.Session{m.session}, nil
}
func (m *mockBackend) AppendSessionTurn(context.Context, kernel.Principal, kernel.AppendTurnInput) (kernel.SessionTurn, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.turn, m.appendTurnErr
}
func (m *mockBackend) ShareSession(_ context.Context, _ kernel.Principal, in kernel.ShareSessionInput) (kernel.SessionParticipant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastShareInput = in
	return m.participant, m.shareSessErr
}
func (m *mockBackend) RevokeSessionParticipant(context.Context, kernel.Principal, kernel.RevokeParticipantInput) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.revokeErr
}
func (m *mockBackend) CloseSession(context.Context, kernel.Principal, string) (kernel.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	closed := m.session
	closed.Status = kernel.SessionStatusClosed
	return closed, m.closeSessErr
}
func (m *mockBackend) ConverseStream(_ context.Context, _ kernel.ConverseRequest, sink func(kernel.ConverseProgressEvent)) (*kernel.ConverseResponse, error) {
	m.mu.Lock()
	evs := append([]kernel.ConverseProgressEvent(nil), m.converseEvents...)
	resp := m.converseResp
	err := m.converseErr
	m.mu.Unlock()
	for _, ev := range evs {
		if sink != nil {
			sink(ev)
		}
	}
	return resp, err
}
func (m *mockBackend) ResolvePlan(_ context.Context, _ kernel.ResolvePlanRequest, sink func(kernel.ConverseProgressEvent)) (*kernel.ConverseResponse, error) {
	m.mu.Lock()
	evs := append([]kernel.ConverseProgressEvent(nil), m.resolvePlanEvs...)
	resp := m.resolvePlanRes
	err := m.resolvePlanErr
	m.mu.Unlock()
	for _, ev := range evs {
		if sink != nil {
			sink(ev)
		}
	}
	return resp, err
}

func (m *mockBackend) Revoke(context.Context, kernel.Principal, kernel.RevocationKind, string, string) (kernel.RevocationRecord, error) {
	return kernel.RevocationRecord{}, nil
}
func (m *mockBackend) IsRevoked(context.Context, string, string, kernel.RevocationKind, string) (bool, error) {
	return false, nil
}
func (m *mockBackend) ListRevocations(context.Context, kernel.Principal, kernel.RevocationKind) ([]kernel.RevocationRecord, error) {
	return nil, nil
}
func (m *mockBackend) ConfigHistory(context.Context, kernel.Principal, int) ([]kernel.ConfigVersionRecord, error) {
	return nil, nil
}
func (m *mockBackend) ConfigDiff(context.Context, kernel.Principal, int, int) ([]kernel.ConfigDiffEntry, error) {
	return nil, nil
}
func (m *mockBackend) ConfigRollback(context.Context, kernel.Principal, int, string) (kernel.ConfigVersionRecord, error) {
	return kernel.ConfigVersionRecord{}, nil
}
func (m *mockBackend) ApplySignedConfigProposal(context.Context, kernel.Principal, kernel.ConfigProposal, []ed25519.PublicKey) (kernel.ConfigVersionRecord, error) {
	return kernel.ConfigVersionRecord{}, nil
}

func (m *mockBackend) accessDeniedCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, e := range m.auditEntries {
		if e.Kind == kernel.AuditAccessDenied {
			n++
		}
	}
	return n
}

type testPKI struct {
	caCertPath        string
	serverCertPath    string
	serverKeyPath     string
	adminCertPath     string
	adminKeyPath      string
	operatorCertPath  string
	operatorKeyPath   string
	viewerCertPath    string
	viewerKeyPath     string
	badIDCertPath     string
	badIDKeyPath      string
	untrustedCertPath string
	untrustedKeyPath  string
}

func generateTestPKI(t *testing.T, dir string) testPKI {
	t.Helper()
	writePEM := func(path, typ string, der []byte) {
		b := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	genKey := func() (*ecdsa.PrivateKey, []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return k, der
	}

	makeCA := func(name string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
		k, _ := genKey()
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: name},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, k, der
	}

	caCert, caKey, caDER := makeCA("vraxter-test-ca")
	rogueCACert, rogueCAKey, _ := makeCA("rogue-ca")

	signLeaf := func(serial int64, issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey, tmpl *x509.Certificate, certFile, keyFile string) (string, string) {
		k, kDER := genKey()
		tmpl.SerialNumber = big.NewInt(serial)
		tmpl.NotBefore = time.Now().Add(-time.Hour)
		tmpl.NotAfter = time.Now().Add(24 * time.Hour)
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &k.PublicKey, issuerKey)
		if err != nil {
			t.Fatal(err)
		}
		cp := filepath.Join(dir, certFile)
		kp := filepath.Join(dir, keyFile)
		writePEM(cp, "CERTIFICATE", der)
		writePEM(kp, "EC PRIVATE KEY", kDER)
		return cp, kp
	}

	caPath := filepath.Join(dir, "ca.crt")
	writePEM(caPath, "CERTIFICATE", caDER)

	srvCert, srvKey := signLeaf(2, caCert, caKey, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "localhost"},
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, "server.crt", "server.key")

	adminURI, _ := url.Parse("spiffe://vraxter/acme/sentinel/security_admin/sec-admin")
	adminCert, adminKey := signLeaf(3, caCert, caKey, &x509.Certificate{
		URIs:        []*url.URL{adminURI},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, "admin.crt", "admin.key")

	opCert, opKey := signLeaf(4, caCert, caKey, &x509.Certificate{
		Subject: pkix.Name{
			CommonName:         "ops-user",
			Organization:       []string{"tenant:acme"},
			OrganizationalUnit: []string{"role:operator", "vertical:sentinel"},
		},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, "operator.crt", "operator.key")

	viewerURI, _ := url.Parse("spiffe://vraxter/acme/sentinel/viewer/view-user")
	viewerCert, viewerKey := signLeaf(5, caCert, caKey, &x509.Certificate{
		URIs:        []*url.URL{viewerURI},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, "viewer.crt", "viewer.key")

	badIDCert, badIDKey := signLeaf(6, caCert, caKey, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "missing-role-and-vertical"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, "badid.crt", "badid.key")

	rogueCert, rogueKey := signLeaf(7, rogueCACert, rogueCAKey, &x509.Certificate{
		URIs:        []*url.URL{adminURI},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, "rogue.crt", "rogue.key")

	return testPKI{
		caCertPath:        caPath,
		serverCertPath:    srvCert,
		serverKeyPath:     srvKey,
		adminCertPath:     adminCert,
		adminKeyPath:      adminKey,
		operatorCertPath:  opCert,
		operatorKeyPath:   opKey,
		viewerCertPath:    viewerCert,
		viewerKeyPath:     viewerKey,
		badIDCertPath:     badIDCert,
		badIDKeyPath:      badIDKey,
		untrustedCertPath: rogueCert,
		untrustedKeyPath:  rogueKey,
	}
}

func dialUDS(t *testing.T, sockPath string) *grpc.ClientConn {
	t.Helper()
	udsCreds, err := transport.NewUDSTransportCredentials(transport.NewPeerMapper(nil))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient(
		"passthrough:///unix",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		}),
		grpc.WithTransportCredentials(udsCreds),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient UDS: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func dialMTLS(t *testing.T, addr, certPath, keyPath, caPath string) *grpc.ClientConn {
	t.Helper()
	creds, err := transport.NewMTLSClientCredentials(certPath, keyPath, caPath, "localhost")
	if err != nil {
		t.Fatalf("NewMTLSClientCredentials: %v", err)
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatalf("grpc.NewClient mTLS: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestNewServerValidationAndStartErrors(t *testing.T) {
	if _, err := transport.NewServer(nil, transport.ServerConfig{}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("nil backend must fail with ErrInvalidConfig, got %v", err)
	}
	be := newDefaultMockBackend()
	if _, err := transport.NewServer(be, transport.ServerConfig{}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("no enabled listeners must fail with ErrInvalidConfig, got %v", err)
	}

	// UDS enabled with empty socket path -> Start error.
	sBadUDS, err := transport.NewServer(be, transport.ServerConfig{
		Transport: config.TransportConfig{
			UDS: config.UDSConfig{Enabled: true, SocketPath: ""},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sBadUDS.Start(); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("Start with empty UDS path must fail, got %v", err)
	}

	// UDS succeeds, then mTLS fails (invalid CA PEM / missing cert) -> UDS cleanly rolled back!
	udsDir, err := os.MkdirTemp("", "vx-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(udsDir) })
	sockPath := filepath.Join(udsDir, "r.sock")

	pki := generateTestPKI(t, t.TempDir())
	badCA := filepath.Join(t.TempDir(), "bad.ca")
	_ = os.WriteFile(badCA, []byte("not-a-pem"), 0o600)

	// Also verify invalid CA PEM for both server and client credentials.
	if _, err := transport.NewMTLSServerCredentials(config.MTLSConfig{
		ServerCertPath: pki.serverCertPath,
		ServerKeyPath:  pki.serverKeyPath,
		ClientCAPath:   filepath.Join(t.TempDir(), "nonexistent.ca"),
	}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("missing client CA must fail, got %v", err)
	}
	if _, err := transport.NewMTLSServerCredentials(config.MTLSConfig{
		ServerCertPath: pki.serverCertPath,
		ServerKeyPath:  pki.serverKeyPath,
		ClientCAPath:   badCA,
	}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("invalid client CA PEM must fail, got %v", err)
	}
	if _, err := transport.NewMTLSClientCredentials(pki.adminCertPath, pki.adminKeyPath, filepath.Join(t.TempDir(), "missing.ca"), "localhost"); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("missing server CA must fail, got %v", err)
	}
	if _, err := transport.NewMTLSClientCredentials(pki.adminCertPath, pki.adminKeyPath, badCA, "localhost"); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("invalid server CA PEM must fail, got %v", err)
	}

	sFailMTLS, err := transport.NewServer(be, transport.ServerConfig{
		Transport: config.TransportConfig{
			UDS:  config.UDSConfig{Enabled: true, SocketPath: sockPath},
			MTLS: config.MTLSConfig{Enabled: true, ListenAddr: "127.0.0.1:0", ServerCertPath: pki.serverCertPath, ServerKeyPath: pki.serverKeyPath, ClientCAPath: badCA},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sFailMTLS.Start(); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected mTLS config error, got %v", err)
	}

	// Valid mTLS creds, invalid listen addr -> Stop rollback.
	sBadListen, err := transport.NewServer(be, transport.ServerConfig{
		Transport: config.TransportConfig{
			MTLS: config.MTLSConfig{
				Enabled:        true,
				ListenAddr:     "256.256.256.256:99999",
				ServerCertPath: pki.serverCertPath,
				ServerKeyPath:  pki.serverKeyPath,
				ClientCAPath:   pki.caCertPath,
				MinTLSVersion:  tls.VersionTLS13,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sBadListen.Start(); err == nil {
		sBadListen.Stop()
		t.Fatal("expected error for invalid listen addr")
	}
}

func TestTelemetryHubFilteringDropAndCancel(t *testing.T) {
	hub := transport.NewTelemetryHub()
	ch1, cancel1 := hub.Subscribe("acme", "sentinel")
	chWild, cancelWild := hub.Subscribe("acme", "")
	chOther, cancelOther := hub.Subscribe("globex", "sentinel")
	defer cancelWild()
	defer cancelOther()

	// Matching event hits ch1 and chWild, not chOther.
	hub.Publish(context.Background(), kernel.TelemetryEvent{
		ID: "e1", TenantID: "acme", VerticalID: "sentinel", Kind: kernel.TelemetryEventObserved, Timestamp: time.Now().UTC(),
	})
	// Different vertical hits chWild, not ch1.
	hub.Publish(context.Background(), kernel.TelemetryEvent{
		ID: "e2", TenantID: "acme", VerticalID: "other", Kind: kernel.TelemetryActionCompleted, Timestamp: time.Now().UTC(),
	})

	if ev := <-ch1; ev.ID != "e1" {
		t.Fatalf("ch1 got %+v, want e1", ev)
	}
	if ev := <-chWild; ev.ID != "e1" {
		t.Fatalf("chWild first got %+v, want e1", ev)
	}
	if ev := <-chWild; ev.ID != "e2" {
		t.Fatalf("chWild second got %+v, want e2", ev)
	}
	select {
	case ev := <-chOther:
		t.Fatalf("other tenant should not receive event, got %+v", ev)
	default:
	}

	// Overflow slow subscriber (>64 buffered events) must never block.
	for i := 0; i < 80; i++ {
		hub.Publish(context.Background(), kernel.TelemetryEvent{
			ID: "flood", TenantID: "acme", VerticalID: "sentinel", Kind: kernel.TelemetryEventObserved, Timestamp: time.Now().UTC(),
		})
	}
	if len(ch1) != 64 {
		t.Fatalf("expected bounded buffer of 64, got %d", len(ch1))
	}

	// Idempotent cancel removes subscriber.
	cancel1()
	cancel1()
	for len(ch1) > 0 {
		<-ch1
	}
	hub.Publish(context.Background(), kernel.TelemetryEvent{
		ID: "after-cancel", TenantID: "acme", VerticalID: "sentinel",
	})
	select {
	case ev := <-ch1:
		t.Fatalf("cancelled subscriber should not receive event, got %+v", ev)
	default:
	}
}

func TestFullGRPCServerUDSAndMTLSAllServicesAndAdversarialRBAC(t *testing.T) {
	udsDir, err := os.MkdirTemp("", "vx-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(udsDir) })
	sockPath := filepath.Join(udsDir, "v.sock")

	pki := generateTestPKI(t, t.TempDir())
	be := newDefaultMockBackend()

	// Populate rich ConverseResponse and progress events.
	now := time.Now().UTC()
	plan := &kernel.ExecutionPlan{
		PlanID:        "plan-1",
		SessionID:     "sess-1",
		TurnSeq:       3,
		CorrelationID: "corr-1",
		PlanHash:      "hash-abc",
		Summary:       "Check host",
		Status:        kernel.PlanStatusPendingConfirmation,
		CreatedAt:     now,
		Steps: []kernel.PlannedStep{
			{StepIndex: 0, Kind: kernel.ActionKindWASMSkill, Target: "quarantine", SpecialistID: "sec", RequiresHITL: true, Rationale: "isolate"},
		},
	}
	finalResp := &kernel.ConverseResponse{
		SessionID:        "sess-1",
		TurnSeq:          3,
		CorrelationID:    "corr-1",
		AssistantMessage: "Done",
		ExecutedActions:  be.syncResults,
		PendingApprovals: be.pendingTickets,
		Plan:             plan,
	}
	be.converseResp = finalResp
	be.converseEvents = []kernel.ConverseProgressEvent{
		{SessionID: "sess-1", TurnSeq: 3, Stage: kernel.StageResolvingIntent, Detail: "thinking"},
		{SessionID: "sess-1", TurnSeq: 3, Stage: kernel.StagePlanReady, Plan: plan},
		{SessionID: "sess-1", TurnSeq: 3, Stage: kernel.StageCompleted, FinalResponse: finalResp},
	}
	be.resolvePlanRes = finalResp
	be.resolvePlanEvs = []kernel.ConverseProgressEvent{
		{SessionID: "sess-1", TurnSeq: 3, Stage: kernel.StageStepStarted, StepIndex: 0, TotalSteps: 1, Target: "quarantine"},
		{SessionID: "sess-1", TurnSeq: 3, Stage: kernel.StageCompleted, FinalResponse: finalResp},
	}

	localMapping, err := transport.CurrentLocalPeerMapping("uds-admin", "acme", "sentinel", kernel.RoleSecurityAdmin, []string{"acme"})
	if err != nil {
		t.Fatalf("CurrentLocalPeerMapping: %v", err)
	}

	srv, err := transport.NewServer(be, transport.ServerConfig{
		Transport: config.TransportConfig{
			UDS: config.UDSConfig{
				Enabled:    true,
				SocketPath: sockPath,
			},
			MTLS: config.MTLSConfig{
				Enabled:        true,
				ListenAddr:     "127.0.0.1:0",
				ServerCertPath: pki.serverCertPath,
				ServerKeyPath:  pki.serverKeyPath,
				ClientCAPath:   pki.caCertPath,
				MinTLSVersion:  tls.VersionTLS13,
			},
			MaxRecvMsgBytes:      1 << 20,
			MaxSendMsgBytes:      1 << 20,
			MaxConcurrentStreams: 32,
		},
		PeerMappings: []transport.PeerCredMapping{localMapping},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Server.Start: %v", err)
	}
	defer srv.Stop()

	if srv.UDSPath() != sockPath {
		t.Fatalf("UDSPath = %q, want %q", srv.UDSPath(), sockPath)
	}
	if srv.MTLSAddr() == "" {
		t.Fatal("MTLSAddr should be populated")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Connections for UDS admin + mTLS admin (SPIFFE) + mTLS operator (Subject) + mTLS viewer (SPIFFE).
	udsConn := dialUDS(t, sockPath)
	adminConn := dialMTLS(t, srv.MTLSAddr(), pki.adminCertPath, pki.adminKeyPath, pki.caCertPath)
	opConn := dialMTLS(t, srv.MTLSAddr(), pki.operatorCertPath, pki.operatorKeyPath, pki.caCertPath)
	viewerConn := dialMTLS(t, srv.MTLSAddr(), pki.viewerCertPath, pki.viewerKeyPath, pki.caCertPath)
	badIDConn := dialMTLS(t, srv.MTLSAddr(), pki.badIDCertPath, pki.badIDKeyPath, pki.caCertPath)
	rogueConn := dialMTLS(t, srv.MTLSAddr(), pki.untrustedCertPath, pki.untrustedKeyPath, pki.caCertPath)

	// --- 1. Untrusted CA and malformed client cert identity rejections ---
	if _, err := vraxterv1.NewConfigServiceClient(rogueConn).GetHealth(ctx, &vraxterv1.GetHealthRequest{}); err == nil {
		t.Fatal("untrusted CA client must be rejected")
	}
	if _, err := vraxterv1.NewConfigServiceClient(badIDConn).GetHealth(ctx, &vraxterv1.GetHealthRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("cert lacking role/vertical must return Unauthenticated, got %v", err)
	}

	// --- 2. ConfigService (UDS + mTLS + RBAC + negative inputs) ---
	cfgUDS := vraxterv1.NewConfigServiceClient(udsConn)
	cfgAdmin := vraxterv1.NewConfigServiceClient(adminConn)
	cfgOp := vraxterv1.NewConfigServiceClient(opConn)
	cfgViewer := vraxterv1.NewConfigServiceClient(viewerConn)

	hResp, err := cfgUDS.GetHealth(ctx, &vraxterv1.GetHealthRequest{})
	if err != nil || !hResp.GetStatus().GetRunning() || hResp.GetStatus().GetAuditEntries() != 7 {
		t.Fatalf("UDS GetHealth failed: resp=%+v err=%v", hResp, err)
	}
	if _, err := cfgViewer.GetHealth(ctx, &vraxterv1.GetHealthRequest{TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant GetHealth must fail PermissionDenied, got %v", err)
	}
	if _, err := cfgViewer.GetConfig(ctx, &vraxterv1.GetConfigRequest{VerticalId: "other-v"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-vertical GetConfig must fail PermissionDenied, got %v", err)
	}
	getCfgResp, err := cfgViewer.GetConfig(ctx, &vraxterv1.GetConfigRequest{})
	if err != nil || !getCfgResp.GetAirgapMode() || len(getCfgResp.GetConfigJson()) == 0 {
		t.Fatalf("viewer GetConfig failed: resp=%+v err=%v", getCfgResp, err)
	}

	// UpdateConfig RBAC denials (viewer & operator).
	if _, err := cfgViewer.UpdateConfig(ctx, &vraxterv1.UpdateConfigRequest{ConfigJson: []byte(`{}`)}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("viewer UpdateConfig must fail PermissionDenied, got %v", err)
	}
	if _, err := cfgOp.UpdateConfig(ctx, &vraxterv1.UpdateConfigRequest{ConfigJson: []byte(`{}`)}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("operator UpdateConfig must fail PermissionDenied, got %v", err)
	}
	// UpdateConfig negative inputs by admin.
	if _, err := cfgAdmin.UpdateConfig(ctx, &vraxterv1.UpdateConfigRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty config_json must return InvalidArgument, got %v", err)
	}
	if _, err := cfgAdmin.UpdateConfig(ctx, &vraxterv1.UpdateConfigRequest{TenantId: "other", ConfigJson: []byte(`{}`)}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant UpdateConfig must return PermissionDenied, got %v", err)
	}
	if _, err := cfgAdmin.UpdateConfig(ctx, &vraxterv1.UpdateConfigRequest{ConfigJson: []byte(`{"unknown_field":1}`)}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("unknown field config_json must return InvalidArgument, got %v", err)
	}
	mismatchJSON, _ := json.Marshal(config.VerticalConfig{TenantID: "globex", VerticalID: "sentinel"})
	if _, err := cfgAdmin.UpdateConfig(ctx, &vraxterv1.UpdateConfigRequest{ConfigJson: mismatchJSON}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("mismatched scope in config_json must return PermissionDenied, got %v", err)
	}
	validNext := be.Config()
	validNext.Security.AirgapMode = false
	validNextJSON, _ := json.Marshal(validNext)
	be.updateCfgErr = kernel.ErrAirgapViolation
	if _, err := cfgAdmin.UpdateConfig(ctx, &vraxterv1.UpdateConfigRequest{ConfigJson: validNextJSON}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("backend ErrAirgapViolation must map to PermissionDenied, got %v", err)
	}
	be.updateCfgErr = nil
	updResp, err := cfgAdmin.UpdateConfig(ctx, &vraxterv1.UpdateConfigRequest{ConfigJson: validNextJSON})
	if err != nil || !updResp.GetUpdated() || updResp.GetAirgapMode() {
		t.Fatalf("admin UpdateConfig failed: resp=%+v err=%v", updResp, err)
	}

	// --- 3. EventService (IngestEvent async/sync/negative + SubscribeTelemetry stream) ---
	evOp := vraxterv1.NewEventServiceClient(opConn)
	evViewer := vraxterv1.NewEventServiceClient(viewerConn)

	if _, err := evViewer.IngestEvent(ctx, &vraxterv1.IngestEventRequest{Event: &vraxterv1.Event{Source: "s", Kind: "k"}}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("viewer IngestEvent must fail PermissionDenied, got %v", err)
	}
	if _, err := evOp.IngestEvent(ctx, &vraxterv1.IngestEventRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("nil event must fail InvalidArgument, got %v", err)
	}
	if _, err := evOp.IngestEvent(ctx, &vraxterv1.IngestEventRequest{Event: &vraxterv1.Event{TenantId: "other", Source: "s", Kind: "k"}}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant IngestEvent must fail PermissionDenied, got %v", err)
	}
	if _, err := evOp.IngestEvent(ctx, &vraxterv1.IngestEventRequest{Event: &vraxterv1.Event{Source: "s", Kind: "k", PayloadJson: []byte("{bad")}}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid JSON payload must fail InvalidArgument, got %v", err)
	}
	// Async ingest with auto-generated ID and empty payload -> "{}"
	ingResp, err := evOp.IngestEvent(ctx, &vraxterv1.IngestEventRequest{
		Event: &vraxterv1.Event{Source: "edr", Kind: "alert"},
	})
	if err != nil || !ingResp.GetAccepted() || ingResp.GetEventId() == "" {
		t.Fatalf("async IngestEvent failed: resp=%+v err=%v", ingResp, err)
	}
	be.submitErr = kernel.ErrRateLimited
	if _, err := evOp.IngestEvent(ctx, &vraxterv1.IngestEventRequest{Event: &vraxterv1.Event{Source: "edr", Kind: "alert"}}); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("ErrRateLimited must map to ResourceExhausted, got %v", err)
	}
	be.submitErr = nil

	// Sync ingest with explicit ID & timestamp.
	syncResp, err := evOp.IngestEvent(ctx, &vraxterv1.IngestEventRequest{
		Event: &vraxterv1.Event{
			Id:              "ev-123",
			Source:          "edr",
			Kind:            "alert",
			TimestampUnixNs: now.UnixNano(),
			PayloadJson:     []byte(`{"severity":"high"}`),
		},
		Sync: true,
	})
	if err != nil || !syncResp.GetAccepted() || len(syncResp.GetResults()) != 1 || syncResp.GetResults()[0].GetFuelConsumed() != 42 {
		t.Fatalf("sync IngestEvent failed: resp=%+v err=%v", syncResp, err)
	}
	be.syncErr = kernel.ErrInvalidInput
	if _, err := evOp.IngestEvent(ctx, &vraxterv1.IngestEventRequest{Event: &vraxterv1.Event{Source: "edr", Kind: "alert"}, Sync: true}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("sync ErrInvalidInput must map to InvalidArgument, got %v", err)
	}
	be.syncErr = nil

	// SubscribeTelemetry: scope denial + live streaming + cancel.
	badSub, err := evViewer.SubscribeTelemetry(ctx, &vraxterv1.SubscribeTelemetryRequest{TenantId: "other"})
	if err == nil {
		_, err = badSub.Recv()
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant SubscribeTelemetry must fail PermissionDenied, got %v", err)
	}
	subCtx, subCancel := context.WithCancel(ctx)
	stream, err := evViewer.SubscribeTelemetry(subCtx, &vraxterv1.SubscribeTelemetryRequest{})
	if err != nil {
		t.Fatalf("SubscribeTelemetry failed: %v", err)
	}
	recvCh := make(chan *vraxterv1.SubscribeTelemetryResponse, 1)
	go func() {
		msg, rErr := stream.Recv()
		if rErr == nil {
			recvCh <- msg
		}
	}()
	deadline := time.Now().Add(3 * time.Second)
	var gotTel *vraxterv1.SubscribeTelemetryResponse
	for time.Now().Before(deadline) && gotTel == nil {
		be.publishTelemetry(kernel.TelemetryEvent{
			ID: "tel-1", TenantID: "acme", VerticalID: "sentinel", Kind: kernel.TelemetryActionCompleted, Timestamp: now, EventID: "ev-123", Details: json.RawMessage(`{"k":"v"}`),
		})
		select {
		case gotTel = <-recvCh:
		case <-time.After(15 * time.Millisecond):
		}
	}
	subCancel()
	if gotTel == nil || gotTel.GetEvent().GetId() != "tel-1" {
		t.Fatalf("did not receive telemetry event over stream: %+v", gotTel)
	}

	// --- 4. ApprovalService ---
	aprOp := vraxterv1.NewApprovalServiceClient(opConn)
	aprViewer := vraxterv1.NewApprovalServiceClient(viewerConn)

	// Viewer cannot see Nonce! Operator CAN see Nonce!
	vList, err := aprViewer.ListPending(ctx, &vraxterv1.ListPendingRequest{})
	if err != nil || len(vList.GetTickets()) != 1 || vList.GetTickets()[0].GetNonce() != "" {
		t.Fatalf("viewer ListPending must strip nonce: resp=%+v err=%v", vList, err)
	}
	oList, err := aprOp.ListPending(ctx, &vraxterv1.ListPendingRequest{})
	if err != nil || len(oList.GetTickets()) != 1 || oList.GetTickets()[0].GetNonce() != "secret-nonce-1" {
		t.Fatalf("operator ListPending must include nonce: resp=%+v err=%v", oList, err)
	}
	if _, err := aprViewer.ListPending(ctx, &vraxterv1.ListPendingRequest{TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant ListPending must fail, got %v", err)
	}
	be.listPendingErr = kernel.ErrAuditFailure
	if _, err := aprOp.ListPending(ctx, &vraxterv1.ListPendingRequest{}); status.Code(err) != codes.Internal {
		t.Fatalf("ListPending backend err mapping failed: %v", err)
	}
	be.listPendingErr = nil

	if _, err := aprOp.GetApproval(ctx, &vraxterv1.GetApprovalRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty approval_id must fail InvalidArgument, got %v", err)
	}
	if _, err := aprOp.GetApproval(ctx, &vraxterv1.GetApprovalRequest{ApprovalId: "apr-1", TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant GetApproval must fail, got %v", err)
	}
	vGet, err := aprViewer.GetApproval(ctx, &vraxterv1.GetApprovalRequest{ApprovalId: "apr-1"})
	if err != nil || vGet.GetTicket().GetNonce() != "" || vGet.GetTicket().GetResolvedAtUnixNs() == 0 {
		t.Fatalf("viewer GetApproval unexpected: resp=%+v err=%v", vGet, err)
	}
	be.getApprovalErr = kernel.ErrApprovalNotFound
	if _, err := aprOp.GetApproval(ctx, &vraxterv1.GetApprovalRequest{ApprovalId: "missing"}); status.Code(err) != codes.NotFound {
		t.Fatalf("GetApproval ErrApprovalNotFound must map to NotFound, got %v", err)
	}
	be.getApprovalErr = nil

	if _, err := aprViewer.ResolveApproval(ctx, &vraxterv1.ResolveApprovalRequest{ApprovalId: "apr-1", Nonce: "n"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("viewer ResolveApproval must fail PermissionDenied, got %v", err)
	}
	if _, err := aprOp.ResolveApproval(ctx, &vraxterv1.ResolveApprovalRequest{ApprovalId: "apr-1"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("ResolveApproval missing nonce must fail InvalidArgument, got %v", err)
	}
	if _, err := aprOp.ResolveApproval(ctx, &vraxterv1.ResolveApprovalRequest{ApprovalId: "apr-1", Nonce: "n", TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant ResolveApproval must fail, got %v", err)
	}
	resResp, err := aprOp.ResolveApproval(ctx, &vraxterv1.ResolveApprovalRequest{
		ApprovalId: "apr-1", Nonce: "secret-nonce-1", Decision: string(kernel.ApprovalApprove), Reason: "ok",
	})
	if err != nil || resResp.GetTicket().GetNonce() != "" || resResp.GetActionResult().GetStatus() != string(kernel.ActionStatusSucceeded) {
		t.Fatalf("operator ResolveApproval failed: resp=%+v err=%v", resResp, err)
	}
	be.resolveErr = kernel.ErrApprovalTampered
	if _, err := aprOp.ResolveApproval(ctx, &vraxterv1.ResolveApprovalRequest{ApprovalId: "apr-1", Nonce: "n"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("ErrApprovalTampered must map to FailedPrecondition, got %v", err)
	}
	be.resolveErr = nil

	// --- 5. SkillService ---
	skAdmin := vraxterv1.NewSkillServiceClient(adminConn)
	skOp := vraxterv1.NewSkillServiceClient(opConn)
	skViewer := vraxterv1.NewSkillServiceClient(viewerConn)

	if _, err := skViewer.InspectSkill(ctx, &vraxterv1.InspectSkillRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty skill name must fail InvalidArgument, got %v", err)
	}
	if _, err := skViewer.InspectSkill(ctx, &vraxterv1.InspectSkillRequest{Name: "q", TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant InspectSkill must fail, got %v", err)
	}
	inspResp, err := skViewer.InspectSkill(ctx, &vraxterv1.InspectSkillRequest{Name: "quarantine"})
	if err != nil || inspResp.GetSkill().GetName() != "quarantine" {
		t.Fatalf("InspectSkill failed: resp=%+v err=%v", inspResp, err)
	}
	be.inspectErr = kernel.ErrInvalidInput
	if _, err := skViewer.InspectSkill(ctx, &vraxterv1.InspectSkillRequest{Name: "missing"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("InspectSkill backend err mapping failed: %v", err)
	}
	be.inspectErr = nil

	validManifestJSON, _ := json.Marshal(kernel.SkillManifest{Name: "quarantine", Version: "1.0.0", TenantID: "acme", VerticalID: "sentinel"})
	mismatchManifestJSON, _ := json.Marshal(kernel.SkillManifest{Name: "quarantine", Version: "1.0.0", TenantID: "other", VerticalID: "sentinel"})
	// VerifySkill negative & positive paths.
	if _, err := skViewer.VerifySkill(ctx, &vraxterv1.VerifySkillRequest{TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant VerifySkill must fail, got %v", err)
	}
	vEmpty, err := skViewer.VerifySkill(ctx, &vraxterv1.VerifySkillRequest{})
	if err != nil || vEmpty.GetValid() {
		t.Fatalf("empty VerifySkill should return Valid=false, got resp=%+v err=%v", vEmpty, err)
	}
	vBadJSON, _ := skViewer.VerifySkill(ctx, &vraxterv1.VerifySkillRequest{ManifestJson: []byte("{bad"), WasmBytes: []byte{0x00}})
	if vBadJSON.GetValid() {
		t.Fatal("invalid manifest JSON should return Valid=false")
	}
	vMismatch, _ := skViewer.VerifySkill(ctx, &vraxterv1.VerifySkillRequest{ManifestJson: mismatchManifestJSON, WasmBytes: []byte{0x00}})
	if vMismatch.GetValid() {
		t.Fatal("tenant mismatch manifest should return Valid=false")
	}
	be.verifySkillErr = kernel.ErrSkillSignatureInvalid
	vSigErr, _ := skViewer.VerifySkill(ctx, &vraxterv1.VerifySkillRequest{ManifestJson: validManifestJSON, WasmBytes: []byte{0x00}})
	if vSigErr.GetValid() {
		t.Fatal("backend signature error should return Valid=false")
	}
	be.verifySkillErr = nil
	vOK, err := skViewer.VerifySkill(ctx, &vraxterv1.VerifySkillRequest{ManifestJson: validManifestJSON, WasmBytes: []byte{0x00}})
	if err != nil || !vOK.GetValid() {
		t.Fatalf("valid VerifySkill failed: resp=%+v err=%v", vOK, err)
	}

	// LoadBundle RBAC (viewer & operator denied, admin allowed).
	if _, err := skViewer.LoadBundle(ctx, &vraxterv1.LoadBundleRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("viewer LoadBundle must fail, got %v", err)
	}
	if _, err := skOp.LoadBundle(ctx, &vraxterv1.LoadBundleRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("operator LoadBundle must fail, got %v", err)
	}
	if _, err := skAdmin.LoadBundle(ctx, &vraxterv1.LoadBundleRequest{TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant LoadBundle must fail, got %v", err)
	}
	if _, err := skAdmin.LoadBundle(ctx, &vraxterv1.LoadBundleRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty LoadBundle must fail InvalidArgument, got %v", err)
	}
	be.loadSkillErr = kernel.ErrSkillHashMismatch
	if _, err := skAdmin.LoadBundle(ctx, &vraxterv1.LoadBundleRequest{ManifestJson: validManifestJSON, WasmBytes: []byte{0x00}}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("ErrSkillHashMismatch must map to FailedPrecondition, got %v", err)
	}
	be.loadSkillErr = nil
	loadResp, err := skAdmin.LoadBundle(ctx, &vraxterv1.LoadBundleRequest{ManifestJson: validManifestJSON, WasmBytes: []byte{0x00}})
	if err != nil || loadResp.GetSkill().GetWasmSha256() != "abc123" {
		t.Fatalf("admin LoadBundle failed: resp=%+v err=%v", loadResp, err)
	}

	// --- 6. AuditService ---
	audViewer := vraxterv1.NewAuditServiceClient(viewerConn)
	if _, err := audViewer.QueryAudit(ctx, &vraxterv1.QueryAuditRequest{TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant QueryAudit must fail, got %v", err)
	}
	qResp, err := audViewer.QueryAudit(ctx, &vraxterv1.QueryAuditRequest{Kind: string(kernel.AuditConfigChanged), Limit: 10})
	if err != nil || len(qResp.GetEntries()) != 1 || qResp.GetEntries()[0].GetId() != "aud-1" {
		t.Fatalf("QueryAudit failed: resp=%+v err=%v", qResp, err)
	}
	be.queryAuditErr = kernel.ErrAuditFailure
	if _, err := audViewer.QueryAudit(ctx, &vraxterv1.QueryAuditRequest{}); status.Code(err) != codes.Internal {
		t.Fatalf("QueryAudit error mapping failed: %v", err)
	}
	be.queryAuditErr = nil

	if _, err := audViewer.VerifyChain(ctx, &vraxterv1.VerifyChainRequest{TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant VerifyChain must fail, got %v", err)
	}
	vcResp, err := audViewer.VerifyChain(ctx, &vraxterv1.VerifyChainRequest{})
	if err != nil || !vcResp.GetValid() || vcResp.GetEntriesChecked() != 10 {
		t.Fatalf("VerifyChain failed: resp=%+v err=%v", vcResp, err)
	}
	be.verifyAuditErr = kernel.ErrAuditTampered
	if _, err := audViewer.VerifyChain(ctx, &vraxterv1.VerifyChainRequest{}); status.Code(err) != codes.Internal {
		t.Fatalf("VerifyChain ErrAuditTampered mapping failed: %v", err)
	}
	be.verifyAuditErr = nil

	// --- 7. SessionService (all RPCs + Converse + ConverseStream + ResolvePlan + negative inputs) ---
	sessOp := vraxterv1.NewSessionServiceClient(opConn)
	sessViewer := vraxterv1.NewSessionServiceClient(viewerConn)

	// Viewer denials on mutating session RPCs.
	if _, err := sessViewer.CreateSession(ctx, &vraxterv1.CreateSessionRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("viewer CreateSession must fail, got %v", err)
	}
	if _, err := sessViewer.AppendTurn(ctx, &vraxterv1.AppendTurnRequest{SessionId: "s1", Content: "hi"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("viewer AppendTurn must fail, got %v", err)
	}
	if _, err := sessViewer.ShareSession(ctx, &vraxterv1.ShareSessionRequest{SessionId: "s1", TargetPrincipal: "bob"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("viewer ShareSession must fail, got %v", err)
	}
	if _, err := sessViewer.RevokeParticipant(ctx, &vraxterv1.RevokeParticipantRequest{SessionId: "s1", TargetPrincipal: "bob"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("viewer RevokeParticipant must fail, got %v", err)
	}
	if _, err := sessViewer.CloseSession(ctx, &vraxterv1.CloseSessionRequest{SessionId: "s1"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("viewer CloseSession must fail, got %v", err)
	}
	if _, err := sessViewer.Converse(ctx, &vraxterv1.ConverseRequest{Message: "hi"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("viewer Converse must fail, got %v", err)
	}

	// CreateSession
	if _, err := sessOp.CreateSession(ctx, &vraxterv1.CreateSessionRequest{TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant CreateSession must fail, got %v", err)
	}
	be.createSessErr = kernel.ErrInvalidInput
	if _, err := sessOp.CreateSession(ctx, &vraxterv1.CreateSessionRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("CreateSession backend err mapping failed: %v", err)
	}
	be.createSessErr = nil
	csResp, err := sessOp.CreateSession(ctx, &vraxterv1.CreateSessionRequest{Title: "Incident 1", MaxTurns: 50, TtlNs: int64(time.Hour)})
	if err != nil || csResp.GetSession().GetSessionId() != "sess-1" || len(csResp.GetSession().GetParticipants()) != 1 {
		t.Fatalf("CreateSession failed: resp=%+v err=%v", csResp, err)
	}

	// GetSession
	if _, err := sessViewer.GetSession(ctx, &vraxterv1.GetSessionRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty session_id must fail InvalidArgument, got %v", err)
	}
	if _, err := sessViewer.GetSession(ctx, &vraxterv1.GetSessionRequest{SessionId: "sess-1", TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant GetSession must fail, got %v", err)
	}
	be.getSessErr = kernel.ErrSessionNotFound
	if _, err := sessViewer.GetSession(ctx, &vraxterv1.GetSessionRequest{SessionId: "missing"}); status.Code(err) != codes.NotFound {
		t.Fatalf("GetSession ErrSessionNotFound must map to NotFound, got %v", err)
	}
	be.getSessErr = nil
	gsResp, err := sessViewer.GetSession(ctx, &vraxterv1.GetSessionRequest{SessionId: "sess-1", LastTurns: 5})
	if err != nil || len(gsResp.GetSession().GetTurns()) != 1 {
		t.Fatalf("GetSession failed: resp=%+v err=%v", gsResp, err)
	}

	// ListSessions
	if _, err := sessViewer.ListSessions(ctx, &vraxterv1.ListSessionsRequest{TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant ListSessions must fail, got %v", err)
	}
	be.listSessErr = kernel.ErrPermissionDenied
	if _, err := sessViewer.ListSessions(ctx, &vraxterv1.ListSessionsRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("ListSessions err mapping failed: %v", err)
	}
	be.listSessErr = nil
	lsResp, err := sessViewer.ListSessions(ctx, &vraxterv1.ListSessionsRequest{})
	if err != nil || len(lsResp.GetSessions()) != 1 {
		t.Fatalf("ListSessions failed: resp=%+v err=%v", lsResp, err)
	}

	// AppendTurn
	if _, err := sessOp.AppendTurn(ctx, &vraxterv1.AppendTurnRequest{SessionId: "sess-1"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty content must fail InvalidArgument, got %v", err)
	}
	if _, err := sessOp.AppendTurn(ctx, &vraxterv1.AppendTurnRequest{SessionId: "sess-1", Content: "x", TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant AppendTurn must fail, got %v", err)
	}
	be.appendTurnErr = kernel.ErrSessionConflict
	if _, err := sessOp.AppendTurn(ctx, &vraxterv1.AppendTurnRequest{SessionId: "sess-1", Content: "x"}); status.Code(err) != codes.Aborted {
		t.Fatalf("ErrSessionConflict must map to Aborted, got %v", err)
	}
	be.appendTurnErr = nil
	seq := uint64(1)
	atResp, err := sessOp.AppendTurn(ctx, &vraxterv1.AppendTurnRequest{SessionId: "sess-1", Content: "next", ExpectedSeq: &seq})
	if err != nil || atResp.GetTurn().GetTurnSeq() != 2 {
		t.Fatalf("AppendTurn failed: resp=%+v err=%v", atResp, err)
	}

	// ShareSession
	if _, err := sessOp.ShareSession(ctx, &vraxterv1.ShareSessionRequest{SessionId: "sess-1"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("missing target_principal must fail InvalidArgument, got %v", err)
	}
	if _, err := sessOp.ShareSession(ctx, &vraxterv1.ShareSessionRequest{SessionId: "sess-1", TargetPrincipal: "bob", TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant ShareSession must fail, got %v", err)
	}
	be.shareSessErr = kernel.ErrPermissionDenied
	if _, err := sessOp.ShareSession(ctx, &vraxterv1.ShareSessionRequest{SessionId: "sess-1", TargetPrincipal: "bob"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("ShareSession backend err mapping failed: %v", err)
	}
	be.shareSessErr = nil
	shResp, err := sessOp.ShareSession(ctx, &vraxterv1.ShareSessionRequest{SessionId: "sess-1", TargetPrincipal: "bob", AccessLevel: string(kernel.SessionAccessCollaborator)})
	if err != nil || shResp.GetParticipant().GetPrincipal() != "bob" {
		t.Fatalf("ShareSession failed: resp=%+v err=%v", shResp, err)
	}

	// RevokeParticipant
	if _, err := sessOp.RevokeParticipant(ctx, &vraxterv1.RevokeParticipantRequest{SessionId: "sess-1"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("missing target_principal must fail InvalidArgument, got %v", err)
	}
	if _, err := sessOp.RevokeParticipant(ctx, &vraxterv1.RevokeParticipantRequest{SessionId: "sess-1", TargetPrincipal: "bob", TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant RevokeParticipant must fail, got %v", err)
	}
	be.revokeErr = kernel.ErrSessionNotFound
	if _, err := sessOp.RevokeParticipant(ctx, &vraxterv1.RevokeParticipantRequest{SessionId: "sess-1", TargetPrincipal: "bob"}); status.Code(err) != codes.NotFound {
		t.Fatalf("RevokeParticipant err mapping failed: %v", err)
	}
	be.revokeErr = nil
	rvResp, err := sessOp.RevokeParticipant(ctx, &vraxterv1.RevokeParticipantRequest{SessionId: "sess-1", TargetPrincipal: "bob"})
	if err != nil || !rvResp.GetRevoked() {
		t.Fatalf("RevokeParticipant failed: resp=%+v err=%v", rvResp, err)
	}

	// CloseSession
	if _, err := sessOp.CloseSession(ctx, &vraxterv1.CloseSessionRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty session_id must fail InvalidArgument, got %v", err)
	}
	if _, err := sessOp.CloseSession(ctx, &vraxterv1.CloseSessionRequest{SessionId: "sess-1", TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant CloseSession must fail, got %v", err)
	}
	be.closeSessErr = kernel.ErrSessionClosed
	if _, err := sessOp.CloseSession(ctx, &vraxterv1.CloseSessionRequest{SessionId: "sess-1"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("CloseSession ErrSessionClosed mapping failed: %v", err)
	}
	be.closeSessErr = nil
	clResp, err := sessOp.CloseSession(ctx, &vraxterv1.CloseSessionRequest{SessionId: "sess-1"})
	if err != nil || clResp.GetSession().GetStatus() != string(kernel.SessionStatusClosed) {
		t.Fatalf("CloseSession failed: resp=%+v err=%v", clResp, err)
	}

	// Converse (unary)
	if _, err := sessOp.Converse(ctx, &vraxterv1.ConverseRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty Converse message must fail InvalidArgument, got %v", err)
	}
	if _, err := sessOp.Converse(ctx, &vraxterv1.ConverseRequest{Message: "hi", TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant Converse must fail, got %v", err)
	}
	be.converseErr = kernel.ErrPlanTampered
	if _, err := sessOp.Converse(ctx, &vraxterv1.ConverseRequest{Message: "hi"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("Converse ErrPlanTampered mapping failed: %v", err)
	}
	be.converseErr = nil
	convResp, err := sessOp.Converse(ctx, &vraxterv1.ConverseRequest{SessionId: "sess-1", Message: "check host", PlanMode: "smart"})
	if err != nil || convResp.GetAssistantMessage() != "Done" || convResp.GetPlan().GetPlanId() != "plan-1" || len(convResp.GetPendingApprovals()) != 1 || convResp.GetPendingApprovals()[0].GetNonce() != "secret-nonce-1" {
		t.Fatalf("Converse failed: resp=%+v err=%v", convResp, err)
	}

	// ConverseStream
	badCS, err := sessOp.ConverseStream(ctx, &vraxterv1.ConverseRequest{})
	if err == nil {
		_, err = badCS.Recv()
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty ConverseStream message must fail InvalidArgument, got %v", err)
	}
	scopeCS, err := sessOp.ConverseStream(ctx, &vraxterv1.ConverseRequest{Message: "hi", TenantId: "other"})
	if err == nil {
		_, err = scopeCS.Recv()
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant ConverseStream must fail PermissionDenied, got %v", err)
	}
	be.converseErr = kernel.ErrSessionClosed
	errCS, err := sessOp.ConverseStream(ctx, &vraxterv1.ConverseRequest{Message: "hi"})
	if err == nil {
		for {
			_, err = errCS.Recv()
			if err != nil {
				break
			}
		}
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("ConverseStream backend error mapping failed: %v", err)
	}
	be.converseErr = nil

	okCS, err := sessOp.ConverseStream(ctx, &vraxterv1.ConverseRequest{SessionId: "sess-1", Message: "check host"})
	if err != nil {
		t.Fatalf("ConverseStream open failed: %v", err)
	}
	var csCount int
	for {
		ev, rErr := okCS.Recv()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			t.Fatalf("ConverseStream recv error: %v", rErr)
		}
		csCount++
		if ev.GetStage() == string(kernel.StageCompleted) && ev.GetFinalResponse().GetAssistantMessage() != "Done" {
			t.Fatalf("unexpected FinalResponse in stream: %+v", ev)
		}
	}
	if csCount != 3 {
		t.Fatalf("expected 3 ConverseStream events, got %d", csCount)
	}

	// ResolvePlan
	badRP, err := sessOp.ResolvePlan(ctx, &vraxterv1.ResolvePlanRequest{SessionId: "sess-1"})
	if err == nil {
		_, err = badRP.Recv()
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("ResolvePlan missing plan_id must fail InvalidArgument, got %v", err)
	}
	scopeRP, err := sessOp.ResolvePlan(ctx, &vraxterv1.ResolvePlanRequest{SessionId: "sess-1", PlanId: "plan-1", TenantId: "other"})
	if err == nil {
		_, err = scopeRP.Recv()
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant ResolvePlan must fail PermissionDenied, got %v", err)
	}
	be.resolvePlanErr = kernel.ErrPlanTampered
	errRP, err := sessOp.ResolvePlan(ctx, &vraxterv1.ResolvePlanRequest{SessionId: "sess-1", PlanId: "plan-1", Approved: true})
	if err == nil {
		for {
			_, err = errRP.Recv()
			if err != nil {
				break
			}
		}
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("ResolvePlan ErrPlanTampered mapping failed: %v", err)
	}
	be.resolvePlanErr = nil

	okRP, err := sessOp.ResolvePlan(ctx, &vraxterv1.ResolvePlanRequest{SessionId: "sess-1", PlanId: "plan-1", Approved: true})
	if err != nil {
		t.Fatalf("ResolvePlan open failed: %v", err)
	}
	var rpCount int
	for {
		_, rErr := okRP.Recv()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			t.Fatalf("ResolvePlan recv error: %v", rErr)
		}
		rpCount++
	}
	if rpCount != 2 {
		t.Fatalf("expected 2 ResolvePlan events, got %d", rpCount)
	}

	// Verify adversarial denials produced AUDIT_ACCESS_DENIED entries.
	if got := be.accessDeniedCount(); got < 10 {
		t.Fatalf("expected >= 10 AUDIT_ACCESS_DENIED entries from RBAC/scope denials, got %d", got)
	}

	// Verify idempotent Stop cleans up UDS socket file.
	srv.Stop()
	srv.Stop()
	if _, err := os.Stat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected UDS socket file removed on Stop, stat err=%v", err)
	}
}

func (m *mockBackend) UpsertTopologySnapshot(context.Context, kernel.TopologySnapshot) (kernel.DriftDelta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.driftDelta, m.upsertTopoErr
}
func (m *mockBackend) QueryBlastRadius(context.Context, string, string, string, int) (kernel.BlastRadiusResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.blastRes, m.blastErr
}
func (m *mockBackend) GetTopologyNode(context.Context, string, string, string) (kernel.AssetNode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.topoNode, m.getNodeErr
}
func (m *mockBackend) SavePlaybook(context.Context, kernel.Principal, kernel.SavePlaybookInput) (kernel.Playbook, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.playbook, m.savePBErr
}
func (m *mockBackend) PromoteSessionToPlaybook(context.Context, kernel.Principal, kernel.PromoteSessionInput) (kernel.Playbook, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.playbook, m.promotePBErr
}
func (m *mockBackend) SearchPlaybooks(context.Context, string, string, string, int) ([]kernel.Playbook, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.playbooks, m.searchPBErr
}
func (m *mockBackend) ExecuteSkill(context.Context, kernel.ExecuteSkillRequest) (kernel.ObjectiveRunResult, error) {
	return kernel.ObjectiveRunResult{Objective: kernel.Objective{ObjectiveID: "obj-mock", Status: kernel.ObjectiveCompleted}}, nil
}
func (m *mockBackend) CreateObjective(context.Context, kernel.CreateObjectiveRequest) (kernel.ObjectiveRunResult, error) {
	return kernel.ObjectiveRunResult{Objective: kernel.Objective{ObjectiveID: "obj-mock", Status: kernel.ObjectiveCompleted}}, nil
}
func (m *mockBackend) GetObjective(context.Context, kernel.Principal, string) (kernel.ObjectiveRunResult, error) {
	return kernel.ObjectiveRunResult{Objective: kernel.Objective{ObjectiveID: "obj-mock", Status: kernel.ObjectiveCompleted}}, nil
}
func (m *mockBackend) ListObjectives(context.Context, kernel.Principal, kernel.ObjectiveStatus, int) ([]kernel.Objective, error) {
	return nil, nil
}
func (m *mockBackend) ResumeObjective(context.Context, kernel.Principal, string) (kernel.ObjectiveRunResult, error) {
	return kernel.ObjectiveRunResult{Objective: kernel.Objective{ObjectiveID: "obj-mock", Status: kernel.ObjectiveCompleted}}, nil
}
func (m *mockBackend) AbortObjective(context.Context, kernel.Principal, string, string) (kernel.ObjectiveRunResult, error) {
	return kernel.ObjectiveRunResult{Objective: kernel.Objective{ObjectiveID: "obj-mock", Status: kernel.ObjectiveAborted}}, nil
}
func (m *mockBackend) ExportEvidenceBundle(context.Context, kernel.Principal, string) (kernel.EvidenceBundle, error) {
	return kernel.EvidenceBundle{BundleVersion: 1, BundleID: "ev-mock", ObjectiveID: "obj-mock"}, nil
}
func (m *mockBackend) ListCapabilities(context.Context, string, string) ([]kernel.CapabilityMetadata, error) {
	return nil, nil
}

func TestTopologyPlaybookAndListSkillsRPCs(t *testing.T) {
	be := newDefaultMockBackend()
	now := time.Now().UTC()
	node := kernel.AssetNode{
		NodeID: "edge-gw-01", TenantID: "acme", VerticalID: "sentinel",
		Kind: "gateway", ConfigHash: "h1", Attributes: json.RawMessage(`{"ip":"10.0.0.1"}`),
		ExposedPublic: true, Drifted: false, FirstSeenAt: now, LastSeenAt: now,
	}
	edge := kernel.AssetEdge{TenantID: "acme", VerticalID: "sentinel", SrcNodeID: "edge-gw-01", Relation: "routes_to", DstNodeID: "db-01", UpdatedAt: now}
	be.topoNode = node
	be.driftDelta = kernel.DriftDelta{
		TenantID: "acme", VerticalID: "sentinel",
		Added:    []kernel.AssetNode{node},
		Modified: []kernel.DriftChange{{NodeID: "db-01", Kind: "postgres", ChangeType: kernel.DriftModified, PrevHash: "a", NextHash: "b"}},
		Removed:  []string{"old-01"}, DetectedAt: now,
	}
	be.blastRes = kernel.BlastRadiusResult{
		RootNodeID: "edge-gw-01", MaxDepth: 3, Nodes: []kernel.AssetNode{node}, Edges: []kernel.AssetEdge{edge},
		DepthByNode: map[string]int{"edge-gw-01": 0, "db-01": 1},
	}
	be.playbook = kernel.Playbook{
		PlaybookID: "pb-1", TenantID: "acme", VerticalID: "sentinel",
		SourceSessionID: "sess-1", Title: "TLS Rotation", Tags: []string{"tls"},
		Resolution: "Rotate leaf cert", VerifiedBy: "ops-user", CreatedAt: now,
	}
	be.playbooks = []kernel.Playbook{be.playbook}

	pki := generateTestPKI(t, t.TempDir())
	srv, err := transport.NewServer(be, transport.ServerConfig{
		Transport: config.TransportConfig{
			MTLS: config.MTLSConfig{
				Enabled: true, ListenAddr: "127.0.0.1:0",
				ServerCertPath: pki.serverCertPath, ServerKeyPath: pki.serverKeyPath, ClientCAPath: pki.caCertPath,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	viewerConn := dialMTLS(t, srv.MTLSAddr(), pki.viewerCertPath, pki.viewerKeyPath, pki.caCertPath)
	opConn := dialMTLS(t, srv.MTLSAddr(), pki.operatorCertPath, pki.operatorKeyPath, pki.caCertPath)

	// 1. SkillService.ListSkills
	skV := vraxterv1.NewSkillServiceClient(viewerConn)
	if ls, err := skV.ListSkills(ctx, &vraxterv1.ListSkillsRequest{}); err != nil || len(ls.GetSkills()) != 1 {
		t.Fatalf("viewer ListSkills failed: %v %+v", err, ls)
	}
	if _, err := skV.ListSkills(ctx, &vraxterv1.ListSkillsRequest{TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant ListSkills must fail PermissionDenied, got %v", err)
	}
	be.listSkillsErr = kernel.ErrInvalidInput
	if _, err := skV.ListSkills(ctx, &vraxterv1.ListSkillsRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("ListSkills error mapping failed: %v", err)
	}
	be.listSkillsErr = nil

	// 2. TopologyService
	topoV := vraxterv1.NewTopologyServiceClient(viewerConn)
	topoOp := vraxterv1.NewTopologyServiceClient(opConn)

	// Viewer cannot UpsertSnapshot
	if _, err := topoV.UpsertSnapshot(ctx, &vraxterv1.UpsertSnapshotRequest{Nodes: []*vraxterv1.AssetNode{{NodeId: "n1"}}}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("viewer UpsertSnapshot must fail PermissionDenied, got %v", err)
	}
	// Invalid inputs on UpsertSnapshot
	for _, bad := range []*vraxterv1.UpsertSnapshotRequest{
		{},
		{Nodes: []*vraxterv1.AssetNode{{NodeId: ""}}},
		{Nodes: []*vraxterv1.AssetNode{{NodeId: "n1", AttributesJson: []byte("{bad")}}},
		{Nodes: []*vraxterv1.AssetNode{{NodeId: "n1"}}, Edges: []*vraxterv1.AssetEdge{{SrcNodeId: "n1"}}},
	} {
		if _, err := topoOp.UpsertSnapshot(ctx, bad); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("expected InvalidArgument for %+v, got %v", bad, err)
		}
	}
	if _, err := topoOp.UpsertSnapshot(ctx, &vraxterv1.UpsertSnapshotRequest{TenantId: "other", Nodes: []*vraxterv1.AssetNode{{NodeId: "n1"}}}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant UpsertSnapshot must fail PermissionDenied, got %v", err)
	}
	upResp, err := topoOp.UpsertSnapshot(ctx, &vraxterv1.UpsertSnapshotRequest{
		Nodes: []*vraxterv1.AssetNode{{NodeId: "edge-gw-01", Kind: "gateway", ConfigHash: "h1", AttributesJson: []byte(`{"ip":"10.0.0.1"}`), ExposedPublic: true}},
		Edges: []*vraxterv1.AssetEdge{{SrcNodeId: "edge-gw-01", Relation: "routes_to", DstNodeId: "db-01"}},
	})
	if err != nil || len(upResp.GetDelta().GetAdded()) != 1 || len(upResp.GetDelta().GetModified()) != 1 {
		t.Fatalf("UpsertSnapshot failed: %v %+v", err, upResp)
	}
	be.upsertTopoErr = kernel.ErrInvalidInput
	if _, err := topoOp.UpsertSnapshot(ctx, &vraxterv1.UpsertSnapshotRequest{Nodes: []*vraxterv1.AssetNode{{NodeId: "n1"}}}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("UpsertSnapshot backend err mapping failed: %v", err)
	}
	be.upsertTopoErr = nil

	// QueryBlastRadius & GetNode
	if _, err := topoV.QueryBlastRadius(ctx, &vraxterv1.QueryBlastRadiusRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty root_node_id must fail InvalidArgument, got %v", err)
	}
	if _, err := topoV.QueryBlastRadius(ctx, &vraxterv1.QueryBlastRadiusRequest{RootNodeId: "edge-gw-01", TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant QueryBlastRadius must fail PermissionDenied, got %v", err)
	}
	br, err := topoV.QueryBlastRadius(ctx, &vraxterv1.QueryBlastRadiusRequest{RootNodeId: "edge-gw-01", MaxDepth: 3})
	if err != nil || len(br.GetNodes()) != 1 || len(br.GetEdges()) != 1 || br.GetDepthByNode()["db-01"] != 1 {
		t.Fatalf("QueryBlastRadius failed: %v %+v", err, br)
	}
	be.blastErr = kernel.ErrInvalidInput
	if _, err := topoV.QueryBlastRadius(ctx, &vraxterv1.QueryBlastRadiusRequest{RootNodeId: "x"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("QueryBlastRadius backend err mapping failed: %v", err)
	}
	be.blastErr = nil

	if _, err := topoV.GetNode(ctx, &vraxterv1.GetNodeRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty node_id must fail InvalidArgument, got %v", err)
	}
	if _, err := topoV.GetNode(ctx, &vraxterv1.GetNodeRequest{NodeId: "edge-gw-01", TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant GetNode must fail PermissionDenied, got %v", err)
	}
	gn, err := topoV.GetNode(ctx, &vraxterv1.GetNodeRequest{NodeId: "edge-gw-01"})
	if err != nil || gn.GetNode().GetNodeId() != "edge-gw-01" {
		t.Fatalf("GetNode failed: %v %+v", err, gn)
	}
	be.getNodeErr = kernel.ErrInvalidInput
	if _, err := topoV.GetNode(ctx, &vraxterv1.GetNodeRequest{NodeId: "missing"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("GetNode backend err mapping failed: %v", err)
	}
	be.getNodeErr = nil

	// 3. PlaybookService
	pbV := vraxterv1.NewPlaybookServiceClient(viewerConn)
	pbOp := vraxterv1.NewPlaybookServiceClient(opConn)

	if _, err := pbV.SavePlaybook(ctx, &vraxterv1.SavePlaybookRequest{Title: "t", Resolution: "r"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("viewer SavePlaybook must fail PermissionDenied, got %v", err)
	}
	if _, err := pbV.PromoteSession(ctx, &vraxterv1.PromoteSessionRequest{SessionId: "s1"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("viewer PromoteSession must fail PermissionDenied, got %v", err)
	}
	if _, err := pbOp.SavePlaybook(ctx, &vraxterv1.SavePlaybookRequest{Title: "only-title"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("missing resolution must fail InvalidArgument, got %v", err)
	}
	if _, err := pbOp.SavePlaybook(ctx, &vraxterv1.SavePlaybookRequest{TenantId: "other", Title: "t", Resolution: "r"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant SavePlaybook must fail PermissionDenied, got %v", err)
	}
	sp, err := pbOp.SavePlaybook(ctx, &vraxterv1.SavePlaybookRequest{Title: "TLS Rotation", Tags: []string{"tls"}, Resolution: "Rotate leaf cert"})
	if err != nil || sp.GetPlaybook().GetPlaybookId() != "pb-1" {
		t.Fatalf("SavePlaybook failed: %v %+v", err, sp)
	}
	be.savePBErr = kernel.ErrAuditFailure
	if _, err := pbOp.SavePlaybook(ctx, &vraxterv1.SavePlaybookRequest{Title: "t", Resolution: "r"}); status.Code(err) != codes.Internal {
		t.Fatalf("SavePlaybook ErrAuditFailure mapping failed: %v", err)
	}
	be.savePBErr = nil

	if _, err := pbOp.PromoteSession(ctx, &vraxterv1.PromoteSessionRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("missing session_id must fail InvalidArgument, got %v", err)
	}
	if _, err := pbOp.PromoteSession(ctx, &vraxterv1.PromoteSessionRequest{TenantId: "other", SessionId: "s1"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant PromoteSession must fail PermissionDenied, got %v", err)
	}
	pr, err := pbOp.PromoteSession(ctx, &vraxterv1.PromoteSessionRequest{SessionId: "sess-1", Title: "TLS Rotation", Tags: []string{"tls"}})
	if err != nil || pr.GetPlaybook().GetPlaybookId() != "pb-1" {
		t.Fatalf("PromoteSession failed: %v %+v", err, pr)
	}
	be.promotePBErr = kernel.ErrSessionNotFound
	if _, err := pbOp.PromoteSession(ctx, &vraxterv1.PromoteSessionRequest{SessionId: "missing"}); status.Code(err) != codes.NotFound {
		t.Fatalf("PromoteSession ErrSessionNotFound mapping failed: %v", err)
	}
	be.promotePBErr = nil

	if _, err := pbV.SearchPlaybooks(ctx, &vraxterv1.SearchPlaybooksRequest{TenantId: "other", Query: "tls"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant SearchPlaybooks must fail PermissionDenied, got %v", err)
	}
	sr, err := pbV.SearchPlaybooks(ctx, &vraxterv1.SearchPlaybooksRequest{Query: "tls", Limit: 5})
	if err != nil || len(sr.GetPlaybooks()) != 1 {
		t.Fatalf("viewer SearchPlaybooks failed: %v %+v", err, sr)
	}
	be.searchPBErr = kernel.ErrInvalidInput
	if _, err := pbV.SearchPlaybooks(ctx, &vraxterv1.SearchPlaybooksRequest{Query: "tls"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("SearchPlaybooks backend err mapping failed: %v", err)
	}
}
