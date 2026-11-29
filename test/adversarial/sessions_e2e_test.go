package adversarial_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

func TestAdversarialCollaborativeSessionsGRPCACLCLIAndRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	sockDir, err := os.MkdirTemp("", "vxs-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "s.sock")

	pki := newTestPKI(t)
	ctlBin := buildVraxterctlBinary(t)

	cfgPub, cfgPriv, _ := ed25519.GenerateKey(rand.Reader)
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	tCfg := config.TransportConfig{
		UDS: config.UDSConfig{Enabled: true, SocketPath: sockPath, FileMode: 0o600},
		MTLS: config.MTLSConfig{
			Enabled: true, ListenAddr: "127.0.0.1:0",
			ServerCertPath: pki.serverCertPath, ServerKeyPath: pki.serverKeyPath,
			ClientCAPath: pki.caCertPath, MinTLSVersion: tls.VersionTLS13,
		},
	}
	cfg := config.VerticalConfig{
		TenantID: "acme", VerticalID: "collab-sec",
		StateLimits: config.StateLimitsConfig{MaxEntities: 64, MaxRecentEvents: 64, MaxEntityBytes: 1024},
		Cognitive:   config.CognitiveConfig{Enabled: false},
		Security: config.SecurityConfig{
			AirgapMode:           true,
			RequireSignedConfig:  true,
			TrustedConfigPubKeys: []string{hex.EncodeToString(cfgPub)},
			RBAC: config.RBACConfig{
				Bindings: []config.RoleBinding{
					{PrincipalID: "uid:1000", TenantID: "acme", VerticalID: "collab-sec", Role: kernel.RoleOperator},
					{PrincipalID: "uid:1001", TenantID: "acme", VerticalID: "collab-sec", Role: kernel.RoleOperator},
					{PrincipalID: "uid:1002", TenantID: "acme", VerticalID: "collab-sec", Role: kernel.RoleOperator},
					{PrincipalID: "global-viewer", TenantID: "acme", VerticalID: "collab-sec", Role: kernel.RoleViewer},
					{PrincipalID: "sec-admin", TenantID: "acme", VerticalID: "collab-sec", Role: kernel.RoleSecurityAdmin},
				},
			},
			Policy:  config.PolicyConfig{DefaultEffect: kernel.EffectDeny},
			Network: config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto: config.CryptoConfig{
				SQLitePath: filepath.Join(dir, "state.db"), AuditJSONLPath: filepath.Join(dir, "audit.jsonl"),
				AuditMaxFileBytes: 4 << 20, AuditMaxBackups: 5, SandboxWorkDir: filepath.Join(dir, "sandbox"),
			},
		},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 2_000_000, MaxMemoryPages: 64, Timeout: 5 * time.Second,
			MaxDiskBytes: 1 << 20, MaxFiles: 16, MaxFileBytes: 256 << 10,
			MaxStdoutBytes: 64 << 10, MaxStderrBytes: 16 << 10,
		},
		Transport: tCfg,
	}
	cfg.Normalize()
	cfgBytes, _ := json.MarshalIndent(cfg, "", "  ")
	cfgPath := filepath.Join(dir, "config.json")
	_ = os.WriteFile(cfgPath, cfgBytes, 0o600)
	_ = os.WriteFile(cfgPath+".sig", []byte(hex.EncodeToString(ed25519.Sign(cfgPriv, cfgBytes))), 0o600)

	boot := func() (*runtime.Kernel, *runtime.GRPCServer) {
		k, err := runtime.NewBuilder(
			runtime.WithConfigFile(cfgPath),
			runtime.WithRequireSignedConfig(cfgPub),
			runtime.WithMasterKey(masterKey),
		).Build(ctx)
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if err := k.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		srv, err := k.NewGRPCServer(tCfg, []runtime.PeerMapping{
			currentUserPeerMapping(t, "uid:1000", "acme", "collab-sec", kernel.RoleOperator),
		})
		if err != nil {
			t.Fatalf("NewGRPCServer: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("GRPCServer.Start: %v", err)
		}
		return k, srv
	}

	k1, srv1 := boot()

	runCTL := func(extraArgs ...string) string {
		t.Helper()
		base := []string{"--uds", srv1.UDSPath(), "--tenant", "acme", "--vertical", "collab-sec"}
		cmd := exec.Command(ctlBin, append(base, extraArgs...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("vraxterctl %v failed: %v\n%s", extraArgs, err, string(out))
		}
		return string(out)
	}

	// Issue distinct mTLS 1.3 client certificates for multi-user collaboration & adversarial roles.
	collabCert, collabKey := pki.issueClientCert(t, "uid:1001", "acme", "collab-sec", kernel.RoleOperator)
	obsCert, obsKey := pki.issueClientCert(t, "uid:1002", "acme", "collab-sec", kernel.RoleOperator)
	uninvCert, uninvKey := pki.issueClientCert(t, "uid:1003", "acme", "collab-sec", kernel.RoleOperator)
	viewerCert, viewerKey := pki.issueClientCert(t, "global-viewer", "acme", "collab-sec", kernel.RoleViewer)
	globexCert, globexKey := pki.issueClientCert(t, "globex-op", "globex", "collab-sec", kernel.RoleOperator)
	adminCert, adminKey := pki.issueClientCert(t, "sec-admin", "acme", "collab-sec", kernel.RoleSecurityAdmin)

	collabCli := vraxterv1.NewSessionServiceClient(dialMTLSClient(t, srv1.MTLSAddr(), collabCert, collabKey, pki.caCertPath))
	obsCli := vraxterv1.NewSessionServiceClient(dialMTLSClient(t, srv1.MTLSAddr(), obsCert, obsKey, pki.caCertPath))
	uninvCli := vraxterv1.NewSessionServiceClient(dialMTLSClient(t, srv1.MTLSAddr(), uninvCert, uninvKey, pki.caCertPath))
	viewerCli := vraxterv1.NewSessionServiceClient(dialMTLSClient(t, srv1.MTLSAddr(), viewerCert, viewerKey, pki.caCertPath))
	globexCli := vraxterv1.NewSessionServiceClient(dialMTLSClient(t, srv1.MTLSAddr(), globexCert, globexKey, pki.caCertPath))
	adminConn := dialMTLSClient(t, srv1.MTLSAddr(), adminCert, adminKey, pki.caCertPath)

	// 1. Owner (uid:1000 via UDS vraxterctl) creates session & appends turn 1.
	createOut := runCTL("session", "create", "--title", "IR-2026-01")
	var created struct {
		Session struct {
			SessionID string `json:"session_id"`
		} `json:"session"`
	}
	if err := json.Unmarshal([]byte(createOut), &created); err != nil || created.Session.SessionID == "" {
		t.Fatalf("parse session create failed: err=%v out:\n%s", err, createOut)
	}
	sid := created.Session.SessionID

	const secretPhrase = "sensitive-root-cause-note-zebra-991"
	runCTL("session", "say", "--id", sid, "--text", secretPhrase)
	listOut := runCTL("session", "list")
	if !strings.Contains(listOut, sid) {
		t.Fatalf("session list missing created session:\n%s", listOut)
	}

	// 2. Owner shares session as collaborator with uid:1001 and as observer with uid:1002 via vraxterctl.
	runCTL("session", "share", "--id", sid, "--principal", "uid:1001", "--level", "collaborator")
	runCTL("session", "share", "--id", sid, "--principal", "uid:1002", "--level", "observer")

	// Attempting to grant collaborator to global-viewer MUST fail!
	failShare := exec.Command(ctlBin, "--uds", srv1.UDSPath(), "--tenant", "acme", "--vertical", "collab-sec",
		"session", "share", "--id", sid, "--principal", "global-viewer", "--level", "collaborator")
	if out, err := failShare.CombinedOutput(); err == nil {
		t.Fatalf("granting collaborator to global-viewer must fail, got:\n%s", string(out))
	}
	// Granting observer to global-viewer succeeds!
	runCTL("session", "share", "--id", sid, "--principal", "global-viewer", "--level", "observer")

	// 3. Collaborator uid:1001 writes handoff turn with optimistic expected_seq=2; stale expected_seq=1 returns codes.Aborted!
	stale := uint64(1)
	if _, err := collabCli.AppendTurn(ctx, &vraxterv1.AppendTurnRequest{
		TenantId: "acme", VerticalId: "collab-sec", SessionId: sid, Kind: "handoff", Content: "stale", ExpectedSeq: &stale,
	}); status.Code(err) != codes.Aborted {
		t.Fatalf("stale expected_seq must return codes.Aborted, got %v", err)
	}
	seq2 := uint64(2)
	t2Resp, err := collabCli.AppendTurn(ctx, &vraxterv1.AppendTurnRequest{
		TenantId: "acme", VerticalId: "collab-sec", SessionId: sid, Kind: "handoff", Content: "handoff-from-1001", ExpectedSeq: &seq2,
	})
	if err != nil || t2Resp.GetTurn().GetAuthorPrincipal() != "uid:1001" || t2Resp.GetTurn().GetKind() != "handoff" {
		t.Fatalf("collaborator AppendTurn failed: resp=%+v err=%v", t2Resp, err)
	}

	// 4. Observer uid:1002 & global-viewer can read, CANNOT write (PermissionDenied + AUDIT_ACCESS_DENIED)!
	if got, err := obsCli.GetSession(ctx, &vraxterv1.GetSessionRequest{TenantId: "acme", VerticalId: "collab-sec", SessionId: sid}); err != nil || len(got.GetSession().GetTurns()) != 2 {
		t.Fatalf("observer GetSession failed: err=%v", err)
	}
	if _, err := obsCli.AppendTurn(ctx, &vraxterv1.AppendTurnRequest{
		TenantId: "acme", VerticalId: "collab-sec", SessionId: sid, Kind: "user", Content: "observer-write",
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("observer AppendTurn must return PermissionDenied, got %v", err)
	}
	if got, err := viewerCli.GetSession(ctx, &vraxterv1.GetSessionRequest{TenantId: "acme", VerticalId: "collab-sec", SessionId: sid}); err != nil || len(got.GetSession().GetTurns()) != 2 {
		t.Fatalf("global-viewer observer GetSession failed: err=%v", err)
	}
	if _, err := viewerCli.AppendTurn(ctx, &vraxterv1.AppendTurnRequest{
		TenantId: "acme", VerticalId: "collab-sec", SessionId: sid, Kind: "user", Content: "viewer-write",
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("global-viewer AppendTurn must return PermissionDenied, got %v", err)
	}

	// 5. Uninvited uid:1003 and cross-tenant globex-op rejected with PermissionDenied!
	if _, err := uninvCli.GetSession(ctx, &vraxterv1.GetSessionRequest{TenantId: "acme", VerticalId: "collab-sec", SessionId: sid}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("uninvited GetSession must return PermissionDenied, got %v", err)
	}
	if _, err := globexCli.GetSession(ctx, &vraxterv1.GetSessionRequest{TenantId: "acme", VerticalId: "collab-sec", SessionId: sid}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant GetSession must return PermissionDenied, got %v", err)
	}

	// 6. Revoke uid:1001 via vraxterctl -> access cut immediately!
	runCTL("session", "revoke", "--id", sid, "--principal", "uid:1001")
	if _, err := collabCli.GetSession(ctx, &vraxterv1.GetSessionRequest{TenantId: "acme", VerticalId: "collab-sec", SessionId: sid}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("revoked collaborator must fail GetSession immediately, got %v", err)
	}

	// 7. Close session via vraxterctl -> further writes rejected!
	runCTL("session", "close", "--id", sid)
	failSay := exec.Command(ctlBin, "--uds", srv1.UDSPath(), "--tenant", "acme", "--vertical", "collab-sec",
		"session", "say", "--id", sid, "--text", "after-close")
	if out, err := failSay.CombinedOutput(); err == nil {
		t.Fatalf("session say on closed session must fail, got:\n%s", string(out))
	}

	// 8. Verify forensic audit trail contains SESSION_CREATED, SESSION_SHARED, SESSION_ACCESS_REVOKED, SESSION_CLOSED, and AUDIT_ACCESS_DENIED!
	auditCli := vraxterv1.NewAuditServiceClient(adminConn)
	for _, kind := range []kernel.AuditEventKind{
		kernel.AuditSessionCreated, kernel.AuditSessionShared,
		kernel.AuditSessionAccessRevoked, kernel.AuditSessionClosed,
		kernel.AuditAccessDenied,
	} {
		qResp, qErr := auditCli.QueryAudit(ctx, &vraxterv1.QueryAuditRequest{TenantId: "acme", VerticalId: "collab-sec", Kind: string(kind)})
		if qErr != nil || len(qResp.GetEntries()) == 0 {
			t.Fatalf("expected >=1 audit entry of kind %s, got %d (err=%v)", kind, len(qResp.GetEntries()), qErr)
		}
	}

	pubKey := k1.AuditPublicKey()
	srv1.Stop()
	if err := k1.Stop(ctx); err != nil {
		t.Fatalf("k1.Stop: %v", err)
	}

	// 9. Verify ZERO plaintext on disk AND survival across Kernel restart + offline audit verification!
	rawDB, err := os.ReadFile(cfg.Security.Crypto.SQLitePath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawDB, []byte(secretPhrase)) || bytes.Contains(rawDB, []byte("handoff-from-1001")) {
		t.Fatal("SECURITY LEAK: unencrypted session turn content found in SQLite DB on disk")
	}

	k2, srv2 := boot()
	defer func() { srv2.Stop(); _ = k2.Stop(ctx) }()
	showOut, err := exec.Command(ctlBin, "--uds", srv2.UDSPath(), "--tenant", "acme", "--vertical", "collab-sec",
		"session", "show", "--id", sid).CombinedOutput()
	if err != nil || !strings.Contains(string(showOut), secretPhrase) || !strings.Contains(string(showOut), "handoff-from-1001") {
		t.Fatalf("session show after Kernel restart failed: err=%v out:\n%s", err, string(showOut))
	}

	offlineRep, err := runtime.VerifyAuditOffline(ctx, cfg.Security.Crypto.SQLitePath, cfg.Security.Crypto.AuditJSONLPath, 5, pubKey)
	if err != nil || !offlineRep.Valid || !offlineRep.DualSinkConsistent {
		t.Fatalf("VerifyAuditOffline failed: report=%+v err=%v", offlineRep, err)
	}
}
