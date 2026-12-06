package adversarial_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/vraxter/core/internal/transport"
	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

type testDaemon struct {
	dir        string
	cfg        config.VerticalConfig
	pki        *testPKI
	skillPub   ed25519.PublicKey
	skillPriv  ed25519.PrivateKey
	wasmBytes  []byte
	kernel     *runtime.Kernel
	grpcServer *runtime.GRPCServer
}

func startTestDaemon(t *testing.T, udsRole kernel.Role, extraOpts ...runtime.Option) *testDaemon {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	pki := newTestPKI(t)

	cfgPub, cfgPriv, _ := ed25519.GenerateKey(rand.Reader)
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	sockDir, err := os.MkdirTemp("", "vx-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "v.sock")
	tCfg := config.TransportConfig{
		UDS: config.UDSConfig{
			Enabled:    true,
			SocketPath: sockPath,
			FileMode:   0o600,
		},
		MTLS: config.MTLSConfig{
			Enabled:        true,
			ListenAddr:     "127.0.0.1:0",
			ServerCertPath: pki.serverCertPath,
			ServerKeyPath:  pki.serverKeyPath,
			ClientCAPath:   pki.caCertPath,
			MinTLSVersion:  tls.VersionTLS13,
		},
	}

	cfg := config.VerticalConfig{
		TenantID:   "acme",
		VerticalID: "cloud-sentinel",
		StateLimits: config.StateLimitsConfig{
			MaxEntities: 128, MaxRecentEvents: 128, MaxEntityBytes: 2048,
		},
		FastPathRules: []config.FastPathRuleConfig{
			{
				ID:         "auto-contain-imds",
				EventKind:  "imds_probe",
				Expression: `event.payload.severity == "critical"`,
				ActionKind:         kernel.ActionKindNativeActuator,
				Target:             "isolate-workload",
				ParametersTemplate: json.RawMessage(`{"action":"isolate"}`),
				Priority:           100,
			},
			{
				ID:         "hitl-wasm-contain",
				EventKind:  "lateral_movement",
				Expression: `event.payload.severity == "high"`,
				ActionKind: kernel.ActionKindWASMSkill,
				Target:     "cloud-sentinel-contain",
				Priority:   90,
			},
		},
		Cognitive: config.CognitiveConfig{Enabled: false},
		Security: config.SecurityConfig{
			AirgapMode:           true,
			RequireSignedConfig:  true,
			TrustedConfigPubKeys: []string{hex.EncodeToString(cfgPub)},
			TrustedSkillPubKeys:  []string{hex.EncodeToString(skillPub)},
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{
						ID:           "allow-isolate",
						Effect:       kernel.EffectAllow,
						AllowedRoles: []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:  []kernel.ActionKind{kernel.ActionKindNativeActuator},
						Targets:      []string{"isolate-workload"},
					},
					{
						ID:                 "hitl-contain",
						Effect:             kernel.EffectRequireApproval,
						AllowedRoles:       []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:        []kernel.ActionKind{kernel.ActionKindWASMSkill},
						Targets:            []string{"cloud-sentinel-contain"},
						RequireApprovalTTL: 5 * time.Minute,
					},
				},
			},
			Network: config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto: config.CryptoConfig{
				SQLitePath:        filepath.Join(dir, "state.db"),
				AuditJSONLPath:    filepath.Join(dir, "audit.jsonl"),
				AuditMaxFileBytes: 4 << 20,
				AuditMaxBackups:   5,
				SandboxWorkDir:    filepath.Join(dir, "sandbox"),
			},
		},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 5_000_000, MaxMemoryPages: 64, Timeout: 30 * time.Second,
			MaxDiskBytes: 1 << 20, MaxFiles: 16, MaxFileBytes: 256 << 10,
			MaxStdoutBytes: 64 << 10, MaxStderrBytes: 16 << 10,
		},
		Transport: tCfg,
	}
	cfg.Normalize()

	cfgBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgSig := ed25519.Sign(cfgPriv, cfgBytes)
	if err := os.WriteFile(cfgPath+".sig", []byte(hex.EncodeToString(cfgSig)), 0o600); err != nil {
		t.Fatal(err)
	}

	wasmBytes := buildExampleWASMSkill(t)
	manifest := kernel.SkillManifest{
		Name:         "cloud-sentinel-contain",
		Version:      "1.0.0",
		TenantID:     "acme",
		VerticalID:   "cloud-sentinel",
		TrustTier:    kernel.TrustTierCorporate,
		InputSchema:  json.RawMessage(`{"type":"object","properties":{"host":{"type":"string"},"severity":{"type":"string"}},"required":["host","severity"]}`),
		OutputSchema: json.RawMessage(`{"type":"object","properties":{"contained":{"type":"boolean"},"host":{"type":"string"},"skill":{"type":"string"}},"required":["contained","host","skill"]}`),
		Limits:       cfg.DefaultSandboxLimits,
		Network:      kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
	}
	if err := runtime.SignSkillManifest(skillPriv, &manifest, wasmBytes); err != nil {
		t.Fatalf("SignSkillManifest: %v", err)
	}

	opts := []runtime.Option{
		runtime.WithConfigFile(cfgPath),
		runtime.WithRequireSignedConfig(cfgPub),
		runtime.WithMasterKey(masterKey),
		runtime.WithSkillTrustKeys([]ed25519.PublicKey{skillPub}, nil, false),
		runtime.WithSkillBundle(kernel.SkillBundle{Manifest: manifest, WasmBytes: wasmBytes}),
		runtime.WithActuator(stubActuator{}),
	}
	opts = append(opts, extraOpts...)

	k, err := runtime.NewBuilder(opts...).Build(ctx)
	if err != nil {
		t.Fatalf("Builder.Build: %v", err)
	}
	if err := k.Start(ctx); err != nil {
		t.Fatalf("Kernel.Start: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := k.Stop(stopCtx); err != nil {
			t.Errorf("Kernel.Stop: %v", err)
		}
	})

	srv, err := k.NewGRPCServer(tCfg, []runtime.PeerMapping{
		currentUserPeerMapping(t, "local-uds-user", "acme", "cloud-sentinel", udsRole),
	})
	if err != nil {
		t.Fatalf("NewGRPCServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("GRPCServer.Start: %v", err)
	}
	t.Cleanup(func() { srv.Stop() })

	return &testDaemon{
		dir:        dir,
		cfg:        cfg,
		pki:        pki,
		skillPub:   skillPub,
		skillPriv:  skillPriv,
		wasmBytes:  wasmBytes,
		kernel:     k,
		grpcServer: srv,
	}
}

type stubActuator struct{}

func (stubActuator) Name() string { return "isolate-workload" }
func (stubActuator) Execute(_ context.Context, dec kernel.PolicyDecision, params json.RawMessage) (json.RawMessage, error) {
	if !dec.Allowed || dec.DecisionID == "" {
		return nil, kernel.ErrDenied
	}
	return json.Marshal(map[string]any{"isolated": true, "decision": dec.DecisionID, "params": json.RawMessage(params)})
}

func dialMTLSClient(t *testing.T, addr, certPath, keyPath, caPath string) *grpc.ClientConn {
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

func dialUDSClient(t *testing.T, sockPath string) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient("passthrough:///unix",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		}),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient UDS: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestAdversarialMultiUserConcurrentGRPCAndRBACAntiDowngrade(t *testing.T) {
	ctx := context.Background()
	d := startTestDaemon(t, kernel.RoleOperator)

	viewerCert, viewerKey := d.pki.issueClientCert(t, "auditor-1", "acme", "cloud-sentinel", kernel.RoleViewer)
	opCert, opKey := d.pki.issueClientCert(t, "ops-1", "acme", "cloud-sentinel", kernel.RoleOperator)
	opGlobexCert, opGlobexKey := d.pki.issueClientCert(t, "ops-globex", "globex", "cloud-sentinel", kernel.RoleOperator)
	adminCert, adminKey := d.pki.issueClientCert(t, "sec-admin-1", "acme", "cloud-sentinel", kernel.RoleSecurityAdmin)

	viewerConn := dialMTLSClient(t, d.grpcServer.MTLSAddr(), viewerCert, viewerKey, d.pki.caCertPath)
	opConn := dialMTLSClient(t, d.grpcServer.MTLSAddr(), opCert, opKey, d.pki.caCertPath)
	globexConn := dialMTLSClient(t, d.grpcServer.MTLSAddr(), opGlobexCert, opGlobexKey, d.pki.caCertPath)
	adminConn := dialMTLSClient(t, d.grpcServer.MTLSAddr(), adminCert, adminKey, d.pki.caCertPath)
	udsConn := dialUDSClient(t, d.grpcServer.UDSPath())

	// 1. Adversarial TLS 1.2 downgrade attempt against mTLS 1.3 server MUST fail handshake.
	t.Run("mtls_rejects_tls12_downgrade", func(t *testing.T) {
		cert, _ := tls.LoadX509KeyPair(opCert, opKey)
		caPEM, _ := os.ReadFile(d.pki.caCertPath)
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(caPEM)
		tls12Creds := credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
			ServerName: "localhost", Certificates: []tls.Certificate{cert}, RootCAs: pool,
		})
		badConn, err := grpc.NewClient(d.grpcServer.MTLSAddr(), grpc.WithTransportCredentials(tls12Creds))
		if err != nil {
			t.Fatal(err)
		}
		defer badConn.Close()
		callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if _, err := vraxterv1.NewConfigServiceClient(badConn).GetHealth(callCtx, &vraxterv1.GetHealthRequest{TenantId: "acme", VerticalId: "cloud-sentinel"}); err == nil {
			t.Fatal("TLS 1.2 client must be rejected by TLS 1.3-only mTLS server")
		}
	})

	// 2. Concurrent multi-user operations across UDS + mTLS (viewer, operator, security_admin).
	var wg sync.WaitGroup
	errCh := make(chan error, 6)
	wg.Add(3)
	go func() {
		defer wg.Done()
		_, err := vraxterv1.NewConfigServiceClient(viewerConn).GetHealth(ctx, &vraxterv1.GetHealthRequest{TenantId: "acme", VerticalId: "cloud-sentinel"})
		if err != nil {
			errCh <- err
		}
	}()
	go func() {
		defer wg.Done()
		_, err := vraxterv1.NewEventServiceClient(udsConn).IngestEvent(ctx, &vraxterv1.IngestEventRequest{
			Sync: true,
			Event: &vraxterv1.Event{
				TenantId: "acme", VerticalId: "cloud-sentinel", Source: "uds-cli", Kind: "imds_probe",
				PayloadJson: []byte(`{"host":"uds-node-1","severity":"critical"}`),
			},
		})
		if err != nil {
			errCh <- err
		}
	}()
	go func() {
		defer wg.Done()
		_, err := vraxterv1.NewEventServiceClient(opConn).IngestEvent(ctx, &vraxterv1.IngestEventRequest{
			Sync: true,
			Event: &vraxterv1.Event{
				TenantId: "acme", VerticalId: "cloud-sentinel", Source: "mtls-ops", Kind: "lateral_movement",
				PayloadJson: []byte(`{"host":"mtls-node-2","severity":"high"}`),
			},
		})
		if err != nil {
			errCh <- err
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent multi-user RPC failed: %v", err)
	}

	// 3. Viewer can list pending tickets, but Nonce MUST be redacted, and viewer CANNOT ingest/resolve/update/load.
	listViewer, err := vraxterv1.NewApprovalServiceClient(viewerConn).ListPending(ctx, &vraxterv1.ListPendingRequest{TenantId: "acme", VerticalId: "cloud-sentinel"})
	if err != nil || len(listViewer.GetTickets()) != 1 {
		t.Fatalf("viewer ListPending failed: tickets=%d err=%v", len(listViewer.GetTickets()), err)
	}
	if listViewer.GetTickets()[0].GetNonce() != "" {
		t.Fatal("SECURITY LEAK: viewer must NEVER receive single-use HITL nonce")
	}

	assertDenied := func(label string, err error) {
		t.Helper()
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%s must return codes.PermissionDenied, got %v", label, err)
		}
	}

	_, err = vraxterv1.NewEventServiceClient(viewerConn).IngestEvent(ctx, &vraxterv1.IngestEventRequest{
		Event: &vraxterv1.Event{TenantId: "acme", VerticalId: "cloud-sentinel", Source: "v", Kind: "x", PayloadJson: []byte(`{}`)},
	})
	assertDenied("viewer IngestEvent", err)

	_, err = vraxterv1.NewApprovalServiceClient(viewerConn).ResolveApproval(ctx, &vraxterv1.ResolveApprovalRequest{
		TenantId: "acme", VerticalId: "cloud-sentinel", ApprovalId: listViewer.GetTickets()[0].GetApprovalId(), Nonce: "x", Decision: "approve",
	})
	assertDenied("viewer ResolveApproval", err)

	// Prepare downgrade config JSON (AirgapMode true -> false).
	downgradeCfg := d.cfg
	downgradeCfg.Security.AirgapMode = false
	downgradeJSON, _ := json.Marshal(downgradeCfg)

	_, err = vraxterv1.NewConfigServiceClient(viewerConn).UpdateConfig(ctx, &vraxterv1.UpdateConfigRequest{
		TenantId: "acme", VerticalId: "cloud-sentinel", ConfigJson: downgradeJSON,
	})
	assertDenied("viewer UpdateConfig", err)

	_, err = vraxterv1.NewConfigServiceClient(opConn).UpdateConfig(ctx, &vraxterv1.UpdateConfigRequest{
		TenantId: "acme", VerticalId: "cloud-sentinel", ConfigJson: downgradeJSON,
	})
	assertDenied("operator UpdateConfig", err)

	// Prepare a fresh signed WASM bundle for SkillService.LoadBundle RBAC check.
	newManifest := kernel.SkillManifest{
		Name: "cloud-sentinel-v2", Version: "2.0.0", TenantID: "acme", VerticalID: "cloud-sentinel",
		TrustTier:    kernel.TrustTierCorporate,
		InputSchema:  json.RawMessage(`{"type":"object","properties":{"host":{"type":"string"},"severity":{"type":"string"}},"required":["host","severity"]}`),
		OutputSchema: json.RawMessage(`{"type":"object","properties":{"contained":{"type":"boolean"}},"required":["contained"]}`),
		Limits:       d.cfg.DefaultSandboxLimits,
		Network:      kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
	}
	if err := runtime.SignSkillManifest(d.skillPriv, &newManifest, d.wasmBytes); err != nil {
		t.Fatal(err)
	}
	newManifestJSON, _ := json.Marshal(newManifest)

	_, err = vraxterv1.NewSkillServiceClient(opConn).LoadBundle(ctx, &vraxterv1.LoadBundleRequest{
		TenantId: "acme", VerticalId: "cloud-sentinel", ManifestJson: newManifestJSON, WasmBytes: d.wasmBytes,
	})
	assertDenied("operator LoadBundle", err)

	// Cross-tenant operator (globex) trying to query acme's approvals -> PermissionDenied.
	_, err = vraxterv1.NewApprovalServiceClient(globexConn).ListPending(ctx, &vraxterv1.ListPendingRequest{TenantId: "acme", VerticalId: "cloud-sentinel"})
	assertDenied("cross-tenant globex ListPending acme", err)

	// 4. Verify all unauthorized calls were forensically logged as AUDIT_ACCESS_DENIED!
	deniedAudit, err := vraxterv1.NewAuditServiceClient(adminConn).QueryAudit(ctx, &vraxterv1.QueryAuditRequest{
		TenantId: "acme", VerticalId: "cloud-sentinel", Kind: string(kernel.AuditAccessDenied),
	})
	if err != nil || len(deniedAudit.GetEntries()) < 5 {
		t.Fatalf("expected >= 5 AUDIT_ACCESS_DENIED entries logged, got %d (err=%v)", len(deniedAudit.GetEntries()), err)
	}

	// 5. security_admin succeeds on LoadBundle AND on UpdateConfig AirgapMode downgrade with AUDIT_AIRGAP_DOWNGRADE!
	loadResp, err := vraxterv1.NewSkillServiceClient(adminConn).LoadBundle(ctx, &vraxterv1.LoadBundleRequest{
		TenantId: "acme", VerticalId: "cloud-sentinel", ManifestJson: newManifestJSON, WasmBytes: d.wasmBytes,
	})
	if err != nil || loadResp.GetSkill().GetName() != "cloud-sentinel-v2" {
		t.Fatalf("security_admin LoadBundle failed: resp=%+v err=%v", loadResp, err)
	}

	updResp, err := vraxterv1.NewConfigServiceClient(adminConn).UpdateConfig(ctx, &vraxterv1.UpdateConfigRequest{
		TenantId: "acme", VerticalId: "cloud-sentinel", ConfigJson: downgradeJSON,
	})
	if err != nil || !updResp.GetUpdated() || updResp.GetAirgapMode() {
		t.Fatalf("security_admin AirgapMode downgrade failed: resp=%+v err=%v", updResp, err)
	}

	downgradeAudit, err := vraxterv1.NewAuditServiceClient(adminConn).QueryAudit(ctx, &vraxterv1.QueryAuditRequest{
		TenantId: "acme", VerticalId: "cloud-sentinel", Kind: string(kernel.AuditAirgapDowngrade),
	})
	if err != nil || len(downgradeAudit.GetEntries()) != 1 {
		t.Fatalf("expected 1 AUDIT_AIRGAP_DOWNGRADE entry, got %d (err=%v)", len(downgradeAudit.GetEntries()), err)
	}
}
