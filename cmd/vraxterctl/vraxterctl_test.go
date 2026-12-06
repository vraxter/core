package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

type cliTestActuator struct{}

func (*cliTestActuator) Name() string { return "echo-act" }
func (*cliTestActuator) Execute(_ context.Context, dec kernel.PolicyDecision, params json.RawMessage) (json.RawMessage, error) {
	if !dec.Allowed || dec.DecisionID == "" {
		return nil, kernel.ErrDenied
	}
	return json.Marshal(map[string]any{"ok": true, "params": json.RawMessage(params)})
}

type cliTestDecider struct{}

func (*cliTestDecider) Decide(_ context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	return kernel.CognitiveResponse{
		AssistantMessage: "planned echo",
		Proposals: []kernel.ActionProposal{
			{
				ProposalID: "p-cli-1",
				TenantID:   req.TenantID,
				VerticalID: req.VerticalID,
				EventID:    req.Event.ID,
				Origin:     kernel.OriginCognitive,
				ActionKind: kernel.ActionKindNativeActuator,
				Target:     "echo-act",
				Parameters: json.RawMessage(`{"from":"cli"}`),
			},
		},
	}, nil
}

type fakeProgressStream struct {
	events []*vraxterv1.ConverseProgressEvent
	idx    int
	err    error
}

func (f *fakeProgressStream) Recv() (*vraxterv1.ConverseProgressEvent, error) {
	if f.idx < len(f.events) {
		ev := f.events[f.idx]
		f.idx++
		return ev, nil
	}
	if f.err != nil {
		return nil, f.err
	}
	return nil, io.EOF
}

func generateCLITestPKI(t *testing.T, dir string) (caPath, srvCert, srvKey, cliCert, cliKey string) {
	t.Helper()
	writePEM := func(path, typ string, der []byte) {
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gen := func() (*ecdsa.PrivateKey, []byte) {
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

	caKey, _ := gen()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "cli-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPath = filepath.Join(dir, "ca.crt")
	writePEM(caPath, "CERTIFICATE", caDER)

	sKey, sKeyDER := gen()
	sTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	sDER, err := x509.CreateCertificate(rand.Reader, sTmpl, caCert, &sKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvCert = filepath.Join(dir, "server.crt")
	srvKey = filepath.Join(dir, "server.key")
	writePEM(srvCert, "CERTIFICATE", sDER)
	writePEM(srvKey, "EC PRIVATE KEY", sKeyDER)

	cKey, cKeyDER := gen()
	spiffe, _ := url.Parse("spiffe://vraxter/acme/sentinel/security_admin/cli-admin")
	cTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		URIs:         []*url.URL{spiffe},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cDER, err := x509.CreateCertificate(rand.Reader, cTmpl, caCert, &cKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cliCert = filepath.Join(dir, "client.crt")
	cliKey = filepath.Join(dir, "client.key")
	writePEM(cliCert, "CERTIFICATE", cDER)
	writePEM(cliKey, "EC PRIVATE KEY", cKeyDER)
	return
}

func startCLITestServer(t *testing.T) (sockPath, mtlsAddr, caPath, cliCert, cliKey string, k *runtime.Kernel) {
	t.Helper()
	ctx := context.Background()
	storeDir := t.TempDir()
	pkiDir := t.TempDir()
	var srvCert, srvKey string
	caPath, srvCert, srvKey, cliCert, cliKey = generateCLITestPKI(t, pkiDir)

	// CRITICAL Windows UDS path length limit (< 108 bytes).
	udsDir, err := os.MkdirTemp("", "vx-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(udsDir) })
	sockPath = filepath.Join(udsDir, "c.sock")

	skillPub, _, _ := ed25519.GenerateKey(rand.Reader)
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	cfg := config.VerticalConfig{
		TenantID:   "acme",
		VerticalID: "sentinel",
		StateLimits: config.StateLimitsConfig{
			MaxEntities: 64, MaxRecentEvents: 64, MaxEntityBytes: 2048,
		},
		FastPathRules: []config.FastPathRuleConfig{
			{
				ID:                 "auto-echo",
				EventKind:          "ping",
				Expression:         `event.payload.action == "go"`,
				ActionKind:         kernel.ActionKindNativeActuator,
				Target:             "echo-act",
				ParametersTemplate: json.RawMessage(`{"action":"go"}`),
			},
			{
				ID:                 "hitl-echo",
				EventKind:          "alert",
				Expression:         `event.payload.severity == "high"`,
				ActionKind:         kernel.ActionKindNativeActuator,
				Target:             "hitl-act",
				ParametersTemplate: json.RawMessage(`{"severity":"high"}`),
			},
		},
		Security: config.SecurityConfig{
			AirgapMode:          true,
			TrustedSkillPubKeys: []string{hex.EncodeToString(skillPub)},
			RBAC: config.RBACConfig{
				Bindings: []config.RoleBinding{
					{PrincipalID: "cli-admin", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleSecurityAdmin},
					{PrincipalID: "ops-2", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator},
				},
			},
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{
						ID:           "allow-echo",
						Description:  "allow echo",
						Effect:       kernel.EffectAllow,
						AllowedRoles: []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:  []kernel.ActionKind{kernel.ActionKindNativeActuator},
						Targets:      []string{"echo-act"},
					},
					{
						ID:                 "hitl-act-rule",
						Description:        "require approval for hitl-act",
						Effect:             kernel.EffectRequireApproval,
						AllowedRoles:       []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:        []kernel.ActionKind{kernel.ActionKindNativeActuator},
						Targets:            []string{"hitl-act"},
						RequireApprovalTTL: 5 * time.Minute,
					},
				},
			},
			Network: config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto: config.CryptoConfig{
				AuditMaxFileBytes: 1 << 20,
				AuditMaxBackups:   5,
			},
		},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 50_000, MaxMemoryPages: 4, Timeout: 5 * time.Second,
			MaxDiskBytes: 4096, MaxFiles: 4, MaxFileBytes: 2048, MaxStdoutBytes: 4096, MaxStderrBytes: 2048,
		},
	}
	cfg.Normalize()

	k, err = runtime.NewBuilder(
		runtime.WithVerticalConfig(cfg),
		runtime.WithStorageDir(storeDir),
		runtime.WithMasterKey(masterKey),
		runtime.WithActuator(&cliTestActuator{}),
		runtime.WithCustomDecider(&cliTestDecider{}),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if err := k.Start(ctx); err != nil {
		t.Fatalf("Kernel.Start: %v", err)
	}
	t.Cleanup(func() { _ = k.Stop(context.Background()) })

	mapping, err := runtime.CurrentLocalPeerMapping("cli-admin", "acme", "sentinel", kernel.RoleSecurityAdmin, []string{"acme"})
	if err != nil {
		t.Fatalf("CurrentLocalPeerMapping: %v", err)
	}
	srv, err := k.NewGRPCServer(config.TransportConfig{
		UDS: config.UDSConfig{Enabled: true, SocketPath: sockPath},
		MTLS: config.MTLSConfig{
			Enabled:        true,
			ListenAddr:     "127.0.0.1:0",
			ServerCertPath: srvCert,
			ServerKeyPath:  srvKey,
			ClientCAPath:   caPath,
			MinTLSVersion:  tls.VersionTLS13,
		},
	}, []runtime.PeerMapping{mapping})
	if err != nil {
		t.Fatalf("NewGRPCServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("GRPCServer.Start: %v", err)
	}
	t.Cleanup(srv.Stop)

	return sockPath, srv.MTLSAddr(), caPath, cliCert, cliKey, k
}

func TestVraxterctlDialAndRootErrors(t *testing.T) {
	var out, errBuf bytes.Buffer

	// Global flag error & missing command.
	if err := run([]string{"--bogus-flag"}, &out, &errBuf); err == nil {
		t.Fatal("unknown global flag must fail")
	}
	if err := run([]string{}, &out, &errBuf); err == nil || !strings.Contains(err.Error(), "usage:") {
		t.Fatalf("missing command must return usage error, got %v", err)
	}

	// dialGRPC negative cases: neither uds nor addr, missing keypair, missing CA, invalid CA PEM.
	if _, err := dialGRPC(connOpts{}); err == nil {
		t.Fatal("missing uds/addr must fail")
	}
	if _, err := dialGRPC(connOpts{addr: "127.0.0.1:1", cert: "missing.crt", key: "missing.key"}); err == nil {
		t.Fatal("missing client cert/key must fail")
	}

	dir := t.TempDir()
	_, _, _, cliCert, cliKey := generateCLITestPKI(t, dir)
	if _, err := dialGRPC(connOpts{addr: "127.0.0.1:1", cert: cliCert, key: cliKey, ca: filepath.Join(dir, "missing.ca")}); err == nil {
		t.Fatal("missing CA file must fail")
	}
	badCA := filepath.Join(dir, "bad.ca")
	_ = os.WriteFile(badCA, []byte("not-pem"), 0o600)
	if _, err := dialGRPC(connOpts{addr: "127.0.0.1:1", cert: cliCert, key: cliKey, ca: badCA}); err == nil {
		t.Fatal("invalid CA PEM must fail")
	}

	// consumeProgressStream edge cases: stream error & no FinalResponse.
	boom := errors.New("stream broke")
	if err := consumeProgressStream(&fakeProgressStream{err: boom}, &out, &errBuf); !errors.Is(err, boom) {
		t.Fatalf("expected stream error propagation, got %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if err := consumeProgressStream(&fakeProgressStream{
		events: []*vraxterv1.ConverseProgressEvent{
			{Stage: "step_started", StepIndex: 1, TotalSteps: 2, Target: "echo-act", Detail: "running", DurationMs: 5},
		},
	}, &out, &errBuf); err != nil || out.Len() != 0 || !strings.Contains(errBuf.String(), "(1/2)") {
		t.Fatalf("unexpected consumeProgressStream without finalResp: err=%v out=%q errBuf=%q", err, out.String(), errBuf.String())
	}
}

func TestVraxterctlAllCommandsOverUDSAndMTLS(t *testing.T) {
	sockPath, mtlsAddr, caPath, cliCert, cliKey, _ := startCLITestServer(t)

	runUDS := func(extra ...string) (string, string, error) {
		args := append([]string{"--uds", sockPath, "--tenant", "acme", "--vertical", "sentinel"}, extra...)
		var out, errBuf bytes.Buffer
		err := run(args, &out, &errBuf)
		return out.String(), errBuf.String(), err
	}

	// 1. Unknown top-level command.
	if _, _, err := runUDS("unknown-cmd"); err == nil {
		t.Fatal("unknown command must fail")
	}

	// 2. health over UDS AND over TCP mTLS 1.3.
	hOut, _, err := runUDS("health")
	if err != nil || !strings.Contains(hOut, `"running": true`) {
		t.Fatalf("UDS health failed: out=%q err=%v", hOut, err)
	}
	var mtlsOut, mtlsErr bytes.Buffer
	if err := run([]string{
		"--addr", mtlsAddr, "--cert", cliCert, "--key", cliKey, "--ca", caPath,
		"--server-name", "localhost", "--tenant", "acme", "--vertical", "sentinel", "health",
	}, &mtlsOut, &mtlsErr); err != nil || !strings.Contains(mtlsOut.String(), `"running": true`) {
		t.Fatalf("mTLS health failed: out=%q err=%v", mtlsOut.String(), err)
	}

	// 3. event emit (negative usages, bad flag, bad JSON, valid fast-path, valid HITL).
	if _, _, err := runUDS("event"); err == nil {
		t.Fatal("event without subcommand must fail")
	}
	if _, _, err := runUDS("event", "emit", "--bogus"); err == nil {
		t.Fatal("event emit bad flag must fail")
	}
	if _, _, err := runUDS("event", "emit", "--kind", "ping", "--payload", "{bad-json"); err == nil {
		t.Fatal("event emit invalid JSON must fail")
	}
	evOut, _, err := runUDS("event", "emit", "--source", "cli", "--kind", "ping", "--payload", `{"action":"go"}`, "--sync=true")
	if err != nil || !strings.Contains(evOut, `"accepted": true`) {
		t.Fatalf("event emit ping failed: out=%q err=%v", evOut, err)
	}
	// Trigger HITL approval ticket!
	if _, _, err := runUDS("event", "emit", "--source", "cli", "--kind", "alert", "--payload", `{"severity":"high"}`, "--sync=true"); err != nil {
		t.Fatalf("event emit alert failed: %v", err)
	}

	// 4. telemetry tail (negative, --limit 1 receiving live event, and deadline timeout).
	if _, _, err := runUDS("telemetry"); err == nil {
		t.Fatal("telemetry without tail must fail")
	}
	if _, _, err := runUDS("telemetry", "tail", "--bogus"); err == nil {
		t.Fatal("telemetry tail bad flag must fail")
	}
	// Short timeout returns nil cleanly on DeadlineExceeded.
	var toOut, toErr bytes.Buffer
	if err := run([]string{"--uds", sockPath, "--tenant", "acme", "--vertical", "sentinel", "--timeout", "100ms", "telemetry", "tail"}, &toOut, &toErr); err != nil {
		t.Fatalf("telemetry tail timeout should return nil, got %v", err)
	}
	// --limit 1 receives a published event triggered concurrently!
	telDone := make(chan error, 1)
	var telOut, telErr bytes.Buffer
	go func() {
		telDone <- run([]string{"--uds", sockPath, "--tenant", "acme", "--vertical", "sentinel", "--timeout", "3s", "telemetry", "tail", "--limit", "1"}, &telOut, &telErr)
	}()
	// Emit events until telemetry tail exits.
	for i := 0; i < 20; i++ {
		select {
		case err := <-telDone:
			if err != nil || telOut.Len() == 0 {
				t.Fatalf("telemetry tail --limit 1 failed: out=%q err=%v", telOut.String(), err)
			}
			goto telemetryDone
		case <-time.After(40 * time.Millisecond):
			_, _, _ = runUDS("event", "emit", "--kind", "ping", "--payload", `{"action":"go"}`, "--sync=true")
		}
	}
	t.Fatal("timed out waiting for telemetry tail --limit 1")
telemetryDone:

	// 5. approval list & resolve (negative + positive).
	if _, _, err := runUDS("approval"); err == nil {
		t.Fatal("approval without subcommand must fail")
	}
	if _, _, err := runUDS("approval", "bogus"); err == nil {
		t.Fatal("unknown approval subcommand must fail")
	}
	if _, _, err := runUDS("approval", "resolve", "--bogus"); err == nil {
		t.Fatal("approval resolve bad flag must fail")
	}
	aprListOut, _, err := runUDS("approval", "list")
	if err != nil {
		t.Fatalf("approval list failed: %v", err)
	}
	var listParsed struct {
		Tickets []struct {
			ApprovalID string `json:"approval_id"`
			Nonce      string `json:"nonce"`
		} `json:"tickets"`
	}
	if err := json.Unmarshal([]byte(aprListOut), &listParsed); err != nil || len(listParsed.Tickets) == 0 {
		t.Fatalf("expected pending ticket in approval list: %q (err=%v)", aprListOut, err)
	}
	tkt := listParsed.Tickets[0]
	if _, _, err := runUDS("approval", "resolve", "--id", tkt.ApprovalID, "--nonce", tkt.Nonce, "--decision", "reject", "--reason", "cli test"); err != nil {
		t.Fatalf("approval resolve failed: %v", err)
	}

	// 6. audit verify (negative + positive).
	if _, _, err := runUDS("audit"); err == nil {
		t.Fatal("audit without verify must fail")
	}
	audOut, _, err := runUDS("audit", "verify")
	if err != nil || !strings.Contains(audOut, `"valid": true`) {
		t.Fatalf("audit verify failed: out=%q err=%v", audOut, err)
	}

	// 7. session subcommands (all 10 subcommands + negative flags/args!).
	if _, _, err := runUDS("session"); err == nil {
		t.Fatal("session without subcommand must fail")
	}
	if _, _, err := runUDS("session", "bogus"); err == nil {
		t.Fatal("unknown session subcommand must fail")
	}
	for _, bad := range [][]string{
		{"session", "create", "--bogus"},
		{"session", "show", "--bogus"},
		{"session", "say", "--bogus"},
		{"session", "say", "--id", "s1", "--expected-seq", "notanint", "hi"},
		{"session", "share", "--bogus"},
		{"session", "revoke", "--bogus"},
		{"session", "close", "--bogus"},
		{"session", "ask", "--bogus"},
		{"session", "ask"},
		{"session", "plan-approve", "--bogus"},
		{"session", "plan-approve"},
		{"session", "plan-reject", "--bogus"},
		{"session", "plan-reject", "only-one-arg"},
	} {
		if _, _, err := runUDS(bad...); err == nil {
			t.Fatalf("expected error for args %v", bad)
		}
	}

	// Create session.
	csOut, _, err := runUDS("session", "create", "--title", "CLI Incident", "--correlation-id", "corr-cli", "--max-turns", "25", "--ttl", "1h")
	if err != nil {
		t.Fatalf("session create failed: %v", err)
	}
	var csParsed struct {
		Session struct {
			SessionID string `json:"session_id"`
		} `json:"session"`
	}
	if err := json.Unmarshal([]byte(csOut), &csParsed); err != nil || csParsed.Session.SessionID == "" {
		t.Fatalf("parse create session output: %q (err=%v)", csOut, err)
	}
	sid := csParsed.Session.SessionID

	// List, show (positional), say (positional + handoff + expected-seq), share, revoke.
	if lsOut, _, err := runUDS("session", "list"); err != nil || !strings.Contains(lsOut, sid) {
		t.Fatalf("session list failed: out=%q err=%v", lsOut, err)
	}
	if shOut, _, err := runUDS("session", "show", sid); err != nil || !strings.Contains(shOut, sid) {
		t.Fatalf("session show positional failed: out=%q err=%v", shOut, err)
	}
	// Optimistic lock mismatch (0 != next_seq 1) fails cleanly, then valid expected_seq 1 succeeds!
	if _, _, err := runUDS("session", "say", "--id", sid, "--expected-seq", "0", "stale"); err == nil {
		t.Fatal("stale --expected-seq 0 must fail optimistic lock")
	}
	if _, _, err := runUDS("session", "say", "--id", sid, "--handoff", "--expected-seq", "1", "hello", "team"); err != nil {
		t.Fatalf("session say failed: %v", err)
	}
	if _, _, err := runUDS("session", "share", "--id", sid, "--principal", "ops-2", "--level", "collaborator", "--target-tenant", "acme", "--target-role", "operator"); err != nil {
		t.Fatalf("session share failed: %v", err)
	}
	if _, _, err := runUDS("session", "revoke", "--id", sid, "--principal", "ops-2"); err != nil {
		t.Fatalf("session revoke failed: %v", err)
	}

	// session ask (plan_first -> prints Execution Plan table!) + plan-approve (positional) + plan-reject (flags).
	askOut, askErr, err := runUDS("session", "ask", "--session", sid, "--plan-mode", "plan_first", "run echo")
	if err != nil || !strings.Contains(askErr, "Execution Plan") {
		t.Fatalf("session ask plan_first failed: out=%q stderr=%q err=%v", askOut, askErr, err)
	}
	var askParsed struct {
		Plan struct {
			PlanID string `json:"plan_id"`
		} `json:"plan"`
	}
	if err := json.Unmarshal([]byte(askOut), &askParsed); err != nil || askParsed.Plan.PlanID == "" {
		t.Fatalf("parse ask plan_id failed: %q (err=%v)", askOut, err)
	}
	if appOut, appErr, err := runUDS("session", "plan-approve", sid, askParsed.Plan.PlanID); err != nil || !strings.Contains(appOut, sid) {
		t.Fatalf("session plan-approve failed: out=%q stderr=%q err=%v", appOut, appErr, err)
	}

	askOut2, _, err := runUDS("session", "ask", "--session", sid, "--plan-mode", "plan_first", "run echo 2")
	if err != nil {
		t.Fatalf("second session ask failed: %v", err)
	}
	var askParsed2 struct {
		Plan struct {
			PlanID string `json:"plan_id"`
		} `json:"plan"`
	}
	if err := json.Unmarshal([]byte(askOut2), &askParsed2); err != nil || askParsed2.Plan.PlanID == "" {
		t.Fatalf("parse second plan_id failed: %q (err=%v)", askOut2, err)
	}
	if _, _, err := runUDS("session", "plan-reject", "--session", sid, "--plan", askParsed2.Plan.PlanID); err != nil {
		t.Fatalf("session plan-reject failed: %v", err)
	}

	// session close (positional).
	if clOut, _, err := runUDS("session", "close", sid); err != nil || !strings.Contains(clOut, `"closed"`) {
		t.Fatalf("session close failed: out=%q err=%v", clOut, err)
	}

	// P1 CLI commands: config get, audit query, skill list, topo upsert/blast/get, playbook save/promote/search.
	if cfgOut, _, err := runUDS("config", "get"); err != nil || !strings.Contains(cfgOut, "acme") {
		t.Fatalf("config get failed: out=%q err=%v", cfgOut, err)
	}
	if aqOut, _, err := runUDS("audit", "query", "--limit", "5"); err != nil || !strings.Contains(aqOut, "entries") {
		t.Fatalf("audit query failed: out=%q err=%v", aqOut, err)
	}
	if skOut, _, err := runUDS("skill", "list"); err != nil || !strings.Contains(skOut, "{") {
		t.Fatalf("skill list failed: out=%q err=%v", skOut, err)
	}
	snapJSON := `{"nodes":[{"node_id":"edge-gw-01","kind":"gateway","config_hash":"h1","attributes":{"ip":"10.0.0.1"},"exposed_public":true},{"node_id":"db-01","kind":"postgres","config_hash":"h2"}],"edges":[{"src_node_id":"edge-gw-01","relation":"routes_to","dst_node_id":"db-01"}]}`
	if tuOut, _, err := runUDS("topo", "upsert", "--json", snapJSON); err != nil || !strings.Contains(tuOut, "edge-gw-01") {
		t.Fatalf("topo upsert failed: out=%q err=%v", tuOut, err)
	}
	if tbOut, _, err := runUDS("topo", "blast", "--depth", "3", "edge-gw-01"); err != nil || !strings.Contains(tbOut, "db-01") {
		t.Fatalf("topo blast failed: out=%q err=%v", tbOut, err)
	}
	if tgOut, _, err := runUDS("topo", "get", "edge-gw-01"); err != nil || !strings.Contains(tgOut, "gateway") {
		t.Fatalf("topo get failed: out=%q err=%v", tgOut, err)
	}
	if pbSave, _, err := runUDS("playbook", "save", "--title", "TLS Runbook", "--tags", "tls,cert", "--resolution", "Rotate leaf cert"); err != nil || !strings.Contains(pbSave, "TLS Runbook") {
		t.Fatalf("playbook save failed: out=%q err=%v", pbSave, err)
	}
	if pbProm, _, err := runUDS("playbook", "promote", "--title", "Promoted Incident", "--tags", "incident,cli", sid); err != nil || !strings.Contains(pbProm, "Promoted Incident") {
		t.Fatalf("playbook promote failed: out=%q err=%v", pbProm, err)
	}
	if pbSearch, _, err := runUDS("playbook", "search", "--limit", "5", "TLS"); err != nil || !strings.Contains(pbSearch, "TLS Runbook") {
		t.Fatalf("playbook search failed: out=%q err=%v", pbSearch, err)
	}
	for _, bad := range [][]string{
		{"config"}, {"audit"}, {"audit", "bogus"},
		{"skill"}, {"skill", "inspect"}, {"skill", "bogus"}, {"skill", "load", "--manifest", "nope.json", "--wasm", "nope.wasm"},
		{"topo"}, {"topo", "get"}, {"topo", "bogus"}, {"topo", "upsert", "--json", "{bad"},
		{"playbook"}, {"playbook", "bogus"},
	} {
		if _, _, err := runUDS(bad...); err == nil {
			t.Fatalf("expected error for ops args %v", bad)
		}
	}
}
