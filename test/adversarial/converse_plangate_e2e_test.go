package adversarial_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

type e2eConverseDecider struct {
	mu           sync.Mutex
	seenCatalog  []string
	seenSpecs    []string
	synthInvoked int
}

func (d *e2eConverseDecider) Decide(_ context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(req.SynthesisResults) > 0 {
		d.synthInvoked++
		return kernel.CognitiveResponse{
			Provider:         "local-vllm",
			Model:            "qwen-7b",
			AssistantMessage: "Auditoría finalizada: endpoints y certificados verificados en paralelo; remediación rotar-cert estacionada en HITL.",
			Usage:            kernel.TokenUsage{PromptTokens: 60, CompletionTokens: 30, TotalTokens: 90},
		}, nil
	}
	d.seenCatalog = nil
	for _, t := range req.AvailableTargets {
		d.seenCatalog = append(d.seenCatalog, t.Target)
	}
	d.seenSpecs = nil
	for _, s := range req.Specialists {
		d.seenSpecs = append(d.seenSpecs, s.ID)
	}
	return kernel.CognitiveResponse{
		Provider:          "local-vllm",
		Model:             "qwen-7b",
		AssistantMessage:  "Plan listo para auditar endpoints, verificar certificados y solicitar remediación HITL.",
		RequiresSynthesis: true,
		Proposals: []kernel.ActionProposal{
			{
				ProposalID: "p-wasm-1", TenantID: req.TenantID, VerticalID: req.VerticalID, EventID: req.Event.ID,
				Origin: kernel.OriginCognitive, ActionKind: kernel.ActionKindWASMSkill, Target: "audit-endpoints",
				Parameters: json.RawMessage(`{"host":"edge-api-01","severity":"info"}`),
				Rationale:  "inspect edge endpoint health",
			},
			{
				ProposalID: "p-wasm-2", TenantID: req.TenantID, VerticalID: req.VerticalID, EventID: req.Event.ID,
				Origin: kernel.OriginCognitive, ActionKind: kernel.ActionKindWASMSkill, Target: "verify-certs",
				Parameters: json.RawMessage(`{"host":"edge-api-01","severity":"info"}`),
				Rationale:  "verify TLS certificate chain",
			},
			{
				ProposalID: "p-hitl-3", TenantID: req.TenantID, VerticalID: req.VerticalID, EventID: req.Event.ID,
				Origin: kernel.OriginCognitive, ActionKind: kernel.ActionKindWASMSkill, Target: "remediate-cert",
				Parameters: json.RawMessage(`{"host":"edge-api-01","severity":"high"}`),
				Rationale:  "rotate expiring certificate (requires HITL)",
			},
		},
		Usage: kernel.TokenUsage{PromptTokens: 100, CompletionTokens: 50, TotalTokens: 150},
	}, nil
}

func TestAdversarialE2EConverseStreamSynthesisWASMAndPlanFirstGate(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	sockDir, err := os.MkdirTemp("", "vxc-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "c.sock")

	pki := newTestPKI(t)
	ctlBin := buildVraxterctlBinary(t)
	wasmBytes := buildExampleWASMSkill(t)

	cfgPub, cfgPriv, _ := ed25519.GenerateKey(rand.Reader)
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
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
	limits := kernel.ResourceLimits{
		MaxFuel: 5_000_000, MaxMemoryPages: 64, Timeout: 30 * time.Second,
		MaxDiskBytes: 1 << 20, MaxFiles: 16, MaxFileBytes: 256 << 10,
		MaxStdoutBytes: 64 << 10, MaxStderrBytes: 16 << 10,
	}
	cfg := config.VerticalConfig{
		TenantID: "acme", VerticalID: "converse-ops",
		OODA:        config.OODAConfig{MaxParallelActions: 4},
		StateLimits: config.StateLimitsConfig{MaxEntities: 64, MaxRecentEvents: 64, MaxEntityBytes: 2048},
		Cognitive:   config.CognitiveConfig{Enabled: false},
		Security: config.SecurityConfig{
			AirgapMode:           true,
			RequireSignedConfig:  true,
			TrustedConfigPubKeys: []string{hex.EncodeToString(cfgPub)},
			TrustedSkillPubKeys:  []string{hex.EncodeToString(skillPub)},
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{
						ID: "allow-readonly-wasm", Effect: kernel.EffectAllow,
						AllowedRoles: []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:  []kernel.ActionKind{kernel.ActionKindWASMSkill},
						Targets:      []string{"audit-endpoints", "verify-certs"},
					},
					{
						ID: "hitl-remediate-wasm", Effect: kernel.EffectRequireApproval,
						AllowedRoles:       []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:        []kernel.ActionKind{kernel.ActionKindWASMSkill},
						Targets:            []string{"remediate-cert"},
						RequireApprovalTTL: 5 * time.Minute,
					},
				},
			},
			Network: config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto: config.CryptoConfig{
				SQLitePath: filepath.Join(dir, "state.db"), AuditJSONLPath: filepath.Join(dir, "audit.jsonl"),
				AuditMaxFileBytes: 4 << 20, AuditMaxBackups: 5, SandboxWorkDir: filepath.Join(dir, "sandbox"),
			},
		},
		DefaultSandboxLimits: limits,
		Transport:            tCfg,
	}
	cfg.Normalize()
	cfgBytes, _ := json.MarshalIndent(cfg, "", "  ")
	cfgPath := filepath.Join(dir, "config.json")
	_ = os.WriteFile(cfgPath, cfgBytes, 0o600)
	_ = os.WriteFile(cfgPath+".sig", []byte(hex.EncodeToString(ed25519.Sign(cfgPriv, cfgBytes))), 0o600)

	makeSkill := func(name, desc string) kernel.SkillBundle {
		m := kernel.SkillManifest{
			Name: name, Version: "1.0.0", Description: desc,
			TenantID: "acme", VerticalID: "converse-ops", TrustTier: kernel.TrustTierCorporate,
			InputSchema:  json.RawMessage(`{"type":"object","properties":{"host":{"type":"string"},"severity":{"type":"string"}},"required":["host","severity"]}`),
			OutputSchema: json.RawMessage(`{"type":"object","properties":{"contained":{"type":"boolean"},"host":{"type":"string"},"skill":{"type":"string"}},"required":["contained","host","skill"]}`),
			Limits:       limits, Network: kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
		}
		if err := runtime.SignSkillManifest(skillPriv, &m, wasmBytes); err != nil {
			t.Fatal(err)
		}
		return kernel.SkillBundle{Manifest: m, WasmBytes: wasmBytes}
	}

	decider := &e2eConverseDecider{}
	k, err := runtime.NewBuilder(
		runtime.WithConfigFile(cfgPath),
		runtime.WithRequireSignedConfig(cfgPub),
		runtime.WithMasterKey(masterKey),
		runtime.WithSkillTrustKeys([]ed25519.PublicKey{skillPub}, nil, false),
		runtime.WithSkillBundle(makeSkill("audit-endpoints", "Audit edge endpoint availability")),
		runtime.WithSkillBundle(makeSkill("verify-certs", "Verify TLS certificates")),
		runtime.WithSkillBundle(makeSkill("remediate-cert", "Rotate expiring TLS certificate")),
		runtime.WithSpecialistProfiles(kernel.SpecialistProfile{
			ID: "pki-auditor", Name: "PKI Auditor", Description: "Certificate verification & rotation",
			Targets: []string{"verify-certs", "remediate-cert"},
		}),
		runtime.WithCustomDecider(decider),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if err := k.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = k.Stop(context.Background()) })

	srv, err := k.NewGRPCServer(tCfg, []runtime.PeerMapping{
		currentUserPeerMapping(t, "uid:1000", "acme", "converse-ops", kernel.RoleOperator),
	})
	if err != nil {
		t.Fatalf("NewGRPCServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("GRPCServer.Start: %v", err)
	}
	t.Cleanup(func() { srv.Stop() })

	opCert, opKey := pki.issueClientCert(t, "uid:1000", "acme", "converse-ops", kernel.RoleOperator)
	uninvCert, uninvKey := pki.issueClientCert(t, "uid:2000", "acme", "converse-ops", kernel.RoleOperator)
	adminCert, adminKey := pki.issueClientCert(t, "sec-admin", "acme", "converse-ops", kernel.RoleSecurityAdmin)

	opCli := vraxterv1.NewSessionServiceClient(dialMTLSClient(t, srv.MTLSAddr(), opCert, opKey, pki.caCertPath))
	uninvCli := vraxterv1.NewSessionServiceClient(dialMTLSClient(t, srv.MTLSAddr(), uninvCert, uninvKey, pki.caCertPath))
	auditCli := vraxterv1.NewAuditServiceClient(dialMTLSClient(t, srv.MTLSAddr(), adminCert, adminKey, pki.caCertPath))

	// 1. E2E streaming ConverseStream with 2 parallel WASM skills + 1 HITL + synthesis!
	stream, err := opCli.ConverseStream(ctx, &vraxterv1.ConverseRequest{
		TenantId: "acme", VerticalId: "converse-ops", PlanMode: "auto",
		Message: "Auditá el estado de los endpoints y verificá certificados",
	})
	if err != nil {
		t.Fatalf("ConverseStream: %v", err)
	}
	var stages []string
	var finalResp *vraxterv1.ConverseResponse
	for {
		ev, recvErr := stream.Recv()
		if errors.Is(recvErr, io.EOF) {
			break
		}
		if recvErr != nil {
			t.Fatalf("stream.Recv: %v", recvErr)
		}
		stages = append(stages, ev.GetStage())
		if ev.GetFinalResponse() != nil {
			finalResp = ev.GetFinalResponse()
		}
	}
	for _, want := range []string{"resolving_intent", "plan_ready", "step_started", "step_completed", "awaiting_hitl", "synthesizing", "completed"} {
		if !slices.Contains(stages, want) {
			t.Fatalf("missing stage %q in gRPC stream %v", want, stages)
		}
	}
	if finalResp == nil || len(finalResp.GetExecutedActions()) != 2 || len(finalResp.GetPendingApprovals()) != 1 {
		t.Fatalf("unexpected final ConverseResponse: %+v", finalResp)
	}
	if !strings.Contains(finalResp.GetAssistantMessage(), "Auditoría finalizada") {
		t.Fatalf("expected synthesized Spanish summary, got %q", finalResp.GetAssistantMessage())
	}
	decider.mu.Lock()
	catalog := append([]string(nil), decider.seenCatalog...)
	decider.mu.Unlock()
	for _, wantSkill := range []string{"audit-endpoints", "verify-certs", "remediate-cert"} {
		if !slices.Contains(catalog, wantSkill) {
			t.Fatalf("auto-discovered WASM skill %q missing from LLM catalog: %v", wantSkill, catalog)
		}
	}

	// 2. PlanFirst mode via real `vraxterctl session ask --plan-mode plan_first` + unauthorized ResolvePlan rejection + `vraxterctl session plan-approve`!
	askCmd := exec.Command(ctlBin,
		"--uds", srv.UDSPath(), "--tenant", "acme", "--vertical", "converse-ops",
		"session", "ask", "--session", finalResp.GetSessionId(), "--plan-mode", "plan_first",
		"Auditá el estado de los endpoints y verificá certificados",
	)
	var askStdout, askStderr bytes.Buffer
	askCmd.Stdout = &askStdout
	askCmd.Stderr = &askStderr
	if err := askCmd.Run(); err != nil {
		t.Fatalf("vraxterctl session ask plan_first failed: %v\nstderr:\n%s", err, askStderr.String())
	}
	if !strings.Contains(askStderr.String(), "[awaiting_plan_approval]") || !strings.Contains(askStderr.String(), "Execution Plan") {
		t.Fatalf("expected live awaiting_plan_approval and plan table on stderr, got:\n%s", askStderr.String())
	}
	var paused struct {
		SessionID string `json:"session_id"`
		Plan      struct {
			PlanID   string `json:"plan_id"`
			PlanHash string `json:"plan_hash"`
			Status   string `json:"status"`
		} `json:"plan"`
		ExecutedActions []any `json:"executed_actions"`
	}
	if err := json.Unmarshal(askStdout.Bytes(), &paused); err != nil || paused.Plan.PlanID == "" || paused.Plan.PlanHash == "" {
		t.Fatalf("parse paused plan JSON failed: err=%v out:\n%s", err, askStdout.String())
	}
	if paused.Plan.Status != "pending_confirmation" || len(paused.ExecutedActions) != 0 {
		t.Fatalf("plan_first must execute 0 actions before confirmation: %+v", paused)
	}

	// Unauthorized user uid:2000 attempting ResolvePlan MUST fail with PermissionDenied + AUDIT_ACCESS_DENIED!
	unauthStream, err := uninvCli.ResolvePlan(ctx, &vraxterv1.ResolvePlanRequest{
		TenantId: "acme", VerticalId: "converse-ops",
		SessionId: paused.SessionID, PlanId: paused.Plan.PlanID, Approved: true,
	})
	if err == nil {
		_, err = unauthStream.Recv()
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("uninvited ResolvePlan must fail with PermissionDenied, got %v", err)
	}

	// Owner approves plan via real `vraxterctl session plan-approve` -> executes parallel WASM batch + synthesis!
	appCmd := exec.Command(ctlBin,
		"--uds", srv.UDSPath(), "--tenant", "acme", "--vertical", "converse-ops", "--timeout", "30s",
		"session", "plan-approve", paused.SessionID, paused.Plan.PlanID,
	)
	var appStdout, appStderr bytes.Buffer
	appCmd.Stdout = &appStdout
	appCmd.Stderr = &appStderr
	if err := appCmd.Run(); err != nil {
		t.Fatalf("vraxterctl session plan-approve failed: %v\nstderr:\n%s", err, appStderr.String())
	}
	if !strings.Contains(appStderr.String(), "[step_completed]") || !strings.Contains(appStderr.String(), "[synthesizing]") || !strings.Contains(appStderr.String(), "[completed]") {
		t.Fatalf("expected live execution & synthesis stages on plan-approve stderr:\n%s", appStderr.String())
	}
	if !strings.Contains(appStdout.String(), "Auditoría finalizada") {
		t.Fatalf("expected final synthesized answer on plan-approve stdout:\n%s", appStdout.String())
	}

	// 3. Confirm AUDIT_PLAN_PROPOSED, AUDIT_PLAN_APPROVED, AUDIT_ACCESS_DENIED and encrypted SQLite (zero plaintext)!
	for _, kind := range []kernel.AuditEventKind{kernel.AuditPlanProposed, kernel.AuditPlanApproved, kernel.AuditAccessDenied} {
		qResp, qErr := auditCli.QueryAudit(ctx, &vraxterv1.QueryAuditRequest{TenantId: "acme", VerticalId: "converse-ops", Kind: string(kind)})
		if qErr != nil || len(qResp.GetEntries()) == 0 {
			t.Fatalf("expected >=1 audit entry for %s, got %d (err=%v)", kind, len(qResp.GetEntries()), qErr)
		}
	}
	vResp, err := auditCli.VerifyChain(ctx, &vraxterv1.VerifyChainRequest{TenantId: "acme", VerticalId: "converse-ops"})
	if err != nil || !vResp.GetValid() || !vResp.GetDualSinkConsistent() {
		t.Fatalf("VerifyChain failed: resp=%+v err=%v", vResp, err)
	}

	rawDB, err := os.ReadFile(cfg.Security.Crypto.SQLitePath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawDB, []byte("Auditá el estado de los endpoints")) || bytes.Contains(rawDB, []byte("Auditoría finalizada")) {
		t.Fatal("SECURITY LEAK: conversational turns or plans found unencrypted in SQLite DB")
	}
}
