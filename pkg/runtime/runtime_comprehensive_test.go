package runtime_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/vraxter/core/internal/crypto"
	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

type stubActuator struct {
	name  string
	mu    sync.Mutex
	calls int
}

func (a *stubActuator) Name() string { return a.name }

func (a *stubActuator) Execute(_ context.Context, dec kernel.PolicyDecision, params json.RawMessage) (json.RawMessage, error) {
	if !dec.Allowed || dec.DecisionID == "" {
		return nil, kernel.ErrDenied
	}
	a.mu.Lock()
	a.calls++
	a.mu.Unlock()
	return json.Marshal(map[string]any{"acted": true, "target": a.name, "params": json.RawMessage(params)})
}

func (a *stubActuator) Calls() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls
}

type stubEventSource struct {
	name       string
	tenantID   string
	verticalID string
	events     []kernel.Event
}

func (s *stubEventSource) Name() string       { return s.name }
func (s *stubEventSource) TenantID() string   { return s.tenantID }
func (s *stubEventSource) VerticalID() string { return s.verticalID }
func (s *stubEventSource) Start(ctx context.Context, emit func(kernel.Event) error) error {
	for _, ev := range s.events {
		if err := emit(ev); err != nil {
			return err
		}
	}
	<-ctx.Done()
	return nil
}

type stubDecider struct {
	mu      sync.Mutex
	fn      func(ctx context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error)
	lastReq kernel.CognitiveRequest
}

func (d *stubDecider) Decide(ctx context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	d.mu.Lock()
	d.lastReq = req
	fn := d.fn
	d.mu.Unlock()
	return fn(ctx, req)
}

func makeInMemoryConfig(skillPub ed25519.PublicKey) config.VerticalConfig {
	cfg := config.VerticalConfig{
		TenantID:   "acme",
		VerticalID: "sentinel",
		StateLimits: config.StateLimitsConfig{
			MaxEntities: 64, MaxRecentEvents: 64, MaxEntityBytes: 2048,
		},
		FastPathRules: []config.FastPathRuleConfig{
			{
				ID:                 "auto-act",
				EventKind:          "ping",
				Expression:         `event.payload.action == "go"`,
				ActionKind:         kernel.ActionKindNativeActuator,
				Target:             "echo-act",
				ParametersTemplate: json.RawMessage(`{"action":"go"}`),
			},
			{
				ID:         "hitl-wasm",
				EventKind:  "alert",
				Expression: `event.payload.severity == "high"`,
				ActionKind: kernel.ActionKindWASMSkill,
				Target:     "wasm-quarantine",
			},
		},
		Cognitive: config.CognitiveConfig{Enabled: false},
		Security: config.SecurityConfig{
			AirgapMode:          true,
			TrustedSkillPubKeys: []string{hex.EncodeToString(skillPub)},
			RBAC: config.RBACConfig{
				Bindings: []config.RoleBinding{
					{PrincipalID: "sec-admin", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleSecurityAdmin},
					{PrincipalID: "ops-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator},
					{PrincipalID: "ops-2", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator},
					{PrincipalID: "viewer-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleViewer},
				},
			},
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{
						ID:           "allow-echo",
						Description:  "allow echo actuator",
						Effect:       kernel.EffectAllow,
						AllowedRoles: []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:  []kernel.ActionKind{kernel.ActionKindNativeActuator},
						Targets:      []string{"echo-act"},
					},
					{
						ID:           "allow-wasm-fast",
						Description:  "allow wasm-helper",
						Effect:       kernel.EffectAllow,
						AllowedRoles: []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:  []kernel.ActionKind{kernel.ActionKindWASMSkill},
						Targets:      []string{"wasm-helper"},
					},
					{
						ID:                 "hitl-wasm-quarantine",
						Description:        "require human approval",
						Effect:             kernel.EffectRequireApproval,
						AllowedRoles:       []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:        []kernel.ActionKind{kernel.ActionKindWASMSkill},
						Targets:            []string{"wasm-quarantine"},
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
	return cfg
}

func makeSignedSkill(t *testing.T, priv ed25519.PrivateKey, name, desc string, limits kernel.ResourceLimits) kernel.SkillBundle {
	t.Helper()
	wasmBytes := buildMinimalWASIOutputWASM(`{"ok":true}`)
	manifest := kernel.SkillManifest{
		Name:         name,
		Version:      "1.0.0",
		Description:  desc,
		TenantID:     "acme",
		VerticalID:   "sentinel",
		TrustTier:    kernel.TrustTierCorporate,
		InputSchema:  json.RawMessage(`{"type":"object"}`),
		OutputSchema: json.RawMessage(`{"type":"object","properties":{"ok":{"type":"boolean"}}}`),
		Limits:       limits,
		Network:      kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
	}
	if err := runtime.SignSkillManifest(priv, &manifest, wasmBytes); err != nil {
		t.Fatalf("SignSkillManifest: %v", err)
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return kernel.SkillBundle{Manifest: manifest, RawManifest: raw, WasmBytes: wasmBytes}
}

func TestBuilderOptionsValidationAndRollback(t *testing.T) {
	ctx := context.Background()
	masterKey, _ := crypto.GenerateRandomBytes(crypto.MasterKeySize)
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	ephPub, _, _ := ed25519.GenerateKey(rand.Reader)
	_, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	cfgPub, _, _ := ed25519.GenerateKey(rand.Reader)

	// 1. Missing config fails.
	if _, err := runtime.NewBuilder(runtime.WithMasterKey(masterKey)).Build(ctx); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("missing config must fail ErrInvalidConfig, got %v", err)
	}

	// 2. WithRequireSignedConfig + WithVerticalConfig fails closed.
	cfg := makeInMemoryConfig(skillPub)
	if _, err := runtime.NewBuilder(
		runtime.WithVerticalConfig(cfg),
		runtime.WithRequireSignedConfig(cfgPub),
		runtime.WithStorageDir(t.TempDir()),
		runtime.WithMasterKey(masterKey),
	).Build(ctx); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
		t.Fatalf("WithRequireSignedConfig + WithVerticalConfig must fail ErrConfigSignatureInvalid, got %v", err)
	}

	// 3. Missing config file fails.
	if _, err := runtime.NewBuilder(
		runtime.WithConfigFile(filepath.Join(t.TempDir(), "does-not-exist.yaml")),
		runtime.WithMasterKey(masterKey),
	).Build(ctx); err == nil {
		t.Fatal("missing config file must fail")
	}

	// 4. Invalid config fails validation.
	badCfg := cfg
	badCfg.VerticalID = "INVALID VERTICAL!"
	if _, err := runtime.NewBuilder(
		runtime.WithVerticalConfig(badCfg),
		runtime.WithStorageDir(t.TempDir()),
		runtime.WithMasterKey(masterKey),
	).Build(ctx); err == nil {
		t.Fatal("invalid vertical_id must fail validation")
	}

	// 5. Invalid master key size fails.
	if _, err := runtime.NewBuilder(
		runtime.WithVerticalConfig(cfg),
		runtime.WithStorageDir(t.TempDir()),
		runtime.WithMasterKey([]byte("too-short")),
	).Build(ctx); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("short master key must fail ErrInvalidConfig, got %v", err)
	}

	// 6. Invalid audit signing key override fails & rolls back DB/JSONL.
	if _, err := runtime.NewBuilder(
		runtime.WithVerticalConfig(cfg),
		runtime.WithStorageDir(t.TempDir()),
		runtime.WithMasterKey(masterKey),
		runtime.WithAuditSigningKey(ed25519.PrivateKey("bad-key")),
	).Build(ctx); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("invalid audit signing key must fail ErrCryptoFailure, got %v", err)
	}

	// 7. Invalid WithScopedInitialSecret triggers rollback.
	if _, err := runtime.NewBuilder(
		runtime.WithVerticalConfig(cfg),
		runtime.WithStorageDir(t.TempDir()),
		runtime.WithMasterKey(masterKey),
		runtime.WithScopedInitialSecret("INVALID TENANT!", "sentinel", "k", []byte("v")),
	).Build(ctx); err == nil {
		t.Fatal("invalid initial secret tenant must fail and roll back")
	}

	// 8. Invalid TrustedSkillPubKeys hex triggers resolveSkillKeys failure & rollback.
	badKeyCfg := cfg
	badKeyCfg.Security.TrustedSkillPubKeys = []string{"not-valid-hex"}
	if _, err := runtime.NewBuilder(
		runtime.WithVerticalConfig(badKeyCfg),
		runtime.WithStorageDir(t.TempDir()),
		runtime.WithMasterKey(masterKey),
	).Build(ctx); err == nil {
		t.Fatal("invalid TrustedSkillPubKeys hex must fail")
	}

	// 9. Unsigned/tampered skill bundle at bootstrap triggers rollback.
	badBundle := makeSignedSkill(t, skillPriv, "wasm-quarantine", "desc", cfg.DefaultSandboxLimits)
	badBundle.WasmBytes = append([]byte(nil), badBundle.WasmBytes...)
	badBundle.WasmBytes[0] ^= 0xff
	if _, err := runtime.NewBuilder(
		runtime.WithVerticalConfig(cfg),
		runtime.WithStorageDir(t.TempDir()),
		runtime.WithMasterKey(masterKey),
		runtime.WithSkillBundle(badBundle),
	).Build(ctx); err == nil {
		t.Fatal("tampered skill bundle must fail build and roll back")
	}

	// 10. Invalid CEL expression in FastPathRules triggers rollback.
	badCELCfg := cfg
	badCELCfg.FastPathRules = []config.FastPathRuleConfig{
		{ID: "bad-cel", EventKind: "ping", Expression: `event.payload.x ===`},
	}
	if _, err := runtime.NewBuilder(
		runtime.WithVerticalConfig(badCELCfg),
		runtime.WithStorageDir(t.TempDir()),
		runtime.WithMasterKey(masterKey),
	).Build(ctx); err == nil {
		t.Fatal("invalid CEL expression must fail build and roll back")
	}

	// 11. Invalid AuditJSONLPath (dir where file expected) triggers OpenJSONLSink failure & DB/keyring rollback.
	badAuditDir := t.TempDir()
	auditDirBlocker := filepath.Join(badAuditDir, "audit-is-dir")
	_ = os.MkdirAll(auditDirBlocker, 0o700)
	badAuditCfg := cfg
	badAuditCfg.Security.Crypto.SQLitePath = filepath.Join(badAuditDir, "state.db")
	badAuditCfg.Security.Crypto.AuditJSONLPath = auditDirBlocker
	badAuditCfg.Security.Crypto.SandboxWorkDir = filepath.Join(badAuditDir, "sandbox")
	if _, err := runtime.NewBuilder(
		runtime.WithVerticalConfig(badAuditCfg),
		runtime.WithMasterKey(masterKey),
	).Build(ctx); err == nil {
		t.Fatal("AuditJSONLPath pointing to directory must fail and roll back")
	}

	// 12. Full Builder.Apply with Cognitive enabled (ollama + customDecider + CircuitBreaker),
	// Schedules, WithAuditSigningKey, WithSkillTrustKeys (corp+ephemeral), WithInitialSecret,
	// WithScopedInitialSecret, WithEventSource, WithActuator, WithWorkerPools, WithClock.
	cogCfg := cfg
	cogCfg.Cognitive = config.CognitiveConfig{
		Enabled:              true,
		Provider:             config.LLMProviderOllama,
		Model:                "llama3",
		BaseURL:              "http://127.0.0.1:11434",
		AllowPrivateEndpoint: true,
		RequestTimeout:       5 * time.Second,
		MaxTokensPerCycle:    512,
		TokenWindowBudget:    4096,
		TokenWindowDuration:  time.Hour,
		CircuitBreaker: config.CircuitBreakerConfig{
			FailureThreshold: 3,
			ResetTimeout:     time.Minute,
			HalfOpenProbes:   1,
		},
	}
	cogCfg.Schedules = []config.ScheduleConfig{
		{ID: "hourly-check", Enabled: true, Interval: time.Hour},
	}
	sink := &memoryTelemetrySink{}
	act := &stubActuator{name: "echo-act"}
	fixedNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	b := runtime.NewBuilder(nil)
	b.Apply(
		nil,
		runtime.WithVerticalConfig(cogCfg),
		runtime.WithStorageDir(t.TempDir()),
		runtime.WithMasterKey(masterKey),
		runtime.WithAuditSigningKey(auditPriv),
		runtime.WithSkillTrustKeys([]ed25519.PublicKey{skillPub}, []ed25519.PublicKey{ephPub}, true),
		runtime.WithInitialSecret("api_token", []byte("secret-val-1")),
		runtime.WithScopedInitialSecret("acme", "sentinel", "scoped_key", []byte("secret-val-2")),
		runtime.WithEventSource(&stubEventSource{name: "test-src", tenantID: "acme", verticalID: "sentinel"}),
		runtime.WithActuator(act),
		runtime.WithTelemetrySink(sink),
		runtime.WithCustomDecider(&stubDecider{fn: func(context.Context, kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
			return kernel.CognitiveResponse{AssistantMessage: "ok"}, nil
		}}),
		runtime.WithAvailableTargets(kernel.TargetSpec{ActionKind: kernel.ActionKindNativeActuator, Target: "echo-act", Description: "echo"}),
		runtime.WithSpecialistProfiles(kernel.SpecialistProfile{ID: "sre", Name: "SRE", Description: "infra"}),
		runtime.WithWorkerPools(16, 8, 2, 1),
		runtime.WithClock(func() time.Time { return fixedNow }),
	)
	k1, err := b.Build(ctx)
	if err != nil {
		t.Fatalf("full Builder.Apply Build failed: %v", err)
	}
	h1 := k1.Health(ctx)
	if h1.CognitiveCircuit != "closed" {
		t.Fatalf("expected CognitiveCircuit='closed', got %+v", h1)
	}
	if err := k1.Stop(ctx); err != nil {
		t.Fatalf("k1.Stop: %v", err)
	}

	// 13. Cognitive enabled WITHOUT customDecider (uses llm.NewDeciderFromConfig path).
	k2, err := runtime.NewBuilder(
		runtime.WithVerticalConfig(cogCfg),
		runtime.WithStorageDir(t.TempDir()),
		runtime.WithMasterKey(masterKey),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Build with NewDeciderFromConfig failed: %v", err)
	}
	_ = k2.Stop(ctx)
}

func TestKernelMethodsSkillsApprovalsSessionsConverseAndOps(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	masterKey, _ := crypto.GenerateRandomBytes(crypto.MasterKeySize)
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)

	cfg := makeInMemoryConfig(skillPub)
	act := &stubActuator{name: "echo-act"}
	bundle1 := makeSignedSkill(t, skillPriv, "wasm-quarantine", "", cfg.DefaultSandboxLimits)
	bundle2 := makeSignedSkill(t, skillPriv, "wasm-helper", "Helpful WASM skill", cfg.DefaultSandboxLimits)

	decider := &stubDecider{
		fn: func(_ context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
			return kernel.CognitiveResponse{
				AssistantMessage: "Executed via decider",
				Proposals: []kernel.ActionProposal{
					{
						ProposalID: "p-echo-1",
						TenantID:   req.TenantID,
						VerticalID: req.VerticalID,
						EventID:    req.Event.ID,
						Origin:     kernel.OriginCognitive,
						ActionKind: kernel.ActionKindNativeActuator,
						Target:     "echo-act",
						Parameters: json.RawMessage(`{"msg":"from-converse"}`),
					},
				},
				Usage: kernel.TokenUsage{TotalTokens: 10},
			}, nil
		},
	}

	k, err := runtime.NewBuilder(
		runtime.WithVerticalConfig(cfg),
		runtime.WithStorageDir(dir),
		runtime.WithMasterKey(masterKey),
		runtime.WithSkillTrustKeys([]ed25519.PublicKey{skillPub}, nil, false),
		runtime.WithSkillBundle(bundle1),
		runtime.WithActuator(act),
		runtime.WithCustomDecider(decider),
		runtime.WithAvailableTargets(
			kernel.TargetSpec{ActionKind: kernel.ActionKindNativeActuator, Target: "echo-act", Description: "echo"},
			// Duplicate of loaded WASM skill to verify dedup in buildCognitiveCatalog:
			kernel.TargetSpec{ActionKind: kernel.ActionKindWASMSkill, Target: "wasm-quarantine", Description: "dup"},
		),
		runtime.WithSpecialistProfiles(kernel.SpecialistProfile{ID: "sec", Name: "SecOps", Description: "security"}),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if err := k.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = k.Stop(ctx) }()

	// Dynamic telemetry sink + async SubmitEvent.
	dynSink := &memoryTelemetrySink{}
	k.RegisterTelemetrySink(dynSink)
	if err := k.SubmitEvent(ctx, kernel.Event{
		ID:         "01937000-0000-7000-8000-000000000101",
		TenantID:   "acme",
		VerticalID: "sentinel",
		Source:     "sensor",
		Kind:       "ping",
		Timestamp:  time.Now().UTC(),
		Payload:    json.RawMessage(`{"action":"go"}`),
	}); err != nil {
		t.Fatalf("SubmitEvent: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && act.Calls() == 0 {
		time.Sleep(15 * time.Millisecond)
	}
	if act.Calls() == 0 || dynSink.Count() == 0 {
		t.Fatalf("expected async SubmitEvent to run actuator and publish telemetry: calls=%d tel=%d", act.Calls(), dynSink.Count())
	}

	// PutSecret + VerifyAudit + VerifyAuditOffline.
	if err := k.PutSecret(ctx, "acme", "sentinel", "db_pass", []byte("super-secret")); err != nil {
		t.Fatalf("PutSecret: %v", err)
	}
	vr, err := k.VerifyAudit(ctx)
	if err != nil || !vr.Valid {
		t.Fatalf("VerifyAudit failed: report=%+v err=%v", vr, err)
	}

	// Skills: InspectSkill, VerifySkill, ListSkills, LoadSkill (admin ok, operator denied, tampered rejected).
	admin := kernel.Principal{ID: "sec-admin", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleSecurityAdmin}
	op1 := kernel.Principal{ID: "ops-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
	op2 := kernel.Principal{ID: "ops-2", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
	viewer := kernel.Principal{ID: "viewer-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleViewer}

	info, err := k.InspectSkill(ctx, "acme", "sentinel", "wasm-quarantine")
	if err != nil || info.Name != "wasm-quarantine" {
		t.Fatalf("InspectSkill failed: info=%+v err=%v", info, err)
	}
	if err := k.VerifySkill(ctx, bundle2); err != nil {
		t.Fatalf("VerifySkill valid bundle failed: %v", err)
	}
	if _, err := k.LoadSkill(ctx, op1, bundle2); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("operator LoadSkill must fail ErrPermissionDenied, got %v", err)
	}
	tampered := bundle2
	tampered.WasmBytes = append([]byte(nil), bundle2.WasmBytes...)
	tampered.WasmBytes[0] ^= 0x01
	if _, err := k.LoadSkill(ctx, admin, tampered); err == nil {
		t.Fatal("tampered LoadSkill must fail")
	}
	loaded, err := k.LoadSkill(ctx, admin, bundle2)
	if err != nil || loaded.Name != "wasm-helper" {
		t.Fatalf("admin LoadSkill failed: info=%+v err=%v", loaded, err)
	}
	skills, err := k.ListSkills(ctx, "acme", "sentinel")
	if err != nil || len(skills) != 2 {
		t.Fatalf("expected 2 loaded skills, got %d (err=%v)", len(skills), err)
	}

	// HITL GetApproval (not found + found) + ResolveApproval (invalid nonce + reject -> nil ActionResult).
	if _, err := k.GetApproval(ctx, op1, "nonexistent"); !errors.Is(err, kernel.ErrApprovalNotFound) {
		t.Fatalf("expected ErrApprovalNotFound, got %v", err)
	}
	fpOut, _, err := k.ProcessEventSync(runtime.WithCallerPrincipal(ctx, op1), kernel.Event{
		ID:         "01937000-0000-7000-8000-000000000102",
		TenantID:   "acme",
		VerticalID: "sentinel",
		Source:     "edr",
		Kind:       "alert",
		Timestamp:  time.Now().UTC(),
		Payload:    json.RawMessage(`{"severity":"high"}`),
	}, false)
	if err != nil || len(fpOut.ActionResults) != 1 || fpOut.ActionResults[0].ApprovalID == "" {
		t.Fatalf("expected pending approval from alert event, got %+v err=%v", fpOut, err)
	}
	aprID := fpOut.ActionResults[0].ApprovalID
	tkt, err := k.GetApproval(ctx, op1, aprID)
	if err != nil || tkt.ApprovalID != aprID {
		t.Fatalf("GetApproval failed: tkt=%+v err=%v", tkt, err)
	}
	if _, _, err := k.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: aprID, TenantID: "acme", VerticalID: "sentinel", Nonce: "wrong-nonce",
		Decision: kernel.ApprovalReject, Approver: op1,
	}); !errors.Is(err, kernel.ErrApprovalInvalidNonce) {
		t.Fatalf("wrong nonce must fail ErrApprovalInvalidNonce, got %v", err)
	}
	rejRes, rejAct, err := k.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: aprID, TenantID: "acme", VerticalID: "sentinel", Nonce: tkt.Nonce,
		Decision: kernel.ApprovalReject, Approver: op1, Reason: "false positive",
	})
	if err != nil || rejRes.Ticket.State != kernel.ApprovalStateRejected || rejAct != nil {
		t.Fatalf("reject resolution unexpected: res=%+v act=%+v err=%v", rejRes, rejAct, err)
	}

	// UpdateConfig rollback on invalid CEL rule.
	badCELNext := k.Config()
	badCELNext.FastPathRules = []config.FastPathRuleConfig{
		{ID: "broken-cel", EventKind: "ping", Expression: `event.payload.x ===`},
	}
	if err := k.UpdateConfig(ctx, admin, badCELNext); err == nil {
		t.Fatal("UpdateConfig with bad CEL expression must fail and roll back")
	}

	// Sessions & ACLs & Denials -> AUDIT_ACCESS_DENIED.
	if _, err := k.CreateSession(ctx, viewer, kernel.CreateSessionInput{TenantID: "acme", VerticalID: "sentinel", Title: "nope"}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("viewer CreateSession must fail ErrPermissionDenied, got %v", err)
	}
	sess, err := k.CreateSession(ctx, op1, kernel.CreateSessionInput{TenantID: "acme", VerticalID: "sentinel", Title: "War Room"})
	if err != nil || sess.SessionID == "" {
		t.Fatalf("CreateSession failed: %v", err)
	}
	// Non-participant denied GetSession, AppendSessionTurn, ShareSession, RevokeSessionParticipant, CloseSession.
	if _, err := k.GetSession(ctx, op2, sess.SessionID, 10); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("non-participant GetSession must fail, got %v", err)
	}
	if _, err := k.ListSessions(ctx, op2, "other-tenant", "sentinel"); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("cross-tenant ListSessions must fail, got %v", err)
	}
	if _, err := k.AppendSessionTurn(ctx, op2, kernel.AppendTurnInput{SessionID: sess.SessionID, Kind: kernel.TurnKindUser, Content: "intrude"}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("non-participant AppendSessionTurn must fail, got %v", err)
	}
	if _, err := k.ShareSession(ctx, op2, kernel.ShareSessionInput{SessionID: sess.SessionID, TargetPrincipal: "viewer-1", AccessLevel: kernel.SessionAccessObserver}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("non-owner ShareSession must fail, got %v", err)
	}
	if err := k.RevokeSessionParticipant(ctx, op2, kernel.RevokeParticipantInput{SessionID: sess.SessionID, TargetPrincipal: "ops-1"}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("non-owner RevokeSessionParticipant must fail, got %v", err)
	}
	if _, err := k.CloseSession(ctx, op2, sess.SessionID); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("non-owner CloseSession must fail, got %v", err)
	}

	// Owner shares with ops-2 (collaborator via LookupRole) and viewer-1 (observer), appends turn, revokes ops-2.
	if _, err := k.ShareSession(ctx, op1, kernel.ShareSessionInput{
		SessionID: sess.SessionID, TargetPrincipal: "ops-2", AccessLevel: kernel.SessionAccessCollaborator,
	}); err != nil {
		t.Fatalf("ShareSession ops-2 failed: %v", err)
	}
	if _, err := k.ShareSession(ctx, op1, kernel.ShareSessionInput{
		SessionID: sess.SessionID, TargetPrincipal: "viewer-1", AccessLevel: kernel.SessionAccessObserver,
	}); err != nil {
		t.Fatalf("ShareSession viewer-1 failed: %v", err)
	}
	// Escalating a global viewer to collaborator is blocked via LookupRole!
	if _, err := k.ShareSession(ctx, op1, kernel.ShareSessionInput{
		SessionID: sess.SessionID, TargetPrincipal: "viewer-1", AccessLevel: kernel.SessionAccessCollaborator,
	}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("granting collaborator to global viewer must fail ErrPermissionDenied, got %v", err)
	}
	// ShareSession with unbound principal hits LookupRole miss branch safely for observer.
	if _, err := k.ShareSession(ctx, op1, kernel.ShareSessionInput{
		SessionID: sess.SessionID, TargetPrincipal: "unbound-user", AccessLevel: kernel.SessionAccessObserver,
	}); err != nil {
		t.Fatalf("ShareSession observer with unbound principal failed: %v", err)
	}
	if _, err := k.AppendSessionTurn(ctx, op1, kernel.AppendTurnInput{
		SessionID: sess.SessionID, Kind: kernel.TurnKindUser, Content: "Root cause identified: stale SG rule",
	}); err != nil {
		t.Fatalf("AppendSessionTurn failed: %v", err)
	}
	list, err := k.ListSessions(ctx, op1, "acme", "sentinel")
	if err != nil || len(list) != 1 {
		t.Fatalf("ListSessions expected 1, got %d (err=%v)", len(list), err)
	}
	if err := k.RevokeSessionParticipant(ctx, op1, kernel.RevokeParticipantInput{
		SessionID: sess.SessionID, TargetPrincipal: "ops-2",
	}); err != nil {
		t.Fatalf("RevokeSessionParticipant failed: %v", err)
	}

	// Converse (auto) + ConverseStream (plan_first) + ResolvePlan (approve & reject).
	convResp, err := k.Converse(ctx, kernel.ConverseRequest{
		TenantID: "acme", VerticalID: "sentinel", SessionID: sess.SessionID,
		Principal: op1, Role: op1.Role, Message: "run echo now", PlanMode: kernel.PlanModeAuto,
	})
	if err != nil || len(convResp.ExecutedActions) != 1 {
		t.Fatalf("Converse auto failed: resp=%+v err=%v", convResp, err)
	}
	// Verify buildCognitiveCatalog merged both WASM skills and echo-act without duplicating wasm-quarantine.
	decider.mu.Lock()
	targets := decider.lastReq.AvailableTargets
	specs := decider.lastReq.Specialists
	decider.mu.Unlock()
	if len(targets) != 3 || len(specs) != 1 {
		t.Fatalf("expected 3 deduplicated targets & 1 specialist, got targets=%+v specs=%+v", targets, specs)
	}

	// Plan-first -> ResolvePlan approve, then another -> ResolvePlan reject.
	var stages []kernel.ConverseStage
	planResp, err := k.ConverseStream(ctx, kernel.ConverseRequest{
		TenantID: "acme", VerticalID: "sentinel", SessionID: sess.SessionID,
		Principal: op1, Role: op1.Role, Message: "plan echo", PlanMode: kernel.PlanModePlanFirst,
	}, func(ev kernel.ConverseProgressEvent) {
		stages = append(stages, ev.Stage)
	})
	if err != nil || planResp.Plan == nil || planResp.Plan.Status != kernel.PlanStatusPendingConfirmation {
		t.Fatalf("plan_first ConverseStream failed: resp=%+v err=%v", planResp, err)
	}
	if len(stages) == 0 {
		t.Fatal("expected live progress stages emitted")
	}
	approvedResp, err := k.ResolvePlan(ctx, kernel.ResolvePlanRequest{
		TenantID: "acme", VerticalID: "sentinel", SessionID: sess.SessionID, PlanID: planResp.Plan.PlanID,
		Principal: op1, Role: op1.Role, Approved: true,
	}, func(kernel.ConverseProgressEvent) {})
	if err != nil || len(approvedResp.ExecutedActions) != 1 {
		t.Fatalf("ResolvePlan approve failed: resp=%+v err=%v", approvedResp, err)
	}

	planResp2, err := k.ConverseStream(ctx, kernel.ConverseRequest{
		TenantID: "acme", VerticalID: "sentinel", SessionID: sess.SessionID,
		Principal: op1, Role: op1.Role, Message: "plan echo reject", PlanMode: kernel.PlanModePlanFirst,
	}, nil)
	if err != nil || planResp2.Plan == nil {
		t.Fatalf("second plan_first failed: %v", err)
	}
	if _, err := k.ResolvePlan(ctx, kernel.ResolvePlanRequest{
		TenantID: "acme", VerticalID: "sentinel", SessionID: sess.SessionID, PlanID: planResp2.Plan.PlanID,
		Principal: op1, Role: op1.Role, Approved: false,
	}, nil); err != nil {
		t.Fatalf("ResolvePlan reject failed: %v", err)
	}

	// --- Ops: Topology, BlastRadius, Playbooks (Promote + Save + Search), Artifacts ---
	delta1, err := k.UpsertTopologySnapshot(ctx, kernel.TopologySnapshot{
		TenantID: "acme", VerticalID: "sentinel",
		Nodes: []kernel.AssetNode{
			{NodeID: "lb-1", TenantID: "acme", VerticalID: "sentinel", Kind: "alb", ConfigHash: "h1", ExposedPublic: true},
			{NodeID: "app-1", TenantID: "acme", VerticalID: "sentinel", Kind: "ec2", ConfigHash: "h2"},
			{NodeID: "db-1", TenantID: "acme", VerticalID: "sentinel", Kind: "rds", ConfigHash: "h3"},
		},
		Edges: []kernel.AssetEdge{
			{TenantID: "acme", VerticalID: "sentinel", SrcNodeID: "lb-1", Relation: "routes_to", DstNodeID: "app-1"},
			{TenantID: "acme", VerticalID: "sentinel", SrcNodeID: "app-1", Relation: "reads", DstNodeID: "db-1"},
		},
	})
	if err != nil || len(delta1.Added) != 3 {
		t.Fatalf("UpsertTopologySnapshot failed: delta=%+v err=%v", delta1, err)
	}
	node, err := k.GetTopologyNode(ctx, "acme", "sentinel", "lb-1")
	if err != nil || !node.ExposedPublic {
		t.Fatalf("GetTopologyNode failed: node=%+v err=%v", node, err)
	}
	blast, err := k.QueryBlastRadius(ctx, "acme", "sentinel", "lb-1", 3)
	if err != nil || len(blast.Nodes) != 3 {
		t.Fatalf("QueryBlastRadius failed: blast=%+v err=%v", blast, err)
	}

	// PromoteSessionToPlaybook negative paths: invalid principal, viewer denied, open session denied.
	if _, err := k.PromoteSessionToPlaybook(ctx, kernel.Principal{}, kernel.PromoteSessionInput{SessionID: sess.SessionID}); err == nil {
		t.Fatal("invalid principal must fail PromoteSessionToPlaybook")
	}
	if _, err := k.PromoteSessionToPlaybook(ctx, viewer, kernel.PromoteSessionInput{SessionID: sess.SessionID}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("viewer PromoteSessionToPlaybook must fail ErrPermissionDenied, got %v", err)
	}
	if _, err := k.PromoteSessionToPlaybook(ctx, op1, kernel.PromoteSessionInput{SessionID: "missing-sess"}); !errors.Is(err, kernel.ErrSessionNotFound) {
		t.Fatalf("missing session must fail ErrSessionNotFound, got %v", err)
	}
	if _, err := k.PromoteSessionToPlaybook(ctx, op1, kernel.PromoteSessionInput{SessionID: sess.SessionID}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("open session must fail ErrInvalidInput, got %v", err)
	}

	// Close War Room session and promote it using turns formatting.
	if _, err := k.CloseSession(ctx, op1, sess.SessionID); err != nil {
		t.Fatalf("CloseSession failed: %v", err)
	}
	pb, err := k.PromoteSessionToPlaybook(ctx, op1, kernel.PromoteSessionInput{
		SessionID: sess.SessionID, Tags: []string{"sg", "remediation"},
	})
	if err != nil || pb.Title != "War Room" || !strings.Contains(pb.Resolution, "Root cause identified") {
		t.Fatalf("PromoteSessionToPlaybook failed: pb=%+v err=%v", pb, err)
	}

	// Empty untitled closed session -> fails without override, succeeds with override + fallback title "Session <id>".
	emptySess, err := k.CreateSession(ctx, op1, kernel.CreateSessionInput{TenantID: "acme", VerticalID: "sentinel"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.CloseSession(ctx, op1, emptySess.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := k.PromoteSessionToPlaybook(ctx, op1, kernel.PromoteSessionInput{SessionID: emptySess.SessionID}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("empty closed session without override must fail ErrInvalidInput, got %v", err)
	}
	pb2, err := k.PromoteSessionToPlaybook(ctx, op1, kernel.PromoteSessionInput{
		SessionID: emptySess.SessionID, ResolutionOverride: "Manual verification steps",
	})
	if err != nil || pb2.Title != "Session "+emptySess.SessionID {
		t.Fatalf("expected fallback title, got pb=%+v err=%v", pb2, err)
	}

	// Large session turns to exercise formatSessionResolution 16KiB truncation.
	bigSess, err := k.CreateSession(ctx, op1, kernel.CreateSessionInput{TenantID: "acme", VerticalID: "sentinel", Title: "Big"})
	if err != nil {
		t.Fatal(err)
	}
	bigChunk := strings.Repeat("A", 3000)
	for i := 0; i < 7; i++ {
		if _, err := k.AppendSessionTurn(ctx, op1, kernel.AppendTurnInput{SessionID: bigSess.SessionID, Kind: kernel.TurnKindUser, Content: bigChunk}); err != nil {
			t.Fatalf("big turn %d: %v", i, err)
		}
	}
	_, _ = k.CloseSession(ctx, op1, bigSess.SessionID)
	bigPB, err := k.PromoteSessionToPlaybook(ctx, op1, kernel.PromoteSessionInput{SessionID: bigSess.SessionID})
	if err != nil || len(bigPB.Resolution) > 16*1024 {
		t.Fatalf("bigPB truncation failed: len=%d err=%v", len(bigPB.Resolution), err)
	}

	// SavePlaybook viewer denial + SearchPlaybooks FTS5 recall.
	if _, err := k.SavePlaybook(ctx, viewer, kernel.SavePlaybookInput{
		TenantID: "acme", VerticalID: "sentinel", Title: "Denied", Resolution: "nope",
	}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("viewer SavePlaybook must fail ErrPermissionDenied, got %v", err)
	}
	found, err := k.SearchPlaybooks(ctx, "acme", "sentinel", "War Room", 5)
	if err != nil || len(found) == 0 {
		t.Fatalf("SearchPlaybooks failed: found=%+v err=%v", found, err)
	}

	// EmitArtifact rejects closed sessions, viewers, and path traversal; succeeds on active owned session.
	if _, err := k.EmitArtifact(ctx, op1, sess.SessionID, sess.CorrelationID, kernel.ArtifactSpec{
		Filename: "closed.md", MediaType: "text/markdown", Content: "no",
	}); !errors.Is(err, kernel.ErrSessionClosed) {
		t.Fatalf("EmitArtifact on closed session expected ErrSessionClosed, got %v", err)
	}
	artSess, err := k.CreateSession(ctx, op1, kernel.CreateSessionInput{TenantID: "acme", VerticalID: "sentinel", Title: "Artifacts"})
	if err != nil {
		t.Fatalf("CreateSession for artifacts: %v", err)
	}
	if _, err := k.EmitArtifact(ctx, viewer, artSess.SessionID, artSess.CorrelationID, kernel.ArtifactSpec{
		Filename: "nope.md", MediaType: "text/markdown", Content: "no",
	}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("viewer EmitArtifact expected ErrPermissionDenied, got %v", err)
	}
	art, err := k.EmitArtifact(ctx, op1, artSess.SessionID, artSess.CorrelationID, kernel.ArtifactSpec{
		Filename:  "report.md",
		MediaType: "text/markdown",
		Content:   "# Post-mortem\nResolved.",
	})
	if err != nil || art.SHA256 == "" || art.ByteSize == 0 {
		t.Fatalf("EmitArtifact failed: art=%+v err=%v", art, err)
	}
	if _, err := k.EmitArtifact(ctx, op1, artSess.SessionID, artSess.CorrelationID, kernel.ArtifactSpec{
		Filename:  "../../escape.txt",
		MediaType: "text/plain",
		Content:   "bad",
	}); err == nil {
		t.Fatal("path traversal artifact filename must be rejected")
	}

	// VerifyAuditOffline via pkg/runtime wrapper after stopping kernel.
	auditPub := k.AuditPublicKey()
	if err := k.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	offRep, err := runtime.VerifyAuditOffline(ctx, filepath.Join(dir, "state.db"), filepath.Join(dir, "audit.jsonl"), 5, auditPub)
	if err != nil || !offRep.Valid {
		t.Fatalf("VerifyAuditOffline failed: report=%+v err=%v", offRep, err)
	}
}

func TestKernelGRPCServerWrapperOverUDS(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	masterKey, _ := crypto.GenerateRandomBytes(crypto.MasterKeySize)
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)

	cfg := makeInMemoryConfig(skillPub)
	act := &stubActuator{name: "echo-act"}
	bundle1 := makeSignedSkill(t, skillPriv, "wasm-quarantine", "quarantine", cfg.DefaultSandboxLimits)
	bundle2 := makeSignedSkill(t, skillPriv, "wasm-helper", "helper", cfg.DefaultSandboxLimits)

	decider := &stubDecider{
		fn: func(_ context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
			return kernel.CognitiveResponse{
				AssistantMessage: "grpc-ok",
				Proposals: []kernel.ActionProposal{
					{
						ProposalID: "p-1", TenantID: req.TenantID, VerticalID: req.VerticalID,
						EventID: req.Event.ID, Origin: kernel.OriginCognitive,
						ActionKind: kernel.ActionKindNativeActuator, Target: "echo-act",
						Parameters: json.RawMessage(`{}`),
					},
				},
			}, nil
		},
	}

	k, err := runtime.NewBuilder(
		runtime.WithVerticalConfig(cfg),
		runtime.WithStorageDir(dir),
		runtime.WithMasterKey(masterKey),
		runtime.WithSkillTrustKeys([]ed25519.PublicKey{skillPub}, nil, false),
		runtime.WithSkillBundle(bundle1),
		runtime.WithActuator(act),
		runtime.WithCustomDecider(decider),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if err := k.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = k.Stop(ctx) }()

	// Empty TransportConfig -> NewGRPCServer error.
	if _, err := k.NewGRPCServer(config.TransportConfig{}, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("empty TransportConfig must fail NewGRPCServer, got %v", err)
	}

	// Short UDS temp dir for Windows 108-byte sun_path limit.
	udsDir, err := os.MkdirTemp("", "vx-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(udsDir) })
	sockPath := filepath.Join(udsDir, "k.sock")

	mapping, err := runtime.CurrentLocalPeerMapping("sec-admin", "acme", "sentinel", kernel.RoleSecurityAdmin, []string{"acme"})
	if err != nil {
		t.Fatalf("CurrentLocalPeerMapping: %v", err)
	}
	srv, err := k.NewGRPCServer(config.TransportConfig{
		UDS: config.UDSConfig{Enabled: true, SocketPath: sockPath},
	}, []runtime.PeerMapping{mapping})
	if err != nil {
		t.Fatalf("NewGRPCServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("GRPCServer.Start: %v", err)
	}
	defer srv.Stop()

	if srv.UDSPath() != sockPath || srv.MTLSAddr() != "" {
		t.Fatalf("unexpected server endpoints: uds=%q mtls=%q", srv.UDSPath(), srv.MTLSAddr())
	}

	conn, err := grpc.NewClient(
		"passthrough:///unix",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		}),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()

	// Exercise all kernelTransportAdapter methods via gRPC!
	cfgCli := vraxterv1.NewConfigServiceClient(conn)
	if h, err := cfgCli.GetHealth(ctx, &vraxterv1.GetHealthRequest{}); err != nil || !h.GetStatus().GetRunning() {
		t.Fatalf("GetHealth: resp=%+v err=%v", h, err)
	}
	// Cross-tenant triggers adapter.AppendAudit!
	if _, err := cfgCli.GetHealth(ctx, &vraxterv1.GetHealthRequest{TenantId: "other"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied on cross-tenant, got %v", err)
	}
	gCfg, err := cfgCli.GetConfig(ctx, &vraxterv1.GetConfigRequest{})
	if err != nil || len(gCfg.GetConfigJson()) == 0 {
		t.Fatalf("GetConfig: %v", err)
	}
	if _, err := cfgCli.UpdateConfig(ctx, &vraxterv1.UpdateConfigRequest{ConfigJson: gCfg.GetConfigJson()}); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	// EventService async + sync (triggers HITL approval).
	evCli := vraxterv1.NewEventServiceClient(conn)
	if _, err := evCli.IngestEvent(ctx, &vraxterv1.IngestEventRequest{
		Event: &vraxterv1.Event{Source: "cli", Kind: "ping", PayloadJson: []byte(`{"action":"go"}`)},
	}); err != nil {
		t.Fatalf("async IngestEvent: %v", err)
	}
	syncRes, err := evCli.IngestEvent(ctx, &vraxterv1.IngestEventRequest{
		Sync:  true,
		Event: &vraxterv1.Event{Source: "cli", Kind: "alert", PayloadJson: []byte(`{"severity":"high"}`)},
	})
	if err != nil || len(syncRes.GetResults()) != 1 {
		t.Fatalf("sync IngestEvent: resp=%+v err=%v", syncRes, err)
	}

	// ApprovalService: ListPending, GetApproval, ResolveApproval.
	aprCli := vraxterv1.NewApprovalServiceClient(conn)
	pend, err := aprCli.ListPending(ctx, &vraxterv1.ListPendingRequest{})
	if err != nil || len(pend.GetTickets()) != 1 {
		t.Fatalf("ListPending: %v", err)
	}
	tkt := pend.GetTickets()[0]
	if _, err := aprCli.GetApproval(ctx, &vraxterv1.GetApprovalRequest{ApprovalId: tkt.GetApprovalId()}); err != nil {
		t.Fatalf("GetApproval: %v", err)
	}
	if _, err := aprCli.ResolveApproval(ctx, &vraxterv1.ResolveApprovalRequest{
		ApprovalId: tkt.GetApprovalId(), Nonce: tkt.GetNonce(), Decision: "approve", Reason: "ok",
	}); err != nil {
		t.Fatalf("ResolveApproval: %v", err)
	}

	// SkillService: InspectSkill, VerifySkill, LoadBundle.
	skCli := vraxterv1.NewSkillServiceClient(conn)
	if _, err := skCli.InspectSkill(ctx, &vraxterv1.InspectSkillRequest{Name: "wasm-quarantine"}); err != nil {
		t.Fatalf("InspectSkill: %v", err)
	}
	if vr, err := skCli.VerifySkill(ctx, &vraxterv1.VerifySkillRequest{ManifestJson: bundle2.RawManifest, WasmBytes: bundle2.WasmBytes}); err != nil || !vr.GetValid() {
		t.Fatalf("VerifySkill: resp=%+v err=%v", vr, err)
	}
	if _, err := skCli.LoadBundle(ctx, &vraxterv1.LoadBundleRequest{ManifestJson: bundle2.RawManifest, WasmBytes: bundle2.WasmBytes}); err != nil {
		t.Fatalf("LoadBundle: %v", err)
	}

	// AuditService: QueryAudit, VerifyChain.
	audCli := vraxterv1.NewAuditServiceClient(conn)
	if _, err := audCli.QueryAudit(ctx, &vraxterv1.QueryAuditRequest{Limit: 10}); err != nil {
		t.Fatalf("QueryAudit: %v", err)
	}
	if vc, err := audCli.VerifyChain(ctx, &vraxterv1.VerifyChainRequest{}); err != nil || !vc.GetValid() {
		t.Fatalf("VerifyChain: resp=%+v err=%v", vc, err)
	}

	// SessionService: Create, Get, List, AppendTurn, Share, Revoke, Converse, ConverseStream, ResolvePlan, Close.
	sessCli := vraxterv1.NewSessionServiceClient(conn)
	cs, err := sessCli.CreateSession(ctx, &vraxterv1.CreateSessionRequest{Title: "grpc-sess"})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	sid := cs.GetSession().GetSessionId()
	if _, err := sessCli.GetSession(ctx, &vraxterv1.GetSessionRequest{SessionId: sid}); err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if _, err := sessCli.ListSessions(ctx, &vraxterv1.ListSessionsRequest{}); err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if _, err := sessCli.AppendTurn(ctx, &vraxterv1.AppendTurnRequest{SessionId: sid, Content: "hello"}); err != nil {
		t.Fatalf("AppendTurn: %v", err)
	}
	if _, err := sessCli.ShareSession(ctx, &vraxterv1.ShareSessionRequest{SessionId: sid, TargetPrincipal: "ops-1", AccessLevel: "collaborator"}); err != nil {
		t.Fatalf("ShareSession: %v", err)
	}
	if _, err := sessCli.RevokeParticipant(ctx, &vraxterv1.RevokeParticipantRequest{SessionId: sid, TargetPrincipal: "ops-1"}); err != nil {
		t.Fatalf("RevokeParticipant: %v", err)
	}
	csStream, err := sessCli.ConverseStream(ctx, &vraxterv1.ConverseRequest{SessionId: sid, Message: "plan it", PlanMode: "plan_first"})
	if err != nil {
		t.Fatalf("ConverseStream: %v", err)
	}
	var planID string
	for {
		ev, rErr := csStream.Recv()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			t.Fatalf("ConverseStream recv: %v", rErr)
		}
		if ev.GetPlan() != nil {
			planID = ev.GetPlan().GetPlanId()
		}
	}
	if planID == "" {
		t.Fatal("expected plan_id from ConverseStream")
	}
	rpStream, err := sessCli.ResolvePlan(ctx, &vraxterv1.ResolvePlanRequest{SessionId: sid, PlanId: planID, Approved: true})
	if err != nil {
		t.Fatalf("ResolvePlan: %v", err)
	}
	for {
		_, rErr := rpStream.Recv()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			t.Fatalf("ResolvePlan recv: %v", rErr)
		}
	}
	if _, err := sessCli.CloseSession(ctx, &vraxterv1.CloseSessionRequest{SessionId: sid}); err != nil {
		t.Fatalf("CloseSession: %v", err)
	}
}
