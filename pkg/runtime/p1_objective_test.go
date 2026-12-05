package runtime_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

// minimalEchoWASM returns a valid WASI Preview1 WASM module that writes a fixed
// JSON object to stdout (using fd_write) so we can test real Wazero execution
// in pure Go without external toolchains.
func minimalValidWASMModule(jsonBody string) []byte {
	// Build a minimal WASI module:
	// - import wasi_snapshot_preview1.fd_write (i32, i32, i32, i32) -> i32
	// - memory 1 page with data segment at offset 0:
	//     offset 0..3: iov_base = 16
	//     offset 4..7: iov_len = len(jsonBody)
	//     offset 8..11: nwritten scratch
	//     offset 16..: jsonBody bytes
	// - export "memory" and "_start" calling fd_write(1, 0, 1, 8)
	body := []byte(jsonBody)
	data := make([]byte, 16+len(body))
	data[0] = 16 // iov_base = 16 (little endian u32)
	ln := uint32(len(body))
	data[4] = byte(ln)
	data[5] = byte(ln >> 8)
	data[6] = byte(ln >> 16)
	data[7] = byte(ln >> 24)
	copy(data[16:], body)

	encodeULEB := func(v uint32) []byte {
		var out []byte
		for {
			b := byte(v & 0x7f)
			v >>= 7
			if v != 0 {
				b |= 0x80
			}
			out = append(out, b)
			if v == 0 {
				break
			}
		}
		return out
	}
	section := func(id byte, payload []byte) []byte {
		out := []byte{id}
		out = append(out, encodeULEB(uint32(len(payload)))...)
		return append(out, payload...)
	}
	str := func(s string) []byte {
		out := encodeULEB(uint32(len(s)))
		return append(out, []byte(s)...)
	}

	// Type section: 0: (i32,i32,i32,i32)->(i32), 1: ()->()
	typeSec := []byte{2, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0}
	// Import section: wasi_snapshot_preview1.fd_write func type 0
	impSec := []byte{1}
	impSec = append(impSec, str("wasi_snapshot_preview1")...)
	impSec = append(impSec, str("fd_write")...)
	impSec = append(impSec, 0x00, 0x00)
	// Function section: 1 func of type 1 (_start)
	funcSec := []byte{1, 1}
	// Memory section: 1 memory min=1 page
	memSec := []byte{1, 0x00, 1}
	// Export section: "memory" (mem 0), "_start" (func 1)
	expSec := []byte{2}
	expSec = append(expSec, str("memory")...)
	expSec = append(expSec, 0x02, 0x00)
	expSec = append(expSec, str("_start")...)
	expSec = append(expSec, 0x00, 0x01)
	// Code section: call fd_write(1, 0, 1, 8), drop, end
	funcBody := []byte{0, 0x41, 1, 0x41, 0, 0x41, 1, 0x41, 8, 0x10, 0, 0x1a, 0x0b}
	codeSec := []byte{1}
	codeSec = append(codeSec, encodeULEB(uint32(len(funcBody)))...)
	codeSec = append(codeSec, funcBody...)
	// Data section: active segment mem 0 offset i32.const 0
	dataSec := []byte{1, 0x00, 0x41, 0, 0x0b}
	dataSec = append(dataSec, encodeULEB(uint32(len(data)))...)
	dataSec = append(dataSec, data...)

	mod := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	mod = append(mod, section(1, typeSec)...)
	mod = append(mod, section(2, impSec)...)
	mod = append(mod, section(3, funcSec)...)
	mod = append(mod, section(5, memSec)...)
	mod = append(mod, section(7, expSec)...)
	mod = append(mod, section(10, codeSec)...)
	mod = append(mod, section(11, dataSec)...)
	return mod
}

func makeSignedP1Skill(t *testing.T, priv ed25519.PrivateKey, name, outputJSON string, inputSchema string, idemp kernel.IdempotencyContract) kernel.SkillBundle {
	t.Helper()
	wasm := minimalValidWASMModule(outputJSON)
	if inputSchema == "" {
		inputSchema = `{"type":"object"}`
	}
	m := kernel.SkillManifest{
		Name:         name,
		Version:      "1.0.0",
		Description:  "P1 test skill " + name,
		TenantID:     "default",
		VerticalID:   "secops",
		TrustTier:    kernel.TrustTierCorporate,
		InputSchema:  json.RawMessage(inputSchema),
		OutputSchema: json.RawMessage(`{"type":"object"}`),
		Limits: kernel.ResourceLimits{
			MaxFuel: 5_000_000, MaxMemoryPages: 16, Timeout: 5 * time.Second,
			MaxDiskBytes: 65536, MaxFiles: 4, MaxFileBytes: 16384,
			MaxStdoutBytes: 8192, MaxStderrBytes: 4096,
		},
		Network:     kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
		Idempotency: idemp,
	}
	if err := runtime.SignSkillManifest(priv, &m, wasm); err != nil {
		t.Fatalf("SignSkillManifest(%s): %v", name, err)
	}
	raw, _ := json.Marshal(m)
	return kernel.SkillBundle{Manifest: m, RawManifest: raw, WasmBytes: wasm}
}

func buildP1Kernel(t *testing.T, storageDir string, masterKey []byte, auditPriv ed25519.PrivateKey, cfg config.VerticalConfig, bundles []kernel.SkillBundle, decider kernel.StructuredDecider) *runtime.Kernel {
	t.Helper()
	opts := []runtime.Option{
		runtime.WithVerticalConfig(cfg),
		runtime.WithStorageDir(storageDir),
		runtime.WithMasterKey(masterKey),
		runtime.WithAuditSigningKey(auditPriv),
		runtime.WithKernelVersion("vraxter-core/v1.4.0-test"),
	}
	for _, b := range bundles {
		opts = append(opts, runtime.WithSkillBundle(b))
	}
	if decider != nil {
		opts = append(opts, runtime.WithCustomDecider(decider))
	}
	k, err := runtime.NewBuilder(opts...).Build(context.Background())
	if err != nil {
		t.Fatalf("Build kernel failed: %v", err)
	}
	if err := k.Start(context.Background()); err != nil {
		t.Fatalf("Start kernel failed: %v", err)
	}
	return k
}

func baseP1Config(skillPub ed25519.PublicKey, rules []config.PolicyRuleConfig, profile config.OperationalProfile) config.VerticalConfig {
	var fourEyes config.FourEyesConfig
	if profile == config.ProfileProduction {
		fourEyes = config.FourEyesConfig{Enabled: true, Enforcement: config.FourEyesMandatory}
	}
	cfg := config.VerticalConfig{
		TenantID:   "default",
		VerticalID: "secops",
		Governance: config.GovernanceConfig{
			Profile:  profile,
			Approval: config.ApprovalGovernanceConfig{FourEyes: fourEyes},
		},
		OODA: config.OODAConfig{MaxParallelActions: 4},
		StateLimits: config.StateLimitsConfig{
			MaxEntities: 100, MaxEntityBytes: 4096, MaxRecentEvents: 100,
		},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 10_000_000, MaxMemoryPages: 32, Timeout: 5 * time.Second,
			MaxDiskBytes: 131072, MaxFiles: 8, MaxFileBytes: 32768,
			MaxStdoutBytes: 16384, MaxStderrBytes: 8192,
		},
		Security: config.SecurityConfig{
			AirgapMode:          true,
			Network:             config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto:              config.CryptoConfig{AuditMaxFileBytes: 1 << 20, AuditMaxBackups: 3},
			TrustedSkillPubKeys: []string{hexEncode(skillPub)},
			RBAC: config.RBACConfig{
				Bindings: []config.RoleBinding{
					{PrincipalID: "alice", TenantID: "default", VerticalID: "secops", Role: kernel.RoleOperator},
					{PrincipalID: "bob", TenantID: "default", VerticalID: "secops", Role: kernel.RoleSecurityAdmin},
				},
			},
			Policy: config.PolicyConfig{DefaultEffect: kernel.EffectDeny, Rules: rules},
		},
	}
	return cfg
}

func hexEncode(b []byte) string {
	const hexChars = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = hexChars[v>>4]
		out[i*2+1] = hexChars[v&0x0f]
	}
	return string(out)
}

func TestP1DirectExecuteSkillAndMultiNodeDAGWithEvidence(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	auditPub, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)

	sScan := makeSignedP1Skill(t, skillPriv, "http-scan", `{"target_url":"https://app.local","risk":"high"}`, `{"type":"object"}`, kernel.IdempotencyContract{Idempotent: true, RetrySafe: true})
	sReport := makeSignedP1Skill(t, skillPriv, "risk-report", `{"reported":true,"score":95}`, `{"type":"object","required":["endpoint","severity"],"properties":{"endpoint":{"type":"string"},"severity":{"type":"string","enum":["low","high"]}}}`, kernel.IdempotencyContract{Idempotent: true, RetrySafe: true})
	sDenied := makeSignedP1Skill(t, skillPriv, "blocked-skill", `{"ok":true}`, `{"type":"object"}`, kernel.IdempotencyContract{})

	rules := []config.PolicyRuleConfig{
		{ID: "allow-scan", Effect: kernel.EffectAllow, AllowedRoles: []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill}, Targets: []string{"http-scan", "risk-report"}},
		{ID: "deny-blocked", Effect: kernel.EffectDeny, AllowedRoles: []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill}, Targets: []string{"blocked-skill"}},
	}
	cfg := baseP1Config(skillPub, rules, config.ProfileSingleOperator)
	k := buildP1Kernel(t, filepath.Join(dir, "data"), masterKey, auditPriv, cfg, []kernel.SkillBundle{sScan, sReport, sDenied}, nil)
	defer func() { _ = k.Stop(ctx) }()

	// Register logical capability alias separated from SkillRegistry binary name
	k.RegisterCapabilityAlias("audit.perimeter", "http-scan")
	caps, err := k.ListCapabilities(ctx, "default", "secops")
	if err != nil || len(caps) != 3 {
		t.Fatalf("expected 3 capabilities, got %d (%v)", len(caps), err)
	}

	alice := kernel.Principal{ID: "alice", TenantID: "default", VerticalID: "secops", Role: kernel.RoleOperator}

	// 1. Direct ExecuteSkill without LLM (traverses unified Objective + PolicyGate + Audit + Evidence)
	directRes, err := k.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{
		Principal: alice, SkillName: "http-scan", Input: json.RawMessage(`{"host":"app.local"}`),
	})
	if err != nil || directRes.Objective.Status != kernel.ObjectiveCompleted || directRes.Evidence == nil {
		t.Fatalf("ExecuteSkill failed: err=%v status=%s", err, directRes.Objective.Status)
	}
	if err := runtime.VerifyEvidenceBundle(*directRes.Evidence, []ed25519.PublicKey{auditPub}); err != nil {
		t.Fatalf("offline VerifyEvidenceBundle failed: %v", err)
	}
	// 1-byte tamper MUST fail offline verification
	tampered := *directRes.Evidence
	tampered.Goal += "!"
	if err := runtime.VerifyEvidenceBundle(tampered, []ed25519.PublicKey{auditPub}); !errors.Is(err, kernel.ErrEvidenceInvalid) {
		t.Fatalf("expected ErrEvidenceInvalid on tampered bundle, got %v", err)
	}

	// 2. Denied skill through ExecuteSkill MUST be blocked by PolicyGate and emit failed EvidenceBundle
	deniedRes, err := k.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{Principal: alice, SkillName: "blocked-skill"})
	if err != nil || deniedRes.Objective.Status != kernel.ObjectiveFailed || deniedRes.Evidence == nil {
		t.Fatalf("expected policy-denied ExecuteSkill to fail with evidence, got status=%s err=%v", deniedRes.Objective.Status, err)
	}
	if err := runtime.VerifyEvidenceBundle(*deniedRes.Evidence, []ed25519.PublicKey{auditPub}); err != nil {
		t.Fatalf("failed-objective evidence must still verify offline: %v", err)
	}

	// 3. Multi-node deterministic DAG using capability alias + typed FieldMapping + pure CEL when + AcceptanceCriteria
	dagRes, err := k.CreateObjective(ctx, kernel.CreateObjectiveRequest{
		Principal: alice,
		Title:     "Deterministic 2-stage perimeter audit",
		Goal:      "Scan and report high-risk findings",
		AcceptanceCriteria: []kernel.AcceptanceCriterion{
			{ID: "crit-reported", NodeID: "report", Expression: `output.reported == true && output.score >= 90`, Required: true},
		},
		InitialDAG: &kernel.WorkflowDAGSpec{
			Nodes: []kernel.WorkflowNodeSpec{
				{NodeID: "scan", Capability: "audit.perimeter"},
				{
					NodeID:    "report",
					Target:    "risk-report",
					DependsOn: []string{"scan"},
					WhenExpr:  `nodes["scan"].output.risk == "high"`,
					Mappings: []kernel.FieldMapping{
						{SourceNode: "scan", SourcePath: "target_url", TargetField: "endpoint", Required: true},
						{SourceNode: "scan", SourcePath: "risk", TargetField: "severity", Required: true},
					},
				},
			},
		},
	})
	if err != nil || dagRes.Objective.Status != kernel.ObjectiveCompleted || dagRes.Evidence == nil {
		t.Fatalf("multi-node DAG failed: err=%v status=%s reason=%s", err, dagRes.Objective.Status, dagRes.Objective.FailureReason)
	}
	if dagRes.Evidence.AssuranceLevel != kernel.AssuranceLocalHostKey || len(dagRes.Evidence.Nodes) != 2 {
		t.Fatalf("unexpected evidence bundle: %+v", dagRes.Evidence)
	}
	if err := runtime.VerifyEvidenceBundle(*dagRes.Evidence, []ed25519.PublicKey{auditPub}); err != nil {
		t.Fatalf("DAG evidence verification failed: %v", err)
	}
}

func TestP1HITLFourEyesPostActionVerifierAndFalsePositiveRejection(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	auditPub, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)

	sInvestigate := makeSignedP1Skill(t, skillPriv, "investigate", `{"incident":"inc-42"}`, "", kernel.IdempotencyContract{Idempotent: true, RetrySafe: true})
	sRemediate := makeSignedP1Skill(t, skillPriv, "remediate", `{"http_status":200,"dispatched":true}`, "", kernel.IdempotencyContract{Mutating: true})
	sVerifyTrue := makeSignedP1Skill(t, skillPriv, "verify-true", `{"changed":true}`, "", kernel.IdempotencyContract{Idempotent: true})
	sVerifyFalse := makeSignedP1Skill(t, skillPriv, "verify-false", `{"changed":false}`, "", kernel.IdempotencyContract{Idempotent: true})

	rules := []config.PolicyRuleConfig{
		{ID: "allow-ro", Effect: kernel.EffectAllow, AllowedRoles: []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill}, Targets: []string{"investigate", "verify-true", "verify-false"}},
		{ID: "hitl-rem", Effect: kernel.EffectRequireApproval, RequireApprovalTTL: 15 * time.Minute, AllowedRoles: []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill}, Targets: []string{"remediate"}},
	}
	// Production profile enforces mandatory Four-Eyes!
	cfg := baseP1Config(skillPub, rules, config.ProfileProduction)
	k := buildP1Kernel(t, filepath.Join(dir, "data"), masterKey, auditPriv, cfg, []kernel.SkillBundle{sInvestigate, sRemediate, sVerifyTrue, sVerifyFalse}, nil)
	defer func() { _ = k.Stop(ctx) }()

	alice := kernel.Principal{ID: "alice", TenantID: "default", VerticalID: "secops", Role: kernel.RoleOperator}
	bob := kernel.Principal{ID: "bob", TenantID: "default", VerticalID: "secops", Role: kernel.RoleSecurityAdmin}

	// Case A: Investigate -> HITL pause -> Four-Eyes reject self-approve -> Bob approves -> Remediate -> Verify(changed=true) -> COMPLETED
	res, err := k.CreateObjective(ctx, kernel.CreateObjectiveRequest{
		Principal: alice,
		Title:     "Controlled Incident Remediation",
		Goal:      "Investigate, remediate with approval, and verify state change",
		AcceptanceCriteria: []kernel.AcceptanceCriterion{
			{ID: "post-verify", NodeID: "verify", Expression: `output.changed == true`, Required: true},
		},
		InitialDAG: &kernel.WorkflowDAGSpec{
			Nodes: []kernel.WorkflowNodeSpec{
				{NodeID: "investigate", Target: "investigate"},
				{NodeID: "remediate", Target: "remediate", DependsOn: []string{"investigate"}},
				{NodeID: "verify", Target: "verify-true", DependsOn: []string{"remediate"}, Verifier: true},
			},
		},
	})
	if err != nil || res.Objective.Status != kernel.ObjectivePausedHITL {
		t.Fatalf("expected paused_hitl, got status=%s err=%v", res.Objective.Status, err)
	}

	pending, err := k.ListPendingApprovals(ctx, bob, "default", "secops")
	if err != nil || len(pending) != 1 {
		t.Fatalf("expected 1 pending HITL ticket, got %d (%v)", len(pending), err)
	}
	tk := pending[0]

	// Self-approval by alice MUST fail with ErrFourEyesViolation in production profile!
	if _, _, err := k.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: tk.ApprovalID, TenantID: "default", VerticalID: "secops",
		Nonce: tk.Nonce, Decision: kernel.ApprovalApprove, Approver: alice, Reason: "self",
	}); !errors.Is(err, kernel.ErrFourEyesViolation) {
		t.Fatalf("expected ErrFourEyesViolation for self-approval, got %v", err)
	}

	// Second operator bob approves -> ResumeObjective runs remediate ONCE + verify -> COMPLETED!
	if _, _, err := k.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: tk.ApprovalID, TenantID: "default", VerticalID: "secops",
		Nonce: tk.Nonce, Decision: kernel.ApprovalApprove, Approver: bob, Reason: "verified change ticket",
	}); err != nil {
		t.Fatalf("bob approval failed: %v", err)
	}
	resumed, err := k.ResumeObjective(ctx, alice, res.Objective.ObjectiveID)
	if err != nil || resumed.Objective.Status != kernel.ObjectiveCompleted || resumed.Evidence == nil {
		t.Fatalf("expected completed after resume, got status=%s reason=%s err=%v", resumed.Objective.Status, resumed.Objective.FailureReason, err)
	}
	// Verify investigate was NOT duplicated (Attempts == 1) and bob is recorded as approver!
	for _, n := range resumed.Nodes {
		if n.Attempts != 1 {
			t.Fatalf("expected exactly 1 attempt for node %s, got %d", n.NodeID, n.Attempts)
		}
	}
	if len(resumed.Evidence.ApprovedBy) != 1 || resumed.Evidence.ApprovedBy[0] != "bob" {
		t.Fatalf("expected approved_by=[bob], got %v", resumed.Evidence.ApprovedBy)
	}
	if err := runtime.VerifyEvidenceBundle(*resumed.Evidence, []ed25519.PublicKey{auditPub}); err != nil {
		t.Fatalf("evidence verify failed: %v", err)
	}

	// Case B (False-positive rejection): remediate returns 200 OK, BUT verifier reports changed=false!
	// Workflow nodes all succeeded, yet Objective MUST be FAILED (NOT completed)!
	resB, err := k.CreateObjective(ctx, kernel.CreateObjectiveRequest{
		Principal: alice,
		Title:     "False Positive Remediation Check",
		Goal:      "Ensure workflow completion != objective completion",
		AcceptanceCriteria: []kernel.AcceptanceCriterion{
			{ID: "post-verify", NodeID: "verify", Expression: `output.changed == true`, Required: true},
		},
		InitialDAG: &kernel.WorkflowDAGSpec{
			Nodes: []kernel.WorkflowNodeSpec{
				{NodeID: "remediate", Target: "remediate"},
				{NodeID: "verify", Target: "verify-false", DependsOn: []string{"remediate"}, Verifier: true},
			},
		},
	})
	if err != nil || resB.Objective.Status != kernel.ObjectivePausedHITL {
		t.Fatalf("expected paused_hitl for case B, got %s %v", resB.Objective.Status, err)
	}
	pendB, _ := k.ListPendingApprovals(ctx, bob, "default", "secops")
	if _, _, err := k.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: pendB[0].ApprovalID, TenantID: "default", VerticalID: "secops",
		Nonce: pendB[0].Nonce, Decision: kernel.ApprovalApprove, Approver: bob, Reason: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	finalB, err := k.ResumeObjective(ctx, alice, resB.Objective.ObjectiveID)
	if err != nil {
		t.Fatal(err)
	}
	if finalB.Plans[0].WorkflowStatus != kernel.WorkflowCompleted {
		t.Fatalf("expected workflow itself to complete, got %s", finalB.Plans[0].WorkflowStatus)
	}
	if finalB.Objective.Status != kernel.ObjectiveFailed {
		t.Fatalf("CRITICAL: expected Objective FAILED when verifier reports changed=false, got %s", finalB.Objective.Status)
	}
	if finalB.Evidence == nil || len(finalB.Evidence.CriteriaResults) != 1 || finalB.Evidence.CriteriaResults[0].Passed {
		t.Fatalf("expected failed criterion in evidence bundle: %+v", finalB.Evidence)
	}
}

type mockReplanDecider struct {
	calls atomic.Int32
}

func (m *mockReplanDecider) Decide(_ context.Context, _ kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	n := m.calls.Add(1)
	target := "attempt-v1"
	if n >= 2 {
		target = "attempt-v2"
	}
	return kernel.CognitiveResponse{
		Proposals: []kernel.ActionProposal{{
			ProposalID: "p-" + target, TenantID: "default", VerticalID: "secops",
			Origin: kernel.OriginCognitive, ActionKind: kernel.ActionKindWASMSkill,
			Target: target, Parameters: json.RawMessage(`{}`),
		}},
		Provider: "mock", Model: "mock-planner",
	}, nil
}

func TestP1BoundedImmutableReplanningV1ToV2(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	auditPub, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)

	sV1 := makeSignedP1Skill(t, skillPriv, "attempt-v1", `{"healthy":false}`, "", kernel.IdempotencyContract{Idempotent: true})
	sV2 := makeSignedP1Skill(t, skillPriv, "attempt-v2", `{"healthy":true}`, "", kernel.IdempotencyContract{Idempotent: true})
	rules := []config.PolicyRuleConfig{
		{ID: "allow-all", Effect: kernel.EffectAllow, AllowedRoles: []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill}, Targets: []string{"attempt-v1", "attempt-v2"}},
	}
	cfg := baseP1Config(skillPub, rules, config.ProfileSingleOperator)
	cfg.Cognitive.Enabled = true
	cfg.Cognitive.Provider = config.LLMProviderOllama
	cfg.Cognitive.Model = "qwen2.5:3b"
	cfg.Cognitive.BaseURL = "http://127.0.0.1:11434"
	cfg.Cognitive.AllowPrivateEndpoint = true
	cfg.Cognitive.MaxTokensPerCycle = 2048
	cfg.Cognitive.TokenWindowBudget = 100_000
	cfg.Cognitive.TokenWindowDuration = time.Hour
	cfg.Cognitive.RequestTimeout = 10 * time.Second
	cfg.Cognitive.CircuitBreaker = config.CircuitBreakerConfig{FailureThreshold: 3, ResetTimeout: time.Minute, HalfOpenProbes: 1}

	k := buildP1Kernel(t, filepath.Join(dir, "data"), masterKey, auditPriv, cfg, []kernel.SkillBundle{sV1, sV2}, &mockReplanDecider{})
	defer func() { _ = k.Stop(ctx) }()

	alice := kernel.Principal{ID: "alice", TenantID: "default", VerticalID: "secops", Role: kernel.RoleOperator}
	res, err := k.CreateObjective(ctx, kernel.CreateObjectiveRequest{
		Principal: alice,
		Title:     "Self-Healing Goal",
		Goal:      "Ensure service becomes healthy",
		Budget:    kernel.ObjectiveBudget{MaxRounds: 3, MaxNodeExecutions: 10},
		AcceptanceCriteria: []kernel.AcceptanceCriterion{
			{ID: "healthy", NodeID: "step_1", Expression: `output.healthy == true`, Required: true},
		},
	})
	if err != nil || res.Objective.Status != kernel.ObjectiveCompleted {
		t.Fatalf("expected replanned objective completed, got status=%s reason=%s err=%v", res.Objective.Status, res.Objective.FailureReason, err)
	}
	if len(res.Plans) != 2 || res.Plans[0].PlanVersion != 1 || res.Plans[1].PlanVersion != 2 {
		t.Fatalf("expected immutable Plan v1 + Plan v2 chain, got %d plans", len(res.Plans))
	}
	if res.Plans[1].ParentPlanHash != res.Plans[0].PlanHash || res.Plans[1].PlanHash == res.Plans[0].PlanHash {
		t.Fatalf("expected Plan v2 parent_plan_hash == Plan v1 plan_hash, got v1=%s v2.parent=%s", res.Plans[0].PlanHash, res.Plans[1].ParentPlanHash)
	}
	if res.Evidence == nil || len(res.Evidence.Plans) != 2 {
		t.Fatalf("expected both Plan v1 and v2 preserved in evidence bundle")
	}
	if err := runtime.VerifyEvidenceBundle(*res.Evidence, []ed25519.PublicKey{auditPub}); err != nil {
		t.Fatalf("replan evidence verify failed: %v", err)
	}
}
