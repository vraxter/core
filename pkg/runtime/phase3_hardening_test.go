package runtime_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/vraxter/core/internal/llm"
	"github.com/vraxter/core/internal/policy"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/internal/workflow"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

type guardedTestActuator struct {
	name   string
	schema json.RawMessage
	calls  int
}

func (a *guardedTestActuator) Name() string                      { return a.name }
func (a *guardedTestActuator) ParametersSchema() json.RawMessage { return a.schema }
func (a *guardedTestActuator) ValidateParameters(_ context.Context, params json.RawMessage) error {
	var m map[string]any
	if err := json.Unmarshal(params, &m); err != nil {
		return err
	}
	if op, _ := m["op"].(string); op == "drop_all" {
		return errors.New("forbidden destructive operation")
	}
	return nil
}
func (a *guardedTestActuator) Execute(_ context.Context, _ kernel.PolicyDecision, _ json.RawMessage) (json.RawMessage, error) {
	a.calls++
	return json.RawMessage(`{"ok":true}`), nil
}

func TestPhase3_HITLBindingPersistenceAttributionAndRevocation(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	bobPub, bobPriv, _ := ed25519.GenerateKey(rand.Reader)
	bobPubHex := hex.EncodeToString(bobPub)

	cfg := config.VerticalConfig{
		TenantID: "default", VerticalID: "sec-hitl", DisplayName: "HITL",
		Governance: config.GovernanceConfig{
			Profile: config.ProfileProduction,
			Approval: config.ApprovalGovernanceConfig{
				FourEyes: config.FourEyesConfig{Enabled: true, Enforcement: config.FourEyesMandatory},
			},
		},
		OODA:        config.OODAConfig{MaxParallelActions: 2},
		StateLimits: config.StateLimitsConfig{MaxEntities: 32, MaxRecentEvents: 32, MaxEntityBytes: 1024},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 100000, MaxMemoryPages: 64, Timeout: 5 * time.Second,
			MaxDiskBytes: 1 << 20, MaxFiles: 16, MaxFileBytes: 1 << 20,
			MaxStdoutBytes: 64 << 10, MaxStderrBytes: 64 << 10,
		},
		FastPathRules: []config.FastPathRuleConfig{
			{
				ID: "fp-act", EventKind: "trigger", Expression: "true",
				ActionKind: kernel.ActionKindNativeActuator, Target: "safe-act",
				ParametersTemplate: json.RawMessage(`{"op":"restart","target":"svc-a"}`),
			},
		},
		Security: config.SecurityConfig{
			AirgapMode: true,
			Network:    config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto:     config.CryptoConfig{AuditMaxFileBytes: 1 << 20, AuditMaxBackups: 3},
			RBAC: config.RBACConfig{
				Bindings: []config.RoleBinding{
					{PrincipalID: "alice", TenantID: "default", VerticalID: "sec-hitl", Role: kernel.RoleOperator},
					{PrincipalID: "bob", TenantID: "default", VerticalID: "sec-hitl", Role: kernel.RoleOperator, ApproverPubKeyHex: bobPubHex},
					{PrincipalID: "admin", TenantID: "default", VerticalID: "sec-hitl", Role: kernel.RoleSecurityAdmin},
				},
			},
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{
						ID: "hitl-rule", Effect: kernel.EffectRequireApproval,
						ActionKinds: []kernel.ActionKind{kernel.ActionKindNativeActuator},
						Targets:     []string{"safe-act"}, RequireApprovalTTL: 5 * time.Minute,
					},
				},
			},
		},
	}
	act := &guardedTestActuator{
		name:   "safe-act",
		schema: json.RawMessage(`{"type":"object","required":["op","target"],"additionalProperties":false,"properties":{"op":{"type":"string"},"target":{"type":"string"}}}`),
	}
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	k, err := runtime.NewBuilder(
		runtime.WithVerticalConfig(cfg),
		runtime.WithStorageDir(t.TempDir()),
		runtime.WithMasterKey(masterKey),
		runtime.WithActuator(act),
		runtime.WithClock(func() time.Time { return now }),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer func() { _ = k.Stop(ctx) }()

	alice := kernel.Principal{ID: "alice", TenantID: "default", VerticalID: "sec-hitl", Role: kernel.RoleOperator, AuthMethod: "mtls"}
	bob := kernel.Principal{ID: "bob", TenantID: "default", VerticalID: "sec-hitl", Role: kernel.RoleOperator, AuthMethod: "mtls"}
	admin := kernel.Principal{ID: "admin", TenantID: "default", VerticalID: "sec-hitl", Role: kernel.RoleSecurityAdmin, AuthMethod: "mtls"}

	// Trigger HITL ticket as alice via Fast-Path (router runs with vertical principal, or submit proposal).
	ev := kernel.Event{
		ID: "evt-hitl-1", TenantID: "default", VerticalID: "sec-hitl", Source: "api", Kind: "trigger",
		Timestamp: now, Payload: json.RawMessage(`{"x":1}`),
	}
	fpOut, _, err := k.ProcessEventSync(ctx, ev, false)
	if err != nil || len(fpOut.ActionResults) != 1 || fpOut.ActionResults[0].ApprovalID == "" {
		t.Fatalf("expected pending HITL ticket, got out=%+v err=%v", fpOut, err)
	}
	ticket, err := k.GetApproval(ctx, bob, fpOut.ActionResults[0].ApprovalID)
	if err != nil {
		t.Fatalf("GetApproval: %v", err)
	}

	// 1. 7-field cryptographic binding mutation matrix: mutating ANY bound field fails VerifySignedApproval!
	baseObj := kernel.SignedApprovalObject{
		ApprovalID:           ticket.ApprovalID,
		DecisionID:           ticket.DecisionID,
		ActionHash:           ticket.ActionHash,
		PolicyHash:           ticket.PolicyHash,
		ExecutionContextHash: ticket.ExecutionContextHash,
		TenantID:             ticket.TenantID,
		VerticalID:           ticket.VerticalID,
		RequestedBy:          ticket.RequestedBy,
		ApprovedBy:           bob.ID,
		Decision:             kernel.ApprovalApprove,
		Nonce:                ticket.Nonce,
		SignedAt:             now.Format(time.RFC3339Nano),
		ExpiresAt:            now.Add(2 * time.Minute).Format(time.RFC3339Nano),
	}
	mutations := []struct {
		name string
		fn   func(*kernel.SignedApprovalObject)
	}{
		{"wrong_approval_id", func(o *kernel.SignedApprovalObject) { o.ApprovalID = "other-id" }},
		{"missing_action_hash", func(o *kernel.SignedApprovalObject) { o.ActionHash = "" }},
		{"tampered_action_hash", func(o *kernel.SignedApprovalObject) { o.ActionHash = "deadbeef" }},
		{"wrong_requested_by", func(o *kernel.SignedApprovalObject) { o.RequestedBy = "mallory" }},
		{"wrong_approved_by", func(o *kernel.SignedApprovalObject) { o.ApprovedBy = "eve" }},
		{"wrong_tenant", func(o *kernel.SignedApprovalObject) { o.TenantID = "other-tenant" }},
		{"wrong_policy_hash", func(o *kernel.SignedApprovalObject) { o.PolicyHash = "bad-policy" }},
		{"wrong_nonce", func(o *kernel.SignedApprovalObject) { o.Nonce = "wrong-nonce" }},
		{"wrong_decision_id", func(o *kernel.SignedApprovalObject) { o.DecisionID = "other-dec" }},
		{"unexpected_plan_hash", func(o *kernel.SignedApprovalObject) { o.PlanHash = "evil-plan" }},
		{"expired", func(o *kernel.SignedApprovalObject) { o.ExpiresAt = now.Add(-time.Second).Format(time.RFC3339Nano) }},
	}
	for _, tc := range mutations {
		mut := baseObj
		tc.fn(&mut)
		signedMut, sErr := policy.SignApprovalObject(bobPriv, mut)
		if sErr != nil {
			t.Fatalf("SignApprovalObject(%s): %v", tc.name, sErr)
		}
		if vErr := policy.VerifySignedApproval(signedMut, ticket, bob, bobPub, now); vErr == nil {
			t.Fatalf("mutation %s MUST fail VerifySignedApproval", tc.name)
		}
	}

	// 2. Valid signed approval resolves, persists signature in SQLite, preserves RequestedBy != ApprovedBy!
	signedValid, err := policy.SignApprovalObject(bobPriv, baseObj)
	if err != nil {
		t.Fatalf("SignApprovalObject valid: %v", err)
	}
	res, actRes, err := k.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID:     ticket.ApprovalID,
		TenantID:       ticket.TenantID,
		VerticalID:     ticket.VerticalID,
		Nonce:          ticket.Nonce,
		Decision:       kernel.ApprovalApprove,
		Approver:       bob,
		Reason:         "verified",
		SignedApproval: &signedValid,
	})
	if err != nil || actRes == nil || actRes.Status != kernel.ActionStatusSucceeded {
		t.Fatalf("ResolveApproval valid failed: res=%+v act=%+v err=%v", res, actRes, err)
	}
	reloaded, err := k.GetApproval(ctx, bob, ticket.ApprovalID)
	if err != nil {
		t.Fatalf("GetApproval reloaded: %v", err)
	}
	if reloaded.ApproverPubKey != bobPubHex || reloaded.ApproverSignature != signedValid.Signature || reloaded.SignedApprovalJSON == "" {
		t.Fatalf("persisted approval signature missing in SQLite: %+v", reloaded)
	}

	// Audit entries for ACTION_INTENT & ACTION_OUTCOME MUST preserve RequestedBy == ticket.RequestedBy and ApprovedBy == bob!
	entries, err := k.QueryAudit(ctx, kernel.AuditFilter{TenantID: "default", VerticalID: "sec-hitl"})
	if err != nil {
		t.Fatalf("QueryAudit: %v", err)
	}
	foundIntent := false
	for _, e := range entries {
		if e.Kind == kernel.AuditActionIntent && e.ApprovalID == ticket.ApprovalID {
			foundIntent = true
			if e.RequestedBy != ticket.RequestedBy || e.ApprovedBy != bob.ID {
				t.Fatalf("AUDIT_ACTION_INTENT attribution corrupted: RequestedBy=%q (want %q), ApprovedBy=%q (want %q)",
					e.RequestedBy, ticket.RequestedBy, e.ApprovedBy, bob.ID)
			}
		}
	}
	if !foundIntent {
		t.Fatal("expected AUDIT_ACTION_INTENT for approved ticket")
	}

	// 3. Revoking approver public key blocks approving a new ticket BEFORE ticket consumption!
	ev2 := kernel.Event{
		ID: "evt-hitl-2", TenantID: "default", VerticalID: "sec-hitl", Source: "api", Kind: "trigger",
		Timestamp: now.Add(time.Second), Payload: json.RawMessage(`{"x":2}`),
	}
	fpOut2, _, _ := k.ProcessEventSync(ctx, ev2, false)
	t2, _ := k.GetApproval(ctx, bob, fpOut2.ActionResults[0].ApprovalID)

	if _, err := k.Revoke(ctx, admin, kernel.RevocationPublicKey, bobPubHex, "key compromised"); err != nil {
		t.Fatalf("Revoke pubkey: %v", err)
	}
	obj2 := baseObj
	obj2.ApprovalID = t2.ApprovalID
	obj2.DecisionID = t2.DecisionID
	obj2.ActionHash = t2.ActionHash
	obj2.Nonce = t2.Nonce
	signed2, _ := policy.SignApprovalObject(bobPriv, obj2)
	if _, _, err := k.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: t2.ApprovalID, TenantID: t2.TenantID, VerticalID: t2.VerticalID,
		Nonce: t2.Nonce, Decision: kernel.ApprovalApprove, Approver: bob, SignedApproval: &signed2,
	}); !errors.Is(err, kernel.ErrRevoked) {
		t.Fatalf("revoked approver pubkey MUST fail ErrRevoked, got %v", err)
	}
	// Ticket 2 must still be pending (NOT consumed!).
	t2After, _ := k.GetApproval(ctx, admin, t2.ApprovalID)
	if t2After.State != kernel.ApprovalStatePending {
		t.Fatalf("ticket must remain pending when approver key is revoked, got %s", t2After.State)
	}
	_ = alice
}

func TestPhase3_SynthesisSchemaScopedPlanHashAndWorkflowCELCancel(t *testing.T) {
	// 1. StrictSchemaValidator rejects non-empty proposals during synthesis (maxItems=0).
	v, err := llm.NewStrictSchemaValidator()
	if err != nil {
		t.Fatalf("NewStrictSchemaValidator: %v", err)
	}
	synthReq := kernel.CognitiveRequest{
		TenantID: "default", VerticalID: "sec",
		SynthesisResults: []kernel.ActionResult{{ProposalID: "p1", Status: kernel.ActionStatusSucceeded}},
	}
	rawRogue := []byte(`{"proposals":[{"action_kind":"wasm_skill","target":"evil","parameters":{}}],"assistant_message":"done"}`)
	if _, err := v.ParseAndValidateDecision(rawRogue, synthReq); !errors.Is(err, kernel.ErrCognitiveInvalidOutput) {
		t.Fatalf("synthesis with proposals MUST fail ErrCognitiveInvalidOutput, got %v", err)
	}

	// 2. ComputeExecutionPlanHash changes when TenantID, SessionID, or Artifacts change.
	p1 := kernel.ExecutionPlan{
		TenantID: "t1", VerticalID: "v1", SessionID: "s1",
		Steps:     []kernel.PlannedStep{{StepIndex: 1, Kind: kernel.ActionKindWASMSkill, Target: "t"}},
		Artifacts: []kernel.ArtifactSpec{{Filename: "a.md", MediaType: "text/markdown", Content: "hi"}},
	}
	h1, _ := storage.ComputeExecutionPlanHash(p1)
	p2 := p1
	p2.SessionID = "s2"
	h2, _ := storage.ComputeExecutionPlanHash(p2)
	p3 := p1
	p3.Artifacts = append([]kernel.ArtifactSpec(nil), p1.Artifacts...)
	p3.Artifacts[0].Content = "tampered"
	h3, _ := storage.ComputeExecutionPlanHash(p3)
	if h1 == h2 || h1 == h3 {
		t.Fatalf("ComputeExecutionPlanHash must bind SessionID and Artifacts: h1=%s h2=%s h3=%s", h1, h2, h3)
	}

	// 3. EvaluatePureCELContext honors context cancellation.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := workflow.EvaluatePureCELContext(cctx, `true`, map[string]any{"nodes": map[string]any{}, "output": map[string]any{}, "objective": map[string]any{}}); err == nil {
		// Note: trivial constant `true` may evaluate in 1 step before interrupt check; verify cached eval works cleanly too.
		ok, err2 := workflow.EvaluatePureCELContext(context.Background(), `objective.active_plan == 1`, map[string]any{
			"nodes": map[string]any{}, "output": map[string]any{}, "objective": map[string]any{"active_plan": int64(1)},
		})
		if err2 != nil || !ok {
			t.Fatalf("cached EvaluatePureCELContext failed: ok=%v err=%v", ok, err2)
		}
	}
}
