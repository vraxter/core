package policy

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type negPolicyHarness struct {
	db       *storage.DB
	store    *storage.ApprovalStore
	hitl     *HITLManager
	limiter  *Limiter
	gate     *Gate
	nowMu    sync.Mutex
	nowValue time.Time
}

func newNegPolicyHarness(t *testing.T, trustLookup TrustTierLookup, defaultEphTTL time.Duration) *negPolicyHarness {
	t.Helper()
	ctx := context.Background()
	db, err := storage.Open(ctx, filepath.Join(t.TempDir(), "neg_policy.db"))
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	salt, err := db.LoadOrInitSalt(ctx)
	if err != nil {
		t.Fatalf("LoadOrInitSalt: %v", err)
	}
	master, err := crypto.GenerateRandomBytes(crypto.MasterKeySize)
	if err != nil {
		t.Fatalf("GenerateRandomBytes: %v", err)
	}
	kr, err := crypto.NewKeyRing(master, salt)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	t.Cleanup(kr.Close)

	aead, err := kr.DBFieldAEAD()
	if err != nil {
		t.Fatalf("DBFieldAEAD: %v", err)
	}
	fc, err := storage.NewFieldCipher(aead, 1)
	if err != nil {
		t.Fatalf("NewFieldCipher: %v", err)
	}
	store, err := storage.NewApprovalStore(db, fc)
	if err != nil {
		t.Fatalf("NewApprovalStore: %v", err)
	}

	h := &negPolicyHarness{
		db:       db,
		store:    store,
		nowValue: time.Date(2026, 11, 28, 15, 0, 0, 0, time.UTC),
	}
	clock := func() time.Time {
		h.nowMu.Lock()
		defer h.nowMu.Unlock()
		return h.nowValue
	}
	hitl, err := NewHITLManager(store, clock)
	if err != nil {
		t.Fatalf("NewHITLManager: %v", err)
	}
	h.hitl = hitl
	h.limiter = NewLimiter(clock)
	h.gate = NewGate(GateConfig{
		HITL:                hitl,
		Limiter:             h.limiter,
		TrustTierLookup:     trustLookup,
		DefaultEphemeralTTL: defaultEphTTL,
		Clock:               clock,
	})
	return h
}

func (h *negPolicyHarness) advance(d time.Duration) {
	h.nowMu.Lock()
	h.nowValue = h.nowValue.Add(d)
	h.nowMu.Unlock()
}

func baseVerticalCfg(tenantID, verticalID string) config.VerticalConfig {
	cfg := config.VerticalConfig{
		TenantID:   tenantID,
		VerticalID: verticalID,
		StateLimits: config.StateLimitsConfig{
			MaxEntities: 100, MaxRecentEvents: 50, MaxEntityBytes: 1024,
		},
		Security: config.SecurityConfig{
			AirgapMode: true,
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{
						ID:            "deny-critical-host",
						Description:   "explicitly deny touching domain controller",
						Effect:        kernel.EffectDeny,
						AllowedRoles:  []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:   []kernel.ActionKind{kernel.ActionKindWASMSkill},
						Targets:       []string{"host-scanner"},
						CELExpression: `proposal.parameters.host == "dc-01"`,
					},
					{
						ID:             "allow-scan-scoped",
						Description:    "allow low risk scan",
						Effect:         kernel.EffectAllow,
						AllowedRoles:   []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						Principals:     []string{"ops-1", "admin-1"},
						ActionKinds:    []kernel.ActionKind{kernel.ActionKindWASMSkill},
						Targets:        []string{"host-scanner", "ephemeral-skill"},
						CELExpression:  `proposal.parameters.risk_score <= 50`,
						MaxConcurrency: 1,
						RateLimit:      config.RateLimitConfig{Requests: 10, Window: time.Minute},
					},
					{
						ID:                 "hitl-isolate",
						Description:        "isolate host requires human approval",
						Effect:             kernel.EffectRequireApproval,
						AllowedRoles:       []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:        []kernel.ActionKind{kernel.ActionKindWASMSkill},
						Targets:            []string{"isolate-host"},
						RequireApprovalTTL: 5 * time.Minute,
					},
				},
			},
			Network: config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto: config.CryptoConfig{
				SQLitePath: "/tmp/s.db", AuditJSONLPath: "/tmp/a.jsonl",
				AuditMaxFileBytes: 1 << 20, AuditMaxBackups: 3, SandboxWorkDir: "/tmp/sbx",
			},
		},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 10000, MaxMemoryPages: 16, Timeout: 5 * time.Second,
			MaxDiskBytes: 4096, MaxFiles: 8, MaxFileBytes: 2048, MaxStdoutBytes: 4096, MaxStderrBytes: 2048,
		},
	}
	cfg.Normalize()
	return cfg
}

func baseProposal(tenantID, verticalID, target, params string) kernel.ActionProposal {
	p := kernel.ActionProposal{
		ProposalID: "01937000-0000-7000-8000-000000000010",
		TenantID:   tenantID,
		VerticalID: verticalID,
		EventID:    "01937000-0000-7000-8000-000000000009",
		Origin:     kernel.OriginFastPath,
		ActionKind: kernel.ActionKindWASMSkill,
		Target:     target,
		Parameters: json.RawMessage(params),
	}
	p.Normalize()
	return p
}

func TestNegativeGateDefaultsValidationAndErrors(t *testing.T) {
	ctx := context.Background()

	// NewGate with zero config populates default clock, limiter, and ephemeral TTL.
	zeroGate := NewGate(GateConfig{})
	if zeroGate.clock == nil || zeroGate.limiter == nil || zeroGate.defaultEphemeralTTL != defaultEphemeralApprovalTTL {
		t.Fatalf("NewGate defaults not initialized: ttl=%v", zeroGate.defaultEphemeralTTL)
	}

	// RegisterVertical negative validation paths.
	t.Run("register_vertical_invalid_inputs", func(t *testing.T) {
		badTenant := baseVerticalCfg("invalid tenant!@#", "sentinel")
		if err := zeroGate.RegisterVertical(badTenant); !errors.Is(err, kernel.ErrInvalidTenant) {
			t.Fatalf("expected ErrInvalidTenant, got %v", err)
		}

		badVertical := baseVerticalCfg("acme", "invalid/vertical")
		if err := zeroGate.RegisterVertical(badVertical); !errors.Is(err, kernel.ErrInvalidVertical) {
			t.Fatalf("expected ErrInvalidVertical, got %v", err)
		}

		badDefaultEffect := baseVerticalCfg("acme", "sentinel")
		badDefaultEffect.Security.Policy.DefaultEffect = kernel.EffectAllow
		if err := zeroGate.RegisterVertical(badDefaultEffect); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("non-deny default_effect must fail with ErrInvalidConfig, got %v", err)
		}

		badCELSyntax := baseVerticalCfg("acme", "sentinel")
		badCELSyntax.Security.Policy.Rules[0].CELExpression = `proposal.parameters.risk_score === 10`
		if err := zeroGate.RegisterVertical(badCELSyntax); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("CEL syntax error must fail with ErrInvalidConfig, got %v", err)
		}

		badCELType := baseVerticalCfg("acme", "sentinel")
		badCELType.Security.Policy.Rules[0].CELExpression = `123 + 456`
		if err := zeroGate.RegisterVertical(badCELType); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("non-bool CEL return type must fail with ErrInvalidConfig, got %v", err)
		}
	})

	// Evaluate negative validation, explicit deny, action hash tamper, nil HITL fail-closed.
	h := newNegPolicyHarness(t, func(_, _, skill string) (kernel.TrustTier, bool) {
		if skill == "ephemeral-skill" {
			return kernel.TrustTierEphemeral, true
		}
		return kernel.TrustTierCorporate, true
	}, 0) // defaultEphemeralTTL <= 0 exercises default fallback
	if err := h.gate.RegisterVertical(baseVerticalCfg("acme", "sentinel")); err != nil {
		t.Fatalf("RegisterVertical: %v", err)
	}

	op := kernel.Principal{ID: "ops-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}

	t.Run("invalid_principal_and_proposal", func(t *testing.T) {
		badPrincipal := kernel.Principal{ID: "", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
		dec, err := h.gate.Evaluate(ctx, badPrincipal, baseProposal("acme", "sentinel", "host-scanner", `{"risk_score":10}`), "")
		if !errors.Is(err, kernel.ErrDenied) || dec.Allowed {
			t.Fatalf("invalid principal must fail with ErrDenied, got dec=%+v err=%v", dec, err)
		}

		badProp := baseProposal("acme", "sentinel", "host-scanner", `{"risk_score":10}`)
		badProp.ProposalID = ""
		dec, err = h.gate.Evaluate(ctx, op, badProp, "")
		if !errors.Is(err, kernel.ErrInvalidInput) || dec.Allowed {
			t.Fatalf("invalid proposal must fail with ErrInvalidInput, got dec=%+v err=%v", dec, err)
		}

		badJSONProp := baseProposal("acme", "sentinel", "host-scanner", `{not-json`)
		if _, err := h.gate.Evaluate(ctx, op, badJSONProp, ""); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("malformed proposal parameters must fail with ErrInvalidInput, got %v", err)
		}
	})

	t.Run("cross_vertical_and_tampered_action_hash", func(t *testing.T) {
		wrongVertPrincipal := kernel.Principal{ID: "ops-1", TenantID: "acme", VerticalID: "other", Role: kernel.RoleOperator}
		if _, err := h.gate.Evaluate(ctx, wrongVertPrincipal, baseProposal("acme", "sentinel", "host-scanner", `{"risk_score":10}`), ""); !errors.Is(err, kernel.ErrDenied) {
			t.Fatalf("cross-vertical principal must fail with ErrDenied, got %v", err)
		}

		prop := baseProposal("acme", "sentinel", "host-scanner", `{"risk_score":10}`)
		dec, err := h.gate.Evaluate(ctx, op, prop, "deadbeef00000000000000000000000000000000000000000000000000000000")
		if !errors.Is(err, kernel.ErrApprovalTampered) || dec.Allowed {
			t.Fatalf("tampered supplied action_hash must fail with ErrApprovalTampered, got dec=%+v err=%v", dec, err)
		}
	})

	t.Run("explicit_deny_rule_and_static_scope_mismatches", func(t *testing.T) {
		// Explicit deny rule triggers for host == "dc-01".
		dcProp := baseProposal("acme", "sentinel", "host-scanner", `{"host":"dc-01","risk_score":5}`)
		dec, err := h.gate.Evaluate(ctx, op, dcProp, "")
		if !errors.Is(err, kernel.ErrDenied) || dec.Allowed || dec.RuleID != "deny-critical-host" {
			t.Fatalf("explicit deny rule must fail with ErrDenied and RuleID=deny-critical-host, got dec=%+v err=%v", dec, err)
		}

		// AllowedRoles mismatch (viewer).
		viewer := kernel.Principal{ID: "ops-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleViewer}
		if _, err := h.gate.Evaluate(ctx, viewer, baseProposal("acme", "sentinel", "host-scanner", `{"risk_score":10}`), ""); !errors.Is(err, kernel.ErrDenied) {
			t.Fatalf("role mismatch must default-deny with ErrDenied, got %v", err)
		}

		// Principals mismatch (ops-unlisted not in allow-scan-scoped.Principals).
		unlistedOp := kernel.Principal{ID: "ops-unlisted", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
		if _, err := h.gate.Evaluate(ctx, unlistedOp, baseProposal("acme", "sentinel", "host-scanner", `{"host":"web-01","risk_score":10}`), ""); !errors.Is(err, kernel.ErrDenied) {
			t.Fatalf("principal allowlist mismatch must fail with ErrDenied, got %v", err)
		}

		// ActionKind mismatch (native_actuator instead of wasm_skill).
		nativeProp := baseProposal("acme", "sentinel", "host-scanner", `{"host":"web-01","risk_score":10}`)
		nativeProp.ActionKind = kernel.ActionKindNativeActuator
		if _, err := h.gate.Evaluate(ctx, op, nativeProp, ""); !errors.Is(err, kernel.ErrDenied) {
			t.Fatalf("action_kind mismatch must fail with ErrDenied, got %v", err)
		}
	})

	t.Run("cel_runtime_eval_error_fails_closed", func(t *testing.T) {
		// Missing key "host" in parameters triggers CEL runtime no_such_key error on rule 0.
		missingKeyProp := baseProposal("acme", "sentinel", "host-scanner", `{"risk_score":10}`)
		dec, err := h.gate.Evaluate(ctx, op, missingKeyProp, "")
		if !errors.Is(err, kernel.ErrDenied) || dec.Allowed {
			t.Fatalf("CEL runtime evaluation error must fail closed with ErrDenied, got dec=%+v err=%v", dec, err)
		}
	})

	t.Run("ephemeral_quarantine_and_nil_hitl_fail_closed", func(t *testing.T) {
		// Ephemeral skill with defaultEphemeralTTL fallback.
		ephProp := baseProposal("acme", "sentinel", "ephemeral-skill", `{"risk_score":10}`)
		dec, err := h.gate.Evaluate(ctx, op, ephProp, "")
		if !errors.Is(err, kernel.ErrApprovalRequired) || dec.Allowed || !dec.RequiresApproval || dec.ApprovalID == "" {
			t.Fatalf("ephemeral skill must require HITL approval, got dec=%+v err=%v", dec, err)
		}
		ticket, getErr := h.gate.GetApproval(ctx, op, dec.ApprovalID)
		if getErr != nil {
			t.Fatalf("GetApproval: %v", getErr)
		}
		if gotTTL := ticket.ExpiresAt.Sub(ticket.CreatedAt); gotTTL != defaultEphemeralApprovalTTL {
			t.Fatalf("expected default ephemeral TTL %v, got %v", defaultEphemeralApprovalTTL, gotTTL)
		}

		// Gate without HITLManager must fail closed on RequireApproval, ResolveApproval, GetApproval, ListPendingApprovals.
		if err := zeroGate.RegisterVertical(baseVerticalCfg("acme", "sentinel")); err != nil {
			t.Fatalf("zeroGate.RegisterVertical: %v", err)
		}
		isoProp := baseProposal("acme", "sentinel", "isolate-host", `{"host":"web-1"}`)
		if _, err := zeroGate.Evaluate(ctx, op, isoProp, ""); !errors.Is(err, kernel.ErrDenied) {
			t.Fatalf("nil HITLManager on Evaluate must fail closed with ErrDenied, got %v", err)
		}
		if _, err := zeroGate.ResolveApproval(ctx, kernel.ApprovalResolution{}); !errors.Is(err, kernel.ErrDenied) {
			t.Fatalf("nil HITLManager on ResolveApproval must fail closed with ErrDenied, got %v", err)
		}
		if _, err := zeroGate.GetApproval(ctx, op, "any"); !errors.Is(err, kernel.ErrDenied) {
			t.Fatalf("nil HITLManager on GetApproval must fail closed with ErrDenied, got %v", err)
		}
		if _, err := zeroGate.ListPendingApprovals(ctx, op, "acme", "sentinel"); !errors.Is(err, kernel.ErrDenied) {
			t.Fatalf("nil HITLManager on ListPendingApprovals must fail closed with ErrDenied, got %v", err)
		}
	})

	t.Run("require_approval_with_zero_ttl_fails_create_ticket", func(t *testing.T) {
		badTTL := baseVerticalCfg("acme", "zero-ttl")
		badTTL.Security.Policy.Rules = []config.PolicyRuleConfig{
			{
				ID:                 "hitl-zero-ttl",
				Effect:             kernel.EffectRequireApproval,
				ActionKinds:        []kernel.ActionKind{kernel.ActionKindWASMSkill},
				Targets:            []string{"isolate-host"},
				RequireApprovalTTL: 0,
			},
		}
		if err := h.gate.RegisterVertical(badTTL); err != nil {
			t.Fatal(err)
		}
		opZ := kernel.Principal{ID: "ops-1", TenantID: "acme", VerticalID: "zero-ttl", Role: kernel.RoleOperator}
		if _, err := h.gate.Evaluate(ctx, opZ, baseProposal("acme", "zero-ttl", "isolate-host", `{}`), ""); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("zero approval TTL must propagate ErrInvalidConfig from CreateTicket, got %v", err)
		}
	})
}

func TestNegativeCELContextVariablesAndHelpers(t *testing.T) {
	ctx := context.Background()
	h := newNegPolicyHarness(t, nil, time.Minute)

	cfg := baseVerticalCfg("acme", "ctx-vert")
	cfg.Security.Policy.Rules = []config.PolicyRuleConfig{
		{
			ID:          "allow-with-full-context",
			Description: "checks event, snapshot, principal, proposal variables",
			Effect:      kernel.EffectAllow,
			ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill},
			Targets:     []string{"ctx-skill"},
			CELExpression: `event.id == "evt-99" && event.source == "siem" && event.kind == "alert" && ` +
				`event.payload.severity == "high" && event.metadata.env == "prod" && ` +
				`state.version == 7 && state.entities.srv1.status == "degraded" && ` +
				`state.counters.alerts == 3 && "evt-98" in state.recent_event_ids && ` +
				`principal.auth_method == "mtls" && "API_KEY" in proposal.secret_refs`,
		},
		{
			ID:            "allow-nil-fields-in-context",
			Description:   "handles nil event metadata and nil snapshot counters/recent_event_ids",
			Effect:        kernel.EffectAllow,
			ActionKinds:   []kernel.ActionKind{kernel.ActionKindWASMSkill},
			Targets:       []string{"nil-ctx-skill"},
			CELExpression: `event.source == "sensor" && size(event.metadata) == 0 && size(state.counters) == 0 && size(state.recent_event_ids) == 0`,
		},
	}
	if err := h.gate.RegisterVertical(cfg); err != nil {
		t.Fatalf("RegisterVertical: %v", err)
	}

	op := kernel.Principal{
		ID: "ops-1", TenantID: "acme", VerticalID: "ctx-vert",
		Role: kernel.RoleOperator, AuthMethod: "mtls",
	}

	ev := &kernel.Event{
		ID:         "evt-99",
		TenantID:   "acme",
		VerticalID: "ctx-vert",
		Source:     "siem",
		Kind:       "alert",
		Payload:    json.RawMessage(`{"severity":"high"}`),
		Metadata:   map[string]string{"env": "prod"},
	}
	snap := &kernel.StateSnapshot{
		TenantID:       "acme",
		VerticalID:     "ctx-vert",
		Version:        7,
		Entities:       map[string]json.RawMessage{"srv1": json.RawMessage(`{"status":"degraded"}`)},
		RecentEventIDs: []string{"evt-98"},
		Counters:       map[string]int64{"alerts": 3},
	}
	prop := baseProposal("acme", "ctx-vert", "ctx-skill", `{}`)
	prop.SecretRefs = []string{"API_KEY"}

	evalCtx := WithEvalContext(ctx, ev, snap)
	dec, err := h.gate.Evaluate(evalCtx, op, prop, "")
	if err != nil || !dec.Allowed || dec.RuleID != "allow-with-full-context" {
		t.Fatalf("full CEL EvalContext evaluation failed: dec=%+v err=%v", dec, err)
	}

	// Nil Metadata, nil Counters, nil RecentEventIDs, invalid/null JSON in payload/entities.
	evMinimal := &kernel.Event{
		ID:         "evt-100",
		TenantID:   "acme",
		VerticalID: "ctx-vert",
		Source:     "sensor",
		Kind:       "ping",
		Payload:    json.RawMessage(`null`),
	}
	snapMinimal := &kernel.StateSnapshot{
		TenantID:   "acme",
		VerticalID: "ctx-vert",
		Version:    1,
		Entities:   map[string]json.RawMessage{"broken": json.RawMessage(`{bad`), "empty": nil},
	}
	nilCtx := WithEvalContext(ctx, evMinimal, snapMinimal)
	propMin := baseProposal("acme", "ctx-vert", "nil-ctx-skill", ``)
	dec2, err := h.gate.Evaluate(nilCtx, op, propMin, "")
	if err != nil || !dec2.Allowed || dec2.RuleID != "allow-nil-fields-in-context" {
		t.Fatalf("minimal CEL EvalContext evaluation failed: dec=%+v err=%v", dec2, err)
	}

	// Direct check on extractEvalContext(nil) and decodeJSONForCEL edge cases.
	if got := extractEvalContext(nil); got.Event != nil || got.Snapshot != nil {
		t.Fatalf("extractEvalContext(nil) must return empty EvalContext, got %+v", got)
	}
	for name, raw := range map[string]json.RawMessage{
		"empty":   nil,
		"invalid": json.RawMessage(`{invalid`),
		"null":    json.RawMessage(`null`),
	} {
		if m, ok := decodeJSONForCEL(raw).(map[string]any); !ok || len(m) != 0 {
			t.Fatalf("decodeJSONForCEL(%s) expected empty map, got %#v", name, decodeJSONForCEL(raw))
		}
	}
}

func TestNegativeAuthorizeConfigChangeAndExecutionSlotAndPredict(t *testing.T) {
	ctx := context.Background()
	h := newNegPolicyHarness(t, func(_, _, skill string) (kernel.TrustTier, bool) {
		if skill == "ephemeral-skill" {
			return kernel.TrustTierEphemeral, true
		}
		return kernel.TrustTierCorporate, true
	}, 5*time.Minute)

	cfg := baseVerticalCfg("acme", "sentinel")
	if err := h.gate.RegisterVertical(cfg); err != nil {
		t.Fatal(err)
	}

	admin := kernel.Principal{ID: "admin-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleSecurityAdmin}
	op := kernel.Principal{ID: "ops-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}

	t.Run("authorize_config_change_paths", func(t *testing.T) {
		prev := baseVerticalCfg("acme", "sentinel")
		next := prev

		// Invalid principal -> ErrPermissionDenied & ErrDenied.
		invalidP := kernel.Principal{ID: "", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleSecurityAdmin}
		if _, err := h.gate.AuthorizeConfigChange(invalidP, prev, next); !errors.Is(err, kernel.ErrPermissionDenied) || !errors.Is(err, kernel.ErrDenied) {
			t.Fatalf("invalid principal must fail with ErrPermissionDenied & ErrDenied, got %v", err)
		}

		// Vertical mismatch -> ErrPermissionDenied & ErrDenied.
		wrongVert := kernel.Principal{ID: "admin-1", TenantID: "acme", VerticalID: "other", Role: kernel.RoleSecurityAdmin}
		if _, err := h.gate.AuthorizeConfigChange(wrongVert, prev, next); !errors.Is(err, kernel.ErrPermissionDenied) || !errors.Is(err, kernel.ErrDenied) {
			t.Fatalf("vertical mismatch must fail with ErrPermissionDenied & ErrDenied, got %v", err)
		}

		// Invalid next config (e.g., invalid state limits) -> ErrInvalidConfig.
		badNext := prev
		badNext.StateLimits.MaxEntities = 0
		if _, err := h.gate.AuthorizeConfigChange(admin, prev, badNext); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("invalid next config must fail with ErrInvalidConfig, got %v", err)
		}

		// Valid non-downgrade config update -> AuditConfigChanged, IsAirgapDowngrade=false.
		goodNext := prev
		goodNext.StateLimits.MaxEntities = 200
		dec, err := h.gate.AuthorizeConfigChange(admin, prev, goodNext)
		if err != nil || !dec.Allowed || dec.IsAirgapDowngrade || dec.RequireAuditKind != kernel.AuditConfigChanged || !dec.RequireFailClosedLog {
			t.Fatalf("valid non-downgrade update mismatch: dec=%+v err=%v", dec, err)
		}
	})

	t.Run("acquire_execution_slot_boundaries", func(t *testing.T) {
		prop := baseProposal("acme", "sentinel", "host-scanner", `{"host":"web-1","risk_score":10}`)

		// Nil gate, empty RuleID, unregistered vertical, unknown RuleID all return no-op release.
		rel, err := (*Gate)(nil).AcquireExecutionSlot(kernel.PolicyDecision{RuleID: "allow-scan-scoped"}, prop)
		if err != nil {
			t.Fatalf("nil gate AcquireExecutionSlot err: %v", err)
		}
		rel()

		rel, err = h.gate.AcquireExecutionSlot(kernel.PolicyDecision{RuleID: ""}, prop)
		if err != nil {
			t.Fatalf("empty RuleID AcquireExecutionSlot err: %v", err)
		}
		rel()

		rel, err = h.gate.AcquireExecutionSlot(kernel.PolicyDecision{RuleID: "allow-scan-scoped"}, baseProposal("unreg", "sentinel", "host-scanner", `{}`))
		if err != nil {
			t.Fatalf("unregistered vertical AcquireExecutionSlot err: %v", err)
		}
		rel()

		rel, err = h.gate.AcquireExecutionSlot(kernel.PolicyDecision{RuleID: "does-not-exist"}, prop)
		if err != nil {
			t.Fatalf("unknown RuleID AcquireExecutionSlot err: %v", err)
		}
		rel()

		// Matching rule with MaxConcurrency=1 enforces limit and idempotent release.
		dec := kernel.PolicyDecision{RuleID: "allow-scan-scoped"}
		rel1, err := h.gate.AcquireExecutionSlot(dec, prop)
		if err != nil {
			t.Fatalf("slot 1 acquire failed: %v", err)
		}
		if _, err := h.gate.AcquireExecutionSlot(dec, prop); !errors.Is(err, kernel.ErrConcurrencyLimit) {
			t.Fatalf("slot 2 must fail with ErrConcurrencyLimit, got %v", err)
		}
		// Calling release multiple times is idempotent.
		rel1()
		rel1()
		rel2, err := h.gate.AcquireExecutionSlot(dec, prop)
		if err != nil {
			t.Fatalf("re-acquire after release failed: %v", err)
		}
		rel2()
	})

	t.Run("predict_requires_hitl_all_paths", func(t *testing.T) {
		// Nil gate -> false.
		if (*Gate)(nil).PredictRequiresHITL(ctx, op, baseProposal("acme", "sentinel", "isolate-host", `{}`)) {
			t.Fatal("nil gate must predict false")
		}
		// Ephemeral WASM skill -> true (even if rule is allow).
		if !h.gate.PredictRequiresHITL(ctx, op, baseProposal("acme", "sentinel", "ephemeral-skill", `{"risk_score":10}`)) {
			t.Fatal("ephemeral skill must predict RequiresHITL=true")
		}
		// Unregistered tenant/vertical -> false.
		if h.gate.PredictRequiresHITL(ctx, op, baseProposal("unknown", "sentinel", "isolate-host", `{}`)) {
			t.Fatal("unregistered tenant/vertical must predict false")
		}
		// Matching EffectRequireApproval rule -> true, without creating a ticket!
		if !h.gate.PredictRequiresHITL(ctx, op, baseProposal("acme", "sentinel", "isolate-host", `{}`)) {
			t.Fatal("require_approval rule must predict true")
		}
		pending, err := h.gate.ListPendingApprovals(ctx, op, "acme", "sentinel")
		if err != nil || len(pending) != 0 {
			t.Fatalf("PredictRequiresHITL must not persist tickets, got len=%d err=%v", len(pending), err)
		}
		// Matching EffectAllow rule -> false.
		if h.gate.PredictRequiresHITL(ctx, op, baseProposal("acme", "sentinel", "host-scanner", `{"host":"web-1","risk_score":10}`)) {
			t.Fatal("allow rule must predict false")
		}
		// Matching EffectDeny rule -> false.
		if h.gate.PredictRequiresHITL(ctx, op, baseProposal("acme", "sentinel", "host-scanner", `{"host":"dc-01","risk_score":10}`)) {
			t.Fatal("deny rule must predict false")
		}
		// CEL runtime error -> false.
		if h.gate.PredictRequiresHITL(ctx, op, baseProposal("acme", "sentinel", "host-scanner", `{"risk_score":10}`)) {
			t.Fatal("CEL eval error must predict false")
		}
		// Unmatched target -> false.
		if h.gate.PredictRequiresHITL(ctx, op, baseProposal("acme", "sentinel", "unknown-skill", `{}`)) {
			t.Fatal("unmatched target must predict false")
		}
	})
}

func TestNegativeHITLManagerAndActionHashAndLimiter(t *testing.T) {
	ctx := context.Background()

	t.Run("compute_action_hash_determinism_and_tamper_sensitivity", func(t *testing.T) {
		invalid := kernel.ActionProposal{TenantID: "acme", VerticalID: "sentinel"}
		if _, err := ComputeActionHash(invalid); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("invalid proposal must fail ComputeActionHash with ErrInvalidInput, got %v", err)
		}

		pEmpty := baseProposal("acme", "sentinel", "host-scanner", "")
		pEmpty.Parameters = nil
		pObj := baseProposal("acme", "sentinel", "host-scanner", "{}")
		hEmpty, err := ComputeActionHash(pEmpty)
		if err != nil {
			t.Fatal(err)
		}
		hObj, err := ComputeActionHash(pObj)
		if err != nil {
			t.Fatal(err)
		}
		if hEmpty != hObj || len(hEmpty) != 64 {
			t.Fatalf("empty parameters must canonicalize to {}, got %q vs %q", hEmpty, hObj)
		}

		// JCS key-order canonicalization invariance.
		p1 := baseProposal("acme", "sentinel", "host-scanner", `{"b":2,"a":1}`)
		p2 := baseProposal("acme", "sentinel", "host-scanner", `{"a": 1, "b": 2}`)
		p2.ProposalID = "01937000-0000-7000-8000-000000000099" // non-bound field
		p2.Rationale = "different rationale"                   // non-bound field
		h1, err := ComputeActionHash(p1)
		if err != nil {
			t.Fatal(err)
		}
		h2, err := ComputeActionHash(p2)
		if err != nil {
			t.Fatal(err)
		}
		if h1 != h2 {
			t.Fatalf("canonical hash must be deterministic across JSON key order: %s != %s", h1, h2)
		}

		// Tampering with any bound field changes the hash.
		mutations := map[string]func(p *kernel.ActionProposal){
			"tenant":      func(p *kernel.ActionProposal) { p.TenantID = "globex" },
			"vertical":    func(p *kernel.ActionProposal) { p.VerticalID = "other" },
			"action_kind": func(p *kernel.ActionProposal) { p.ActionKind = kernel.ActionKindNativeActuator },
			"target":      func(p *kernel.ActionProposal) { p.Target = "other-target" },
			"parameters":  func(p *kernel.ActionProposal) { p.Parameters = json.RawMessage(`{"a":1,"b":3}`) },
			"secret_refs": func(p *kernel.ActionProposal) { p.SecretRefs = []string{"SECRET_A"} },
		}
		for name, mutate := range mutations {
			mut := p1.Clone()
			mutate(&mut)
			hm, err := ComputeActionHash(mut)
			if err != nil {
				t.Fatalf("ComputeActionHash(%s): %v", name, err)
			}
			if hm == h1 {
				t.Fatalf("tampering %s did not alter action hash!", name)
			}
		}
	})

	t.Run("hitl_constructor_create_resolve_reject_expire_list", func(t *testing.T) {
		if _, err := NewHITLManager(nil, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("nil store must fail with ErrInvalidConfig, got %v", err)
		}

		h := newNegPolicyHarness(t, nil, 5*time.Minute)
		if err := h.gate.RegisterVertical(baseVerticalCfg("acme", "sentinel")); err != nil {
			t.Fatal(err)
		}

		// Default clock constructor check.
		defaultClockHITL, err := NewHITLManager(h.store, nil)
		if err != nil || defaultClockHITL.clock == nil {
			t.Fatalf("NewHITLManager(store, nil) failed: err=%v", err)
		}

		op := kernel.Principal{ID: "ops-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
		badPrincipal := kernel.Principal{ID: "", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
		otherVert := kernel.Principal{ID: "ops-1", TenantID: "acme", VerticalID: "other", Role: kernel.RoleOperator}
		prop := baseProposal("acme", "sentinel", "isolate-host", `{"host":"srv-9"}`)

		// CreateTicket negative cases.
		if _, err := h.hitl.CreateTicket(ctx, "d1", "ops-1", "r", prop, "", 0); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("zero TTL must fail with ErrInvalidConfig, got %v", err)
		}
		badProp := prop
		badProp.Target = ""
		if _, err := h.hitl.CreateTicket(ctx, "d1", "ops-1", "r", badProp, "", time.Minute); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("invalid proposal must fail with ErrInvalidInput, got %v", err)
		}
		if _, err := h.hitl.CreateTicket(ctx, "d1", "ops-1", "r", prop, "wrong-hash", time.Minute); !errors.Is(err, kernel.ErrApprovalTampered) {
			t.Fatalf("mismatched action_hash must fail with ErrApprovalTampered, got %v", err)
		}

		// Create 2 tickets for rejection, expiration, and listing tests.
		t1, err := h.hitl.CreateTicket(ctx, "d1", "ops-1", "isolate 1", prop, "", 5*time.Minute)
		if err != nil {
			t.Fatalf("CreateTicket t1: %v", err)
		}
		t2, err := h.hitl.CreateTicket(ctx, "d2", "ops-1", "isolate 2", prop, t1.ActionHash, 2*time.Minute)
		if err != nil {
			t.Fatalf("CreateTicket t2: %v", err)
		}

		// GetApproval & ListPendingApprovals negative and positive checks.
		if _, err := h.gate.GetApproval(ctx, badPrincipal, t1.ApprovalID); !errors.Is(err, kernel.ErrDenied) {
			t.Fatalf("GetApproval invalid principal must fail with ErrDenied, got %v", err)
		}
		if _, err := h.gate.ListPendingApprovals(ctx, badPrincipal, "acme", "sentinel"); !errors.Is(err, kernel.ErrDenied) {
			t.Fatalf("ListPendingApprovals invalid principal must fail with ErrDenied, got %v", err)
		}
		if _, err := h.gate.ListPendingApprovals(ctx, otherVert, "acme", "sentinel"); !errors.Is(err, kernel.ErrPermissionDenied) || !errors.Is(err, kernel.ErrDenied) {
			t.Fatalf("ListPendingApprovals cross-vertical must fail with ErrPermissionDenied & ErrDenied, got %v", err)
		}
		pending, err := h.gate.ListPendingApprovals(ctx, op, "acme", "sentinel")
		if err != nil || len(pending) != 2 {
			t.Fatalf("expected 2 pending tickets, got len=%d err=%v", len(pending), err)
		}

		// ResolveApproval input validation errors.
		if _, err := h.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
			ApprovalID: t1.ApprovalID, TenantID: "acme", VerticalID: "sentinel",
			Nonce: t1.Nonce, Decision: kernel.ApprovalApprove, Approver: badPrincipal,
		}); !errors.Is(err, kernel.ErrDenied) {
			t.Fatalf("invalid approver must fail with ErrDenied, got %v", err)
		}
		if _, err := h.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
			ApprovalID: t1.ApprovalID, TenantID: "acme", VerticalID: "sentinel",
			Nonce: t1.Nonce, Decision: kernel.ApprovalDecision("maybe"), Approver: op,
		}); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("invalid decision must fail with ErrInvalidInput, got %v", err)
		}
		if _, err := h.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
			ApprovalID: "", TenantID: "acme", VerticalID: "sentinel",
			Nonce: t1.Nonce, Decision: kernel.ApprovalApprove, Approver: op,
		}); !errors.Is(err, kernel.ErrApprovalInvalidNonce) {
			t.Fatalf("empty approval_id must fail with ErrApprovalInvalidNonce, got %v", err)
		}
		if _, err := h.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
			ApprovalID: t1.ApprovalID, TenantID: "acme", VerticalID: "sentinel",
			Nonce: "   ", Decision: kernel.ApprovalApprove, Approver: op,
		}); !errors.Is(err, kernel.ErrApprovalInvalidNonce) {
			t.Fatalf("empty nonce must fail with ErrApprovalInvalidNonce, got %v", err)
		}

		// Reject ticket t1 cleanly, then verify replay on rejected ticket fails with ErrApprovalAlreadyConsumed.
		rejRes, err := h.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
			ApprovalID: t1.ApprovalID, TenantID: "acme", VerticalID: "sentinel",
			Nonce: t1.Nonce, Decision: kernel.ApprovalReject, Approver: op, Reason: "false positive",
		})
		if err != nil || rejRes.Ticket.State != kernel.ApprovalStateRejected || rejRes.PolicyDecision != nil {
			t.Fatalf("expected clean rejection with nil PolicyDecision, got res=%+v err=%v", rejRes, err)
		}
		if _, err := h.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
			ApprovalID: t1.ApprovalID, TenantID: "acme", VerticalID: "sentinel",
			Nonce: t1.Nonce, Decision: kernel.ApprovalApprove, Approver: op,
		}); !errors.Is(err, kernel.ErrApprovalAlreadyConsumed) {
			t.Fatalf("replaying rejected ticket must fail with ErrApprovalAlreadyConsumed, got %v", err)
		}

		// Expire ticket t2, resolve once to persist EXPIRED, then resolve a second time to hit state==EXPIRED branch.
		h.advance(3 * time.Minute)
		if _, err := h.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
			ApprovalID: t2.ApprovalID, TenantID: "acme", VerticalID: "sentinel",
			Nonce: t2.Nonce, Decision: kernel.ApprovalApprove, Approver: op,
		}); !errors.Is(err, kernel.ErrApprovalExpired) {
			t.Fatalf("first resolve of expired ticket must fail with ErrApprovalExpired, got %v", err)
		}
		if _, err := h.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
			ApprovalID: t2.ApprovalID, TenantID: "acme", VerticalID: "sentinel",
			Nonce: t2.Nonce, Decision: kernel.ApprovalApprove, Approver: op,
		}); !errors.Is(err, kernel.ErrApprovalExpired) {
			t.Fatalf("second resolve of already-EXPIRED ticket must fail with ErrApprovalExpired, got %v", err)
		}

		// After rejection + expiration, pending list is empty.
		pendingAfter, err := h.gate.ListPendingApprovals(ctx, op, "acme", "sentinel")
		if err != nil || len(pendingAfter) != 0 {
			t.Fatalf("expected 0 pending tickets after reject/expire, got %d err=%v", len(pendingAfter), err)
		}

		// Closing DB causes CreateTicket store error.
		_ = h.db.Close()
		if _, err := h.hitl.CreateTicket(ctx, "d3", "ops-1", "closed db", prop, "", time.Minute); err == nil {
			t.Fatal("CreateTicket on closed DB must return error")
		}
	})

	t.Run("limiter_invalid_window_unbounded_and_idempotent_release", func(t *testing.T) {
		lim := NewLimiter(nil) // exercises nil clock fallback
		if err := lim.CheckRate("acme", "sentinel", kernel.ActionKindWASMSkill, "s1", config.RateLimitConfig{Requests: 0, Window: 0}); err != nil {
			t.Fatalf("Requests<=0 must be unrestricted, got %v", err)
		}
		if err := lim.CheckRate("acme", "sentinel", kernel.ActionKindWASMSkill, "s1", config.RateLimitConfig{Requests: 5, Window: 0}); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("positive requests with non-positive window must fail with ErrInvalidConfig, got %v", err)
		}

		// Unbounded concurrency (<= 0) returns no-op release.
		relNoop, err := lim.AcquireConcurrency("acme", "sentinel", kernel.ActionKindWASMSkill, "s1", 0)
		if err != nil {
			t.Fatalf("AcquireConcurrency(0) failed: %v", err)
		}
		relNoop()

		// Concurrency limit of 2: verify exhaustion, idempotent release, and exact counter decrement.
		rel1, err := lim.AcquireConcurrency("acme", "sentinel", kernel.ActionKindWASMSkill, "s1", 2)
		if err != nil {
			t.Fatal(err)
		}
		rel2, err := lim.AcquireConcurrency("acme", "sentinel", kernel.ActionKindWASMSkill, "s1", 2)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lim.AcquireConcurrency("acme", "sentinel", kernel.ActionKindWASMSkill, "s1", 2); !errors.Is(err, kernel.ErrConcurrencyLimit) {
			t.Fatalf("3rd acquire at cap=2 must fail with ErrConcurrencyLimit, got %v", err)
		}

		// Call rel1 three times; count must go 2 -> 1 (not 0!).
		rel1()
		rel1()
		rel1()
		rel3, err := lim.AcquireConcurrency("acme", "sentinel", kernel.ActionKindWASMSkill, "s1", 2)
		if err != nil {
			t.Fatalf("expected 1 slot free after rel1, got %v", err)
		}
		if _, err := lim.AcquireConcurrency("acme", "sentinel", kernel.ActionKindWASMSkill, "s1", 2); !errors.Is(err, kernel.ErrConcurrencyLimit) {
			t.Fatalf("rel1 double-release must not underflow active count; cap=2 should still block 3rd slot, got %v", err)
		}
		rel2()
		rel3()
		if err := lim.CheckConcurrency("acme", "sentinel", kernel.ActionKindWASMSkill, "s1", 1); err != nil {
			t.Fatalf("all slots released; CheckConcurrency(1) should pass, got %v", err)
		}
	})
}
