package policy_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/policy"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type testPolicyEnv struct {
	db       *storage.DB
	cipher   *storage.FieldCipher
	store    *storage.ApprovalStore
	hitl     *policy.HITLManager
	gate     *policy.Gate
	nowMu    sync.Mutex
	nowValue time.Time
}

func newTestPolicyEnv(t *testing.T, trustLookup policy.TrustTierLookup) *testPolicyEnv {
	t.Helper()
	ctx := context.Background()
	db, err := storage.Open(ctx, filepath.Join(t.TempDir(), "policy.db"))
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

	env := &testPolicyEnv{
		db:       db,
		cipher:   fc,
		store:    store,
		nowValue: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC),
	}
	clock := func() time.Time {
		env.nowMu.Lock()
		defer env.nowMu.Unlock()
		return env.nowValue
	}
	hitl, err := policy.NewHITLManager(store, clock)
	if err != nil {
		t.Fatalf("NewHITLManager: %v", err)
	}
	env.hitl = hitl
	env.gate = policy.NewGate(policy.GateConfig{
		HITL:                hitl,
		Limiter:             policy.NewLimiter(clock),
		TrustTierLookup:     trustLookup,
		DefaultEphemeralTTL: 5 * time.Minute,
		Clock:               clock,
	})
	return env
}

func (e *testPolicyEnv) advanceClock(d time.Duration) {
	e.nowMu.Lock()
	e.nowValue = e.nowValue.Add(d)
	e.nowMu.Unlock()
}

func sampleVerticalCfg(tenantID, verticalID string) config.VerticalConfig {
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
						ID:            "allow-low-risk-scan",
						Description:   "allow automated scan when risk_score <= 50",
						Effect:        kernel.EffectAllow,
						AllowedRoles:  []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:   []kernel.ActionKind{kernel.ActionKindWASMSkill},
						Targets:       []string{"host-scanner", "ephemeral-scanner"},
						CELExpression: `proposal.parameters.risk_score <= 50 && principal.role != "viewer"`,
						RateLimit:     config.RateLimitConfig{Requests: 1000, Window: time.Minute},
					},
					{
						ID:                 "hitl-quarantine",
						Description:        "quarantine requires human approval",
						Effect:             kernel.EffectRequireApproval,
						AllowedRoles:       []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:        []kernel.ActionKind{kernel.ActionKindWASMSkill},
						Targets:            []string{"quarantine-host"},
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

func makeProposal(tenantID, verticalID, target, params string) kernel.ActionProposal {
	p := kernel.ActionProposal{
		ProposalID: "01937000-0000-7000-8000-000000000001",
		TenantID:   tenantID,
		VerticalID: verticalID,
		EventID:    "01937000-0000-7000-8000-000000000000",
		Origin:     kernel.OriginFastPath,
		ActionKind: kernel.ActionKindWASMSkill,
		Target:     target,
		Parameters: json.RawMessage(params),
	}
	p.Normalize()
	return p
}

func TestAdversarialDefaultDenyMultiTenantAndCEL(t *testing.T) {
	ctx := context.Background()
	env := newTestPolicyEnv(t, nil)
	if err := env.gate.RegisterVertical(sampleVerticalCfg("acme", "sentinel")); err != nil {
		t.Fatalf("RegisterVertical: %v", err)
	}

	opAcme := kernel.Principal{ID: "ops-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}

	// 1. Matching rule + CEL true -> Allowed.
	propOK := makeProposal("acme", "sentinel", "host-scanner", `{"risk_score":25}`)
	dec, err := env.gate.Evaluate(ctx, opAcme, propOK, "")
	if err != nil || !dec.Allowed || dec.DecisionID == "" {
		t.Fatalf("expected allowed decision, got dec=%+v err=%v", dec, err)
	}

	// 2. CEL predicate evaluates false (risk_score=90 > 50) -> default deny ErrDenied.
	propHighRisk := makeProposal("acme", "sentinel", "host-scanner", `{"risk_score":90}`)
	decDeny, err := env.gate.Evaluate(ctx, opAcme, propHighRisk, "")
	if !errors.Is(err, kernel.ErrDenied) || decDeny.Allowed {
		t.Fatalf("CEL false must fail with ErrDenied, got dec=%+v err=%v", decDeny, err)
	}

	// 3. Unmatched target -> default deny ErrDenied.
	propUnknown := makeProposal("acme", "sentinel", "delete-database", `{}`)
	if _, err := env.gate.Evaluate(ctx, opAcme, propUnknown, ""); !errors.Is(err, kernel.ErrDenied) {
		t.Fatalf("unmatched target must fail with ErrDenied, got %v", err)
	}

	// 4. Other TenantID (globex) -> default deny ErrDenied.
	opGlobex := kernel.Principal{ID: "ops-g", TenantID: "globex", VerticalID: "sentinel", Role: kernel.RoleOperator}
	if _, err := env.gate.Evaluate(ctx, opGlobex, makeProposal("globex", "sentinel", "host-scanner", `{"risk_score":10}`), ""); !errors.Is(err, kernel.ErrDenied) {
		t.Fatalf("unregistered tenant must fail with ErrDenied, got %v", err)
	}

	// 5. Cross-tenant principal attempting to authorize acme proposal -> ErrDenied.
	if _, err := env.gate.Evaluate(ctx, opGlobex, propOK, ""); !errors.Is(err, kernel.ErrDenied) {
		t.Fatalf("cross-tenant principal must fail with ErrDenied, got %v", err)
	}

	// 6. Other vertical -> ErrDenied.
	opOtherVert := kernel.Principal{ID: "ops-o", TenantID: "acme", VerticalID: "offensive", Role: kernel.RoleOperator}
	if _, err := env.gate.Evaluate(ctx, opOtherVert, makeProposal("acme", "offensive", "host-scanner", `{"risk_score":10}`), ""); !errors.Is(err, kernel.ErrDenied) {
		t.Fatalf("other vertical must fail with ErrDenied, got %v", err)
	}

	// 7. Non-boolean CEL expression rejected fail-closed at RegisterVertical compile time.
	badCfg := sampleVerticalCfg("acme", "bad-cel")
	badCfg.Security.Policy.Rules[0].CELExpression = `"not-a-bool"`
	if err := env.gate.RegisterVertical(badCfg); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("non-bool CEL expression must fail at compile time with ErrInvalidConfig, got %v", err)
	}
}

func TestAdversarialEphemeralTrustTierQuarantine(t *testing.T) {
	ctx := context.Background()
	trustLookup := func(_, _, skillName string) (kernel.TrustTier, bool) {
		if skillName == "ephemeral-scanner" {
			return kernel.TrustTierEphemeral, true
		}
		return kernel.TrustTierCorporate, true
	}
	env := newTestPolicyEnv(t, trustLookup)
	if err := env.gate.RegisterVertical(sampleVerticalCfg("acme", "sentinel")); err != nil {
		t.Fatal(err)
	}

	op := kernel.Principal{ID: "ops-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}

	// Corporate skill matches automatic allow rule -> Allowed immediately.
	decCorp, err := env.gate.Evaluate(ctx, op, makeProposal("acme", "sentinel", "host-scanner", `{"risk_score":10}`), "")
	if err != nil || !decCorp.Allowed {
		t.Fatalf("corporate skill must be allowed automatically, got dec=%+v err=%v", decCorp, err)
	}

	// Ephemeral skill matches the EXACT SAME allow rule, yet MUST be quarantined to mandatory HITL!
	decEph, err := env.gate.Evaluate(ctx, op, makeProposal("acme", "sentinel", "ephemeral-scanner", `{"risk_score":10}`), "")
	if !errors.Is(err, kernel.ErrApprovalRequired) || decEph.Allowed || !decEph.RequiresApproval || decEph.ApprovalID == "" {
		t.Fatalf("ephemeral skill must be forced to mandatory HITL approval, got dec=%+v err=%v", decEph, err)
	}
}

func TestAdversarialRBACAndAirgapDowngradeAuthorization(t *testing.T) {
	env := newTestPolicyEnv(t, nil)
	prev := sampleVerticalCfg("acme", "sentinel")
	prev.Security.AirgapMode = true
	next := prev
	next.Security.AirgapMode = false

	viewer := kernel.Principal{ID: "v1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleViewer}
	operator := kernel.Principal{ID: "o1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
	adminOtherTenant := kernel.Principal{ID: "a2", TenantID: "globex", VerticalID: "sentinel", Role: kernel.RoleSecurityAdmin}
	admin := kernel.Principal{ID: "a1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleSecurityAdmin}

	for _, p := range []kernel.Principal{viewer, operator, adminOtherTenant} {
		if _, err := env.gate.AuthorizeConfigChange(p, prev, next); !errors.Is(err, kernel.ErrDenied) || !errors.Is(err, kernel.ErrPermissionDenied) {
			t.Fatalf("principal %+v attempting AirgapMode downgrade must fail with ErrDenied & ErrPermissionDenied, got %v", p, err)
		}
	}

	dec, err := env.gate.AuthorizeConfigChange(admin, prev, next)
	if err != nil || !dec.Allowed || !dec.IsAirgapDowngrade || dec.RequireAuditKind != kernel.AuditAirgapDowngrade || !dec.RequireFailClosedLog {
		t.Fatalf("security_admin downgrade must require fail-closed AUDIT_AIRGAP_DOWNGRADE, got dec=%+v err=%v", dec, err)
	}
}

func TestRateLimitAndConcurrencyEnforcement(t *testing.T) {
	ctx := context.Background()
	env := newTestPolicyEnv(t, nil)
	cfg := sampleVerticalCfg("acme", "sentinel")
	cfg.Security.Policy.Rules[0].RateLimit = config.RateLimitConfig{Requests: 2, Window: time.Minute}
	cfg.Security.Policy.Rules[0].MaxConcurrency = 2
	if err := env.gate.RegisterVertical(cfg); err != nil {
		t.Fatal(err)
	}

	op := kernel.Principal{ID: "ops-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
	prop := makeProposal("acme", "sentinel", "host-scanner", `{"risk_score":10}`)

	if _, err := env.gate.Evaluate(ctx, op, prop, ""); err != nil {
		t.Fatalf("call 1 failed: %v", err)
	}
	if _, err := env.gate.Evaluate(ctx, op, prop, ""); err != nil {
		t.Fatalf("call 2 failed: %v", err)
	}
	if _, err := env.gate.Evaluate(ctx, op, prop, ""); !errors.Is(err, kernel.ErrRateLimited) {
		t.Fatalf("call 3 must fail with ErrRateLimited, got %v", err)
	}

	// Advance window past 1 minute -> rate limit resets cleanly.
	env.advanceClock(61 * time.Second)
	if _, err := env.gate.Evaluate(ctx, op, prop, ""); err != nil {
		t.Fatalf("call after window reset failed: %v", err)
	}

	// Concurrency cap of 2.
	rel1, err := env.gate.AcquireConcurrency("acme", "sentinel", kernel.ActionKindWASMSkill, "host-scanner", 2)
	if err != nil {
		t.Fatal(err)
	}
	rel2, err := env.gate.AcquireConcurrency("acme", "sentinel", kernel.ActionKindWASMSkill, "host-scanner", 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.gate.Evaluate(ctx, op, prop, ""); !errors.Is(err, kernel.ErrConcurrencyLimit) {
		t.Fatalf("Evaluate at concurrency cap must fail with ErrConcurrencyLimit, got %v", err)
	}
	rel1()
	rel2()
}

func TestAdversarialHITLReplayTamperNonceTTLAndCrossTenant(t *testing.T) {
	ctx := context.Background()
	opAcme := kernel.Principal{ID: "ops-acme", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
	viewerAcme := kernel.Principal{ID: "view-acme", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleViewer}
	opGlobex := kernel.Principal{ID: "ops-globex", TenantID: "globex", VerticalID: "sentinel", Role: kernel.RoleOperator}

	issueTicket := func(t *testing.T, env *testPolicyEnv) kernel.ApprovalTicket {
		t.Helper()
		prop := makeProposal("acme", "sentinel", "quarantine-host", `{"host":"dev-node-01"}`)
		dec, err := env.gate.Evaluate(ctx, opAcme, prop, "")
		if !errors.Is(err, kernel.ErrApprovalRequired) || dec.ApprovalID == "" {
			t.Fatalf("expected ErrApprovalRequired with ApprovalID, got dec=%+v err=%v", dec, err)
		}
		ticket, err := env.gate.GetApproval(ctx, opAcme, dec.ApprovalID)
		if err != nil {
			t.Fatalf("GetApproval: %v", err)
		}
		return ticket
	}

	t.Run("race_replay_20_goroutines_single_winner", func(t *testing.T) {
		env := newTestPolicyEnv(t, nil)
		if err := env.gate.RegisterVertical(sampleVerticalCfg("acme", "sentinel")); err != nil {
			t.Fatal(err)
		}
		ticket := issueTicket(t, env)

		var winners atomic.Int32
		var consumed atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				res, err := env.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
					ApprovalID: ticket.ApprovalID,
					TenantID:   "acme",
					VerticalID: "sentinel",
					Nonce:      ticket.Nonce,
					Decision:   kernel.ApprovalApprove,
					Approver:   kernel.Principal{ID: fmt.Sprintf("ops-%d", idx), TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator},
					Reason:     "approved",
				})
				switch {
				case err == nil && res.PolicyDecision != nil && res.PolicyDecision.Allowed:
					winners.Add(1)
				case errors.Is(err, kernel.ErrApprovalAlreadyConsumed):
					consumed.Add(1)
				default:
					t.Errorf("unexpected ResolveApproval outcome: res=%+v err=%v", res, err)
				}
			}(i)
		}
		wg.Wait()
		if winners.Load() != 1 || consumed.Load() != 19 {
			t.Fatalf("expected 1 winner and 19 ErrApprovalAlreadyConsumed, got winners=%d consumed=%d", winners.Load(), consumed.Load())
		}
	})

	t.Run("payload_tampering_in_sqlite_rejected_by_action_hash", func(t *testing.T) {
		env := newTestPolicyEnv(t, nil)
		if err := env.gate.RegisterVertical(sampleVerticalCfg("acme", "sentinel")); err != nil {
			t.Fatal(err)
		}
		ticket := issueTicket(t, env)

		// Insider tampers with stored proposal parameters (dev-node-01 -> prod-db-01) and re-encrypts with valid scoped AAD.
		tamperedProp := ticket.Proposal.Clone()
		tamperedProp.Parameters = json.RawMessage(`{"host":"prod-db-01"}`)
		tamperedBytes, _ := json.Marshal(tamperedProp)
		scopedRowID := ticket.TenantID + "/" + ticket.VerticalID + "/" + ticket.ApprovalID
		tamperedCT, _, err := env.cipher.Encrypt("approvals", "proposal_ciphertext", scopedRowID, tamperedBytes)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := env.db.SQL().ExecContext(ctx, `UPDATE approvals SET proposal_ciphertext = ? WHERE approval_id = ?`, tamperedCT, ticket.ApprovalID); err != nil {
			t.Fatal(err)
		}

		if _, err := env.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
			ApprovalID: ticket.ApprovalID,
			TenantID:   "acme",
			VerticalID: "sentinel",
			Nonce:      ticket.Nonce,
			Decision:   kernel.ApprovalApprove,
			Approver:   opAcme,
		}); !errors.Is(err, kernel.ErrApprovalTampered) {
			t.Fatalf("tampered payload must fail with ErrApprovalTampered, got %v", err)
		}
	})

	t.Run("invalid_nonce_rejected_and_does_not_corrupt_ticket", func(t *testing.T) {
		env := newTestPolicyEnv(t, nil)
		if err := env.gate.RegisterVertical(sampleVerticalCfg("acme", "sentinel")); err != nil {
			t.Fatal(err)
		}
		ticket := issueTicket(t, env)

		if _, err := env.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
			ApprovalID: ticket.ApprovalID,
			TenantID:   "acme",
			VerticalID: "sentinel",
			Nonce:      "0000000000000000000000000000000000000000000000000000000000000000",
			Decision:   kernel.ApprovalApprove,
			Approver:   opAcme,
		}); !errors.Is(err, kernel.ErrApprovalInvalidNonce) {
			t.Fatalf("wrong nonce must fail with ErrApprovalInvalidNonce, got %v", err)
		}

		// Valid nonce still works afterward.
		res, err := env.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
			ApprovalID: ticket.ApprovalID,
			TenantID:   "acme",
			VerticalID: "sentinel",
			Nonce:      ticket.Nonce,
			Decision:   kernel.ApprovalApprove,
			Approver:   opAcme,
		})
		if err != nil || res.PolicyDecision == nil || !res.PolicyDecision.Allowed {
			t.Fatalf("valid resolution after invalid nonce attempt failed: res=%+v err=%v", res, err)
		}
	})

	t.Run("expired_ttl_persists_EXPIRED_and_rejects", func(t *testing.T) {
		env := newTestPolicyEnv(t, nil)
		if err := env.gate.RegisterVertical(sampleVerticalCfg("acme", "sentinel")); err != nil {
			t.Fatal(err)
		}
		ticket := issueTicket(t, env)

		env.advanceClock(6 * time.Minute) // TTL was 5m
		res, err := env.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
			ApprovalID: ticket.ApprovalID,
			TenantID:   "acme",
			VerticalID: "sentinel",
			Nonce:      ticket.Nonce,
			Decision:   kernel.ApprovalApprove,
			Approver:   opAcme,
		})
		if !errors.Is(err, kernel.ErrApprovalExpired) || res.Ticket.State != kernel.ApprovalStateExpired {
			t.Fatalf("expired ticket must fail with ErrApprovalExpired and state=expired, got res=%+v err=%v", res, err)
		}

		// Verify EXPIRED state was durably persisted in SQLite.
		stored, getErr := env.gate.GetApproval(ctx, opAcme, ticket.ApprovalID)
		if getErr != nil || stored.State != kernel.ApprovalStateExpired {
			t.Fatalf("expected persisted EXPIRED state in SQLite, got state=%q err=%v", stored.State, getErr)
		}
	})

	t.Run("cross_tenant_and_viewer_approval_rejected", func(t *testing.T) {
		env := newTestPolicyEnv(t, nil)
		if err := env.gate.RegisterVertical(sampleVerticalCfg("acme", "sentinel")); err != nil {
			t.Fatal(err)
		}
		ticket := issueTicket(t, env)

		// Viewer cannot approve.
		if _, err := env.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
			ApprovalID: ticket.ApprovalID, TenantID: "acme", VerticalID: "sentinel",
			Nonce: ticket.Nonce, Decision: kernel.ApprovalApprove, Approver: viewerAcme,
		}); !errors.Is(err, kernel.ErrDenied) {
			t.Fatalf("viewer approving ticket must fail with ErrDenied, got %v", err)
		}

		// Cross-tenant operator attempting to approve acme's ticket -> ErrDenied.
		if _, err := env.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
			ApprovalID: ticket.ApprovalID, TenantID: "acme", VerticalID: "sentinel",
			Nonce: ticket.Nonce, Decision: kernel.ApprovalApprove, Approver: opGlobex,
		}); !errors.Is(err, kernel.ErrDenied) {
			t.Fatalf("cross-tenant approver must fail with ErrDenied, got %v", err)
		}

		// Cross-tenant operator claiming globex scope for acme's approval_id -> ErrApprovalNotFound.
		if _, err := env.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
			ApprovalID: ticket.ApprovalID, TenantID: "globex", VerticalID: "sentinel",
			Nonce: ticket.Nonce, Decision: kernel.ApprovalApprove, Approver: opGlobex,
		}); !errors.Is(err, kernel.ErrApprovalNotFound) {
			t.Fatalf("cross-tenant lookup must fail with ErrApprovalNotFound, got %v", err)
		}
	})
}

func BenchmarkFastPathPolicyGateCEL(b *testing.B) {
	ctx := context.Background()
	gate := policy.NewGate(policy.GateConfig{})
	cfg := sampleVerticalCfg("acme", "sentinel")
	cfg.Security.Policy.Rules[0].RateLimit = config.RateLimitConfig{} // unthrottled for pure eval benchmark
	if err := gate.RegisterVertical(cfg); err != nil {
		b.Fatal(err)
	}
	op := kernel.Principal{ID: "ops-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
	prop := makeProposal("acme", "sentinel", "host-scanner", `{"risk_score":25}`)
	actionHash, err := policy.ComputeActionHash(prop)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dec, err := gate.Evaluate(ctx, op, prop, actionHash)
		if err != nil || !dec.Allowed {
			b.Fatalf("Evaluate failed: dec=%+v err=%v", dec, err)
		}
	}
}

func TestHardeningResolveApprovalBlockedByHotReloadedEffectDeny(t *testing.T) {
	ctx := context.Background()
	env := newTestPolicyEnv(t, nil)
	cfg := sampleVerticalCfg("acme", "sentinel")
	if err := env.gate.RegisterVertical(cfg); err != nil {
		t.Fatal(err)
	}
	op := kernel.Principal{ID: "ops-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
	prop := makeProposal("acme", "sentinel", "quarantine-host", `{"host":"prod-01"}`)

	dec, err := env.gate.Evaluate(ctx, op, prop, "")
	if !errors.Is(err, kernel.ErrApprovalRequired) || dec.ApprovalID == "" {
		t.Fatalf("expected ErrApprovalRequired, got dec=%+v err=%v", dec, err)
	}
	ticket, err := env.gate.GetApproval(ctx, op, dec.ApprovalID)
	if err != nil {
		t.Fatal(err)
	}

	// Hot-reload policy replacing target rule with explicit EffectDeny.
	cfgDeny := cfg
	cfgDeny.Security.Policy.Rules = []config.PolicyRuleConfig{{
		ID:          "deny-quarantine",
		Effect:      kernel.EffectDeny,
		ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill},
		Targets:     []string{"quarantine-host"},
	}}
	if err := env.gate.RegisterVertical(cfgDeny); err != nil {
		t.Fatal(err)
	}

	if _, err := env.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: ticket.ApprovalID,
		TenantID:   "acme",
		VerticalID: "sentinel",
		Nonce:      ticket.Nonce,
		Decision:   kernel.ApprovalApprove,
		Approver:   op,
	}); !errors.Is(err, kernel.ErrPolicyDenied) {
		t.Fatalf("approving pending ticket after EffectDeny reload must return ErrPolicyDenied, got %v", err)
	}
}
