package runtime_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

func TestP4_MultiNodeDelegation_Attenuation_Receipts_AndPartitionFencing(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	// 3 independent sovereign nodes: node-a, node-b, node-c (each with its own Ed25519 identity & Trust Kernel)
	nodeAPub, nodeAPriv, _ := ed25519.GenerateKey(rand.Reader)
	nodeBPub, nodeBPriv, _ := ed25519.GenerateKey(rand.Reader)
	nodeCPub, nodeCPriv, _ := ed25519.GenerateKey(rand.Reader)
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	roSkill := makeSignedP1Skill(t, skillPriv, "diag_scan", `{"healthy":true}`, `{"type":"object"}`, kernel.IdempotencyContract{Idempotent: true, RetrySafe: true})
	mutSkill := makeSignedP1Skill(t, skillPriv, "valve_write", `{"written":true}`, `{"type":"object"}`, kernel.IdempotencyContract{Mutating: true})
	blockedLocal := makeSignedP1Skill(t, skillPriv, "local_denied", `{"nope":true}`, `{"type":"object"}`, kernel.IdempotencyContract{Idempotent: true, RetrySafe: true})

	rules := []config.PolicyRuleConfig{
		{ID: "allow-ops", Effect: kernel.EffectAllow, AllowedRoles: []kernel.Role{kernel.RoleOperator}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill}, Targets: []string{"diag_scan", "valve_write"}},
		{ID: "deny-local", Effect: kernel.EffectDeny, AllowedRoles: []kernel.Role{kernel.RoleOperator}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill}, Targets: []string{"local_denied"}},
	}

	// Boot 3 distinct kernels (node-a, node-b, node-c)
	cfgA := baseP1Config(skillPub, rules, config.ProfileSingleOperator)
	cfgC := baseP1Config(skillPub, rules, config.ProfileSingleOperator)
	nodeA := buildP1Kernel(t, t.TempDir(), masterKey, nodeAPriv, cfgA, []kernel.SkillBundle{roSkill, mutSkill}, nil)
	defer nodeA.Stop(ctx)
	nodeC := buildP1Kernel(t, t.TempDir(), masterKey, nodeCPriv, cfgC, []kernel.SkillBundle{roSkill, mutSkill, blockedLocal}, nil)
	defer nodeC.Stop(ctx)

	trustedKeys := map[string]ed25519.PublicKey{
		"node-a": nodeAPub,
		"node-b": nodeBPub,
		"node-c": nodeCPub,
	}

	// 1. Node A issues root delegation to Node B (max_delegation_depth=1, targets: diag_scan + valve_write)
	hop1, err := runtime.IssueDelegation(nodeAPriv, nil, kernel.DelegationToken{
		OrganizationID:  "org-acme",
		TenantID:        "default",
		VerticalID:      "secops",
		IssuerNodeID:    "node-a",
		IssuerSPIFFEID:  "spiffe://acme.local/ns/prod/sa/node-a",
		RecipientNodeID: "node-b",
		OriginPrincipal: "alice",
		IssuedAt:        now.Add(-time.Minute),
		ExpiresAt:       now.Add(15 * time.Minute),
		Attenuation: kernel.DelegationAttenuation{
			AllowedTargets:     []string{"diag_scan", "valve_write", "local_denied"},
			MaxDelegationDepth: 1,
			MaxTimeout:         10 * time.Second,
		},
	})
	if err != nil {
		t.Fatalf("IssueDelegation(hop1): %v", err)
	}

	// 2. Escalation attempt: Node B tries to widen AllowedTargets or extend ExpiresAt -> MUST FAIL CLOSED!
	if _, err := runtime.IssueDelegation(nodeBPriv, &hop1, kernel.DelegationToken{
		TenantID: "default", VerticalID: "secops", IssuerNodeID: "node-b", RecipientNodeID: "node-c", OriginPrincipal: "alice",
		IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute),
		Attenuation: kernel.DelegationAttenuation{
			AllowedTargets:     []string{"diag_scan", "evil_shell"},
			MaxDelegationDepth: 1,
			MaxTimeout:         5 * time.Second,
		},
	}); !errors.Is(err, kernel.ErrDelegationEscalation) {
		t.Fatalf("expected ErrDelegationEscalation on target widening, got %v", err)
	}

	// 3. Valid monotonic attenuation: Node B narrows to ONLY read-only `diag_scan` for Node C.
	hop2, err := runtime.IssueDelegation(nodeBPriv, &hop1, kernel.DelegationToken{
		TenantID: "default", VerticalID: "secops", IssuerNodeID: "node-b", RecipientNodeID: "node-c", OriginPrincipal: "alice",
		IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute),
		Attenuation: kernel.DelegationAttenuation{
			AllowedTargets:     []string{"diag_scan"},
			ReadOnlyOnly:       true,
			MaxDelegationDepth: 1,
			MaxTimeout:         5 * time.Second,
		},
	})
	if err != nil {
		t.Fatalf("IssueDelegation(hop2): %v", err)
	}

	// 4. Depth overflow: Node C attempts hop3 beyond max_delegation_depth=1 -> MUST FAIL CLOSED!
	if _, err := runtime.IssueDelegation(nodeCPriv, &hop2, kernel.DelegationToken{
		TenantID: "default", VerticalID: "secops", IssuerNodeID: "node-c", RecipientNodeID: "node-d", OriginPrincipal: "alice",
		IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
		Attenuation: kernel.DelegationAttenuation{
			AllowedTargets: []string{"diag_scan"}, ReadOnlyOnly: true, MaxDelegationDepth: 1, MaxTimeout: 5 * time.Second,
		},
	}); !errors.Is(err, kernel.ErrDelegationDepthExceeded) {
		t.Fatalf("expected ErrDelegationDepthExceeded on hop3, got %v", err)
	}

	// 5. Node C executes delegated `diag_scan` through its local Trust Kernel and returns a signed receipt!
	runRes, receipt, err := nodeC.ExecuteDelegatedSkill(ctx, runtime.DelegatedSkillRequest{
		LocalNodeID:     "node-c",
		Chain:           []kernel.DelegationToken{hop1, hop2},
		TrustedNodeKeys: trustedKeys,
		SkillName:       "diag_scan",
		Input:           json.RawMessage(`{}`),
		CorrelationID:   "corr-p4-001",
		TraceID:         "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
	})
	if err != nil || runRes.Objective.Status != kernel.ObjectiveCompleted {
		t.Fatalf("ExecuteDelegatedSkill(diag_scan) failed: status=%s err=%v", runRes.Objective.Status, err)
	}
	if err := runtime.VerifyDelegationReceipt(receipt, nodeCPub); err != nil {
		t.Fatalf("VerifyDelegationReceipt failed offline: %v", err)
	}
	if receipt.DelegationID != hop2.DelegationID || receipt.PlanHash == "" || receipt.PolicyHash == "" {
		t.Fatalf("receipt missing binding hashes: %+v", receipt)
	}

	// 6. Calling `valve_write` with read-only attenuated chain MUST fail closed with ErrDelegationEscalation!
	if _, _, err := nodeC.ExecuteDelegatedSkill(ctx, runtime.DelegatedSkillRequest{
		LocalNodeID: "node-c", Chain: []kernel.DelegationToken{hop1, hop2}, TrustedNodeKeys: trustedKeys, SkillName: "valve_write",
	}); !errors.Is(err, kernel.ErrDelegationEscalation) {
		t.Fatalf("expected ErrDelegationEscalation for mutating skill on read-only chain, got %v", err)
	}

	// 7. Local PolicyGate sovereignty: even if delegation allows `local_denied`, Node C's local policy STILL denies it!
	hopLocalDenied, err := runtime.IssueDelegation(nodeAPriv, nil, kernel.DelegationToken{
		TenantID: "default", VerticalID: "secops", IssuerNodeID: "node-a", RecipientNodeID: "node-c", OriginPrincipal: "alice",
		IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(10 * time.Minute),
		Attenuation: kernel.DelegationAttenuation{AllowedTargets: []string{"local_denied"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	deniedRes, _, err := nodeC.ExecuteDelegatedSkill(ctx, runtime.DelegatedSkillRequest{
		LocalNodeID: "node-c", Chain: []kernel.DelegationToken{hopLocalDenied}, TrustedNodeKeys: trustedKeys, SkillName: "local_denied",
	})
	if err != nil || deniedRes.Objective.Status != kernel.ObjectiveFailed {
		t.Fatalf("expected local PolicyGate to deny delegated local_denied skill, got status=%s err=%v", deniedRes.Objective.Status, err)
	}

	// 8. P4.2 Partition Consistency + Monotonic Fencing Tokens:
	simTime := now
	coord := runtime.NewMemoryLeaseCoordinator(func() time.Time { return simTime })
	guard := runtime.NewFencingGuard()

	// Node A acquires Lease #1 (fencing_token=1)
	leaseA, err := coord.AcquireLease("shared-valve-1", "node-a", 5*time.Second)
	if err != nil || leaseA.FencingToken != 1 {
		t.Fatalf("AcquireLease(node-a): %+v %v", leaseA, err)
	}
	// Partition Node A from coordinator!
	coord.SetNodePartitioned("node-a", true)
	// Autonomous local work on partitioned Node A MUST continue unaffected!
	localOp := kernel.Principal{ID: "alice", TenantID: "default", VerticalID: "secops", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	if localRes, err := nodeA.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{Principal: localOp, SkillName: "diag_scan"}); err != nil || localRes.Objective.Status != kernel.ObjectiveCompleted {
		t.Fatalf("local autonomous operation on partitioned node-a failed: %v", err)
	}
	// Lease A expires; Node B acquires Lease #2 (fencing_token=2) and writes safely!
	simTime = simTime.Add(10 * time.Second)
	leaseB, err := coord.AcquireLease("shared-valve-1", "node-b", 5*time.Second)
	if err != nil || leaseB.FencingToken != 2 {
		t.Fatalf("AcquireLease(node-b): %+v %v", leaseB, err)
	}
	hopMutB, _ := runtime.IssueDelegation(nodeBPriv, nil, kernel.DelegationToken{
		TenantID: "default", VerticalID: "secops", IssuerNodeID: "node-b", RecipientNodeID: "node-c", OriginPrincipal: "bob",
		IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(10 * time.Minute),
		Attenuation: kernel.DelegationAttenuation{AllowedTargets: []string{"valve_write"}},
	})
	if resB, _, err := nodeC.ExecuteDelegatedSkill(ctx, runtime.DelegatedSkillRequest{
		LocalNodeID: "node-c", Chain: []kernel.DelegationToken{hopMutB}, TrustedNodeKeys: trustedKeys,
		SkillName: "valve_write", FencingGuard: guard, SharedResource: "shared-valve-1", FencingToken: leaseB.FencingToken,
	}); err != nil || resB.Objective.Status != kernel.ObjectiveCompleted {
		t.Fatalf("fresh fencing token=2 mutation failed: status=%s err=%v", resB.Objective.Status, err)
	}
	// Stale partitioned Node A attempts write with old fencing_token=1 -> REJECTED FAIL-CLOSED with ErrLeaseFenced!
	hopMutA, _ := runtime.IssueDelegation(nodeAPriv, nil, kernel.DelegationToken{
		TenantID: "default", VerticalID: "secops", IssuerNodeID: "node-a", RecipientNodeID: "node-c", OriginPrincipal: "alice",
		IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(10 * time.Minute),
		Attenuation: kernel.DelegationAttenuation{AllowedTargets: []string{"valve_write"}},
	})
	if _, _, err := nodeC.ExecuteDelegatedSkill(ctx, runtime.DelegatedSkillRequest{
		LocalNodeID: "node-c", Chain: []kernel.DelegationToken{hopMutA}, TrustedNodeKeys: trustedKeys,
		SkillName: "valve_write", FencingGuard: guard, SharedResource: "shared-valve-1", FencingToken: leaseA.FencingToken,
	}); !errors.Is(err, kernel.ErrLeaseFenced) {
		t.Fatalf("expected ErrLeaseFenced for stale fencing_token=1, got %v", err)
	}
}

func TestP4_EnterpriseIAM_OIDC_IdPOutage_LocalAutonomy_AndBreakGlass(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	idpPub, idpPriv, _ := ed25519.GenerateKey(rand.Reader)
	bgPub, bgPriv, _ := ed25519.GenerateKey(rand.Reader)
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	roSkill := makeSignedP1Skill(t, skillPriv, "health_probe", `{"ok":true}`, `{"type":"object"}`, kernel.IdempotencyContract{Idempotent: true, RetrySafe: true})
	rules := []config.PolicyRuleConfig{{
		ID: "allow-probe", Effect: kernel.EffectAllow,
		AllowedRoles: []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
		ActionKinds:  []kernel.ActionKind{kernel.ActionKindWASMSkill},
		Targets:      []string{"health_probe"},
	}}
	k := buildP1Kernel(t, t.TempDir(), masterKey, auditPriv, baseP1Config(skillPub, rules, config.ProfileSingleOperator), []kernel.SkillBundle{roSkill}, nil)
	defer k.Stop(ctx)

	oidc := runtime.NewOIDCProvider("https://idp.acme.example", "vraxter-prod", idpPub)
	auth := runtime.NewIAMAuthenticator([]runtime.ClaimRoleRule{
		{
			Provider: "oidc", RequiredGroup: "secops-ops", OrganizationID: "org-acme",
			TenantID: "default", VerticalID: "secops", IsolationMode: kernel.IsolationCryptographic,
			LocalRole: kernel.RoleOperator,
		},
	}, map[string]ed25519.PublicKey{"emergency-admin": bgPub}, 30*time.Minute)
	auth.RegisterProvider(oidc)

	// 1. Normal OIDC login maps external claims to local RBAC Principal + OrganizationScope!
	tok, err := runtime.IssueTestOIDCToken(idpPriv, "https://idp.acme.example", "vraxter-prod", runtime.ExternalIdentity{
		Subject: "alice@acme.example", Groups: []string{"secops-ops"}, OrgID: "org-acme",
		IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(15 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	alicePrincipal, orgScope, err := auth.Authenticate(ctx, "oidc", tok, now)
	if err != nil || alicePrincipal.Role != kernel.RoleOperator || orgScope.OrganizationID != "org-acme" || orgScope.IsolationMode != kernel.IsolationCryptographic {
		t.Fatalf("OIDC auth/mapping failed: p=%+v org=%+v err=%v", alicePrincipal, orgScope, err)
	}
	if res, err := k.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{Principal: alicePrincipal, SkillName: "health_probe"}); err != nil || res.Objective.Status != kernel.ObjectiveCompleted {
		t.Fatalf("OIDC-mapped principal ExecuteSkill failed: %v", err)
	}

	// 2. Simulate TOTAL IdP OUTAGE!
	oidc.SetUnavailable(true)
	// 2a. New IdP authentication MUST fail closed with ErrIdPUnavailable!
	if _, _, err := auth.Authenticate(ctx, "oidc", tok, now); !errors.Is(err, kernel.ErrIdPUnavailable) {
		t.Fatalf("expected ErrIdPUnavailable during IdP outage, got %v", err)
	}
	// 2b. Local autonomous operation (uds_peercred) MUST continue working with 0 IdP dependency!
	localAdmin := kernel.Principal{ID: "local-op", TenantID: "default", VerticalID: "secops", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	if res, err := k.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{Principal: localAdmin, SkillName: "health_probe"}); err != nil || res.Objective.Status != kernel.ObjectiveCompleted {
		t.Fatalf("local autonomous operation failed during IdP outage: %v", err)
	}
	// 2c. Audited Break-Glass local access succeeds and records AUDIT_IAM_BREAK_GLASS!
	ch, err := runtime.SignBreakGlassChallenge(bgPriv, runtime.BreakGlassChallenge{
		PrincipalID: "emergency-admin", OrganizationID: "org-acme", TenantID: "default", VerticalID: "secops",
		Reason: "INC-9911 IdP outage emergency access", IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(15 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	bgPrincipal, err := k.AuthenticateBreakGlass(ctx, auth, ch)
	if err != nil || bgPrincipal.Role != kernel.RoleSecurityAdmin || bgPrincipal.AuthMethod != "local_break_glass" {
		t.Fatalf("AuthenticateBreakGlass failed: p=%+v err=%v", bgPrincipal, err)
	}
	audits, err := k.QueryAudit(ctx, kernel.AuditFilter{TenantID: "default", VerticalID: "secops", Kind: kernel.AuditIAMBreakGlass})
	if err != nil || len(audits) != 1 {
		t.Fatalf("expected 1 AuditIAMBreakGlass entry, got %d err=%v", len(audits), err)
	}
}
