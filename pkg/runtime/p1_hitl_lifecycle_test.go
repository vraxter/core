package runtime_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

func TestP1_HITLLifecycle_ExpiryReconcilesAndResolutionAutoResumes(t *testing.T) {
	ctx := context.Background()
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	skill := makeSignedP1Skill(t, skillPriv, "mut-dispatch", `{"dispatched":true}`, "", kernel.IdempotencyContract{RetrySafe: true})
	rules := []config.PolicyRuleConfig{
		{
			ID:                 "hitl-short-ttl",
			Effect:             kernel.EffectRequireApproval,
			ActionKinds:        []kernel.ActionKind{kernel.ActionKindWASMSkill},
			Targets:            []string{"mut-dispatch"},
			RequireApprovalTTL: 150 * time.Millisecond,
		},
	}
	cfg := baseP1Config(skillPub, rules, config.ProfileDev)
	k := buildP1Kernel(t, t.TempDir(), masterKey, auditPriv, cfg, []kernel.SkillBundle{skill}, nil)
	defer func() { _ = k.Stop(ctx) }()

	alice := kernel.Principal{ID: "alice", TenantID: "default", VerticalID: "secops", Role: kernel.RoleSecurityAdmin}
	bob := kernel.Principal{ID: "bob", TenantID: "default", VerticalID: "secops", Role: kernel.RoleSecurityAdmin}

	// 1. Expired HITL ticket MUST reconcile paused_hitl -> failed (no zombie objective!).
	resExp, err := k.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{
		Principal: alice,
		SkillName: "mut-dispatch",
	})
	if err != nil {
		t.Fatalf("ExecuteSkill(expiry): %v", err)
	}
	if resExp.Objective.Status != kernel.ObjectivePausedHITL {
		t.Fatalf("expected paused_hitl, got %s", resExp.Objective.Status)
	}
	time.Sleep(250 * time.Millisecond)

	gotExp, err := k.GetObjective(ctx, alice, resExp.Objective.ObjectiveID)
	if err != nil {
		t.Fatalf("GetObjective after expiry: %v", err)
	}
	if gotExp.Objective.Status != kernel.ObjectiveFailed || !strings.Contains(gotExp.Objective.FailureReason, "expired") {
		t.Fatalf("expected expired HITL objective to reconcile to failed, got status=%s reason=%q",
			gotExp.Objective.Status, gotExp.Objective.FailureReason)
	}

	// 2. Approving a HITL ticket MUST auto-resume the paused objective to completed.
	rulesLong := []config.PolicyRuleConfig{
		{
			ID:                 "hitl-long-ttl",
			Effect:             kernel.EffectRequireApproval,
			ActionKinds:        []kernel.ActionKind{kernel.ActionKindWASMSkill},
			Targets:            []string{"mut-dispatch"},
			RequireApprovalTTL: 10 * time.Minute,
		},
	}
	cfg2 := baseP1Config(skillPub, rulesLong, config.ProfileDev)
	k2 := buildP1Kernel(t, t.TempDir(), masterKey, auditPriv, cfg2, []kernel.SkillBundle{skill}, nil)
	defer func() { _ = k2.Stop(ctx) }()

	resApp, err := k2.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{Principal: alice, SkillName: "mut-dispatch"})
	if err != nil || resApp.Objective.Status != kernel.ObjectivePausedHITL {
		t.Fatalf("ExecuteSkill(approve): status=%s err=%v", resApp.Objective.Status, err)
	}
	pending, err := k2.ListPendingApprovals(ctx, alice, "default", "secops")
	if err != nil || len(pending) != 1 {
		t.Fatalf("expected 1 pending ticket, got %d err=%v", len(pending), err)
	}
	if _, _, err := k2.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: pending[0].ApprovalID,
		TenantID:   "default",
		VerticalID: "secops",
		Nonce:      pending[0].Nonce,
		Decision:   kernel.ApprovalApprove,
		Approver:   bob,
		Reason:     "approved in test",
	}); err != nil {
		t.Fatalf("ResolveApproval(approve): %v", err)
	}
	gotApp, err := k2.GetObjective(ctx, alice, resApp.Objective.ObjectiveID)
	if err != nil {
		t.Fatalf("GetObjective after approve: %v", err)
	}
	if gotApp.Objective.Status != kernel.ObjectiveCompleted {
		t.Fatalf("expected auto-resumed objective status=completed, got %s (err=%q)", gotApp.Objective.Status, gotApp.Objective.FailureReason)
	}

	// 3. Rejecting a HITL ticket MUST auto-transition the paused objective to failed.
	resRej, err := k2.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{Principal: alice, SkillName: "mut-dispatch"})
	if err != nil || resRej.Objective.Status != kernel.ObjectivePausedHITL {
		t.Fatalf("ExecuteSkill(reject): status=%s err=%v", resRej.Objective.Status, err)
	}
	pending2, err := k2.ListPendingApprovals(ctx, alice, "default", "secops")
	if err != nil || len(pending2) != 1 {
		t.Fatalf("expected 1 pending ticket for reject, got %d err=%v", len(pending2), err)
	}
	if _, _, err := k2.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: pending2[0].ApprovalID,
		TenantID:   "default",
		VerticalID: "secops",
		Nonce:      pending2[0].Nonce,
		Decision:   kernel.ApprovalReject,
		Approver:   bob,
		Reason:     "rejected in test",
	}); err != nil {
		t.Fatalf("ResolveApproval(reject): %v", err)
	}
	gotRej, err := k2.GetObjective(ctx, alice, resRej.Objective.ObjectiveID)
	if err != nil {
		t.Fatalf("GetObjective after reject: %v", err)
	}
	if gotRej.Objective.Status != kernel.ObjectiveFailed {
		t.Fatalf("expected rejected HITL objective status=failed, got %s", gotRej.Objective.Status)
	}
}
