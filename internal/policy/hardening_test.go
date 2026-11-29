package policy_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/vraxter/core/internal/policy"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

func TestHardeningHITLPreservesRuleIDAndEnforcesMaxConcurrency(t *testing.T) {
	ctx := context.Background()
	env := newTestPolicyEnv(t, nil)

	cfg := sampleVerticalCfg("acme", "sentinel")
	cfg.Security.Policy.Rules = []config.PolicyRuleConfig{
		{
			ID:                 "rule-hitl-conc-1",
			Effect:             kernel.EffectRequireApproval,
			AllowedRoles:       []kernel.Role{kernel.RoleOperator},
			ActionKinds:        []kernel.ActionKind{kernel.ActionKindNativeActuator},
			Targets:            []string{"rotate-keys"},
			RequireApprovalTTL: 5 * time.Minute,
			MaxConcurrency:     1,
		},
	}
	if err := env.gate.RegisterVertical(cfg); err != nil {
		t.Fatal(err)
	}

	op := kernel.Principal{ID: "alice", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator, AuthMethod: "mtls"}
	prop := kernel.ActionProposal{
		ProposalID: "p-conc-1", TenantID: "acme", VerticalID: "sentinel",
		Origin: kernel.OriginFastPath, ActionKind: kernel.ActionKindNativeActuator,
		Target: "rotate-keys", Parameters: json.RawMessage(`{"k":"v"}`),
	}
	dec, err := env.gate.Evaluate(ctx, op, prop, "")
	if !errors.Is(err, kernel.ErrApprovalRequired) || dec.RuleID != "rule-hitl-conc-1" {
		t.Fatalf("expected ErrApprovalRequired with rule-hitl-conc-1, got dec=%+v err=%v", dec, err)
	}
	ticket, err := env.gate.GetApproval(ctx, op, dec.ApprovalID)
	if err != nil || ticket.RuleID != "rule-hitl-conc-1" {
		t.Fatalf("expected persisted ticket RuleID=rule-hitl-conc-1, got %+v err=%v", ticket, err)
	}

	res, err := env.gate.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: ticket.ApprovalID, TenantID: "acme", VerticalID: "sentinel",
		Nonce: ticket.Nonce, Decision: kernel.ApprovalApprove, Approver: op, Reason: "ok",
	})
	if err != nil || res.PolicyDecision == nil || res.PolicyDecision.RuleID != "rule-hitl-conc-1" {
		t.Fatalf("resolved PolicyDecision lost original RuleID: res=%+v err=%v", res, err)
	}

	// AcquireExecutionSlot must enforce MaxConcurrency=1 from the preserved RuleID!
	release, err := env.gate.AcquireExecutionSlot(*res.PolicyDecision, prop)
	if err != nil {
		t.Fatalf("first AcquireExecutionSlot failed: %v", err)
	}
	defer release()
	if _, err := env.gate.AcquireExecutionSlot(*res.PolicyDecision, prop); !errors.Is(err, kernel.ErrConcurrencyLimit) {
		t.Fatalf("second concurrent HITL execution must fail with ErrConcurrencyLimit, got %v", err)
	}

	_ = policy.ComputeActionHash
}
