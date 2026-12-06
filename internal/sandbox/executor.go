package sandbox

import (
	"context"
	"strings"

	"github.com/vraxter/core/pkg/kernel"
)

// Executor adapts Runtime to the kernel.ActionExecutor interface, strictly
// refusing execution unless a valid PolicyDecision authorizes the exact scope.
type Executor struct {
	runtime *Runtime
}

// NewExecutor wraps a verified WASM sandbox Runtime as a kernel.ActionExecutor.
func NewExecutor(rt *Runtime) (*Executor, error) {
	if rt == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewExecutor", "sandbox runtime is required")
	}
	return &Executor{runtime: rt}, nil
}

// Kind returns kernel.ActionKindWASMSkill.
func (e *Executor) Kind() kernel.ActionKind {
	return kernel.ActionKindWASMSkill
}

// Execute enforces the non-bypassable PolicyDecision check and runs the skill.
func (e *Executor) Execute(ctx context.Context, decision kernel.PolicyDecision, proposal kernel.ActionProposal) (kernel.ActionResult, error) {
	proposal.Normalize()
	if err := proposal.Validate(); err != nil {
		return kernel.ActionResult{}, err
	}
	if !decision.Allowed || strings.TrimSpace(decision.DecisionID) == "" {
		return kernel.ActionResult{}, kernel.WrapError(kernel.ErrPolicyDenied, "sandbox.Executor.Execute", "valid PolicyDecision is mandatory before WASM execution")
	}
	if decision.TenantID != proposal.TenantID || decision.VerticalID != proposal.VerticalID {
		return kernel.ActionResult{}, kernel.WrapError(kernel.ErrPolicyDenied, "sandbox.Executor.Execute", "PolicyDecision scope does not match ActionProposal")
	}

	if executionPrincipalFromCtx(ctx).principalID == "" && strings.TrimSpace(decision.PrincipalID) != "" {
		ctx = WithExecutionPrincipal(ctx, decision.PrincipalID, "")
	}
	res, err := e.runtime.Invoke(ctx, proposal.TenantID, proposal.VerticalID, proposal.Target, proposal.Parameters)
	res.ProposalID = proposal.ProposalID
	res.DecisionID = decision.DecisionID
	res.ApprovalID = decision.ApprovalID
	return res, err
}
