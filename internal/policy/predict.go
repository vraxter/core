package policy

import (
	"context"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// ValidateVertical validates tenant/vertical identifiers and compiles all CEL
// policy rules without mutating active Gate state (used by hot-reload before audit).
func (g *Gate) ValidateVertical(cfg config.VerticalConfig) error {
	cfg.Normalize()
	if err := kernel.ValidateTenantID(cfg.TenantID); err != nil {
		return err
	}
	if err := kernel.ValidateVerticalID(cfg.VerticalID); err != nil {
		return err
	}
	_, err := compilePolicyRules(cfg.Security.Policy)
	return err
}

// PredictRequiresHITL reports whether proposal would require human-in-the-loop
// approval under the registered policy rules or ephemeral skill quarantine,
// without mutating limiter state or persisting an approval ticket.
func (g *Gate) PredictRequiresHITL(ctx context.Context, principal kernel.Principal, proposal kernel.ActionProposal) bool {
	if g == nil {
		return false
	}
	principal.Normalize()
	proposal.Normalize()
	if proposal.ActionKind == kernel.ActionKindWASMSkill && g.trustLookup != nil {
		if tier, found := g.trustLookup(proposal.TenantID, proposal.VerticalID, proposal.Target); found && tier == kernel.TrustTierEphemeral {
			return true
		}
	}
	g.mu.RLock()
	rs := g.verticals[verticalScopeKey(proposal.TenantID, proposal.VerticalID)]
	g.mu.RUnlock()
	if rs == nil {
		return false
	}
	matched, err := rs.match(ctx, principal, proposal)
	if err != nil || matched == nil {
		return false
	}
	return matched.Effect == kernel.EffectRequireApproval
}

func (g *Gate) resolveApprovalChecked(ctx context.Context, req kernel.ApprovalResolution) (kernel.ApprovalResolutionResult, error) {
	if g.hitl == nil {
		return kernel.ApprovalResolutionResult{}, kernel.WrapError(kernel.ErrDenied, "PolicyGate.ResolveApproval", "HITLManager not configured")
	}
	if req.Decision == kernel.ApprovalApprove {
		ticket, err := g.hitl.GetApproval(ctx, req.Approver, req.ApprovalID)
		if err == nil {
			if denyErr := g.checkActiveExplicitDeny(ctx, req.Approver, ticket.Proposal); denyErr != nil {
				return kernel.ApprovalResolutionResult{}, denyErr
			}
		}
	}
	return g.hitl.ResolveApproval(ctx, req)
}

func (g *Gate) checkActiveExplicitDeny(ctx context.Context, approver kernel.Principal, proposal kernel.ActionProposal) error {
	approver.Normalize()
	proposal.Normalize()
	g.mu.RLock()
	rs := g.verticals[verticalScopeKey(proposal.TenantID, proposal.VerticalID)]
	g.mu.RUnlock()
	if rs == nil {
		return nil
	}
	matched, err := rs.match(ctx, approver, proposal)
	if err != nil {
		return err
	}
	if matched != nil && matched.Effect == kernel.EffectDeny {
		return kernel.WrapError(kernel.ErrPolicyDenied, "PolicyGate.ResolveApproval", "approval blocked by active deny rule "+matched.ID)
	}
	return nil
}
