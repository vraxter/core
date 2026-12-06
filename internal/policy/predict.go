package policy

import (
	"context"
	"strings"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type forceHITLCtxKey struct{}

// WithForceHITL tags ctx so PolicyGate.Evaluate unconditionally requires HITL
// approval even when a local allow rule matches (enforcing RequireLocalHITL on
// attenuated cross-node delegations).
func WithForceHITL(ctx context.Context) context.Context {
	return context.WithValue(ctx, forceHITLCtxKey{}, true)
}

func isForceHITL(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(forceHITLCtxKey{}).(bool)
	return v
}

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

// EffectiveIdempotencyContract applies conservative policy overrides on top of
// a skill's signed IdempotencyContract. Ephemeral skills and rules declaring
// ForbidAutoRetry unconditionally disable RetrySafe.
func (g *Gate) EffectiveIdempotencyContract(
	tenantID, verticalID, ruleID string,
	trustTier kernel.TrustTier,
	declared kernel.IdempotencyContract,
) kernel.IdempotencyContract {
	eff := declared
	if trustTier == kernel.TrustTierEphemeral {
		eff.RetrySafe = false
		if eff.Mutating {
			eff.RequiresReconciliation = true
		}
	}
	if g == nil {
		return eff
	}
	g.mu.RLock()
	rs := g.verticals[verticalScopeKey(tenantID, verticalID)]
	g.mu.RUnlock()
	if rs != nil && ruleID != "" {
		for _, r := range rs.rules {
			if r.cfg.ID == ruleID && r.cfg.ForbidAutoRetry {
				eff.RetrySafe = false
				break
			}
		}
	}
	return eff
}

// EffectiveFourEyes reports whether requester != approver is enforced for the
// given tenant/vertical and optional matched ruleID.
func (g *Gate) EffectiveFourEyes(tenantID, verticalID, ruleID string) bool {
	if g == nil {
		return false
	}
	g.mu.RLock()
	rs := g.verticals[verticalScopeKey(tenantID, verticalID)]
	g.mu.RUnlock()
	if rs == nil {
		return false
	}
	var ruleOverride *bool
	if ruleID != "" {
		for _, r := range rs.rules {
			if r.cfg.ID == ruleID {
				ruleOverride = r.cfg.FourEyes
				break
			}
		}
	}
	return rs.cfg.Governance.EffectiveFourEyes(ruleOverride)
}

// ComputeContextHashes computes the current three canonical hashes for a target
// list in (tenantID, verticalID) for PlanGate and HITL binding.
func (g *Gate) ComputeContextHashes(tenantID, verticalID string, targets []string) config.ConfigHashes {
	if g == nil {
		return config.ConfigHashes{}
	}
	g.mu.RLock()
	rs := g.verticals[verticalScopeKey(tenantID, verticalID)]
	g.mu.RUnlock()
	if rs == nil {
		return config.ConfigHashes{}
	}
	var digests []config.SkillBindingDigest
	if g.skillDigestLookup != nil {
		for _, t := range targets {
			if d, ok := g.skillDigestLookup(tenantID, verticalID, t); ok {
				digests = append(digests, d)
			}
		}
	}
	execHash, _ := config.ComputeExecutionContextHash(rs.cfg, digests)
	return config.ConfigHashes{
		ConfigHash:           rs.configHash,
		PolicyHash:           rs.policyHash,
		ExecutionContextHash: execHash,
	}
}

func (g *Gate) computeProposalHashes(rs *policyRuleSet, proposal kernel.ActionProposal) config.ConfigHashes {
	var digests []config.SkillBindingDigest
	if proposal.ActionKind == kernel.ActionKindWASMSkill && g.skillDigestLookup != nil {
		if d, ok := g.skillDigestLookup(proposal.TenantID, proposal.VerticalID, proposal.Target); ok {
			digests = append(digests, d)
		}
	}
	execHash, _ := config.ComputeExecutionContextHash(rs.cfg, digests)
	return config.ConfigHashes{
		ConfigHash:           rs.configHash,
		PolicyHash:           rs.policyHash,
		ExecutionContextHash: execHash,
	}
}

func (g *Gate) resolveApprovalChecked(ctx context.Context, req kernel.ApprovalResolution) (kernel.ApprovalResolutionResult, error) {
	if g.hitl == nil {
		return kernel.ApprovalResolutionResult{}, kernel.WrapError(kernel.ErrDenied, "PolicyGate.ResolveApproval", "HITLManager not configured")
	}
	if g.revocationCheck != nil {
		revoked, revErr := g.revocationCheck(ctx, req.Approver.TenantID, req.Approver.VerticalID, kernel.RevocationPrincipal, req.Approver.ID)
		if revErr != nil || revoked {
			return kernel.ApprovalResolutionResult{}, kernel.WrapError(kernel.ErrRevoked, "PolicyGate.ResolveApproval", "approver principal has been revoked")
		}
	}
	if req.Decision == kernel.ApprovalApprove {
		ticket, err := g.hitl.GetApproval(ctx, req.Approver, req.ApprovalID)
		if err == nil {
			if g.revocationCheck != nil && strings.TrimSpace(ticket.RequestedBy) != "" {
				revoked, revErr := g.revocationCheck(ctx, ticket.TenantID, ticket.VerticalID, kernel.RevocationPrincipal, ticket.RequestedBy)
				if revErr != nil || revoked {
					return kernel.ApprovalResolutionResult{}, kernel.WrapError(kernel.ErrRevoked, "PolicyGate.ResolveApproval", "requester principal has been revoked")
				}
			}
			if denyErr := g.checkActiveExplicitDeny(ctx, req.Approver, ticket.Proposal); denyErr != nil {
				return kernel.ApprovalResolutionResult{}, denyErr
			}
			// Four-eyes enforcement: requester cannot self-approve when enabled.
			if g.EffectiveFourEyes(ticket.TenantID, ticket.VerticalID, ticket.RuleID) {
				reqBy := strings.TrimSpace(ticket.RequestedBy)
				appBy := strings.TrimSpace(req.Approver.ID)
				if reqBy != "" && strings.EqualFold(reqBy, appBy) {
					return kernel.ApprovalResolutionResult{}, kernel.WrapError(
						kernel.ErrFourEyesViolation,
						"PolicyGate.ResolveApproval",
						"requester "+reqBy+" cannot approve own HITL ticket under four-eyes governance",
					)
				}
			}
			// Verify policy_hash and execution_context_hash remain unchanged since request.
			cur := g.ComputeContextHashes(ticket.TenantID, ticket.VerticalID, []string{ticket.Proposal.Target})
			if ticket.PolicyHash != "" && cur.PolicyHash != "" &&
				!crypto.ConstantTimeEqual([]byte(ticket.PolicyHash), []byte(cur.PolicyHash)) {
				return kernel.ApprovalResolutionResult{}, kernel.WrapError(
					kernel.ErrApprovalContextChanged,
					"PolicyGate.ResolveApproval",
					"policy_hash changed since approval ticket was created",
				)
			}
			if ticket.ExecutionContextHash != "" && cur.ExecutionContextHash != "" &&
				!crypto.ConstantTimeEqual([]byte(ticket.ExecutionContextHash), []byte(cur.ExecutionContextHash)) {
				return kernel.ApprovalResolutionResult{}, kernel.WrapError(
					kernel.ErrApprovalContextChanged,
					"PolicyGate.ResolveApproval",
					"execution_context_hash changed since approval ticket was created",
				)
			}
			// P2.2 Personal Ed25519 Signed Approval Object verification (strictly separated from mTLS channel).
			if sigErr := g.verifyOptionalSignedApproval(ctx, ticket, req); sigErr != nil {
				return kernel.ApprovalResolutionResult{}, sigErr
			}
		}
	}
	res, err := g.hitl.ResolveApproval(ctx, req)
	return res, err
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

func evaluateConfigChangeDecision(prev, next config.VerticalConfig) ConfigChangeDecision {
	isAirgapDown := prev.Security.AirgapMode && !next.Security.AirgapMode
	if isAirgapDown {
		_, reasons := config.DetectGovernanceDowngrade(prev, next)
		return ConfigChangeDecision{
			Allowed:               true,
			RequireAuditKind:      kernel.AuditAirgapDowngrade,
			IsAirgapDowngrade:     true,
			IsGovernanceDowngrade: true,
			DowngradeReasons:      reasons,
			RequireFailClosedLog:  true,
			Reason:                "security_admin authorized AirgapMode downgrade (fail-closed audit mandatory)",
		}
	}
	if isGovDown, reasons := config.DetectGovernanceDowngrade(prev, next); isGovDown {
		return ConfigChangeDecision{
			Allowed:               true,
			RequireAuditKind:      kernel.AuditGovernanceDowngrade,
			IsGovernanceDowngrade: true,
			DowngradeReasons:      reasons,
			RequireFailClosedLog:  true,
			Reason:                "security_admin authorized effective governance relaxation: " + strings.Join(reasons, "; "),
		}
	}
	return ConfigChangeDecision{
		Allowed:              true,
		RequireAuditKind:     kernel.AuditConfigChanged,
		RequireFailClosedLog: true,
		Reason:               "security_admin authorized runtime configuration update",
	}
}
