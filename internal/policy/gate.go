package policy

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

const defaultEphemeralApprovalTTL = 10 * time.Minute

// TrustTierLookup resolves a loaded WASM skill's verified TrustTier without
// introducing a package dependency from internal/policy to internal/sandbox.
type TrustTierLookup func(tenantID, verticalID, skillName string) (kernel.TrustTier, bool)

// SkillDigestLookup resolves the exact loaded skill version and WASM SHA-256
// for execution_context_hash binding.
type SkillDigestLookup func(tenantID, verticalID, skillName string) (config.SkillBindingDigest, bool)

// ConfigChangeDecision describes the authorization outcome and mandatory
// fail-closed audit event kind required before applying a runtime config change.
type ConfigChangeDecision struct {
	Allowed              bool
	RequireAuditKind     kernel.AuditEventKind
	IsAirgapDowngrade    bool
	IsGovernanceDowngrade bool
	DowngradeReasons     []string
	RequireFailClosedLog bool
	Reason               string
}

// RevocationCheck verifies whether a principal has been revoked (fail-closed).
type RevocationCheck func(ctx context.Context, tenantID, verticalID string, kind kernel.RevocationKind, subject string) (bool, error)

// GateConfig configures the single PolicyGate instance.
type GateConfig struct {
	HITL                *HITLManager
	Limiter             *Limiter
	TrustTierLookup     TrustTierLookup
	SkillDigestLookup   SkillDigestLookup
	RevocationCheck     RevocationCheck
	DefaultEphemeralTTL time.Duration
	Clock               func() time.Time
}

// Gate is the single non-bypassable policy interception point implementing
// kernel.PolicyGate with strict default-deny, precompiled CEL rules, RBAC,
// ephemeral-skill HITL quarantine, and AirgapMode anti-downgrade controls.
type Gate struct {
	hitl                *HITLManager
	limiter             *Limiter
	trustLookup         TrustTierLookup
	skillDigestLookup   SkillDigestLookup
	revocationCheck     RevocationCheck
	defaultEphemeralTTL time.Duration
	clock               func() time.Time

	mu        sync.RWMutex
	verticals map[string]*policyRuleSet
}

// NewGate builds a fail-closed PolicyGate instance.
func NewGate(cfg GateConfig) *Gate {
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	limiter := cfg.Limiter
	if limiter == nil {
		limiter = NewLimiter(clock)
	}
	ephTTL := cfg.DefaultEphemeralTTL
	if ephTTL <= 0 {
		ephTTL = defaultEphemeralApprovalTTL
	}
	return &Gate{
		hitl:                cfg.HITL,
		limiter:             limiter,
		trustLookup:         cfg.TrustTierLookup,
		skillDigestLookup:   cfg.SkillDigestLookup,
		revocationCheck:     cfg.RevocationCheck,
		defaultEphemeralTTL: ephTTL,
		clock:               clock,
		verticals:           make(map[string]*policyRuleSet),
	}
}

// RegisterVertical compiles and registers all CEL policy rules for a vertical
// strictly isolated by (TenantID, VerticalID).
func (g *Gate) RegisterVertical(cfg config.VerticalConfig) error {
	cfg.Normalize()
	if err := kernel.ValidateTenantID(cfg.TenantID); err != nil {
		return err
	}
	if err := kernel.ValidateVerticalID(cfg.VerticalID); err != nil {
		return err
	}
	ruleSet, err := compilePolicyRules(cfg.Security.Policy)
	if err != nil {
		return err
	}
	ruleSet.cfg = cfg
	ruleSet.policyHash, _ = config.ComputePolicyHash(cfg)
	ruleSet.configHash, _ = config.ComputeConfigHash(cfg)
	key := verticalScopeKey(cfg.TenantID, cfg.VerticalID)
	g.mu.Lock()
	g.verticals[key] = ruleSet
	g.mu.Unlock()
	return nil
}

// Evaluate intercepts every ActionProposal (Fast-Path or Cognitive Slow-Path),
// enforcing default-deny, tenant/vertical isolation, CEL predicates, rate/concurrency
// caps, ephemeral-skill HITL quarantine, and persisted HITL ticket issuance.
func (g *Gate) Evaluate(
	ctx context.Context,
	principal kernel.Principal,
	proposal kernel.ActionProposal,
	actionHash string,
) (kernel.PolicyDecision, error) {
	now := g.clock().UTC()
	principal.Normalize()
	proposal.Normalize()

	if err := principal.Validate(); err != nil {
		return denyDecision(proposal, principal, actionHash, "", "invalid principal", now),
			fmt.Errorf("%w: %w", kernel.ErrDenied, err)
	}
	if g.revocationCheck != nil {
		revoked, revErr := g.revocationCheck(ctx, principal.TenantID, principal.VerticalID, kernel.RevocationPrincipal, principal.ID)
		if revErr != nil || revoked {
			return denyDecision(proposal, principal, actionHash, "", "principal revoked", now),
				kernel.WrapError(kernel.ErrDenied, "PolicyGate.Evaluate", fmt.Sprintf("principal %q has been revoked", principal.ID))
		}
	}
	if err := proposal.Validate(); err != nil {
		return denyDecision(proposal, principal, actionHash, "", "invalid proposal", now), err
	}

	// Strict multi-tenant and vertical boundary check.
	if principal.TenantID != proposal.TenantID || principal.VerticalID != proposal.VerticalID {
		return denyDecision(proposal, principal, actionHash, "", "principal scope does not match proposal tenant/vertical", now),
			kernel.WrapError(kernel.ErrDenied, "PolicyGate.Evaluate", "cross-tenant or cross-vertical action denied")
	}

	computedHash, err := ComputeActionHash(proposal)
	if err != nil {
		return denyDecision(proposal, principal, actionHash, "", "canonical hash failed", now), err
	}
	if actionHash != "" && !crypto.ConstantTimeEqual([]byte(actionHash), []byte(computedHash)) {
		return denyDecision(proposal, principal, computedHash, "", "action_hash mismatch", now),
			kernel.WrapError(kernel.ErrApprovalTampered, "PolicyGate.Evaluate", "supplied action_hash does not match canonical proposal")
	}

	g.mu.RLock()
	ruleSet, ok := g.verticals[verticalScopeKey(proposal.TenantID, proposal.VerticalID)]
	g.mu.RUnlock()
	if !ok {
		return denyDecision(proposal, principal, computedHash, "", "no policy registered for tenant/vertical (default deny)", now),
			kernel.WrapError(kernel.ErrDenied, "PolicyGate.Evaluate", "default deny: unregistered tenant/vertical")
	}

	matched, err := ruleSet.match(ctx, principal, proposal)
	if err != nil {
		return denyDecision(proposal, principal, computedHash, "", err.Error(), now), err
	}
	if matched == nil {
		return denyDecision(proposal, principal, computedHash, "", "no matching allow rule (default deny)", now),
			kernel.WrapError(kernel.ErrDenied, "PolicyGate.Evaluate", "default deny: no explicit rule matched")
	}
	if matched.Effect == kernel.EffectDeny {
		return denyDecision(proposal, principal, computedHash, matched.ID, matched.Description, now),
			kernel.WrapError(kernel.ErrDenied, "PolicyGate.Evaluate", "explicitly denied by rule "+matched.ID)
	}

	if err := g.limiter.CheckRate(proposal.TenantID, proposal.VerticalID, proposal.ActionKind, proposal.Target, matched.RateLimit); err != nil {
		return denyDecision(proposal, principal, computedHash, matched.ID, err.Error(), now), err
	}
	if err := g.limiter.CheckConcurrency(proposal.TenantID, proposal.VerticalID, proposal.ActionKind, proposal.Target, matched.MaxConcurrency); err != nil {
		return denyDecision(proposal, principal, computedHash, matched.ID, err.Error(), now), err
	}

	eff := matched.Effect
	ttl := matched.RequireApprovalTTL
	reason := matched.Description

	if isForceHITL(ctx) && eff == kernel.EffectAllow {
		eff = kernel.EffectRequireApproval
		if ttl <= 0 {
			ttl = g.defaultEphemeralTTL
		}
		reason = "delegation require_local_hitl: mandatory local HITL approval required"
	}
	// Quarantine enforcement: ephemeral WASM skills ALWAYS require HITL approval.
	if proposal.ActionKind == kernel.ActionKindWASMSkill && g.trustLookup != nil {
		if tier, found := g.trustLookup(proposal.TenantID, proposal.VerticalID, proposal.Target); found && tier == kernel.TrustTierEphemeral {
			eff = kernel.EffectRequireApproval
			if ttl <= 0 {
				ttl = g.defaultEphemeralTTL
			}
			reason = "ephemeral trust_tier skill quarantined: mandatory HITL approval required"
		}
	}

	decisionUUID, err := uuid.NewV7()
	if err != nil {
		return denyDecision(proposal, principal, computedHash, matched.ID, "UUIDv7 failure", now),
			kernel.WrapError(kernel.ErrCryptoFailure, "PolicyGate.Evaluate", "failed to mint DecisionID")
	}
	decisionID := decisionUUID.String()

	if eff == kernel.EffectRequireApproval {
		if g.hitl == nil {
			return denyDecision(proposal, principal, computedHash, matched.ID, "HITL manager unavailable (fail-closed)", now),
				kernel.WrapError(kernel.ErrDenied, "PolicyGate.Evaluate", "HITL approval required but HITLManager is not configured")
		}
		hashes := g.computeProposalHashes(ruleSet, proposal)
		ticket, err := g.hitl.CreateTicketWithContext(ctx, decisionID, matched.ID, principal.ID, reason, proposal, computedHash, hashes, ttl)
		if err != nil {
			return denyDecision(proposal, principal, computedHash, matched.ID, "HITL ticket persistence failed", now), err
		}
		return kernel.PolicyDecision{
			DecisionID:       decisionID,
			TenantID:         proposal.TenantID,
			VerticalID:       proposal.VerticalID,
			PrincipalID:      principal.ID,
			Effect:           kernel.EffectRequireApproval,
			Allowed:          false,
			RequiresApproval: true,
			ApprovalID:       ticket.ApprovalID,
			ActionHash:       computedHash,
			RuleID:           matched.ID,
			Reason:           reason,
			DecidedAt:        now,
		}, kernel.WrapError(kernel.ErrApprovalRequired, "PolicyGate.Evaluate", "approval ticket "+ticket.ApprovalID)
	}

	return kernel.PolicyDecision{
		DecisionID:  decisionID,
		TenantID:    proposal.TenantID,
		VerticalID:  proposal.VerticalID,
		PrincipalID: principal.ID,
		Effect:      kernel.EffectAllow,
		Allowed:     true,
		ActionHash:  computedHash,
		RuleID:      matched.ID,
		Reason:      reason,
		DecidedAt:   now,
	}, nil
}

// AcquireExecutionSlot reserves an in-flight concurrency slot in Limiter for
// the matched policy rule so parallel OODA branches cannot exceed MaxConcurrency.
func (g *Gate) AcquireExecutionSlot(decision kernel.PolicyDecision, proposal kernel.ActionProposal) (func(), error) {
	if g == nil || g.limiter == nil || decision.RuleID == "" {
		return func() {}, nil
	}
	g.mu.RLock()
	rs := g.verticals[verticalScopeKey(proposal.TenantID, proposal.VerticalID)]
	g.mu.RUnlock()
	if rs == nil {
		return func() {}, nil
	}
	for _, r := range rs.rules {
		if r.cfg.ID == decision.RuleID {
			return g.limiter.AcquireConcurrency(proposal.TenantID, proposal.VerticalID, proposal.ActionKind, proposal.Target, r.cfg.MaxConcurrency)
		}
	}
	return func() {}, nil
}

// AuthorizeConfigChange enforces security_admin RBAC and AirgapMode anti-downgrade
// invariants for runtime configuration mutations (used by ConfigService).
func (g *Gate) AuthorizeConfigChange(principal kernel.Principal, prev, next config.VerticalConfig) (ConfigChangeDecision, error) {
	principal.Normalize()
	prev.Normalize()
	next.Normalize()
	if err := principal.Validate(); err != nil {
		return ConfigChangeDecision{}, fmt.Errorf("%w: %w", kernel.ErrPermissionDenied, kernel.WrapError(kernel.ErrDenied, "PolicyGate.AuthorizeConfigChange", err.Error()))
	}
	if principal.TenantID != prev.TenantID || principal.VerticalID != prev.VerticalID {
		return ConfigChangeDecision{}, fmt.Errorf("%w: %w", kernel.ErrPermissionDenied, kernel.WrapError(kernel.ErrDenied, "PolicyGate.AuthorizeConfigChange", "principal scope does not match target vertical"))
	}
	if !principal.Role.CanManageConfig() {
		return ConfigChangeDecision{}, fmt.Errorf("%w: %w", kernel.ErrPermissionDenied, kernel.WrapError(kernel.ErrDenied, "PolicyGate.AuthorizeConfigChange", "configuration changes require security_admin role"))
	}
	if err := config.ValidateAirgapDowngrade(principal, prev, next); err != nil {
		return ConfigChangeDecision{}, fmt.Errorf("%w: %w", kernel.ErrDenied, err)
	}
	if err := config.Validate(next); err != nil {
		return ConfigChangeDecision{}, err
	}
	return evaluateConfigChangeDecision(prev, next), nil
}

// AcquireConcurrency reserves an in-flight execution slot on the Gate's Limiter.
func (g *Gate) AcquireConcurrency(tenantID, verticalID string, kind kernel.ActionKind, target string, maxConcurrency int) (func(), error) {
	return g.limiter.AcquireConcurrency(kernel.NormalizeTenantID(tenantID), strings.TrimSpace(verticalID), kind, target, maxConcurrency)
}

// ResolveApproval delegates cryptographic HITL ticket resolution to HITLManager
// after re-evaluating active EffectDeny rules on the target proposal.
func (g *Gate) ResolveApproval(ctx context.Context, req kernel.ApprovalResolution) (kernel.ApprovalResolutionResult, error) {
	return g.resolveApprovalChecked(ctx, req)
}

// GetApproval delegates scoped HITL ticket retrieval to HITLManager.
func (g *Gate) GetApproval(ctx context.Context, principal kernel.Principal, approvalID string) (kernel.ApprovalTicket, error) {
	if g.hitl == nil {
		return kernel.ApprovalTicket{}, kernel.WrapError(kernel.ErrDenied, "PolicyGate.GetApproval", "HITLManager not configured")
	}
	return g.hitl.GetApproval(ctx, principal, approvalID)
}

// ListPendingApprovals delegates scoped HITL listing to HITLManager.
func (g *Gate) ListPendingApprovals(ctx context.Context, principal kernel.Principal, tenantID, verticalID string) ([]kernel.ApprovalTicket, error) {
	if g.hitl == nil {
		return nil, kernel.WrapError(kernel.ErrDenied, "PolicyGate.ListPendingApprovals", "HITLManager not configured")
	}
	return g.hitl.ListPendingApprovals(ctx, principal, tenantID, verticalID)
}

func denyDecision(prop kernel.ActionProposal, p kernel.Principal, hash, ruleID, reason string, now time.Time) kernel.PolicyDecision {
	return kernel.PolicyDecision{
		TenantID:    prop.TenantID,
		VerticalID:  prop.VerticalID,
		PrincipalID: p.ID,
		Effect:      kernel.EffectDeny,
		Allowed:     false,
		ActionHash:  hash,
		RuleID:      ruleID,
		Reason:      reason,
		DecidedAt:   now,
	}
}

func verticalScopeKey(tenantID, verticalID string) string {
	return kernel.NormalizeTenantID(tenantID) + "|" + strings.TrimSpace(verticalID)
}
