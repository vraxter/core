package config

import (
	"fmt"
	"slices"
	"strings"

	"github.com/vraxter/core/pkg/kernel"
)

// OperationalProfile defines the baseline governance posture of a Vraxter node.
// A service-level floor (--profile / VRAXTER_PROFILE) prevents YAML downgrades
// against misconfiguration, limited-privilege admins, and accidental regressions
// during updates (it is not a boundary against a full root adversary controlling
// the host, service unit, and config_admin.key).
type OperationalProfile string

const (
	ProfileDev            OperationalProfile = "dev"
	ProfileSingleOperator OperationalProfile = "single_operator"
	ProfileProduction     OperationalProfile = "production"
)

// Valid reports whether p is a recognized OperationalProfile.
func (p OperationalProfile) Valid() bool {
	switch p {
	case "", ProfileDev, ProfileSingleOperator, ProfileProduction:
		return true
	default:
		return false
	}
}

func (p OperationalProfile) rank() int {
	switch p {
	case ProfileProduction:
		return 3
	case ProfileSingleOperator:
		return 2
	default:
		return 1
	}
}

// EffectiveProfile returns p normalized, defaulting empty to ProfileDev.
func (p OperationalProfile) Effective() OperationalProfile {
	if p == "" {
		return ProfileDev
	}
	return p
}

// FourEyesEnforcement controls whether four-eyes approval is optional or mandatory.
type FourEyesEnforcement string

const (
	FourEyesOptional  FourEyesEnforcement = "optional"
	FourEyesMandatory FourEyesEnforcement = "mandatory"
)

// FourEyesConfig controls requester != approver enforcement on HITL/PlanGate.
type FourEyesConfig struct {
	Enabled         bool                `json:"enabled" yaml:"enabled"`
	Enforcement     FourEyesEnforcement `json:"enforcement,omitempty" yaml:"enforcement,omitempty"`
	ExceptionReason string              `json:"exception_reason,omitempty" yaml:"exception_reason,omitempty"`
}

// ApprovalGovernanceConfig groups approval-time governance controls.
type ApprovalGovernanceConfig struct {
	FourEyes FourEyesConfig `json:"four_eyes,omitempty" yaml:"four_eyes,omitempty"`
}

// GovernanceConfig defines node-wide operational profile and approval governance.
type GovernanceConfig struct {
	Profile  OperationalProfile       `json:"profile,omitempty" yaml:"profile,omitempty"`
	Approval ApprovalGovernanceConfig `json:"approval,omitempty" yaml:"approval,omitempty"`
}

// EffectiveFourEyes reports whether four-eyes (requester != approver) is active
// for a rule (or plan) given node governance and optional per-rule override.
func (g GovernanceConfig) EffectiveFourEyes(ruleOverride *bool) bool {
	if g.Profile == ProfileProduction {
		if g.Approval.FourEyes.Enforcement == FourEyesMandatory || g.Approval.FourEyes.Enabled {
			return true
		}
	}
	if ruleOverride != nil {
		if g.Approval.FourEyes.Enforcement == FourEyesMandatory && g.Approval.FourEyes.Enabled {
			return true
		}
		return *ruleOverride
	}
	return g.Approval.FourEyes.Enabled
}

// ValidateGovernance enforces structural invariants on GovernanceConfig.
func validateGovernance(g GovernanceConfig) error {
	if !g.Profile.Valid() {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateGovernance", "invalid governance.profile: "+string(g.Profile))
	}
	fe := g.Approval.FourEyes
	if fe.Enforcement != "" && fe.Enforcement != FourEyesOptional && fe.Enforcement != FourEyesMandatory {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateGovernance", "invalid four_eyes.enforcement: "+string(fe.Enforcement))
	}
	if fe.Enforcement == FourEyesMandatory && !fe.Enabled {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateGovernance", "four_eyes.enforcement=mandatory requires four_eyes.enabled=true")
	}
	if g.Profile == ProfileProduction {
		if !fe.Enabled || fe.Enforcement != FourEyesMandatory {
			return kernel.WrapError(
				kernel.ErrGovernanceDowngrade,
				"validateGovernance",
				"production profile requires governance.approval.four_eyes.enabled=true and enforcement=mandatory",
			)
		}
	}
	return nil
}

// ValidateProfileFloor enforces a service-level minimum governance floor
// configured outside config.yaml (e.g. systemd --profile production).
func ValidateProfileFloor(floor OperationalProfile, cfg VerticalConfig) error {
	if floor == "" {
		return nil
	}
	if !floor.Valid() {
		return kernel.WrapError(kernel.ErrInvalidConfig, "ValidateProfileFloor", "invalid service profile floor: "+string(floor))
	}
	eff := cfg.Governance.Profile.Effective()
	if eff.rank() < floor.rank() {
		return kernel.WrapError(
			kernel.ErrGovernanceDowngrade,
			"ValidateProfileFloor",
			fmt.Sprintf("config profile %q is below service floor %q", eff, floor),
		)
	}
	if floor == ProfileProduction {
		fe := cfg.Governance.Approval.FourEyes
		if !fe.Enabled || fe.Enforcement != FourEyesMandatory {
			return kernel.WrapError(
				kernel.ErrGovernanceDowngrade,
				"ValidateProfileFloor",
				"service floor production requires mandatory four_eyes enabled in config",
			)
		}
	}
	return nil
}

// DetectGovernanceDowngrade conservatively compares the effective governance
// posture of prev vs next across profiles, four-eyes, approvals, deny rules,
// CEL expressions, RBAC bindings, signing/trust keys, network, and sandbox limits.
func DetectGovernanceDowngrade(prev, next VerticalConfig) (bool, []string) {
	var reasons []string
	if next.Governance.Profile.Effective().rank() < prev.Governance.Profile.Effective().rank() {
		reasons = append(reasons, fmt.Sprintf("profile downgraded %s->%s", prev.Governance.Profile.Effective(), next.Governance.Profile.Effective()))
	}
	if prev.Governance.Approval.FourEyes.Enabled && !next.Governance.Approval.FourEyes.Enabled {
		reasons = append(reasons, "four_eyes disabled")
	}
	if prev.Governance.Approval.FourEyes.Enforcement == FourEyesMandatory && next.Governance.Approval.FourEyes.Enforcement != FourEyesMandatory {
		reasons = append(reasons, "four_eyes enforcement relaxed from mandatory")
	}
	if prev.Security.AirgapMode && !next.Security.AirgapMode {
		reasons = append(reasons, "airgap_mode disabled")
	}
	if prev.Security.RequireSignedConfig && !next.Security.RequireSignedConfig {
		reasons = append(reasons, "require_signed_config disabled")
	}
	reasons = append(reasons, detectPolicyDowngrades(prev.Security.Policy.Rules, next.Security.Policy.Rules)...)
	reasons = append(reasons, detectRBACDowngrades(prev.Security.RBAC.Bindings, next.Security.RBAC.Bindings)...)
	reasons = append(reasons, detectTrustNetworkDowngrades(prev, next)...)
	return len(reasons) > 0, reasons
}

func detectPolicyDowngrades(prevRules, nextRules []PolicyRuleConfig) []string {
	var reasons []string
	nextByID := make(map[string]PolicyRuleConfig, len(nextRules))
	for _, r := range nextRules {
		nextByID[r.ID] = r
	}
	prevByID := make(map[string]PolicyRuleConfig, len(prevRules))
	for _, r := range prevRules {
		prevByID[r.ID] = r
	}
	for _, pr := range prevRules {
		nr, ok := nextByID[pr.ID]
		if !ok {
			if pr.Effect == kernel.EffectDeny || pr.Effect == kernel.EffectRequireApproval {
				reasons = append(reasons, fmt.Sprintf("protective rule %q (%s) removed", pr.ID, pr.Effect))
			}
			continue
		}
		if pr.Effect == kernel.EffectDeny && nr.Effect != kernel.EffectDeny {
			reasons = append(reasons, fmt.Sprintf("deny rule %q relaxed to %s", pr.ID, nr.Effect))
		}
		if pr.Effect == kernel.EffectRequireApproval && nr.Effect == kernel.EffectAllow {
			reasons = append(reasons, fmt.Sprintf("approval rule %q relaxed to allow", pr.ID))
		}
		if (pr.Effect == kernel.EffectDeny || pr.Effect == kernel.EffectRequireApproval) &&
			strings.TrimSpace(pr.CELExpression) != strings.TrimSpace(nr.CELExpression) {
			reasons = append(reasons, fmt.Sprintf("protective rule %q cel_expression modified", pr.ID))
		}
		if pr.FourEyes != nil && *pr.FourEyes && (nr.FourEyes == nil || !*nr.FourEyes) {
			reasons = append(reasons, fmt.Sprintf("rule %q four_eyes relaxed", pr.ID))
		}
		if pr.ForbidAutoRetry && !nr.ForbidAutoRetry {
			reasons = append(reasons, fmt.Sprintf("rule %q forbid_auto_retry relaxed", pr.ID))
		}
		if pr.RequireApprovalTTL > 0 && nr.RequireApprovalTTL > pr.RequireApprovalTTL {
			reasons = append(reasons, fmt.Sprintf("rule %q approval TTL widened", pr.ID))
		}
	}
	for _, nr := range nextRules {
		if _, existed := prevByID[nr.ID]; !existed && nr.Effect == kernel.EffectAllow {
			reasons = append(reasons, fmt.Sprintf("new allow rule %q added", nr.ID))
		}
	}
	return reasons
}

func detectRBACDowngrades(prevB, nextB []RoleBinding) []string {
	var reasons []string
	roleRank := func(r kernel.Role) int {
		switch r {
		case kernel.RoleSecurityAdmin:
			return 3
		case kernel.RoleOperator:
			return 2
		case kernel.RoleViewer:
			return 1
		default:
			return 0
		}
	}
	prevMap := make(map[string]kernel.Role, len(prevB))
	for _, b := range prevB {
		prevMap[b.TenantID+"|"+b.VerticalID+"|"+b.PrincipalID] = b.Role
	}
	for _, b := range nextB {
		k := b.TenantID + "|" + b.VerticalID + "|" + b.PrincipalID
		if prevRole, ok := prevMap[k]; !ok {
			if roleRank(b.Role) >= 2 {
				reasons = append(reasons, fmt.Sprintf("privileged principal %q (%s) added", b.PrincipalID, b.Role))
			}
		} else if roleRank(b.Role) > roleRank(prevRole) {
			reasons = append(reasons, fmt.Sprintf("principal %q escalated %s->%s", b.PrincipalID, prevRole, b.Role))
		}
	}
	return reasons
}

func detectTrustNetworkDowngrades(prev, next VerticalConfig) []string {
	var reasons []string
	for _, k := range next.Security.TrustedConfigPubKeys {
		if !slices.Contains(prev.Security.TrustedConfigPubKeys, k) {
			reasons = append(reasons, "new trusted_config_pub_key added")
			break
		}
	}
	for _, k := range next.Security.TrustedSkillPubKeys {
		if !slices.Contains(prev.Security.TrustedSkillPubKeys, k) {
			reasons = append(reasons, "new trusted_skill_pub_key added")
			break
		}
	}
	if prev.Security.Network.DefaultMode == kernel.NetworkModeNone && next.Security.Network.DefaultMode != kernel.NetworkModeNone {
		reasons = append(reasons, "network default_mode relaxed from none")
	}
	if len(next.Security.Network.AllowedDomains) > len(prev.Security.Network.AllowedDomains) ||
		len(next.Security.Network.AllowedCIDRs) > len(prev.Security.Network.AllowedCIDRs) ||
		len(next.Security.Network.PinnedLocal) > len(prev.Security.Network.PinnedLocal) {
		reasons = append(reasons, "network allowlist/pinned_local widened")
	}
	pl, nl := prev.DefaultSandboxLimits, next.DefaultSandboxLimits
	if nl.MaxFuel > pl.MaxFuel || nl.MaxMemoryPages > pl.MaxMemoryPages || nl.MaxDiskBytes > pl.MaxDiskBytes {
		reasons = append(reasons, "default_sandbox_limits widened")
	}
	return reasons
}
