package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"

	"github.com/vraxter/core/internal/netshield"
	"github.com/vraxter/core/internal/ooda"
	"github.com/vraxter/core/internal/sandbox"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// UpdateConfig enforces security_admin RBAC and AirgapMode anti-downgrade
// authorization, rejects non-hot-reloadable structural mutations explicitly
// with audit records, commits AUDIT_AIRGAP_DOWNGRADE or AUDIT_CONFIG_CHANGED
// fail-closed BEFORE mutating any subsystem, and atomically propagates changes
// to PolicyGate, RuleEngine, ExecutionPipeline, WASM Verifier, RBAC lookup,
// and Cognitive decider/budgets.
func (k *Kernel) UpdateConfig(ctx context.Context, principal kernel.Principal, nextCfg config.VerticalConfig) error {
	k.cfgMu.Lock()
	defer k.cfgMu.Unlock()

	prev := k.cfg
	principal.Normalize()
	nextCfg.Normalize()

	dec, authErr := k.gate.AuthorizeConfigChange(principal, prev, nextCfg)
	if authErr != nil {
		return k.auditRejectedConfigChange(ctx, prev, principal, "unauthorized UpdateConfig attempt rejected: "+authErr.Error(), authErr)
	}

	if reloadErr := validateHotReloadableDiff(prev, nextCfg); reloadErr != nil {
		return k.auditRejectedConfigChange(ctx, prev, principal, "non-hot-reloadable UpdateConfig rejected: "+reloadErr.Error(), reloadErr)
	}
	if floorErr := config.ValidateProfileFloor(k.profileFloor, nextCfg); floorErr != nil {
		return k.auditRejectedConfigChange(ctx, prev, principal, "UpdateConfig rejected by service profile floor: "+floorErr.Error(), floorErr)
	}

	nextCorpKeys, err := resolveSkillKeys(nextCfg.Security.TrustedSkillPubKeys, k.corporateSkillKeys)
	if err != nil {
		return err
	}
	nextDecider, err := buildCognitiveDeciderFor(nextCfg, k.customDecider, k.secretStore, k.clock)
	if err != nil {
		return err
	}
	// Pre-compile and validate CEL policy & fast-path rules BEFORE committing
	// AUDIT_CONFIG_CHANGED so invalid CEL never leaves a false audit record.
	if err := k.gate.ValidateVertical(nextCfg); err != nil {
		return err
	}
	if err := k.ruleEngine.ValidateRules(nextCfg.TenantID, nextCfg.VerticalID, nextCfg.FastPathRules); err != nil {
		return err
	}

	// FAIL-CLOSED AUDIT-BEFORE-ACT GATE: forensic entry MUST commit before applying config!
	nextHashes, _ := config.ComputeHashes(nextCfg, nil)
	auditPayload, _ := json.Marshal(map[string]any{
		"prev_airgap_mode":         prev.Security.AirgapMode,
		"next_airgap_mode":         nextCfg.Security.AirgapMode,
		"is_downgrade":             dec.IsAirgapDowngrade,
		"is_governance_downgrade":  dec.IsGovernanceDowngrade,
		"downgrade_reasons":        dec.DowngradeReasons,
		"next_config_hash":         nextHashes.ConfigHash,
		"next_policy_hash":         nextHashes.PolicyHash,
		"next_execution_ctx_hash":  nextHashes.ExecutionContextHash,
	})
	if _, auditErr := k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:             prev.TenantID,
		VerticalID:           prev.VerticalID,
		PrincipalID:          principal.ID,
		PrincipalRole:        principal.Role,
		Kind:                 dec.RequireAuditKind,
		ConfigHash:           nextHashes.ConfigHash,
		PolicyHash:           nextHashes.PolicyHash,
		ExecutionContextHash: nextHashes.ExecutionContextHash,
		KernelVersion:        k.kernelVersion,
		Summary:              dec.Reason,
		Payload:              auditPayload,
	}); auditErr != nil {
		return kernel.WrapError(kernel.ErrAuditFailure, "Kernel.UpdateConfig", auditErr.Error())
	}

	if err := k.gate.RegisterVertical(nextCfg); err != nil {
		return err
	}
	if err := k.ruleEngine.RegisterVertical(nextCfg.TenantID, nextCfg.VerticalID, nextCfg.FastPathRules); err != nil {
		_ = k.gate.RegisterVertical(prev)
		return err
	}
	if err := k.pipeline.SetMaxParallelActions(nextCfg.OODA.MaxParallelActions); err != nil {
		_ = k.gate.RegisterVertical(prev)
		_ = k.ruleEngine.RegisterVertical(prev.TenantID, prev.VerticalID, prev.FastPathRules)
		return err
	}

	// Propagate verified security, RBAC, and cognitive posture to live subsystems.
	k.wasmRuntime.UpdateVerifierConfig(sandbox.VerifierConfig{
		CorporateKeys:  nextCorpKeys,
		EphemeralKeys:  k.ephemeralSkillKeys,
		AllowEphemeral: k.allowEphemeralSkills,
		AirgapMode:     nextCfg.Security.AirgapMode,
		MaxLimits:      nextCfg.DefaultSandboxLimits,
	})
	k.wasmRuntime.UpdateVerticalNetwork(buildVerticalSandboxNetwork(nextCfg.Security.Network))
	nextPinned := buildPinnedSandboxEndpoints(nextCfg.Security.Network.PinnedLocal)
	k.wasmRuntime.UpdateNetworkEndpoints(nextPinned, len(nextPinned) > 0)
	if k.rbacLookup != nil {
		k.rbacLookup.Update(nextCfg.Security.RBAC.Bindings)
	}
	k.decider = nextDecider
	var deciderIfc kernel.StructuredDecider
	if nextDecider != nil {
		deciderIfc = nextDecider
		k.router.SetCognitiveRoute(nextCfg.TenantID, nextCfg.VerticalID, ooda.CognitiveRoute{
			Decider:          nextDecider,
			AvailableTargets: k.availableTargets,
			CatalogProvider: func(c context.Context, t, v string) []kernel.TargetSpec {
				ts, _ := k.buildCognitiveCatalog(c, t, v)
				return ts
			},
			MaxTokens: nextCfg.Cognitive.MaxTokensPerCycle,
		})
	} else {
		k.router.SetCognitiveRoute(nextCfg.TenantID, nextCfg.VerticalID, ooda.CognitiveRoute{})
	}
	if k.converse != nil {
		k.converse.UpdateCognitive(deciderIfc, nextCfg.Cognitive.MaxTokensPerCycle)
	}

	k.cfg = nextCfg
	return nil
}

func (k *Kernel) auditRejectedConfigChange(
	ctx context.Context,
	prev config.VerticalConfig,
	principal kernel.Principal,
	summary string,
	cause error,
) error {
	if _, auditErr := k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      prev.TenantID,
		VerticalID:    prev.VerticalID,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          kernel.AuditAccessDenied,
		Summary:       summary,
	}); auditErr != nil {
		return errors.Join(cause, kernel.WrapError(kernel.ErrAuditFailure, "Kernel.UpdateConfig", auditErr.Error()))
	}
	return cause
}

// validateHotReloadableDiff rejects mutations to structural boot-time fields
// that require a daemon restart (storage paths, transport listeners, schedules,
// projector bounds, or tenant/vertical identity).
func validateHotReloadableDiff(prev, next config.VerticalConfig) error {
	if prev.TenantID != next.TenantID || prev.VerticalID != next.VerticalID {
		return kernel.WrapError(kernel.ErrInvalidConfig, "UpdateConfig", "tenant_id and vertical_id cannot be changed via hot-reload; restart required")
	}
	if !reflect.DeepEqual(prev.Security.Crypto, next.Security.Crypto) {
		return kernel.WrapError(kernel.ErrInvalidConfig, "UpdateConfig", "security.crypto paths/rotation cannot be changed via hot-reload; restart required")
	}
	if !reflect.DeepEqual(prev.Transport, next.Transport) {
		return kernel.WrapError(kernel.ErrInvalidConfig, "UpdateConfig", "transport listener config cannot be changed via hot-reload; restart required")
	}
	if !reflect.DeepEqual(prev.StateLimits, next.StateLimits) {
		return kernel.WrapError(kernel.ErrInvalidConfig, "UpdateConfig", "state_limits cannot be changed via hot-reload; restart required")
	}
	if !schedulesEqual(prev.Schedules, next.Schedules) {
		return kernel.WrapError(kernel.ErrInvalidConfig, "UpdateConfig", "schedules cannot be changed via hot-reload; restart required")
	}
	return nil
}

func schedulesEqual(a, b []config.ScheduleConfig) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

func buildVerticalSandboxNetwork(netCfg config.NetworkAllowlistConfig) sandbox.VerticalNetworkPolicy {
	// When AirgapMode forces default_mode="none" alongside explicit pinned_local
	// endpoints, defer enforcement to NetShield AirgapMode + ExplicitLocalEndpoints
	// intersected with each skill's declared allowed_cidrs & allowed_ports.
	if netCfg.DefaultMode == kernel.NetworkModeNone && len(netCfg.PinnedLocal) > 0 {
		return sandbox.VerticalNetworkPolicy{}
	}
	return sandbox.VerticalNetworkPolicy{
		Enforced:       true,
		DefaultMode:    netCfg.DefaultMode,
		AllowedDomains: append([]string(nil), netCfg.AllowedDomains...),
		AllowedCIDRs:   append([]string(nil), netCfg.AllowedCIDRs...),
		AllowedPorts:   append([]uint16(nil), netCfg.AllowedPorts...),
	}
}

func buildPinnedSandboxEndpoints(pins []config.ExplicitEndpointConfig) []netshield.Endpoint {
	if len(pins) == 0 {
		return nil
	}
	out := make([]netshield.Endpoint, 0, len(pins))
	for _, p := range pins {
		out = append(out, netshield.Endpoint{Host: p.Host, Port: p.Port})
	}
	return out
}
