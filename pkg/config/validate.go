package config

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"github.com/vraxter/core/pkg/kernel"
)

// Validate performs strict fail-closed verification of a VerticalConfig.
// Call Normalize before Validate when empty TenantID should map to "default".
func Validate(cfg VerticalConfig) error {
	if err := kernel.ValidateTenantID(cfg.TenantID); err != nil {
		return err
	}
	if err := kernel.ValidateVerticalID(cfg.VerticalID); err != nil {
		return err
	}
	if err := validateOODA(cfg.OODA); err != nil {
		return err
	}
	if err := validateStateLimits(cfg.StateLimits); err != nil {
		return err
	}
	if err := validateResourceLimits(cfg.DefaultSandboxLimits); err != nil {
		return err
	}
	if err := validateFastPathRules(cfg.FastPathRules); err != nil {
		return err
	}
	if err := validateSchedules(cfg.Schedules); err != nil {
		return err
	}
	if err := validateGovernance(cfg.Governance); err != nil {
		return err
	}
	if err := validateSecurity(cfg.Security); err != nil {
		return err
	}
	if err := validateCognitive(cfg.Cognitive, cfg.Security.AirgapMode); err != nil {
		return err
	}
	return validateTransport(cfg.Transport)
}

// ValidateAirgapDowngrade enforces the runtime anti-downgrade invariant:
// disabling AirgapMode (true -> false) requires the security_admin RBAC role.
func ValidateAirgapDowngrade(principal kernel.Principal, prev, next VerticalConfig) error {
	if prev.Security.AirgapMode && !next.Security.AirgapMode {
		if !principal.Role.CanManageConfig() {
			return kernel.WrapError(
				kernel.ErrPermissionDenied,
				"ValidateAirgapDowngrade",
				"disabling airgap_mode requires security_admin role",
			)
		}
	}
	return nil
}

func validateOODA(o OODAConfig) error {
	if o.MaxParallelActions < 0 || o.MaxParallelActions > MaxAllowedParallelActions {
		return kernel.WrapError(
			kernel.ErrInvalidConfig,
			"validateOODA",
			fmt.Sprintf("ooda.max_parallel_actions must be between 1 and %d (got %d)", MaxAllowedParallelActions, o.MaxParallelActions),
		)
	}
	return nil
}

func validateStateLimits(l StateLimitsConfig) error {
	if l.MaxEntities <= 0 || l.MaxRecentEvents <= 0 || l.MaxEntityBytes <= 0 {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateStateLimits", "state limits must all be strictly positive")
	}
	return nil
}

func validateResourceLimits(l kernel.ResourceLimits) error {
	if l.MaxFuel == 0 || l.MaxMemoryPages == 0 || l.Timeout <= 0 ||
		l.MaxDiskBytes <= 0 || l.MaxFiles <= 0 || l.MaxFileBytes <= 0 ||
		l.MaxStdoutBytes <= 0 || l.MaxStderrBytes <= 0 {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateResourceLimits", "all sandbox resource limits must be strictly positive")
	}
	if l.MaxFileBytes > l.MaxDiskBytes {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateResourceLimits", "max_file_bytes cannot exceed max_disk_bytes")
	}
	return nil
}

func validateFastPathRules(rules []FastPathRuleConfig) error {
	seen := make(map[string]struct{}, len(rules))
	for i, r := range rules {
		id := strings.TrimSpace(r.ID)
		if id == "" {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateFastPathRules", fmt.Sprintf("rule[%d] id is required", i))
		}
		if _, dup := seen[id]; dup {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateFastPathRules", "duplicate fast-path rule id: "+id)
		}
		seen[id] = struct{}{}
		if strings.TrimSpace(r.EventKind) == "" {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateFastPathRules", "event_kind is required on rule "+id)
		}
		if strings.TrimSpace(r.Expression) == "" {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateFastPathRules", "CEL expression is required on rule "+id)
		}
		hasAction := r.ActionKind != "" || strings.TrimSpace(r.Target) != ""
		if !hasAction && !r.EscalateCognitive {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateFastPathRules", "rule must emit an action or escalate to cognitive: "+id)
		}
		if hasAction {
			if !r.ActionKind.Valid() {
				return kernel.WrapError(kernel.ErrInvalidConfig, "validateFastPathRules", "invalid action_kind on rule "+id)
			}
			target := strings.TrimSpace(r.Target)
			if target == "" || target == "*" {
				return kernel.WrapError(kernel.ErrInvalidConfig, "validateFastPathRules", "explicit non-wildcard target required on rule "+id)
			}
			if r.ActionKind == kernel.ActionKindNativeActuator && len(strings.TrimSpace(string(r.ParametersTemplate))) == 0 {
				return kernel.WrapError(kernel.ErrInvalidConfig, "validateFastPathRules", "native_actuator fast-path rule requires explicit parameters_template: "+id)
			}
		}
		if len(r.ParametersTemplate) > 0 && !json.Valid(r.ParametersTemplate) {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateFastPathRules", "parameters_template must be valid JSON on rule "+id)
		}
	}
	return nil
}

func validateSecurity(s SecurityConfig) error {
	if _, err := DecodeEd25519PublicKeys(s.TrustedConfigPubKeys); err != nil {
		return err
	}
	if _, err := DecodeEd25519PublicKeys(s.TrustedSkillPubKeys); err != nil {
		return err
	}
	if s.RequireSignedConfig && len(s.TrustedConfigPubKeys) == 0 {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateSecurity", "require_signed_config requires at least one trusted_config_pub_key")
	}
	if err := validateRBAC(s.RBAC); err != nil {
		return err
	}
	if err := validatePolicy(s.Policy); err != nil {
		return err
	}
	if err := validateNetwork(s.Network, s.AirgapMode); err != nil {
		return err
	}
	return validateCrypto(s.Crypto)
}

func validateRBAC(r RBACConfig) error {
	if r.DefaultRole != "" {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateRBAC", "default_role must be empty (fail-closed RBAC)")
	}
	for i, b := range r.Bindings {
		if strings.TrimSpace(b.PrincipalID) == "" || strings.TrimSpace(b.PrincipalID) == "*" {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateRBAC", fmt.Sprintf("binding[%d] requires explicit non-wildcard principal_id", i))
		}
		if err := kernel.ValidateTenantID(b.TenantID); err != nil {
			return err
		}
		if err := kernel.ValidateVerticalID(b.VerticalID); err != nil {
			return err
		}
		if !b.Role.Valid() {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateRBAC", fmt.Sprintf("binding[%d] has invalid role %q", i, b.Role))
		}
	}
	return nil
}

func validatePolicy(p PolicyConfig) error {
	if p.DefaultEffect != kernel.EffectDeny {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validatePolicy", "policy default_effect must be strictly \"deny\"")
	}
	seen := make(map[string]struct{}, len(p.Rules))
	for i, r := range p.Rules {
		id := strings.TrimSpace(r.ID)
		if id == "" {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validatePolicy", fmt.Sprintf("policy rule[%d] id is required", i))
		}
		if _, dup := seen[id]; dup {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validatePolicy", "duplicate policy rule id: "+id)
		}
		seen[id] = struct{}{}
		if !r.Effect.Valid() {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validatePolicy", "invalid effect on policy rule "+id)
		}
		if len(r.ActionKinds) == 0 || len(r.Targets) == 0 {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validatePolicy", "policy rule requires explicit action_kinds and targets: "+id)
		}
		for _, k := range r.ActionKinds {
			if !k.Valid() {
				return kernel.WrapError(kernel.ErrInvalidConfig, "validatePolicy", "invalid action_kind in policy rule "+id)
			}
		}
		for _, t := range r.Targets {
			if strings.TrimSpace(t) == "" || strings.Contains(t, "*") {
				return kernel.WrapError(kernel.ErrInvalidConfig, "validatePolicy", "wildcard or empty target forbidden in policy rule "+id)
			}
		}
		for _, pID := range r.Principals {
			if strings.TrimSpace(pID) == "" || strings.Contains(pID, "*") {
				return kernel.WrapError(kernel.ErrInvalidConfig, "validatePolicy", "wildcard or empty principal forbidden in policy rule "+id)
			}
		}
		for _, role := range r.AllowedRoles {
			if !role.Valid() {
				return kernel.WrapError(kernel.ErrInvalidConfig, "validatePolicy", "invalid role in policy rule "+id)
			}
		}
		if r.Effect == kernel.EffectRequireApproval && r.RequireApprovalTTL <= 0 {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validatePolicy", "require_approval rule needs positive require_approval_ttl: "+id)
		}
		if r.MaxConcurrency < 0 || r.RateLimit.Requests < 0 || r.RateLimit.Window < 0 {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validatePolicy", "rate limit and concurrency values cannot be negative: "+id)
		}
		if r.RateLimit.Requests > 0 && r.RateLimit.Window <= 0 {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validatePolicy", "rate limit requires positive window: "+id)
		}
	}
	return nil
}

func validateNetwork(n NetworkAllowlistConfig, airgap bool) error {
	if n.DefaultMode != kernel.NetworkModeNone && n.DefaultMode != kernel.NetworkModeAllowlist {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateNetwork", "network default_mode must be \"none\" or \"allowlist\"")
	}
	if airgap && n.DefaultMode != kernel.NetworkModeNone {
		return kernel.WrapError(kernel.ErrAirgapViolation, "validateNetwork", "airgap_mode requires network default_mode=\"none\"")
	}
	for _, d := range n.AllowedDomains {
		trimmed := strings.TrimSpace(d)
		if trimmed == "" || strings.Contains(trimmed, "*") {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateNetwork", "wildcard or empty allowed_domain is forbidden")
		}
		if isCloudIMDSHost(trimmed) {
			return kernel.WrapError(kernel.ErrSSRFBlocked, "validateNetwork", "cloud metadata host forbidden in allowlist")
		}
		if airgap {
			return kernel.WrapError(kernel.ErrAirgapViolation, "validateNetwork", "DNS domains are forbidden under airgap_mode (IP-literal only): "+trimmed)
		}
	}
	for _, rawCIDR := range n.AllowedCIDRs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(rawCIDR))
		if err != nil {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateNetwork", "invalid CIDR in allowlist: "+rawCIDR)
		}
		if pfx.Bits() == 0 {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateNetwork", "catch-all /0 CIDR is forbidden")
		}
		if pfx.Addr().Is4In6() {
			return kernel.WrapError(kernel.ErrSSRFBlocked, "validateNetwork", "IPv4-mapped IPv6 CIDR is forbidden; use canonical IPv4 CIDR")
		}
		if isCloudIMDSPrefix(pfx) {
			return kernel.WrapError(kernel.ErrSSRFBlocked, "validateNetwork", "cloud IMDS/link-local CIDR is unconditionally forbidden")
		}
		if airgap && !isPrivateOrLoopbackPrefix(pfx) {
			return kernel.WrapError(kernel.ErrAirgapViolation, "validateNetwork", "public CIDR forbidden under airgap_mode: "+rawCIDR)
		}
	}
	for _, ep := range n.PinnedLocal {
		if err := validatePinnedLocalEndpoint(ep); err != nil {
			return err
		}
	}
	return nil
}

func validateCrypto(c CryptoConfig) error {
	if strings.TrimSpace(c.SQLitePath) == "" || strings.TrimSpace(c.AuditJSONLPath) == "" || strings.TrimSpace(c.SandboxWorkDir) == "" {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateCrypto", "sqlite_path, audit_jsonl_path, and sandbox_work_dir are required")
	}
	if c.AuditMaxFileBytes <= 0 || c.AuditMaxBackups <= 0 {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateCrypto", "audit rotation limits must be strictly positive")
	}
	return nil
}

func validateTransport(t TransportConfig) error {
	if t.MaxRecvMsgBytes < 0 || t.MaxSendMsgBytes < 0 {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateTransport", "message size limits cannot be negative")
	}
	if t.UDS.Enabled {
		if strings.TrimSpace(t.UDS.SocketPath) == "" {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateTransport", "uds.socket_path is required when UDS is enabled")
		}
		if t.UDS.FileMode != 0 {
			if t.UDS.FileMode&0o007 != 0 || (t.UDS.FileMode != 0o600 && t.UDS.FileMode != 0o660) {
				return kernel.WrapError(kernel.ErrInvalidConfig, "validateTransport", "uds.file_mode must be 0600 or 0660")
			}
			if t.UDS.FileMode == 0o660 && strings.TrimSpace(t.UDS.GroupName) == "" {
				return kernel.WrapError(kernel.ErrInvalidConfig, "validateTransport", "uds.group_name is required when file_mode is 0660")
			}
		}
	}
	if t.MTLS.Enabled {
		if strings.TrimSpace(t.MTLS.ListenAddr) == "" ||
			strings.TrimSpace(t.MTLS.ServerCertPath) == "" ||
			strings.TrimSpace(t.MTLS.ServerKeyPath) == "" ||
			strings.TrimSpace(t.MTLS.ClientCAPath) == "" {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateTransport", "mtls requires listen_addr, server_cert_path, server_key_path, and client_ca_path")
		}
		if t.MTLS.MinTLSVersion != 0 && t.MTLS.MinTLSVersion < tls.VersionTLS13 {
			return kernel.WrapError(kernel.ErrInvalidConfig, "validateTransport", "mtls min_tls_version must be TLS 1.3 or higher")
		}
	}
	return nil
}
