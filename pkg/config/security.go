package config

import (
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

// RoleBinding associates an authenticated principal with an explicit RBAC role
// scoped to a tenant and vertical.
type RoleBinding struct {
	PrincipalID       string      `json:"principal_id" yaml:"principal_id"`
	TenantID          string      `json:"tenant_id" yaml:"tenant_id"`
	VerticalID        string      `json:"vertical_id" yaml:"vertical_id"`
	Role              kernel.Role `json:"role" yaml:"role"`
	ApproverPubKeyHex string      `json:"approver_pub_key_hex,omitempty" yaml:"approver_pub_key_hex,omitempty"`
}

// RBACConfig defines explicit principal-to-role bindings. Unbound principals
// are denied by default; DefaultRole must remain empty.
type RBACConfig struct {
	Bindings    []RoleBinding `json:"bindings" yaml:"bindings"`
	DefaultRole kernel.Role   `json:"default_role,omitempty" yaml:"default_role,omitempty"`
}

// RateLimitConfig bounds request throughput for a policy rule.
type RateLimitConfig struct {
	Requests int           `json:"requests" yaml:"requests"`
	Window   time.Duration `json:"window" yaml:"window"`
}

// PolicyRuleConfig declares a deterministic PolicyGate rule with optional
// precompiled CEL condition and HITL approval TTL.
type PolicyRuleConfig struct {
	ID                 string              `json:"id" yaml:"id"`
	Description        string              `json:"description,omitempty" yaml:"description,omitempty"`
	Effect             kernel.PolicyEffect `json:"effect" yaml:"effect"`
	AllowedRoles       []kernel.Role       `json:"allowed_roles,omitempty" yaml:"allowed_roles,omitempty"`
	Principals         []string            `json:"principals,omitempty" yaml:"principals,omitempty"`
	ActionKinds        []kernel.ActionKind `json:"action_kinds" yaml:"action_kinds"`
	Targets            []string            `json:"targets" yaml:"targets"`
	CELExpression      string              `json:"cel_expression,omitempty" yaml:"cel_expression,omitempty"`
	RequireApprovalTTL time.Duration       `json:"require_approval_ttl,omitempty" yaml:"require_approval_ttl,omitempty"`
	RateLimit          RateLimitConfig     `json:"rate_limit,omitempty" yaml:"rate_limit,omitempty"`
	MaxConcurrency     int                 `json:"max_concurrency,omitempty" yaml:"max_concurrency,omitempty"`
	FourEyes           *bool               `json:"four_eyes,omitempty" yaml:"four_eyes,omitempty"`
	ForbidAutoRetry    bool                `json:"forbid_auto_retry,omitempty" yaml:"forbid_auto_retry,omitempty"`
}

// PolicyConfig governs the single PolicyGate. DefaultEffect must always be "deny".
type PolicyConfig struct {
	DefaultEffect kernel.PolicyEffect `json:"default_effect" yaml:"default_effect"`
	Rules         []PolicyRuleConfig  `json:"rules" yaml:"rules"`
}

// ExplicitEndpointConfig represents a single tightly scoped host:port exception
// (used for local/LAN endpoints such as vLLM or Ollama) that never relaxes the
// default block on other private, loopback, or Cloud IMDS addresses.
type ExplicitEndpointConfig struct {
	Scheme string `json:"scheme" yaml:"scheme"`
	Host   string `json:"host" yaml:"host"`
	Port   uint16 `json:"port" yaml:"port"`
}

// NetworkAllowlistConfig configures the vertical-wide NetworkShield policy.
type NetworkAllowlistConfig struct {
	DefaultMode    kernel.NetworkMode       `json:"default_mode" yaml:"default_mode"`
	AllowedDomains []string                 `json:"allowed_domains,omitempty" yaml:"allowed_domains,omitempty"`
	AllowedCIDRs   []string                 `json:"allowed_cidrs,omitempty" yaml:"allowed_cidrs,omitempty"`
	AllowedPorts   []uint16                 `json:"allowed_ports,omitempty" yaml:"allowed_ports,omitempty"`
	PinnedLocal    []ExplicitEndpointConfig `json:"pinned_local,omitempty" yaml:"pinned_local,omitempty"`
}

// CryptoConfig configures persistent storage, audit ledger, and ephemeral
// sandbox working directories.
type CryptoConfig struct {
	SQLitePath        string `json:"sqlite_path" yaml:"sqlite_path"`
	AuditJSONLPath    string `json:"audit_jsonl_path" yaml:"audit_jsonl_path"`
	AuditMaxFileBytes int64  `json:"audit_max_file_bytes" yaml:"audit_max_file_bytes"`
	AuditMaxBackups   int    `json:"audit_max_backups" yaml:"audit_max_backups"`
	SandboxWorkDir    string `json:"sandbox_work_dir" yaml:"sandbox_work_dir"`
}

// ImpersonationConfig defines the explicit, default-deny contract under which
// a local UDS principal (such as a colocated BFF) may attribute RPCs to another
// RBAC-bound principal via x-vraxter-act-as. RoleSecurityAdmin alone never
// grants impersonation authority.
type ImpersonationConfig struct {
	Enabled           bool          `json:"enabled" yaml:"enabled"`
	AllowedDelegators []string      `json:"allowed_delegators,omitempty" yaml:"allowed_delegators,omitempty"`
	AllowedTenants    []string      `json:"allowed_tenants,omitempty" yaml:"allowed_tenants,omitempty"`
	AllowedVerticals  []string      `json:"allowed_verticals,omitempty" yaml:"allowed_verticals,omitempty"`
	AllowedMethods    []string      `json:"allowed_methods,omitempty" yaml:"allowed_methods,omitempty"`
	MaxRole           kernel.Role   `json:"max_role,omitempty" yaml:"max_role,omitempty"`
	AllowMutations    *bool         `json:"allow_mutations,omitempty" yaml:"allow_mutations,omitempty"`
	MaxTTL            time.Duration `json:"max_ttl,omitempty" yaml:"max_ttl,omitempty"`
}

// SecurityConfig aggregates all fail-closed security invariants for a vertical.
type SecurityConfig struct {
	AirgapMode           bool                   `json:"airgap_mode" yaml:"airgap_mode"`
	RequireSignedConfig  bool                   `json:"require_signed_config" yaml:"require_signed_config"`
	TrustedConfigPubKeys []string               `json:"trusted_config_pub_keys,omitempty" yaml:"trusted_config_pub_keys,omitempty"`
	TrustedSkillPubKeys  []string               `json:"trusted_skill_pub_keys,omitempty" yaml:"trusted_skill_pub_keys,omitempty"`
	Impersonation        ImpersonationConfig    `json:"impersonation,omitempty" yaml:"impersonation,omitempty"`
	RBAC                 RBACConfig             `json:"rbac" yaml:"rbac"`
	Policy               PolicyConfig           `json:"policy" yaml:"policy"`
	Network              NetworkAllowlistConfig `json:"network" yaml:"network"`
	Crypto               CryptoConfig           `json:"crypto" yaml:"crypto"`
}
