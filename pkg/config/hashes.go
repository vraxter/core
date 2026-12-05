package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/vraxter/core/pkg/kernel"
)

// HashFieldClass categorizes every top-level field of VerticalConfig so that
// reflective CI tests fail if a new field is added without explicit classification.
type HashFieldClass string

const (
	HashClassPolicy           HashFieldClass = "policy"
	HashClassExecutionContext HashFieldClass = "execution_context"
	HashClassOperational      HashFieldClass = "non_binding_operational"
)

// VerticalConfigFieldClassifications documents the exact security hash binding
// of every top-level field on VerticalConfig (verified by reflective unit tests).
func VerticalConfigFieldClassifications() map[string]HashFieldClass {
	return map[string]HashFieldClass{
		"TenantID":             HashClassPolicy,
		"VerticalID":           HashClassPolicy,
		"DisplayName":          HashClassOperational,
		"Governance":           HashClassPolicy,
		"OODA":                 HashClassOperational,
		"StateLimits":          HashClassOperational,
		"FastPathRules":        HashClassOperational,
		"Schedules":            HashClassOperational,
		"Cognitive":            HashClassOperational,
		"Security":             HashClassPolicy, // Split internally across policy_hash and execution_context_hash
		"DefaultSandboxLimits": HashClassExecutionContext,
		"Transport":            HashClassOperational,
	}
}

// SkillBindingDigest binds the exact resolved skill artifact version and SHA-256
// into execution_context_hash so a skill swap between proposal and approval fails closed.
type SkillBindingDigest struct {
	Target       string `json:"target"`
	SkillVersion string `json:"skill_version"`
	WASMSHA256   string `json:"wasm_sha256"`
}

// ConfigHashes bundles the three orthogonal canonical hashes for a configuration.
type ConfigHashes struct {
	ConfigHash           string `json:"config_hash"`
	PolicyHash           string `json:"policy_hash"`
	ExecutionContextHash string `json:"execution_context_hash"`
}

// ComputeConfigHash returns the deterministic SHA-256 hex digest of the canonical
// JSON representation of the normalized effective VerticalConfig.
// Reformatting YAML whitespace or comments produces the exact same ConfigHash.
func ComputeConfigHash(cfg VerticalConfig) (string, error) {
	cfg.Normalize()
	return canonicalSHA256(cfg)
}

// ComputePolicyHash returns the deterministic SHA-256 hex digest over the
// authorization context (tenant/vertical scope, governance, RBAC, policy rules).
func ComputePolicyHash(cfg VerticalConfig) (string, error) {
	cfg.Normalize()
	payload := struct {
		TenantID   string           `json:"tenant_id"`
		VerticalID string           `json:"vertical_id"`
		Governance GovernanceConfig `json:"governance"`
		RBAC       RBACConfig       `json:"rbac"`
		Policy     PolicyConfig     `json:"policy"`
	}{
		TenantID:   cfg.TenantID,
		VerticalID: cfg.VerticalID,
		Governance: cfg.Governance,
		RBAC:       cfg.Security.RBAC,
		Policy:     cfg.Security.Policy,
	}
	return canonicalSHA256(payload)
}

// ComputeExecutionContextHash returns the deterministic SHA-256 hex digest over
// configuration parameters and skill artifact digests that materially affect
// how an authorized plan executes (airgap, network, trusted skill keys, sandbox
// limits, and resolved target skill versions/hashes).
func ComputeExecutionContextHash(cfg VerticalConfig, skills []SkillBindingDigest) (string, error) {
	cfg.Normalize()
	sortedSkillKeys := append([]string(nil), cfg.Security.TrustedSkillPubKeys...)
	slices.Sort(sortedSkillKeys)

	normSkills := make([]SkillBindingDigest, 0, len(skills))
	for _, s := range skills {
		normSkills = append(normSkills, SkillBindingDigest{
			Target:       strings.TrimSpace(s.Target),
			SkillVersion: strings.TrimSpace(s.SkillVersion),
			WASMSHA256:   strings.ToLower(strings.TrimSpace(s.WASMSHA256)),
		})
	}
	slices.SortFunc(normSkills, func(a, b SkillBindingDigest) int {
		if c := strings.Compare(a.Target, b.Target); c != 0 {
			return c
		}
		if c := strings.Compare(a.SkillVersion, b.SkillVersion); c != 0 {
			return c
		}
		return strings.Compare(a.WASMSHA256, b.WASMSHA256)
	})

	payload := struct {
		AirgapMode           bool                   `json:"airgap_mode"`
		RequireSignedConfig  bool                   `json:"require_signed_config"`
		TrustedSkillPubKeys  []string               `json:"trusted_skill_pub_keys,omitempty"`
		Network              NetworkAllowlistConfig `json:"network"`
		DefaultSandboxLimits kernel.ResourceLimits  `json:"default_sandbox_limits"`
		Skills               []SkillBindingDigest   `json:"skills,omitempty"`
	}{
		AirgapMode:           cfg.Security.AirgapMode,
		RequireSignedConfig:  cfg.Security.RequireSignedConfig,
		TrustedSkillPubKeys:  sortedSkillKeys,
		Network:              cfg.Security.Network,
		DefaultSandboxLimits: cfg.DefaultSandboxLimits,
		Skills:               normSkills,
	}
	return canonicalSHA256(payload)
}

// ComputeHashes computes all three canonical hashes together.
func ComputeHashes(cfg VerticalConfig, skills []SkillBindingDigest) (ConfigHashes, error) {
	ch, err := ComputeConfigHash(cfg)
	if err != nil {
		return ConfigHashes{}, err
	}
	ph, err := ComputePolicyHash(cfg)
	if err != nil {
		return ConfigHashes{}, err
	}
	eh, err := ComputeExecutionContextHash(cfg, skills)
	if err != nil {
		return ConfigHashes{}, err
	}
	return ConfigHashes{
		ConfigHash:           ch,
		PolicyHash:           ph,
		ExecutionContextHash: eh,
	}, nil
}

// canonicalSHA256 produces a deterministic RFC 8785-compatible canonical JSON
// encoding (sorted object keys, no extraneous whitespace) via Go's encoding/json
// over map[string]any, then returns its lowercase hex SHA-256 digest.
func canonicalSHA256(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", kernel.WrapError(kernel.ErrCryptoFailure, "canonicalSHA256", err.Error())
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return "", kernel.WrapError(kernel.ErrCryptoFailure, "canonicalSHA256", err.Error())
	}
	canon, err := json.Marshal(generic)
	if err != nil {
		return "", kernel.WrapError(kernel.ErrCryptoFailure, "canonicalSHA256", err.Error())
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}
