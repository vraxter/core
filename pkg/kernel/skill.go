package kernel

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// NetworkMode governs outbound network access for a WASM skill.
type NetworkMode string

const (
	NetworkModeNone      NetworkMode = "none"
	NetworkModeAllowlist NetworkMode = "allowlist"
)

// TrustTier classifies the signing provenance of a WASM skill bundle.
type TrustTier string

const (
	TrustTierCorporate TrustTier = "corporate"
	TrustTierEphemeral TrustTier = "ephemeral"
)

// Valid reports whether t is a recognized TrustTier.
func (t TrustTier) Valid() bool {
	return t == TrustTierCorporate || t == TrustTierEphemeral
}

// ResourceLimits specifies hard deterministic caps enforced per WASM invocation.
type ResourceLimits struct {
	MaxFuel        uint64        `json:"max_fuel" yaml:"max_fuel"`
	MaxMemoryPages uint32        `json:"max_memory_pages" yaml:"max_memory_pages"`
	Timeout        time.Duration `json:"timeout" yaml:"timeout"`
	MaxDiskBytes   int64         `json:"max_disk_bytes" yaml:"max_disk_bytes"`
	MaxFiles       int           `json:"max_files" yaml:"max_files"`
	MaxFileBytes   int64         `json:"max_file_bytes" yaml:"max_file_bytes"`
	MaxStdoutBytes int64         `json:"max_stdout_bytes" yaml:"max_stdout_bytes"`
	MaxStderrBytes int64         `json:"max_stderr_bytes" yaml:"max_stderr_bytes"`
}

// NetworkPolicy declares the skill-level outbound policy intersected with the
// vertical's NetworkShield allowlist and AirgapMode invariant.
type NetworkPolicy struct {
	Mode             NetworkMode `json:"mode" yaml:"mode"`
	AllowedDomains   []string    `json:"allowed_domains,omitempty" yaml:"allowed_domains,omitempty"`
	AllowedCIDRs     []string    `json:"allowed_cidrs,omitempty" yaml:"allowed_cidrs,omitempty"`
	AllowedPorts     []uint16    `json:"allowed_ports,omitempty" yaml:"allowed_ports,omitempty"`
	MaxRequestBytes  int64       `json:"max_request_bytes,omitempty" yaml:"max_request_bytes,omitempty"`
	MaxResponseBytes int64       `json:"max_response_bytes,omitempty" yaml:"max_response_bytes,omitempty"`
	AllowTCPProbe    bool        `json:"allow_tcp_probe,omitempty" yaml:"allow_tcp_probe,omitempty"`
}

// SecretBinding declares a secret reference required by a skill without ever
// embedding literal secret values in the manifest.
type SecretBinding struct {
	Ref              string   `json:"ref" yaml:"ref"`
	AllowedDomains   []string `json:"allowed_domains,omitempty" yaml:"allowed_domains,omitempty"`
	AllowGuestMemory bool     `json:"allow_guest_memory,omitempty" yaml:"allow_guest_memory,omitempty"`
}

// SkillManifest describes a signed, verified WASM skill bundle.
type SkillManifest struct {
	Name           string          `json:"name"`
	Version        string          `json:"version"`
	Description    string          `json:"description,omitempty"`
	TenantID       string          `json:"tenant_id"`
	VerticalID     string          `json:"vertical_id"`
	TrustTier      TrustTier       `json:"trust_tier"`
	WasmSHA256     string          `json:"wasm_sha256"`
	Signature      string          `json:"signature"`
	SigningKeyID   string          `json:"signing_key_id,omitempty"`
	InputSchema    json.RawMessage `json:"input_schema"`
	OutputSchema   json.RawMessage `json:"output_schema"`
	Limits         ResourceLimits      `json:"limits"`
	Network        NetworkPolicy       `json:"network"`
	SecretRefs     []SecretBinding     `json:"secret_refs,omitempty"`
	AllowedImports []string            `json:"allowed_imports,omitempty"`
	Idempotency    IdempotencyContract `json:"idempotency,omitzero"`
}

// Normalize canonicalizes TenantID and identifier whitespace.
func (m *SkillManifest) Normalize() {
	m.Name = strings.TrimSpace(m.Name)
	m.Version = strings.TrimSpace(m.Version)
	m.TenantID = NormalizeTenantID(m.TenantID)
	m.VerticalID = strings.TrimSpace(m.VerticalID)
	m.WasmSHA256 = strings.ToLower(strings.TrimSpace(m.WasmSHA256))
}

// SkillBundle carries the raw signed manifest and WASM binary for verification.
type SkillBundle struct {
	Manifest    SkillManifest `json:"manifest"`
	RawManifest []byte        `json:"raw_manifest"`
	WasmBytes   []byte        `json:"wasm_bytes"`
}

// SkillInfo exposes read-only metadata for SkillService inspection and cognitive cataloging.
type SkillInfo struct {
	Name        string          `json:"name"`
	Version     string          `json:"version"`
	Description string          `json:"description,omitempty"`
	TenantID    string          `json:"tenant_id"`
	VerticalID  string          `json:"vertical_id"`
	TrustTier   TrustTier       `json:"trust_tier"`
	WasmSHA256  string          `json:"wasm_sha256"`
	InputSchema json.RawMessage `json:"input_schema,omitempty"`
	SecretRefs  []string            `json:"secret_refs,omitempty"`
	NetworkMode NetworkMode         `json:"network_mode,omitempty"`
	Limits      ResourceLimits      `json:"limits"`
	Idempotency IdempotencyContract `json:"idempotency,omitzero"`
	LoadedAt    time.Time           `json:"loaded_at"`
}

// SkillRegistry manages verification, inspection, and loading of WASM bundles.
type SkillRegistry interface {
	Inspect(ctx context.Context, tenantID, verticalID, name string) (SkillInfo, error)
	Verify(ctx context.Context, bundle SkillBundle) error
	Load(ctx context.Context, principal Principal, bundle SkillBundle) (SkillInfo, error)
	List(ctx context.Context, tenantID, verticalID string) ([]SkillInfo, error)
}
