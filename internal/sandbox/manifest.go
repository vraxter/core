// Package sandbox implements the isolated wazero WebAssembly runtime with
// Ed25519/SHA-256 verification, static import analysis, deterministic bytecode
// CPU Fuel metering, QuotaFS ephemeral storage, strictly offline JSON Schema
// Draft-07 validation, domain-bound SecretBroker, and netshield hostcalls.
package sandbox

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

// VerifierConfig defines the Ed25519 trust anchors per TrustTier and maximum
// resource ceilings enforced when loading WASM skill bundles.
type VerifierConfig struct {
	CorporateKeys      []ed25519.PublicKey
	EphemeralKeys      []ed25519.PublicKey
	AllowEphemeral     bool
	AirgapMode         bool
	MaxLimits          kernel.ResourceLimits
	IsPublicKeyRevoked func(tenantID, verticalID, pubKeyHex string) (bool, error)
}

// CanonicalManifestSigningBytes serializes manifest with Signature cleared
// using RFC 8785 (JCS) so tampering with any manifest field invalidates Ed25519.
func CanonicalManifestSigningBytes(m kernel.SkillManifest) ([]byte, error) {
	m.Normalize()
	m.Signature = ""
	return crypto.CanonicalMarshal(m)
}

// SignManifest computes the SHA-256 digest of wasmBytes (if empty on manifest)
// and populates manifest.Signature with a lowercase hex Ed25519 signature.
func SignManifest(priv ed25519.PrivateKey, manifest *kernel.SkillManifest, wasmBytes []byte) error {
	if manifest == nil || len(wasmBytes) == 0 {
		return kernel.WrapError(kernel.ErrInvalidInput, "SignManifest", "manifest and wasmBytes are required")
	}
	if manifest.WasmSHA256 == "" {
		sum := sha256.Sum256(wasmBytes)
		manifest.WasmSHA256 = hex.EncodeToString(sum[:])
	}
	manifest.Normalize()
	payload, err := CanonicalManifestSigningBytes(*manifest)
	if err != nil {
		return err
	}
	sigHex, err := crypto.SignEd25519Hex(priv, payload)
	if err != nil {
		return err
	}
	manifest.Signature = sigHex
	return nil
}

// ResolveBundleManifest resolves and validates consistency between
// bundle.Manifest and bundle.RawManifest. If both are provided, they MUST
// match canonically; contradictory manifests are rejected fail-closed.
func ResolveBundleManifest(bundle kernel.SkillBundle) (kernel.SkillManifest, error) {
	hasStruct := bundle.Manifest.Name != "" || bundle.Manifest.Version != "" || bundle.Manifest.Signature != "" ||
		bundle.Manifest.WasmSHA256 != "" || bundle.Manifest.VerticalID != "" || bundle.Manifest.TenantID != ""
	hasRaw := len(bundle.RawManifest) > 0

	if !hasRaw {
		m := bundle.Manifest
		m.Normalize()
		return m, nil
	}
	var rawM kernel.SkillManifest
	if err := json.Unmarshal(bundle.RawManifest, &rawM); err != nil {
		return kernel.SkillManifest{}, kernel.WrapError(kernel.ErrInvalidInput, "ResolveBundleManifest", "invalid manifest JSON")
	}
	rawM.Normalize()
	if hasStruct {
		structM := bundle.Manifest
		structM.Normalize()
		a, errA := crypto.CanonicalMarshal(structM)
		b, errB := crypto.CanonicalMarshal(rawM)
		if errA != nil || errB != nil || string(a) != string(b) {
			return kernel.SkillManifest{}, kernel.WrapError(kernel.ErrInvalidInput, "ResolveBundleManifest", "conflicting Manifest and RawManifest in SkillBundle")
		}
	}
	return rawM, nil
}

// VerifyBundle enforces mandatory pre-compilation checks on a WASM skill bundle:
// 1. Structural & TrustTier validation.
// 2. Ed25519 signature verification against the TrustTier's trusted keys.
// 3. Constant-time SHA-256 verification of raw .wasm bytes.
// 4. Resource ceiling and AirgapMode network compatibility checks.
func VerifyBundle(bundle kernel.SkillBundle, cfg VerifierConfig) (kernel.SkillManifest, error) {
	m, err := ResolveBundleManifest(bundle)
	if err != nil {
		return kernel.SkillManifest{}, err
	}

	if err := validateManifestFields(m, bundle.WasmBytes, cfg); err != nil {
		return kernel.SkillManifest{}, err
	}

	trustedKeys, err := selectTrustKeys(m.TrustTier, cfg)
	if err != nil {
		return kernel.SkillManifest{}, err
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(m.Signature))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return kernel.SkillManifest{}, kernel.WrapError(kernel.ErrSkillSignatureInvalid, "VerifyBundle", "malformed Ed25519 signature")
	}
	signingPayload, err := CanonicalManifestSigningBytes(m)
	if err != nil {
		return kernel.SkillManifest{}, err
	}
	var matchedPub ed25519.PublicKey
	for _, pub := range trustedKeys {
		if len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, signingPayload, sigBytes) {
			matchedPub = pub
			break
		}
	}
	if len(matchedPub) == 0 {
		return kernel.SkillManifest{}, kernel.WrapError(kernel.ErrSkillSignatureInvalid, "VerifyBundle", "Ed25519 signature did not verify against trusted tier keys")
	}
	if cfg.IsPublicKeyRevoked != nil {
		revoked, revErr := cfg.IsPublicKeyRevoked(m.TenantID, m.VerticalID, hex.EncodeToString(matchedPub))
		if revErr != nil {
			return kernel.SkillManifest{}, kernel.WrapError(kernel.ErrRevoked, "VerifyBundle", "skill signing key revocation check failed (fail-closed): "+revErr.Error())
		}
		if revoked {
			return kernel.SkillManifest{}, kernel.WrapError(kernel.ErrRevoked, "VerifyBundle", "skill signing Ed25519 public key has been revoked")
		}
	}

	sum := sha256.Sum256(bundle.WasmBytes)
	actualHash := hex.EncodeToString(sum[:])
	if !crypto.ConstantTimeEqual([]byte(actualHash), []byte(m.WasmSHA256)) {
		return kernel.SkillManifest{}, kernel.WrapError(kernel.ErrSkillHashMismatch, "VerifyBundle", "WASM binary SHA-256 mismatch")
	}

	return m, nil
}

func selectTrustKeys(tier kernel.TrustTier, cfg VerifierConfig) ([]ed25519.PublicKey, error) {
	switch tier {
	case kernel.TrustTierCorporate:
		if len(cfg.CorporateKeys) == 0 {
			return nil, kernel.WrapError(kernel.ErrSkillSignatureInvalid, "selectTrustKeys", "no corporate Ed25519 public keys configured")
		}
		return cfg.CorporateKeys, nil
	case kernel.TrustTierEphemeral:
		if !cfg.AllowEphemeral {
			return nil, kernel.WrapError(kernel.ErrSkillSignatureInvalid, "selectTrustKeys", "ephemeral trust_tier skills are disabled by policy")
		}
		if len(cfg.EphemeralKeys) == 0 {
			return nil, kernel.WrapError(kernel.ErrSkillSignatureInvalid, "selectTrustKeys", "no ephemeral Ed25519 public keys configured")
		}
		return cfg.EphemeralKeys, nil
	default:
		return nil, kernel.WrapError(kernel.ErrSkillSignatureInvalid, "selectTrustKeys", "invalid trust_tier")
	}
}

func validateManifestFields(m kernel.SkillManifest, wasmBytes []byte, cfg VerifierConfig) error {
	if len(wasmBytes) == 0 {
		return kernel.WrapError(kernel.ErrInvalidInput, "validateManifestFields", "wasm binary is empty")
	}
	if m.Name == "" || m.Version == "" {
		return kernel.WrapError(kernel.ErrInvalidInput, "validateManifestFields", "skill name and version are required")
	}
	if err := kernel.ValidateTenantID(m.TenantID); err != nil {
		return err
	}
	if err := kernel.ValidateVerticalID(m.VerticalID); err != nil {
		return err
	}
	if !m.TrustTier.Valid() {
		return kernel.WrapError(kernel.ErrSkillSignatureInvalid, "validateManifestFields", "trust_tier must be corporate or ephemeral")
	}
	if len(m.WasmSHA256) != 64 {
		return kernel.WrapError(kernel.ErrSkillHashMismatch, "validateManifestFields", "wasm_sha256 must be 64 hex chars")
	}
	if strings.TrimSpace(m.Signature) == "" {
		return kernel.WrapError(kernel.ErrSkillSignatureInvalid, "validateManifestFields", "manifest signature is required")
	}
	if len(m.InputSchema) == 0 || !json.Valid(m.InputSchema) || len(m.OutputSchema) == 0 || !json.Valid(m.OutputSchema) {
		return kernel.WrapError(kernel.ErrSchemaViolation, "validateManifestFields", "input_schema and output_schema must be valid JSON")
	}
	if err := validateSkillLimits(m.Limits, cfg.MaxLimits); err != nil {
		return err
	}
	if cfg.AirgapMode && m.Network.Mode != kernel.NetworkModeNone && len(m.Network.AllowedDomains) > 0 {
		return kernel.WrapError(kernel.ErrAirgapViolation, "validateManifestFields", "DNS domains forbidden in skill manifest under AirgapMode")
	}
	for _, sb := range m.SecretRefs {
		if strings.TrimSpace(sb.Ref) == "" {
			return kernel.WrapError(kernel.ErrInvalidInput, "validateManifestFields", "empty secret_ref in manifest")
		}
	}
	return nil
}

const maxWASMMemoryPages uint32 = 65536

func validateSkillLimits(l, ceil kernel.ResourceLimits) error {
	if l.MaxFuel == 0 || l.MaxMemoryPages == 0 || l.Timeout <= 0 ||
		l.MaxDiskBytes <= 0 || l.MaxFiles <= 0 || l.MaxFileBytes <= 0 ||
		l.MaxStdoutBytes <= 0 || l.MaxStderrBytes <= 0 {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateSkillLimits", "all skill resource limits must be positive")
	}
	if l.MaxMemoryPages > maxWASMMemoryPages {
		return kernel.WrapError(kernel.ErrMemoryLimitExceeded, "validateSkillLimits", "skill max_memory_pages exceeds WASM32 65536-page ceiling")
	}
	if l.MaxFuel > math.MaxInt64 {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateSkillLimits", "skill max_fuel exceeds int64 fuel ceiling")
	}
	if l.MaxFileBytes > l.MaxDiskBytes {
		return kernel.WrapError(kernel.ErrInvalidConfig, "validateSkillLimits", "max_file_bytes exceeds max_disk_bytes")
	}
	if ceil.MaxFuel > 0 && l.MaxFuel > ceil.MaxFuel {
		return kernel.WrapError(kernel.ErrPolicyDenied, "validateSkillLimits", "skill max_fuel exceeds vertical ceiling")
	}
	if ceil.MaxMemoryPages > 0 && l.MaxMemoryPages > ceil.MaxMemoryPages {
		return kernel.WrapError(kernel.ErrMemoryLimitExceeded, "validateSkillLimits", "skill max_memory_pages exceeds vertical ceiling")
	}
	if ceil.Timeout > 0 && l.Timeout > ceil.Timeout {
		return kernel.WrapError(kernel.ErrPolicyDenied, "validateSkillLimits", "skill timeout exceeds vertical ceiling")
	}
	if ceil.MaxDiskBytes > 0 && l.MaxDiskBytes > ceil.MaxDiskBytes {
		return kernel.WrapError(kernel.ErrQuotaExceeded, "validateSkillLimits", "skill max_disk_bytes exceeds vertical ceiling")
	}
	if ceil.MaxFiles > 0 && l.MaxFiles > ceil.MaxFiles {
		return kernel.WrapError(kernel.ErrQuotaExceeded, "validateSkillLimits", "skill max_files exceeds vertical ceiling")
	}
	if ceil.MaxFileBytes > 0 && l.MaxFileBytes > ceil.MaxFileBytes {
		return kernel.WrapError(kernel.ErrQuotaExceeded, "validateSkillLimits", "skill max_file_bytes exceeds vertical ceiling")
	}
	if ceil.MaxStdoutBytes > 0 && l.MaxStdoutBytes > ceil.MaxStdoutBytes {
		return kernel.WrapError(kernel.ErrQuotaExceeded, "validateSkillLimits", "skill max_stdout_bytes exceeds vertical ceiling")
	}
	if ceil.MaxStderrBytes > 0 && l.MaxStderrBytes > ceil.MaxStderrBytes {
		return kernel.WrapError(kernel.ErrQuotaExceeded, "validateSkillLimits", "skill max_stderr_bytes exceeds vertical ceiling")
	}
	return nil
}
