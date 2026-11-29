package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

type stringListFlag []string

func (f *stringListFlag) String() string { return strings.Join(*f, ",") }
func (f *stringListFlag) Set(v string) error {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return fmt.Errorf("empty flag value is not allowed")
	}
	*f = append(*f, trimmed)
	return nil
}

type daemonFlags struct {
	configPath        string
	storageDir        string
	masterKeyFile     string
	auditKeyFile      string
	configPubKey      string
	skillsDir         string
	seedSecrets       stringListFlag
	udsPrincipal      string
	udsRole           string
	udsAllowedTenants string
}

type seededSecret struct {
	tenantID   string
	verticalID string
	key        string
	value      []byte
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// loadMasterKey reads a 32-byte root master key from path (accepts either raw
// 32 binary bytes or a 64-character hex-encoded string with optional whitespace).
func loadMasterKey(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("--master-key-file is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read master key file: %w", err)
	}
	defer zeroBytes(raw)

	if len(raw) == 32 {
		return bytes.Clone(raw), nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == 64 {
		decoded, decErr := hex.DecodeString(trimmed)
		if decErr == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("master key file must contain 32 raw bytes or 64 hex chars (got %d bytes)", len(raw))
}

// loadAuditSigningKey reads an Ed25519 signing key from path. Accepts 64-char
// hex seed, 128-char hex private key, raw 32-byte seed, or raw 64-byte private
// key. Hex is inspected before raw 64-byte length because a 32-byte hex seed
// is also 64 ASCII bytes.
func loadAuditSigningKey(path string) (ed25519.PrivateKey, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read audit key file: %w", err)
	}
	defer zeroBytes(raw)

	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == ed25519.SeedSize*2 || len(trimmed) == ed25519.PrivateKeySize*2 {
		if decoded, hexErr := hex.DecodeString(trimmed); hexErr == nil {
			defer zeroBytes(decoded)
			return validateOrDeriveEd25519Key(decoded)
		}
	}
	return validateOrDeriveEd25519Key(raw)
}

func validateOrDeriveEd25519Key(raw []byte) (ed25519.PrivateKey, error) {
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		derived := ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])
		if !bytes.Equal(derived[ed25519.SeedSize:], raw[ed25519.SeedSize:]) {
			zeroBytes(derived)
			return nil, fmt.Errorf("audit key file 64-byte Ed25519 private key failed public-key consistency check")
		}
		return derived, nil
	default:
		return nil, fmt.Errorf("audit key must be raw or hex Ed25519 seed (32B) or private key (64B), got %d bytes", len(raw))
	}
}

// loadConfigPublicKey parses an Ed25519 public key supplied either directly as
// 64-char hex or as a file path containing raw 32 bytes or 64-char hex.
func loadConfigPublicKey(spec string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, nil
	}
	if len(trimmed) == ed25519.PublicKeySize*2 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == ed25519.PublicKeySize {
			return ed25519.PublicKey(decoded), nil
		}
	}
	raw, err := os.ReadFile(trimmed)
	if err != nil {
		return nil, fmt.Errorf("config pubkey must be 64-char hex or a readable file path: %w", err)
	}
	if len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(bytes.Clone(raw)), nil
	}
	decoded, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("config pubkey file must contain 32 raw bytes or 64 hex chars")
	}
	return ed25519.PublicKey(decoded), nil
}

// loadSignedSkillsDir scans dir deterministically for paired <name>.manifest.json
// and <name>.wasm artifacts. Cryptographic signature and SHA-256 verification
// are strictly enforced by runtime.Builder when loading each bundle.
func loadSignedSkillsDir(dir string) ([]kernel.SkillBundle, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(trimmed)
	if err != nil {
		return nil, fmt.Errorf("read skills dir %q: %w", trimmed, err)
	}
	var manifestNames []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if strings.HasSuffix(entry.Name(), ".manifest.json") {
			manifestNames = append(manifestNames, entry.Name())
		}
	}
	sort.Strings(manifestNames)

	bundles := make([]kernel.SkillBundle, 0, len(manifestNames))
	for _, mfName := range manifestNames {
		base := strings.TrimSuffix(mfName, ".manifest.json")
		mfPath := filepath.Join(trimmed, mfName)
		wasmPath := filepath.Join(trimmed, base+".wasm")

		rawManifest, err := os.ReadFile(mfPath)
		if err != nil {
			return nil, fmt.Errorf("read manifest %s: %w", mfName, err)
		}
		var manifest kernel.SkillManifest
		if err := json.Unmarshal(rawManifest, &manifest); err != nil {
			return nil, fmt.Errorf("parse manifest %s: %w", mfName, err)
		}
		wasmBytes, err := os.ReadFile(wasmPath)
		if err != nil {
			return nil, fmt.Errorf("read paired wasm %s.wasm for %s: %w", base, mfName, err)
		}
		bundles = append(bundles, kernel.SkillBundle{
			Manifest:    manifest,
			RawManifest: rawManifest,
			WasmBytes:   wasmBytes,
		})
	}
	return bundles, nil
}

// parseSeedSecret parses "tenant/vertical/key=value" strictly fail-closed
// without ever echoing the secret value after '=' into error messages.
func parseSeedSecret(spec string) (seededSecret, error) {
	lhs, val, ok := strings.Cut(spec, "=")
	if !ok || strings.TrimSpace(lhs) == "" || val == "" {
		return seededSecret{}, fmt.Errorf("invalid --seed-secret %q: expected tenant/vertical/key=<redacted>", strings.TrimSpace(lhs))
	}
	parts := strings.Split(lhs, "/")
	if len(parts) != 3 {
		return seededSecret{}, fmt.Errorf("invalid --seed-secret %q: expected tenant/vertical/key=<redacted>", strings.TrimSpace(lhs))
	}
	tenant := kernel.NormalizeTenantID(parts[0])
	vertical := strings.TrimSpace(parts[1])
	key := strings.TrimSpace(parts[2])
	if err := kernel.ValidateTenantID(tenant); err != nil {
		return seededSecret{}, fmt.Errorf("invalid tenant in --seed-secret: %w", err)
	}
	if err := kernel.ValidateVerticalID(vertical); err != nil {
		return seededSecret{}, fmt.Errorf("invalid vertical in --seed-secret: %w", err)
	}
	if key == "" {
		return seededSecret{}, fmt.Errorf("empty secret key in --seed-secret")
	}
	return seededSecret{
		tenantID:   tenant,
		verticalID: vertical,
		key:        key,
		value:      []byte(val),
	}, nil
}

func buildLocalPeerMappings(cfg config.VerticalConfig, flags daemonFlags) ([]runtime.PeerMapping, error) {
	if !cfg.Transport.UDS.Enabled {
		return nil, nil
	}
	role := kernel.Role(strings.TrimSpace(flags.udsRole))
	if !role.Valid() {
		return nil, fmt.Errorf("invalid --uds-role %q (allowed: viewer, operator, security_admin)", flags.udsRole)
	}
	principal := strings.TrimSpace(flags.udsPrincipal)
	if principal == "" {
		return nil, fmt.Errorf("--uds-principal must not be empty")
	}
	allowed := []string{cfg.TenantID}
	if strings.TrimSpace(flags.udsAllowedTenants) != "" {
		allowed = nil
		for _, t := range strings.Split(flags.udsAllowedTenants, ",") {
			if tr := strings.TrimSpace(t); tr != "" {
				allowed = append(allowed, kernel.NormalizeTenantID(tr))
			}
		}
	}
	m, err := runtime.CurrentLocalPeerMapping(principal, cfg.TenantID, cfg.VerticalID, role, allowed)
	if err != nil {
		return nil, err
	}
	return []runtime.PeerMapping{m}, nil
}
