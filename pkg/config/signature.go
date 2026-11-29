package config

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/vraxter/core/pkg/kernel"
)

// LoadOptions provides host-enforced security constraints during startup config
// loading so an attacker with write access to the config file cannot flip
// require_signed_config to false in order to bypass signature checks.
type LoadOptions struct {
	RequireSignedConfig  bool
	TrustedConfigPubKeys []ed25519.PublicKey
	StorageDir           string
}

func applyStorageDirDefaults(cfg *VerticalConfig, storageDir string) {
	dir := strings.TrimSpace(storageDir)
	if dir == "" {
		return
	}
	if strings.TrimSpace(cfg.Security.Crypto.SQLitePath) == "" {
		cfg.Security.Crypto.SQLitePath = filepath.Join(dir, "state.db")
	}
	if strings.TrimSpace(cfg.Security.Crypto.AuditJSONLPath) == "" {
		cfg.Security.Crypto.AuditJSONLPath = filepath.Join(dir, "audit.jsonl")
	}
	if strings.TrimSpace(cfg.Security.Crypto.SandboxWorkDir) == "" {
		cfg.Security.Crypto.SandboxWorkDir = filepath.Join(dir, "sandbox")
	}
}

// DecodeEd25519PublicKeys decodes hex-encoded 32-byte Ed25519 public keys.
func DecodeEd25519PublicKeys(hexKeys []string) ([]ed25519.PublicKey, error) {
	keys := make([]ed25519.PublicKey, 0, len(hexKeys))
	for i, raw := range hexKeys {
		trimmed := strings.TrimSpace(raw)
		decoded, err := hex.DecodeString(trimmed)
		if err != nil || len(decoded) != ed25519.PublicKeySize {
			return nil, kernel.WrapError(
				kernel.ErrInvalidConfig,
				"DecodeEd25519PublicKeys",
				fmt.Sprintf("key[%d] must be a 64-char hex-encoded Ed25519 public key", i),
			)
		}
		keys = append(keys, ed25519.PublicKey(decoded))
	}
	return keys, nil
}

// DecodeEd25519Signature accepts raw 64-byte signatures as well as trimmed hex
// or standard/raw base64 representations commonly stored in config.yaml.sig.
func DecodeEd25519Signature(rawSig []byte) ([]byte, error) {
	if len(rawSig) == ed25519.SignatureSize {
		return bytes.Clone(rawSig), nil
	}
	trimmed := strings.TrimSpace(string(rawSig))
	if trimmed == "" {
		return nil, kernel.WrapError(kernel.ErrConfigSignatureInvalid, "DecodeEd25519Signature", "signature is empty")
	}
	if len(trimmed) == ed25519.SignatureSize*2 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == ed25519.SignatureSize {
			return decoded, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if decoded, err := enc.DecodeString(trimmed); err == nil && len(decoded) == ed25519.SignatureSize {
			return decoded, nil
		}
	}
	return nil, kernel.WrapError(kernel.ErrConfigSignatureInvalid, "DecodeEd25519Signature", "malformed Ed25519 signature")
}

// VerifyConfigSignature verifies rawConfig against rawSig using at least one
// trusted Ed25519 public key. Fails closed if keys or config are empty.
func VerifyConfigSignature(rawConfig, rawSig []byte, trustedKeys []ed25519.PublicKey) error {
	if len(rawConfig) == 0 {
		return kernel.WrapError(kernel.ErrConfigSignatureInvalid, "VerifyConfigSignature", "configuration payload is empty")
	}
	if len(trustedKeys) == 0 {
		return kernel.WrapError(kernel.ErrConfigSignatureInvalid, "VerifyConfigSignature", "no trusted Ed25519 public keys provided")
	}
	sig, err := DecodeEd25519Signature(rawSig)
	if err != nil {
		return err
	}
	for _, pub := range trustedKeys {
		if len(pub) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(pub, rawConfig, sig) {
			return nil
		}
	}
	return kernel.WrapError(kernel.ErrConfigSignatureInvalid, "VerifyConfigSignature", "signature did not verify against any trusted key")
}

// VerifyConfigFileSignature reads configPath and its detached signature file
// (<configPath>.sig, e.g. config.yaml.sig), verifies Ed25519 authenticity, and
// returns the verified raw bytes to eliminate TOCTOU races before parsing.
func VerifyConfigFileSignature(configPath string, trustedKeys []ed25519.PublicKey) ([]byte, error) {
	rawConfig, err := os.ReadFile(configPath)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "VerifyConfigFileSignature", "failed to read config file")
	}
	rawSig, err := os.ReadFile(configPath + ".sig")
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrConfigSignatureInvalid, "VerifyConfigFileSignature", "detached signature file missing or unreadable")
	}
	if err := VerifyConfigSignature(rawConfig, rawSig, trustedKeys); err != nil {
		return nil, err
	}
	return rawConfig, nil
}

// LoadAndVerifyJSON reads a JSON VerticalConfig atomically, enforces Ed25519
// signature verification whenever required by host options or by the config
// itself, decodes strictly without unknown fields, normalizes, and validates.
func LoadAndVerifyJSON(configPath string, opts LoadOptions) (VerticalConfig, error) {
	var rawConfig []byte
	var err error
	if opts.RequireSignedConfig {
		rawConfig, err = VerifyConfigFileSignature(configPath, opts.TrustedConfigPubKeys)
		if err != nil {
			return VerticalConfig{}, err
		}
	} else {
		rawConfig, err = os.ReadFile(configPath)
		if err != nil {
			return VerticalConfig{}, kernel.WrapError(kernel.ErrInvalidConfig, "LoadAndVerifyJSON", "failed to read config file")
		}
	}

	var cfg VerticalConfig
	dec := json.NewDecoder(bytes.NewReader(rawConfig))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return VerticalConfig{}, kernel.WrapError(kernel.ErrInvalidConfig, "LoadAndVerifyJSON", "invalid JSON configuration: "+err.Error())
	}
	if err := ensureNoTrailingJSON(dec); err != nil {
		return VerticalConfig{}, err
	}

	cfg.Normalize()
	applyStorageDirDefaults(&cfg, opts.StorageDir)

	if !opts.RequireSignedConfig && cfg.Security.RequireSignedConfig {
		keys := opts.TrustedConfigPubKeys
		if len(keys) == 0 {
			keys, err = DecodeEd25519PublicKeys(cfg.Security.TrustedConfigPubKeys)
			if err != nil {
				return VerticalConfig{}, err
			}
		}
		rawSig, sigErr := os.ReadFile(configPath + ".sig")
		if sigErr != nil {
			return VerticalConfig{}, kernel.WrapError(kernel.ErrConfigSignatureInvalid, "LoadAndVerifyJSON", "require_signed_config is enabled but .sig file is missing")
		}
		if err := VerifyConfigSignature(rawConfig, rawSig, keys); err != nil {
			return VerticalConfig{}, err
		}
	}

	if err := Validate(cfg); err != nil {
		return VerticalConfig{}, err
	}
	return cfg, nil
}

func ensureNoTrailingJSON(dec *json.Decoder) error {
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return kernel.WrapError(kernel.ErrInvalidConfig, "LoadAndVerifyJSON", "unexpected trailing data after JSON document")
	}
	return nil
}
