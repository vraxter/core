// Package verticalpkg implements signed, secret-free Vertical Packages
// (.vxvert) with semantic capability compatibility checks beyond abi_version.
package verticalpkg

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

// ProvenanceNotice documents the exact security boundary of a verified .vxvert.
const ProvenanceNotice = "A valid Ed25519 signature proves publisher provenance and package integrity; it is NOT a security guarantee of the underlying skill code."

var forbiddenSecretMarkers = []string{
	"-----BEGIN PRIVATE KEY-----",
	"-----BEGIN RSA PRIVATE KEY-----",
	"-----BEGIN EC PRIVATE KEY-----",
	"-----BEGIN OPENSSH PRIVATE KEY-----",
	"master.key",
	"audit.key",
	"config_admin.key",
	"AKIA",
	"sk_live_",
	"ghp_",
}

// PackAndSign validates that manifest contains zero secrets, private keys, or
// local identity bindings, then signs canonical RFC 8785 JCS bytes with Ed25519.
func PackAndSign(manifest kernel.VerticalPackageManifest, priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "verticalpkg.PackAndSign", "valid Ed25519 private key required")
	}
	if manifest.FormatVersion == 0 {
		manifest.FormatVersion = 1
	}
	if err := validateManifestBasics(manifest); err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	manifest.SignerPubKey = hex.EncodeToString(pub)
	manifest.Signature = ""

	signingBytes, err := crypto.CanonicalMarshal(manifest)
	if err != nil {
		return nil, err
	}
	if err := rejectEmbeddedSecrets(signingBytes); err != nil {
		return nil, err
	}
	sigHex, err := crypto.SignEd25519Hex(priv, signingBytes)
	if err != nil {
		return nil, err
	}
	manifest.Signature = sigHex
	return json.MarshalIndent(manifest, "", "  ")
}

// VerifyAndCheckCompatibility verifies the Ed25519 signature, rejects forbidden
// embedded secrets/local identities, checks core semver bounds, and validates
// every semantic RequiredCapability contract against availableCaps.
func VerifyAndCheckCompatibility(
	raw []byte,
	trustedPubKeys []ed25519.PublicKey,
	coreVersion string,
	availableCaps []kernel.CapabilityMetadata,
) (kernel.VerticalPackageManifest, error) {
	if len(trustedPubKeys) == 0 {
		return kernel.VerticalPackageManifest{}, kernel.WrapError(kernel.ErrVerticalIncompatible, "verticalpkg.Verify", "at least one trusted Ed25519 public key required")
	}
	if err := rejectEmbeddedSecrets(raw); err != nil {
		return kernel.VerticalPackageManifest{}, err
	}
	var m kernel.VerticalPackageManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return kernel.VerticalPackageManifest{}, kernel.WrapError(kernel.ErrVerticalIncompatible, "verticalpkg.Verify", "invalid .vxvert JSON: "+err.Error())
	}
	if err := validateManifestBasics(m); err != nil {
		return kernel.VerticalPackageManifest{}, err
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(m.Signature))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return kernel.VerticalPackageManifest{}, kernel.WrapError(kernel.ErrVerticalIncompatible, "verticalpkg.Verify", "malformed Ed25519 signature")
	}
	unsigned := m
	unsigned.Signature = ""
	signingBytes, err := crypto.CanonicalMarshal(unsigned)
	if err != nil {
		return kernel.VerticalPackageManifest{}, err
	}
	if !crypto.VerifyWithTrustedKeys(trustedPubKeys, signingBytes, sigBytes) {
		return kernel.VerticalPackageManifest{}, kernel.WrapError(kernel.ErrVerticalIncompatible, "verticalpkg.Verify", "Ed25519 signature did not verify against trusted keys")
	}
	if err := checkCoreSemver(coreVersion, m.MinCoreVersion, m.MaxCoreVersion); err != nil {
		return kernel.VerticalPackageManifest{}, err
	}
	if err := checkSemanticCapabilities(m.RequiredCapabilities, availableCaps); err != nil {
		return kernel.VerticalPackageManifest{}, err
	}
	return m, nil
}

func validateManifestBasics(m kernel.VerticalPackageManifest) error {
	if m.FormatVersion != 1 {
		return kernel.WrapError(kernel.ErrVerticalIncompatible, "verticalpkg.Validate", fmt.Sprintf("unsupported format_version %d", m.FormatVersion))
	}
	if err := kernel.ValidateIdentifier(strings.TrimSpace(m.Name)); err != nil {
		return kernel.WrapError(kernel.ErrVerticalIncompatible, "verticalpkg.Validate", "invalid vertical name: "+err.Error())
	}
	if strings.TrimSpace(m.Version) == "" || strings.TrimSpace(m.ABIVersion) == "" || strings.TrimSpace(m.MinCoreVersion) == "" {
		return kernel.WrapError(kernel.ErrVerticalIncompatible, "verticalpkg.Validate", "version, abi_version, and min_core_version are required")
	}
	return nil
}

func rejectEmbeddedSecrets(raw []byte) error {
	s := string(raw)
	for _, marker := range forbiddenSecretMarkers {
		if strings.Contains(s, marker) {
			return kernel.WrapError(kernel.ErrVerticalIncompatible, "verticalpkg.SecretCheck", "forbidden secret/private-key marker detected: "+marker)
		}
	}
	return nil
}

func checkSemanticCapabilities(reqs []kernel.CapabilityRequirement, available []kernel.CapabilityMetadata) error {
	byID := make(map[string]kernel.CapabilityMetadata, len(available))
	for _, c := range available {
		byID[c.CapabilityID] = c
		if c.ProviderName != "" {
			byID[c.ProviderName] = c
		}
		for _, tag := range c.Tags {
			byID[tag] = c
		}
	}
	for _, req := range reqs {
		capMeta, ok := byID[strings.TrimSpace(req.CapabilityID)]
		if !ok {
			return kernel.WrapError(kernel.ErrVerticalIncompatible, "verticalpkg.Capabilities", fmt.Sprintf("required capability %q is not installed", req.CapabilityID))
		}
		if req.RequiredReadOnly && !capMeta.ReadOnly {
			return kernel.WrapError(kernel.ErrVerticalIncompatible, "verticalpkg.Capabilities", fmt.Sprintf("capability %q requires read_only=true, but provider %q is mutating", req.CapabilityID, capMeta.ProviderName))
		}
		if req.MinVersion != "" && compareSemver(capMeta.ProviderVersion, req.MinVersion) < 0 {
			return kernel.WrapError(kernel.ErrVerticalIncompatible, "verticalpkg.Capabilities", fmt.Sprintf("capability %q version %s < required %s", req.CapabilityID, capMeta.ProviderVersion, req.MinVersion))
		}
		if req.InputSchemaDigest != "" && len(capMeta.InputSchema) > 0 {
			var v any
			if json.Unmarshal(capMeta.InputSchema, &v) == nil {
				if canon, err := crypto.CanonicalMarshal(v); err == nil {
					sum := sha256.Sum256(canon)
					got := hex.EncodeToString(sum[:])
					if !strings.EqualFold(got, strings.TrimSpace(req.InputSchemaDigest)) {
						return kernel.WrapError(kernel.ErrVerticalIncompatible, "verticalpkg.Capabilities", fmt.Sprintf("capability %q input_schema digest mismatch", req.CapabilityID))
					}
				}
			}
		}
	}
	return nil
}

func checkCoreSemver(cur, minVer, maxVer string) error {
	cur = extractSemver(cur)
	if cur == "" {
		return nil
	}
	if minVer != "" && compareSemver(cur, minVer) < 0 {
		return kernel.WrapError(kernel.ErrVerticalIncompatible, "verticalpkg.Semver", fmt.Sprintf("core version %s < min_core_version %s", cur, minVer))
	}
	if maxVer != "" && compareSemver(cur, maxVer) > 0 {
		return kernel.WrapError(kernel.ErrVerticalIncompatible, "verticalpkg.Semver", fmt.Sprintf("core version %s > max_core_version %s", cur, maxVer))
	}
	return nil
}

func extractSemver(raw string) string {
	if idx := strings.LastIndex(raw, "/"); idx >= 0 {
		raw = raw[idx+1:]
	}
	raw = strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if dash := strings.Index(raw, "-"); dash >= 0 {
		raw = raw[:dash]
	}
	return raw
}

func compareSemver(a, b string) int {
	pa := parseSemverTuple(extractSemver(a))
	pb := parseSemverTuple(extractSemver(b))
	for i := 0; i < 3; i++ {
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	return 0
}

func parseSemverTuple(s string) [3]int {
	parts := strings.Split(s, ".")
	var out [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		n, _ := strconv.Atoi(parts[i])
		out[i] = n
	}
	return out
}
