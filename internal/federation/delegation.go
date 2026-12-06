// Package federation implements P4.1 verifiable attenuated cross-node delegation
// and P4.2 optional lease/fencing coordination without compromising node sovereignty.
package federation

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

// IssueDelegation signs a new DelegationToken with issuerPriv. When parent is
// non-nil, it enforces max_delegation_depth and strict monotonic attenuation
// across ALL permission dimensions (failing closed with ErrDelegationEscalation).
func IssueDelegation(issuerPriv ed25519.PrivateKey, parent *kernel.DelegationToken, tok kernel.DelegationToken) (kernel.DelegationToken, error) {
	if len(issuerPriv) != ed25519.PrivateKeySize {
		return kernel.DelegationToken{}, kernel.WrapError(kernel.ErrDelegationInvalid, "IssueDelegation", "valid Ed25519 issuer key required")
	}
	if tok.DelegationID == "" {
		tok.DelegationID = uuid.NewString()
	}
	tok.DomainSeparator = kernel.DelegationDomainSeparator
	tok.TenantID = kernel.NormalizeTenantID(tok.TenantID)
	tok.VerticalID = strings.TrimSpace(tok.VerticalID)
	tok.IssuerNodeID = strings.TrimSpace(tok.IssuerNodeID)
	tok.RecipientNodeID = strings.TrimSpace(tok.RecipientNodeID)
	tok.OriginPrincipal = strings.TrimSpace(tok.OriginPrincipal)
	if tok.IssuerNodeID == "" || tok.RecipientNodeID == "" || tok.OriginPrincipal == "" || tok.VerticalID == "" {
		return kernel.DelegationToken{}, kernel.WrapError(kernel.ErrDelegationInvalid, "IssueDelegation", "issuer, recipient, principal, and vertical are required")
	}
	if tok.IssuedAt.IsZero() {
		tok.IssuedAt = time.Now().UTC()
	}
	if tok.ExpiresAt.IsZero() || !tok.ExpiresAt.After(tok.IssuedAt) {
		return kernel.DelegationToken{}, kernel.WrapError(kernel.ErrDelegationInvalid, "IssueDelegation", "expires_at must be strictly after issued_at")
	}
	if tok.Attenuation.MaxDelegationDepth < 0 {
		return kernel.DelegationToken{}, kernel.WrapError(kernel.ErrDelegationInvalid, "IssueDelegation", "max_delegation_depth cannot be negative")
	}

	if parent != nil {
		if err := ValidateAttenuationSubset(*parent, tok); err != nil {
			return kernel.DelegationToken{}, err
		}
		tok.ParentDelegationID = parent.DelegationID
		tok.Depth = parent.Depth + 1
		if tok.OrganizationID == "" {
			tok.OrganizationID = parent.OrganizationID
		}
	} else {
		tok.Depth = 0
		tok.ParentDelegationID = ""
	}

	pub := issuerPriv.Public().(ed25519.PublicKey)
	tok.IssuerPubKey = hex.EncodeToString(pub)
	tok.Signature = ""
	canon, err := crypto.CanonicalMarshal(tok)
	if err != nil {
		return kernel.DelegationToken{}, err
	}
	sigHex, err := crypto.SignEd25519Hex(issuerPriv, canon)
	if err != nil {
		return kernel.DelegationToken{}, err
	}
	tok.Signature = sigHex
	return tok, nil
}

// VerifyDelegationChain verifies every hop's Ed25519 signature, domain
// separator, validity window, chain linkage, max_delegation_depth, and strict
// monotonic attenuation across the full chain, returning the final leaf token.
func VerifyDelegationChain(
	chain []kernel.DelegationToken,
	trustedNodeKeys map[string]ed25519.PublicKey,
	recipientNodeID string,
	now time.Time,
) (kernel.DelegationToken, error) {
	if len(chain) == 0 {
		return kernel.DelegationToken{}, kernel.WrapError(kernel.ErrDelegationInvalid, "VerifyDelegationChain", "empty delegation chain")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for i, hop := range chain {
		if hop.DomainSeparator != kernel.DelegationDomainSeparator {
			return kernel.DelegationToken{}, kernel.WrapError(kernel.ErrDelegationInvalid, "VerifyDelegationChain", "invalid domain_separator")
		}
		if now.Before(hop.IssuedAt) || !now.Before(hop.ExpiresAt) {
			return kernel.DelegationToken{}, kernel.WrapError(kernel.ErrDelegationInvalid, "VerifyDelegationChain", fmt.Sprintf("hop %d expired or not yet valid", i))
		}
		pub, ok := trustedNodeKeys[hop.IssuerNodeID]
		if !ok || len(pub) != ed25519.PublicKeySize {
			return kernel.DelegationToken{}, kernel.WrapError(kernel.ErrDelegationInvalid, "VerifyDelegationChain", fmt.Sprintf("untrusted issuer node %q", hop.IssuerNodeID))
		}
		if !strings.EqualFold(hop.IssuerPubKey, hex.EncodeToString(pub)) {
			return kernel.DelegationToken{}, kernel.WrapError(kernel.ErrDelegationInvalid, "VerifyDelegationChain", "issuer_pub_key mismatch")
		}
		unsigned := hop
		unsigned.Signature = ""
		canon, err := crypto.CanonicalMarshal(unsigned)
		if err != nil {
			return kernel.DelegationToken{}, err
		}
		if !crypto.VerifyEd25519Hex(pub, canon, hop.Signature) {
			return kernel.DelegationToken{}, kernel.WrapError(kernel.ErrDelegationInvalid, "VerifyDelegationChain", fmt.Sprintf("hop %d Ed25519 signature invalid", i))
		}
		if i == 0 {
			if hop.Depth != 0 || hop.ParentDelegationID != "" {
				return kernel.DelegationToken{}, kernel.WrapError(kernel.ErrDelegationInvalid, "VerifyDelegationChain", "root hop must have depth=0 and empty parent_delegation_id")
			}
		} else {
			prev := chain[i-1]
			if hop.ParentDelegationID != prev.DelegationID || hop.IssuerNodeID != prev.RecipientNodeID {
				return kernel.DelegationToken{}, kernel.WrapError(kernel.ErrDelegationInvalid, "VerifyDelegationChain", fmt.Sprintf("broken chain linkage at hop %d", i))
			}
			if hop.Depth != prev.Depth+1 {
				return kernel.DelegationToken{}, kernel.WrapError(kernel.ErrDelegationInvalid, "VerifyDelegationChain", fmt.Sprintf("non-monotonic depth at hop %d", i))
			}
			if err := ValidateAttenuationSubset(prev, hop); err != nil {
				return kernel.DelegationToken{}, err
			}
		}
	}
	leaf := chain[len(chain)-1]
	if strings.TrimSpace(recipientNodeID) != "" && leaf.RecipientNodeID != strings.TrimSpace(recipientNodeID) {
		return kernel.DelegationToken{}, kernel.WrapError(kernel.ErrDelegationInvalid, "VerifyDelegationChain", fmt.Sprintf("delegation recipient %q != local node %q", leaf.RecipientNodeID, recipientNodeID))
	}
	return leaf, nil
}

// ValidateAttenuationSubset enforces strict monotonic narrowing from parent to child.
func ValidateAttenuationSubset(parent, child kernel.DelegationToken) error {
	if child.TenantID != parent.TenantID || child.VerticalID != parent.VerticalID {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "ValidateAttenuation", "cannot change tenant or vertical scope")
	}
	if parent.OrganizationID != "" && child.OrganizationID != "" && child.OrganizationID != parent.OrganizationID {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "ValidateAttenuation", "cannot change organization_id")
	}
	if parent.Depth+1 > parent.Attenuation.MaxDelegationDepth {
		return kernel.WrapError(kernel.ErrDelegationDepthExceeded, "ValidateAttenuation", fmt.Sprintf("depth %d exceeds parent max_delegation_depth %d", parent.Depth+1, parent.Attenuation.MaxDelegationDepth))
	}
	if child.Attenuation.MaxDelegationDepth > parent.Attenuation.MaxDelegationDepth {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "ValidateAttenuation", "cannot widen max_delegation_depth")
	}
	if child.ExpiresAt.After(parent.ExpiresAt) {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "ValidateAttenuation", "cannot extend expires_at beyond parent")
	}
	p, c := parent.Attenuation, child.Attenuation
	if p.ReadOnlyOnly && !c.ReadOnlyOnly {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "ValidateAttenuation", "cannot drop read_only_only restriction")
	}
	if p.RequireLocalHITL && !c.RequireLocalHITL {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "ValidateAttenuation", "cannot drop require_local_hitl restriction")
	}
	if p.MaxNodeExecutions > 0 && (c.MaxNodeExecutions == 0 || c.MaxNodeExecutions > p.MaxNodeExecutions) {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "ValidateAttenuation", "cannot widen max_node_executions")
	}
	if p.MaxTimeout > 0 && (c.MaxTimeout == 0 || c.MaxTimeout > p.MaxTimeout) {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "ValidateAttenuation", "cannot widen max_timeout")
	}
	if p.MaxFuel > 0 && (c.MaxFuel == 0 || c.MaxFuel > p.MaxFuel) {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "ValidateAttenuation", "cannot widen max_fuel")
	}
	if !isSubsetString(c.AllowedCapabilities, p.AllowedCapabilities) {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "ValidateAttenuation", "allowed_capabilities must be a subset of parent")
	}
	if !isSubsetString(c.AllowedTargets, p.AllowedTargets) {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "ValidateAttenuation", "allowed_targets must be a subset of parent")
	}
	if !isSubsetString(c.AllowedSecretRefs, p.AllowedSecretRefs) {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "ValidateAttenuation", "allowed_secret_refs must be a subset of parent")
	}
	if !isSubsetActionKinds(c.AllowedActionKinds, p.AllowedActionKinds) {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "ValidateAttenuation", "allowed_action_kinds must be a subset of parent")
	}
	if !isSubsetNetworkModes(c.AllowedNetworkModes, p.AllowedNetworkModes) {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "ValidateAttenuation", "allowed_network_modes must be a subset of parent")
	}
	return nil
}

// CheckSkillAllowed validates a concrete skill request against leaf Attenuation.
func CheckSkillAllowed(att kernel.DelegationAttenuation, skillName string, readOnly bool) error {
	if att.ReadOnlyOnly && !readOnly {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "CheckSkillAllowed", "delegation requires read_only_only skill")
	}
	if len(att.AllowedTargets) > 0 && !slices.Contains(att.AllowedTargets, skillName) {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "CheckSkillAllowed", fmt.Sprintf("target %q outside delegation allowed_targets", skillName))
	}
	if len(att.AllowedCapabilities) > 0 && !slices.Contains(att.AllowedCapabilities, skillName) {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "CheckSkillAllowed", fmt.Sprintf("capability %q outside delegation allowed_capabilities", skillName))
	}
	return nil
}

// CheckSkillExecutionAllowed enforces all runtime attenuation dimensions on the
// receiving node (action kind, network mode, secret_refs, and fuel ceiling).
func CheckSkillExecutionAllowed(
	att kernel.DelegationAttenuation,
	skillName string,
	readOnly bool,
	actionKind kernel.ActionKind,
	netMode kernel.NetworkMode,
	secretRefs []string,
	maxFuel uint64,
) error {
	if err := CheckSkillAllowed(att, skillName, readOnly); err != nil {
		return err
	}
	if len(att.AllowedActionKinds) > 0 && !slices.Contains(att.AllowedActionKinds, actionKind) {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "CheckSkillExecutionAllowed", fmt.Sprintf("action_kind %q outside delegation allowed_action_kinds", actionKind))
	}
	if len(att.AllowedNetworkModes) > 0 && netMode != "" && !slices.Contains(att.AllowedNetworkModes, netMode) {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "CheckSkillExecutionAllowed", fmt.Sprintf("network_mode %q outside delegation allowed_network_modes", netMode))
	}
	if len(att.AllowedSecretRefs) > 0 {
		for _, ref := range secretRefs {
			if !slices.Contains(att.AllowedSecretRefs, ref) {
				return kernel.WrapError(kernel.ErrDelegationEscalation, "CheckSkillExecutionAllowed", fmt.Sprintf("secret_ref %q outside delegation allowed_secret_refs", ref))
			}
		}
	}
	if att.MaxFuel > 0 && maxFuel > att.MaxFuel {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "CheckSkillExecutionAllowed", fmt.Sprintf("skill max_fuel %d exceeds delegation max_fuel %d", maxFuel, att.MaxFuel))
	}
	return nil
}

// SignReceipt canonically signs a DelegationReceipt with the recipient node's key.
func SignReceipt(priv ed25519.PrivateKey, r kernel.DelegationReceipt) (kernel.DelegationReceipt, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return kernel.DelegationReceipt{}, kernel.WrapError(kernel.ErrCryptoFailure, "SignReceipt", "valid Ed25519 key required")
	}
	r.DomainSeparator = kernel.ReceiptDomainSeparator
	pub := priv.Public().(ed25519.PublicKey)
	r.RecipientPubKey = hex.EncodeToString(pub)
	r.Signature = ""
	canon, err := crypto.CanonicalMarshal(r)
	if err != nil {
		return kernel.DelegationReceipt{}, err
	}
	sigHex, err := crypto.SignEd25519Hex(priv, canon)
	if err != nil {
		return kernel.DelegationReceipt{}, err
	}
	r.Signature = sigHex
	return r, nil
}

// VerifyReceipt verifies a signed DelegationReceipt offline.
func VerifyReceipt(r kernel.DelegationReceipt, pub ed25519.PublicKey) error {
	if r.DomainSeparator != kernel.ReceiptDomainSeparator {
		return kernel.WrapError(kernel.ErrDelegationInvalid, "VerifyReceipt", "invalid receipt domain_separator")
	}
	if len(pub) != ed25519.PublicKeySize || !strings.EqualFold(r.RecipientPubKey, hex.EncodeToString(pub)) {
		return kernel.WrapError(kernel.ErrDelegationInvalid, "VerifyReceipt", "recipient public key mismatch")
	}
	unsigned := r
	unsigned.Signature = ""
	canon, err := crypto.CanonicalMarshal(unsigned)
	if err != nil {
		return err
	}
	if !crypto.VerifyEd25519Hex(pub, canon, r.Signature) {
		return kernel.WrapError(kernel.ErrDelegationInvalid, "VerifyReceipt", "receipt Ed25519 signature invalid")
	}
	return nil
}

func isSubsetString(child, parent []string) bool {
	if len(parent) == 0 {
		return true
	}
	if len(child) == 0 {
		return false
	}
	for _, v := range child {
		if !slices.Contains(parent, v) {
			return false
		}
	}
	return true
}

func isSubsetActionKinds(child, parent []kernel.ActionKind) bool {
	if len(parent) == 0 {
		return true
	}
	if len(child) == 0 {
		return false
	}
	for _, v := range child {
		if !slices.Contains(parent, v) {
			return false
		}
	}
	return true
}

func isSubsetNetworkModes(child, parent []kernel.NetworkMode) bool {
	if len(parent) == 0 {
		return true
	}
	if len(child) == 0 {
		return false
	}
	for _, v := range child {
		if !slices.Contains(parent, v) {
			return false
		}
	}
	return true
}
