package policy

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"time"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

// SignApprovalObject canonically marshals obj (RFC 8785 JCS with signature="")
// using domain_separator="vraxter.approval.v1" and signs it with the approver's
// personal Ed25519 private key.
func SignApprovalObject(priv ed25519.PrivateKey, obj kernel.SignedApprovalObject) (kernel.SignedApprovalObject, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return kernel.SignedApprovalObject{}, kernel.WrapError(kernel.ErrCryptoFailure, "SignApprovalObject", "valid Ed25519 private key required")
	}
	pub := priv.Public().(ed25519.PublicKey)
	obj.DomainSeparator = kernel.ApprovalDomainSeparator
	obj.SignerPubKey = hex.EncodeToString(pub)
	obj.Signature = ""
	payload, err := crypto.CanonicalMarshal(obj)
	if err != nil {
		return kernel.SignedApprovalObject{}, err
	}
	sigHex, err := crypto.SignEd25519Hex(priv, payload)
	if err != nil {
		return kernel.SignedApprovalObject{}, err
	}
	obj.Signature = sigHex
	return obj, nil
}

// VerifySignedApproval verifies a personal Ed25519 SignedApprovalObject against
// the expected approver public key and strict scope/hash/challenge bindings,
// preventing cross-tenant, cross-plan, cross-context, or expired signature reuse.
func VerifySignedApproval(
	obj kernel.SignedApprovalObject,
	expectedTicket kernel.ApprovalTicket,
	approver kernel.Principal,
	trustedApproverPubKey ed25519.PublicKey,
	now time.Time,
) error {
	if obj.DomainSeparator != kernel.ApprovalDomainSeparator {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "invalid domain_separator")
	}
	if len(trustedApproverPubKey) != ed25519.PublicKeySize {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "approver has no enrolled Ed25519 public key")
	}
	if !crypto.ConstantTimeEqual([]byte(strings.ToLower(strings.TrimSpace(obj.SignerPubKey))), []byte(hex.EncodeToString(trustedApproverPubKey))) {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "signer_pub_key does not match enrolled approver key")
	}
	// Strict contextual binding checks (prevent replay across tenant/vertical/plan/policy/exec context).
	if obj.ApprovalID != expectedTicket.ApprovalID ||
		kernel.NormalizeTenantID(obj.TenantID) != kernel.NormalizeTenantID(expectedTicket.TenantID) ||
		strings.TrimSpace(obj.VerticalID) != strings.TrimSpace(expectedTicket.VerticalID) ||
		strings.TrimSpace(obj.ApprovedBy) != strings.TrimSpace(approver.ID) ||
		strings.TrimSpace(obj.RequestedBy) != strings.TrimSpace(expectedTicket.RequestedBy) {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "approval identity or scope mismatch")
	}
	if expectedTicket.ActionHash != "" && obj.ActionHash != "" && !crypto.ConstantTimeEqual([]byte(obj.ActionHash), []byte(expectedTicket.ActionHash)) {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "action_hash mismatch")
	}
	if expectedTicket.PolicyHash != "" && !crypto.ConstantTimeEqual([]byte(obj.PolicyHash), []byte(expectedTicket.PolicyHash)) {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "policy_hash mismatch")
	}
	if expectedTicket.ExecutionContextHash != "" && !crypto.ConstantTimeEqual([]byte(obj.ExecutionContextHash), []byte(expectedTicket.ExecutionContextHash)) {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "execution_context_hash mismatch")
	}
	if !crypto.ConstantTimeEqual([]byte(obj.Nonce), []byte(expectedTicket.Nonce)) {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "approval nonce mismatch")
	}
	exp, err := time.Parse(time.RFC3339Nano, obj.ExpiresAt)
	if err != nil {
		if exp2, err2 := time.Parse(time.RFC3339, obj.ExpiresAt); err2 == nil {
			exp = exp2
		} else {
			return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "invalid expires_at timestamp")
		}
	}
	if now.UTC().After(exp.UTC()) {
		return kernel.WrapError(kernel.ErrApprovalExpired, "VerifySignedApproval", "signed approval object expired")
	}

	sigBytes, err := hex.DecodeString(strings.TrimSpace(obj.Signature))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "malformed Ed25519 signature")
	}
	unsigned := obj
	unsigned.Signature = ""
	payload, err := crypto.CanonicalMarshal(unsigned)
	if err != nil {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", err.Error())
	}
	if !ed25519.Verify(trustedApproverPubKey, payload, sigBytes) {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "Ed25519 signature verification failed")
	}
	return nil
}

func (g *Gate) verifyOptionalSignedApproval(ticket kernel.ApprovalTicket, req kernel.ApprovalResolution) error {
	g.mu.RLock()
	rs := g.verticals[verticalScopeKey(ticket.TenantID, ticket.VerticalID)]
	g.mu.RUnlock()

	var enrolledHex string
	if rs != nil {
		for _, b := range rs.cfg.Security.RBAC.Bindings {
			if strings.EqualFold(strings.TrimSpace(b.PrincipalID), strings.TrimSpace(req.Approver.ID)) &&
				strings.TrimSpace(b.ApproverPubKeyHex) != "" {
				enrolledHex = strings.TrimSpace(b.ApproverPubKeyHex)
				break
			}
		}
	}
	if enrolledHex == "" && req.SignedApproval == nil {
		return nil
	}
	if req.SignedApproval == nil {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "PolicyGate.ResolveApproval", "enrolled approver must submit personal Ed25519 SignedApprovalObject")
	}
	if enrolledHex == "" {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "PolicyGate.ResolveApproval", "approver has no enrolled approver_pub_key_hex in RBAC bindings")
	}
	rawPub, err := hex.DecodeString(enrolledHex)
	if err != nil || len(rawPub) != ed25519.PublicKeySize {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "PolicyGate.ResolveApproval", "invalid enrolled approver_pub_key_hex")
	}
	return VerifySignedApproval(*req.SignedApproval, ticket, req.Approver, ed25519.PublicKey(rawPub), g.clock())
}
