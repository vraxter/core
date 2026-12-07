package policy

import (
	"context"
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
	if expectedTicket.ActionHash != "" {
		if strings.TrimSpace(obj.ActionHash) == "" || !crypto.ConstantTimeEqual([]byte(obj.ActionHash), []byte(expectedTicket.ActionHash)) {
			return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "action_hash mismatch or missing")
		}
	}
	if strings.TrimSpace(obj.DecisionID) != "" && expectedTicket.DecisionID != "" &&
		!crypto.ConstantTimeEqual([]byte(strings.TrimSpace(obj.DecisionID)), []byte(expectedTicket.DecisionID)) {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "decision_id mismatch")
	}
	if expectedTicket.PolicyHash != "" && !crypto.ConstantTimeEqual([]byte(obj.PolicyHash), []byte(expectedTicket.PolicyHash)) {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "policy_hash mismatch")
	}
	if expectedTicket.ExecutionContextHash != "" && !crypto.ConstantTimeEqual([]byte(obj.ExecutionContextHash), []byte(expectedTicket.ExecutionContextHash)) {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "execution_context_hash mismatch")
	}
	if strings.TrimSpace(obj.PlanHash) != "" {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "plan_hash mismatch: single-action approval ticket does not bind a plan_hash")
	}
	if !crypto.ConstantTimeEqual([]byte(obj.Nonce), []byte(expectedTicket.Nonce)) {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "approval nonce mismatch")
	}
	exp, err := parseApprovalTime(obj.ExpiresAt)
	if err != nil {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "invalid expires_at timestamp")
	}
	if now.UTC().After(exp.UTC()) {
		return kernel.WrapError(kernel.ErrApprovalExpired, "VerifySignedApproval", "signed approval object expired")
	}
	if strings.TrimSpace(obj.SignedAt) != "" {
		signedAt, sErr := parseApprovalTime(obj.SignedAt)
		if sErr != nil {
			return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "invalid signed_at timestamp")
		}
		if signedAt.UTC().After(now.UTC().Add(time.Minute)) || signedAt.UTC().After(exp.UTC()) {
			return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "VerifySignedApproval", "signed_at timestamp out of valid bounds")
		}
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

func parseApprovalTime(raw string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, raw)
}

func (g *Gate) verifyOptionalSignedApproval(ctx context.Context, ticket kernel.ApprovalTicket, req kernel.ApprovalResolution) error {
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
	if req.SignedApproval.Decision != "" && req.SignedApproval.Decision != req.Decision {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "PolicyGate.ResolveApproval", "signed approval decision does not match resolution decision")
	}
	if g.revocationCheck != nil {
		revoked, revErr := g.revocationCheck(ctx, ticket.TenantID, ticket.VerticalID, kernel.RevocationPublicKey, strings.ToLower(enrolledHex))
		if revErr != nil {
			return kernel.WrapError(kernel.ErrRevoked, "PolicyGate.ResolveApproval", "approver public key revocation check failed (fail-closed): "+revErr.Error())
		}
		if revoked {
			return kernel.WrapError(kernel.ErrRevoked, "PolicyGate.ResolveApproval", "approver public key has been revoked")
		}
	}
	rawPub, err := hex.DecodeString(enrolledHex)
	if err != nil || len(rawPub) != ed25519.PublicKeySize {
		return kernel.WrapError(kernel.ErrApprovalSignatureInvalid, "PolicyGate.ResolveApproval", "invalid enrolled approver_pub_key_hex")
	}
	return VerifySignedApproval(*req.SignedApproval, ticket, req.Approver, ed25519.PublicKey(rawPub), g.clock())
}
