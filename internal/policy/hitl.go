package policy

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

const hitlNonceByteLen = 32

type canonicalProposalDigest struct {
	TenantID   string            `json:"tenant_id"`
	VerticalID string            `json:"vertical_id"`
	ActionKind kernel.ActionKind `json:"action_kind"`
	Target     string            `json:"target"`
	Parameters json.RawMessage   `json:"parameters"`
	SecretRefs []string          `json:"secret_refs,omitempty"`
}

// ComputeActionHash computes the canonical RFC 8785 (JCS) SHA-256 hex digest
// binding tenant, vertical, action kind, target, exact parameters, and secret_refs.
func ComputeActionHash(p kernel.ActionProposal) (string, error) {
	p.Normalize()
	if err := p.Validate(); err != nil {
		return "", err
	}
	params := p.Parameters
	if len(params) == 0 {
		params = json.RawMessage(`{}`)
	}
	payload := canonicalProposalDigest{
		TenantID:   p.TenantID,
		VerticalID: p.VerticalID,
		ActionKind: p.ActionKind,
		Target:     p.Target,
		Parameters: params,
		SecretRefs: p.SecretRefs,
	}
	return crypto.CanonicalHashValue(payload)
}

// HITLManager manages persisted cryptographic Human-in-the-Loop ApprovalTickets
// backed by storage.ApprovalStore with single-use CSPRNG nonces, strict TTLs,
// canonical action_hash verification, and atomic CAS consumption.
type HITLManager struct {
	store *storage.ApprovalStore
	clock func() time.Time
}

// NewHITLManager constructs a HITLManager backed by store.
func NewHITLManager(store *storage.ApprovalStore, clock func() time.Time) (*HITLManager, error) {
	if store == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewHITLManager", "ApprovalStore is required")
	}
	if clock == nil {
		clock = time.Now
	}
	return &HITLManager{
		store: store,
		clock: clock,
	}, nil
}

// CreateTicket mints and durably persists a pending ApprovalTicket with UUIDv7,
// canonical SHA-256 action_hash, 32-byte CSPRNG nonce, and strict TTL.
func (m *HITLManager) CreateTicket(
	ctx context.Context,
	decisionID, requestedBy, reason string,
	proposal kernel.ActionProposal,
	actionHash string,
	ttl time.Duration,
) (kernel.ApprovalTicket, error) {
	return m.CreateTicketWithRule(ctx, decisionID, "", requestedBy, reason, proposal, actionHash, ttl)
}

// CreateTicketWithRule mints and durably persists a pending ApprovalTicket
// preserving the originating policy RuleID so post-approval execution continues
// to enforce the matched rule's MaxConcurrency slot limit.
func (m *HITLManager) CreateTicketWithRule(
	ctx context.Context,
	decisionID, ruleID, requestedBy, reason string,
	proposal kernel.ActionProposal,
	actionHash string,
	ttl time.Duration,
) (kernel.ApprovalTicket, error) {
	return m.CreateTicketWithContext(ctx, decisionID, ruleID, requestedBy, reason, proposal, actionHash, config.ConfigHashes{}, ttl)
}

// CreateTicketWithContext mints a pending ApprovalTicket bound to the exact
// canonical action_hash, policy_hash, execution_context_hash, and config_hash.
func (m *HITLManager) CreateTicketWithContext(
	ctx context.Context,
	decisionID, ruleID, requestedBy, reason string,
	proposal kernel.ActionProposal,
	actionHash string,
	hashes config.ConfigHashes,
	ttl time.Duration,
) (kernel.ApprovalTicket, error) {
	if ttl <= 0 {
		return kernel.ApprovalTicket{}, kernel.WrapError(kernel.ErrInvalidConfig, "HITLManager.CreateTicket", "approval TTL must be strictly positive")
	}
	proposal.Normalize()
	computedHash, err := ComputeActionHash(proposal)
	if err != nil {
		return kernel.ApprovalTicket{}, err
	}
	if actionHash != "" && !crypto.ConstantTimeEqual([]byte(actionHash), []byte(computedHash)) {
		return kernel.ApprovalTicket{}, kernel.WrapError(kernel.ErrApprovalTampered, "HITLManager.CreateTicket", "provided action_hash does not match canonical proposal hash")
	}

	approvalUUID, err := uuid.NewV7()
	if err != nil {
		return kernel.ApprovalTicket{}, kernel.WrapError(kernel.ErrCryptoFailure, "HITLManager.CreateTicket", "failed to generate UUIDv7")
	}
	nonceBytes, err := crypto.GenerateRandomBytes(hitlNonceByteLen)
	if err != nil {
		return kernel.ApprovalTicket{}, err
	}
	nonceHex := hex.EncodeToString(nonceBytes)
	crypto.Zeroize(nonceBytes)

	now := m.clock().UTC()
	ticket := kernel.ApprovalTicket{
		ApprovalID:           approvalUUID.String(),
		TenantID:             proposal.TenantID,
		VerticalID:           proposal.VerticalID,
		DecisionID:           decisionID,
		RuleID:               strings.TrimSpace(ruleID),
		ActionHash:           computedHash,
		PolicyHash:           strings.TrimSpace(hashes.PolicyHash),
		ExecutionContextHash: strings.TrimSpace(hashes.ExecutionContextHash),
		ConfigHash:           strings.TrimSpace(hashes.ConfigHash),
		Nonce:                nonceHex,
		State:                kernel.ApprovalStatePending,
		Proposal:             proposal.Clone(),
		RequestedBy:          strings.TrimSpace(requestedBy),
		Reason:               strings.TrimSpace(reason),
		CreatedAt:            now,
		ExpiresAt:            now.Add(ttl),
	}
	if err := m.store.Create(ctx, ticket); err != nil {
		return kernel.ApprovalTicket{}, err
	}
	return ticket, nil
}

// ResolveApproval validates approver RBAC, tenant/vertical ownership, TTL,
// constant-time nonce, and canonical action_hash integrity, then atomically
// consumes the ticket inside a BEGIN IMMEDIATE SQLite transaction.
func (m *HITLManager) ResolveApproval(ctx context.Context, req kernel.ApprovalResolution) (kernel.ApprovalResolutionResult, error) {
	req.Approver.Normalize()
	if err := req.Approver.Validate(); err != nil {
		return kernel.ApprovalResolutionResult{}, fmt.Errorf("%w: %w", kernel.ErrDenied, err)
	}
	if !req.Approver.Role.CanResolveApprovals() {
		return kernel.ApprovalResolutionResult{}, fmt.Errorf(
			"%w: %w",
			kernel.ErrPermissionDenied,
			kernel.WrapError(kernel.ErrDenied, "HITLManager.ResolveApproval", "role "+string(req.Approver.Role)+" cannot resolve approvals"),
		)
	}
	if req.Decision != kernel.ApprovalApprove && req.Decision != kernel.ApprovalReject {
		return kernel.ApprovalResolutionResult{}, kernel.WrapError(kernel.ErrInvalidInput, "HITLManager.ResolveApproval", "decision must be approve or reject")
	}

	tenantID := kernel.NormalizeTenantID(req.TenantID)
	verticalID := strings.TrimSpace(req.VerticalID)
	if tenantID != req.Approver.TenantID || verticalID != req.Approver.VerticalID {
		return kernel.ApprovalResolutionResult{}, fmt.Errorf(
			"%w: %w",
			kernel.ErrPermissionDenied,
			kernel.WrapError(kernel.ErrDenied, "HITLManager.ResolveApproval", "approver scope does not match ticket tenant/vertical"),
		)
	}
	if strings.TrimSpace(req.ApprovalID) == "" || strings.TrimSpace(req.Nonce) == "" {
		return kernel.ApprovalResolutionResult{}, kernel.WrapError(kernel.ErrApprovalInvalidNonce, "HITLManager.ResolveApproval", "approval_id and nonce are required")
	}

	now := m.clock().UTC()
	var expiredDuringCheck bool
	var sigEvidence storage.ApprovalSignatureEvidence
	if req.SignedApproval != nil {
		sigEvidence.ApproverPubKey = strings.TrimSpace(req.SignedApproval.SignerPubKey)
		sigEvidence.ApproverSignature = strings.TrimSpace(req.SignedApproval.Signature)
		if rawSigned, mErr := json.Marshal(req.SignedApproval); mErr == nil {
			sigEvidence.SignedApprovalJSON = string(rawSigned)
		}
	}

	updated, err := m.store.ResolveAtomicWithEvidence(ctx, tenantID, verticalID, req.ApprovalID, now, sigEvidence, func(ticket kernel.ApprovalTicket) (kernel.ApprovalState, string, string, error) {
		switch ticket.State {
		case kernel.ApprovalStateExpired:
			return "", "", "", kernel.WrapError(kernel.ErrApprovalExpired, "HITLManager.ResolveApproval", "approval ticket already expired")
		case kernel.ApprovalStatePending:
			// continue checks below
		default:
			return "", "", "", kernel.WrapError(kernel.ErrApprovalAlreadyConsumed, "HITLManager.ResolveApproval", "approval ticket already resolved: "+string(ticket.State))
		}

		// Persist EXPIRED transition durably (commit tx by returning nil decErr, then fail closed below).
		if now.After(ticket.ExpiresAt) {
			expiredDuringCheck = true
			return kernel.ApprovalStateExpired, req.Approver.ID, "expired prior to resolution", nil
		}

		if !crypto.ConstantTimeEqual([]byte(ticket.Nonce), []byte(strings.TrimSpace(req.Nonce))) {
			return "", "", "", kernel.WrapError(kernel.ErrApprovalInvalidNonce, "HITLManager.ResolveApproval", "invalid single-use approval nonce")
		}

		// Recompute canonical action_hash over the stored proposal to catch DB payload tampering.
		recomputed, hashErr := ComputeActionHash(ticket.Proposal)
		if hashErr != nil || !crypto.ConstantTimeEqual([]byte(recomputed), []byte(ticket.ActionHash)) {
			return "", "", "", kernel.WrapError(kernel.ErrApprovalTampered, "HITLManager.ResolveApproval", "persisted proposal hash does not match action_hash")
		}
		if strings.TrimSpace(req.ExpectedActionHash) != "" && !crypto.ConstantTimeEqual([]byte(strings.TrimSpace(req.ExpectedActionHash)), []byte(ticket.ActionHash)) {
			return "", "", "", kernel.WrapError(kernel.ErrApprovalTampered, "HITLManager.ResolveApproval", "caller expected_action_hash does not match ticket action_hash")
		}
		if strings.TrimSpace(req.ExpectedPolicyHash) != "" && ticket.PolicyHash != "" &&
			!crypto.ConstantTimeEqual([]byte(strings.TrimSpace(req.ExpectedPolicyHash)), []byte(ticket.PolicyHash)) {
			return "", "", "", kernel.WrapError(kernel.ErrApprovalContextChanged, "HITLManager.ResolveApproval", "caller expected_policy_hash does not match ticket policy_hash")
		}
		if strings.TrimSpace(req.ExpectedExecutionContextHash) != "" && ticket.ExecutionContextHash != "" &&
			!crypto.ConstantTimeEqual([]byte(strings.TrimSpace(req.ExpectedExecutionContextHash)), []byte(ticket.ExecutionContextHash)) {
			return "", "", "", kernel.WrapError(kernel.ErrApprovalContextChanged, "HITLManager.ResolveApproval", "caller expected_execution_context_hash does not match ticket execution_context_hash")
		}

		if req.Decision == kernel.ApprovalReject {
			return kernel.ApprovalStateRejected, req.Approver.ID, strings.TrimSpace(req.Reason), nil
		}
		return kernel.ApprovalStateConsumed, req.Approver.ID, strings.TrimSpace(req.Reason), nil
	})
	if err != nil {
		return kernel.ApprovalResolutionResult{}, err
	}
	if expiredDuringCheck || updated.State == kernel.ApprovalStateExpired {
		return kernel.ApprovalResolutionResult{Ticket: updated}, kernel.WrapError(kernel.ErrApprovalExpired, "HITLManager.ResolveApproval", "approval ticket TTL expired")
	}

	if updated.State == kernel.ApprovalStateRejected {
		return kernel.ApprovalResolutionResult{Ticket: updated}, nil
	}

	decisionUUID, err := uuid.NewV7()
	if err != nil {
		return kernel.ApprovalResolutionResult{}, kernel.WrapError(kernel.ErrCryptoFailure, "HITLManager.ResolveApproval", "failed to mint DecisionID")
	}
	resolvedRuleID := strings.TrimSpace(updated.RuleID)
	if resolvedRuleID == "" {
		resolvedRuleID = "hitl_approved"
	}
	dec := &kernel.PolicyDecision{
		DecisionID:  decisionUUID.String(),
		TenantID:    updated.TenantID,
		VerticalID:  updated.VerticalID,
		PrincipalID: req.Approver.ID,
		RequestedBy: updated.RequestedBy,
		Effect:      kernel.EffectAllow,
		Allowed:     true,
		ApprovalID:  updated.ApprovalID,
		ActionHash:  updated.ActionHash,
		RuleID:      resolvedRuleID,
		Reason:      updated.Reason,
		DecidedAt:   now,
	}
	return kernel.ApprovalResolutionResult{
		Ticket:         updated,
		PolicyDecision: dec,
	}, nil
}

// GetApproval fetches an approval ticket strictly within the principal's scope.
func (m *HITLManager) GetApproval(ctx context.Context, principal kernel.Principal, approvalID string) (kernel.ApprovalTicket, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.ApprovalTicket{}, fmt.Errorf("%w: %w", kernel.ErrDenied, err)
	}
	return m.store.Get(ctx, principal.TenantID, principal.VerticalID, approvalID)
}

// ListPendingApprovals returns active pending tickets strictly scoped to principal.
func (m *HITLManager) ListPendingApprovals(ctx context.Context, principal kernel.Principal, tenantID, verticalID string) ([]kernel.ApprovalTicket, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", kernel.ErrDenied, err)
	}
	tenantID = kernel.NormalizeTenantID(tenantID)
	verticalID = strings.TrimSpace(verticalID)
	if tenantID != principal.TenantID || verticalID != principal.VerticalID {
		return nil, fmt.Errorf(
			"%w: %w",
			kernel.ErrPermissionDenied,
			kernel.WrapError(kernel.ErrDenied, "HITLManager.ListPendingApprovals", "cross-tenant or cross-vertical approval listing forbidden"),
		)
	}
	return m.store.ListPending(ctx, tenantID, verticalID, m.clock().UTC())
}
