package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

const (
	approvalsTableName     = "approvals"
	approvalNonceColumn    = "nonce_ciphertext"
	approvalProposalColumn = "proposal_ciphertext"
)

// ApprovalStore persists HITL ApprovalTickets with AES-256-GCM encryption on
// both the single-use nonce and the serialized ActionProposal payload.
type ApprovalStore struct {
	db     *DB
	cipher *FieldCipher
}

// NewApprovalStore constructs a durable multi-tenant HITL approval repository.
func NewApprovalStore(db *DB, cipher *FieldCipher) (*ApprovalStore, error) {
	if db == nil || cipher == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewApprovalStore", "db and field cipher are required")
	}
	return &ApprovalStore{db: db, cipher: cipher}, nil
}

type encryptedApprovalProposal struct {
	Proposal             kernel.ActionProposal `json:"proposal"`
	RuleID               string                `json:"rule_id,omitempty"`
	PolicyHash           string                `json:"policy_hash,omitempty"`
	ExecutionContextHash string                `json:"execution_context_hash,omitempty"`
	ConfigHash           string                `json:"config_hash,omitempty"`
}

// Create stores a new pending HITL ticket encrypted per-column.
func (s *ApprovalStore) Create(ctx context.Context, ticket kernel.ApprovalTicket) error {
	ticket.Normalize()
	if err := validateNewTicket(ticket); err != nil {
		return err
	}
	proposalJSON, err := json.Marshal(encryptedApprovalProposal{
		Proposal:             ticket.Proposal,
		RuleID:               strings.TrimSpace(ticket.RuleID),
		PolicyHash:           strings.TrimSpace(ticket.PolicyHash),
		ExecutionContextHash: strings.TrimSpace(ticket.ExecutionContextHash),
		ConfigHash:           strings.TrimSpace(ticket.ConfigHash),
	})
	if err != nil {
		return fmt.Errorf("marshal proposal: %w", err)
	}
	rowID := approvalAADRowID(ticket.TenantID, ticket.VerticalID, ticket.ApprovalID)
	nonceCT, keyVer, err := s.cipher.Encrypt(approvalsTableName, approvalNonceColumn, rowID, []byte(ticket.Nonce))
	if err != nil {
		return err
	}
	proposalCT, propVer, err := s.cipher.Encrypt(approvalsTableName, approvalProposalColumn, rowID, proposalJSON)
	if err != nil {
		return err
	}
	if keyVer != propVer {
		return kernel.WrapError(kernel.ErrCryptoFailure, "ApprovalStore.Create", "key version mismatch")
	}

	return s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		const q = `
INSERT INTO approvals (
	approval_id, tenant_id, vertical_id, decision_id, action_hash,
	key_version, nonce_ciphertext, proposal_ciphertext, state,
	requested_by, resolved_by, reason, created_at, expires_at, resolved_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, '')`
		_, err := tx.ExecContext(
			ctx, q,
			ticket.ApprovalID, ticket.TenantID, ticket.VerticalID, ticket.DecisionID, ticket.ActionHash,
			keyVer, nonceCT, proposalCT, string(ticket.State),
			ticket.RequestedBy, ticket.Reason,
			ticket.CreatedAt.UTC().Format(time.RFC3339Nano),
			ticket.ExpiresAt.UTC().Format(time.RFC3339Nano),
		)
		if err != nil {
			return fmt.Errorf("insert approval ticket: %w", err)
		}
		return nil
	})
}

// ApprovalSignatureEvidence carries persisted Ed25519 approval signature metadata.
type ApprovalSignatureEvidence struct {
	ApproverPubKey     string
	ApproverSignature  string
	SignedApprovalJSON string
}

const approvalSelectCols = `approval_id, tenant_id, vertical_id, decision_id, action_hash,
       key_version, nonce_ciphertext, proposal_ciphertext, state,
       requested_by, resolved_by, approver_pub_key, approver_signature, signed_approval_json,
       reason, created_at, expires_at, resolved_at`

// Get retrieves and decrypts a ticket strictly scoped to (tenantID, verticalID, approvalID).
func (s *ApprovalStore) Get(ctx context.Context, tenantID, verticalID, approvalID string) (kernel.ApprovalTicket, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	verticalID = strings.TrimSpace(verticalID)
	approvalID = strings.TrimSpace(approvalID)
	if err := kernel.ValidateTenantID(tenantID); err != nil {
		return kernel.ApprovalTicket{}, err
	}
	if err := kernel.ValidateVerticalID(verticalID); err != nil {
		return kernel.ApprovalTicket{}, err
	}
	q := "SELECT " + approvalSelectCols + " FROM approvals WHERE approval_id = ? AND tenant_id = ? AND vertical_id = ?"
	row := s.db.SQL().QueryRowContext(ctx, q, approvalID, tenantID, verticalID)
	return s.scanTicket(row)
}

// ListPending returns non-expired pending approval tickets for (tenantID, verticalID).
func (s *ApprovalStore) ListPending(ctx context.Context, tenantID, verticalID string, now time.Time) ([]kernel.ApprovalTicket, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	verticalID = strings.TrimSpace(verticalID)
	if err := kernel.ValidateTenantID(tenantID); err != nil {
		return nil, err
	}
	if err := kernel.ValidateVerticalID(verticalID); err != nil {
		return nil, err
	}
	q := "SELECT " + approvalSelectCols + " FROM approvals WHERE tenant_id = ? AND vertical_id = ? AND state = ? ORDER BY created_at ASC"
	rows, err := s.db.SQL().QueryContext(ctx, q, tenantID, verticalID, string(kernel.ApprovalStatePending))
	if err != nil {
		return nil, fmt.Errorf("list pending approvals: %w", err)
	}
	defer rows.Close()

	var result []kernel.ApprovalTicket
	for rows.Next() {
		ticket, err := s.scanTicket(rows)
		if err != nil {
			return nil, err
		}
		if !now.IsZero() && now.After(ticket.ExpiresAt) {
			continue
		}
		result = append(result, ticket)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pending approvals: %w", err)
	}
	return result, nil
}

// ResolveAtomic loads a ticket inside a serialized BEGIN IMMEDIATE transaction,
// invokes decide to compute the target transition (or reject), and performs a
// single-use compare-and-swap update from pending to the next state.
func (s *ApprovalStore) ResolveAtomic(
	ctx context.Context,
	tenantID, verticalID, approvalID string,
	now time.Time,
	decide func(kernel.ApprovalTicket) (nextState kernel.ApprovalState, resolvedBy, reason string, err error),
) (kernel.ApprovalTicket, error) {
	return s.ResolveAtomicWithEvidence(ctx, tenantID, verticalID, approvalID, now, ApprovalSignatureEvidence{}, decide)
}

// ResolveAtomicWithEvidence performs ResolveAtomic and durably persists any
// verified personal Ed25519 approval signature evidence in SQLite.
func (s *ApprovalStore) ResolveAtomicWithEvidence(
	ctx context.Context,
	tenantID, verticalID, approvalID string,
	now time.Time,
	evidence ApprovalSignatureEvidence,
	decide func(kernel.ApprovalTicket) (nextState kernel.ApprovalState, resolvedBy, reason string, err error),
) (kernel.ApprovalTicket, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	verticalID = strings.TrimSpace(verticalID)
	approvalID = strings.TrimSpace(approvalID)
	if err := kernel.ValidateTenantID(tenantID); err != nil {
		return kernel.ApprovalTicket{}, err
	}
	if err := kernel.ValidateVerticalID(verticalID); err != nil {
		return kernel.ApprovalTicket{}, err
	}

	var (
		updated     kernel.ApprovalTicket
		deferredErr error
	)
	err := s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		sel := "SELECT " + approvalSelectCols + " FROM approvals WHERE approval_id = ? AND tenant_id = ? AND vertical_id = ?"
		ticket, err := s.scanTicket(tx.QueryRowContext(ctx, sel, approvalID, tenantID, verticalID))
		if err != nil {
			return err
		}
		nextState, resolvedBy, reason, decErr := decide(ticket)
		if nextState == "" {
			return decErr
		}
		resolvedAt := now.UTC()
		const upd = `
UPDATE approvals
SET state = ?, resolved_by = ?, approver_pub_key = ?, approver_signature = ?, signed_approval_json = ?, reason = ?, resolved_at = ?
WHERE approval_id = ? AND tenant_id = ? AND vertical_id = ? AND state = ?`
		res, err := tx.ExecContext(
			ctx, upd,
			string(nextState), resolvedBy, evidence.ApproverPubKey, evidence.ApproverSignature, evidence.SignedApprovalJSON,
			reason, resolvedAt.Format(time.RFC3339Nano),
			approvalID, tenantID, verticalID, string(kernel.ApprovalStatePending),
		)
		if err != nil {
			return fmt.Errorf("update approval state: %w", err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("approval rows affected: %w", err)
		}
		if affected != 1 {
			return kernel.WrapError(kernel.ErrApprovalAlreadyConsumed, "ApprovalStore.ResolveAtomic", "ticket is no longer pending")
		}
		ticket.State = nextState
		ticket.ResolvedBy = resolvedBy
		ticket.ApproverPubKey = evidence.ApproverPubKey
		ticket.ApproverSignature = evidence.ApproverSignature
		ticket.SignedApprovalJSON = evidence.SignedApprovalJSON
		ticket.Reason = reason
		ticket.ResolvedAt = &resolvedAt
		updated = ticket
		// Return nil so SQLite COMMITs state transitions (e.g. state='expired')
		// before surfacing decErr (e.g. ErrApprovalExpired) to the caller.
		deferredErr = decErr
		return nil
	})
	if err != nil {
		return kernel.ApprovalTicket{}, err
	}
	return updated, deferredErr
}

type rowScanner interface {
	Scan(dest ...any) error
}

func (s *ApprovalStore) scanTicket(row rowScanner) (kernel.ApprovalTicket, error) {
	var (
		t                                       kernel.ApprovalTicket
		keyVer                                  uint32
		nonceCT, proposalCT                     []byte
		stateStr, createdStr, expiresStr, resAt string
	)
	err := row.Scan(
		&t.ApprovalID, &t.TenantID, &t.VerticalID, &t.DecisionID, &t.ActionHash,
		&keyVer, &nonceCT, &proposalCT, &stateStr,
		&t.RequestedBy, &t.ResolvedBy, &t.ApproverPubKey, &t.ApproverSignature, &t.SignedApprovalJSON,
		&t.Reason, &createdStr, &expiresStr, &resAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return kernel.ApprovalTicket{}, kernel.WrapError(kernel.ErrApprovalNotFound, "ApprovalStore", "ticket not found")
	}
	if err != nil {
		return kernel.ApprovalTicket{}, fmt.Errorf("scan approval ticket: %w", err)
	}
	rowID := approvalAADRowID(t.TenantID, t.VerticalID, t.ApprovalID)
	noncePlain, err := s.cipher.Decrypt(approvalsTableName, approvalNonceColumn, rowID, keyVer, nonceCT)
	if err != nil {
		return kernel.ApprovalTicket{}, err
	}
	proposalPlain, err := s.cipher.Decrypt(approvalsTableName, approvalProposalColumn, rowID, keyVer, proposalCT)
	if err != nil {
		return kernel.ApprovalTicket{}, err
	}
	var env encryptedApprovalProposal
	if err := json.Unmarshal(proposalPlain, &env); err == nil && env.Proposal.ProposalID != "" {
		t.Proposal = env.Proposal
		t.RuleID = strings.TrimSpace(env.RuleID)
		t.PolicyHash = strings.TrimSpace(env.PolicyHash)
		t.ExecutionContextHash = strings.TrimSpace(env.ExecutionContextHash)
		t.ConfigHash = strings.TrimSpace(env.ConfigHash)
	} else if err := json.Unmarshal(proposalPlain, &t.Proposal); err != nil {
		return kernel.ApprovalTicket{}, kernel.WrapError(kernel.ErrApprovalTampered, "ApprovalStore", "corrupted proposal payload")
	}
	t.Nonce = string(noncePlain)
	t.State = kernel.ApprovalState(stateStr)
	if t.CreatedAt, err = time.Parse(time.RFC3339Nano, createdStr); err != nil {
		return kernel.ApprovalTicket{}, fmt.Errorf("parse created_at: %w", err)
	}
	if t.ExpiresAt, err = time.Parse(time.RFC3339Nano, expiresStr); err != nil {
		return kernel.ApprovalTicket{}, fmt.Errorf("parse expires_at: %w", err)
	}
	if resAt != "" {
		parsed, pErr := time.Parse(time.RFC3339Nano, resAt)
		if pErr != nil {
			return kernel.ApprovalTicket{}, fmt.Errorf("parse resolved_at: %w", pErr)
		}
		t.ResolvedAt = &parsed
	}
	return t, nil
}

func approvalAADRowID(tenantID, verticalID, approvalID string) string {
	return fmt.Sprintf("%s/%s/%s", tenantID, verticalID, approvalID)
}

func validateNewTicket(t kernel.ApprovalTicket) error {
	if t.ApprovalID == "" || strings.ContainsAny(t.ApprovalID, "|/") {
		return kernel.WrapError(kernel.ErrInvalidInput, "ApprovalStore.Create", "valid approval_id is required")
	}
	if err := kernel.ValidateTenantID(t.TenantID); err != nil {
		return err
	}
	if err := kernel.ValidateVerticalID(t.VerticalID); err != nil {
		return err
	}
	if t.DecisionID == "" || t.ActionHash == "" || t.Nonce == "" {
		return kernel.WrapError(kernel.ErrInvalidInput, "ApprovalStore.Create", "decision_id, action_hash, and nonce are required")
	}
	if t.State != kernel.ApprovalStatePending {
		return kernel.WrapError(kernel.ErrInvalidInput, "ApprovalStore.Create", "new ticket must start in pending state")
	}
	if t.CreatedAt.IsZero() || !t.ExpiresAt.After(t.CreatedAt) {
		return kernel.WrapError(kernel.ErrInvalidInput, "ApprovalStore.Create", "expires_at must be after created_at")
	}
	return t.Proposal.Validate()
}
