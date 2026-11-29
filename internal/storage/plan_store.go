package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

// ComputePlanHash computes the deterministic RFC 8785 (JCS) SHA-256 hash over
// the ordered PlannedSteps of an ExecutionPlan to prevent plan tampering.
func ComputePlanHash(steps []kernel.PlannedStep) (string, error) {
	return crypto.CanonicalHashValue(steps)
}

// PlanStore persists ExecutionPlans encrypted with AES-256-GCM bound to AAD
// "tenant_id|vertical_id|session_id|plan_id", restricting read and resolution
// strictly to owner/collaborator participants (or security_admin in scope).
type PlanStore struct {
	db     *DB
	cipher *FieldCipher
	clock  func() time.Time
}

// NewPlanStore constructs an encrypted PlanStore over db and cipher.
func NewPlanStore(db *DB, cipher *FieldCipher, clock func() time.Time) (*PlanStore, error) {
	if db == nil || cipher == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewPlanStore", "db and field cipher are required")
	}
	if clock == nil {
		clock = time.Now
	}
	return &PlanStore{db: db, cipher: cipher, clock: clock}, nil
}

// SavePlan encrypts and persists a pending ExecutionPlan inside BEGIN IMMEDIATE.
func (ps *PlanStore) SavePlan(ctx context.Context, actor kernel.Principal, plan kernel.ExecutionPlan) error {
	actor.Normalize()
	if err := actor.Validate(); err != nil {
		return err
	}
	plan.TenantID = kernel.NormalizeTenantID(plan.TenantID)
	plan.VerticalID = strings.TrimSpace(plan.VerticalID)
	plan.SessionID = strings.TrimSpace(plan.SessionID)
	plan.PlanID = strings.TrimSpace(plan.PlanID)
	if plan.PlanID == "" || plan.SessionID == "" {
		return kernel.WrapError(kernel.ErrInvalidInput, "PlanStore.SavePlan", "plan_id and session_id are required")
	}
	if err := rejectAADDelimiter("PlanStore.SavePlan", "plan_id", plan.PlanID); err != nil {
		return err
	}
	if err := rejectAADDelimiter("PlanStore.SavePlan", "session_id", plan.SessionID); err != nil {
		return err
	}

	computedHash, err := ComputePlanHash(plan.Steps)
	if err != nil {
		return err
	}
	if plan.PlanHash != "" && !crypto.ConstantTimeEqual([]byte(plan.PlanHash), []byte(computedHash)) {
		return kernel.WrapError(kernel.ErrPlanTampered, "PlanStore.SavePlan", "supplied plan_hash does not match canonical steps")
	}
	plan.PlanHash = computedHash
	if plan.Status == "" {
		plan.Status = kernel.PlanStatusPendingConfirmation
	}
	if plan.CreatedAt.IsZero() {
		plan.CreatedAt = ps.clock().UTC()
	}

	return ps.db.WriteTx(ctx, func(tx *sql.Tx) error {
		sess, err := loadSessionQuery(ctx, tx, plan.SessionID)
		if err != nil {
			return err
		}
		if err := verifyPlanWriteAccessTx(ctx, tx, sess, actor, "PlanStore.SavePlan"); err != nil {
			return err
		}
		if err := ensureSessionActive(sess, ps.clock().UTC(), "PlanStore.SavePlan"); err != nil {
			return err
		}
		if sess.TenantID != plan.TenantID || sess.VerticalID != plan.VerticalID {
			return kernel.WrapError(kernel.ErrPermissionDenied, "PlanStore.SavePlan", "plan scope does not match session scope")
		}

		raw, err := json.Marshal(plan)
		if err != nil {
			return fmt.Errorf("marshal execution plan: %w", err)
		}
		aad := buildPlanAAD(plan.TenantID, plan.VerticalID, plan.SessionID, plan.PlanID)
		ct, keyVer, err := ps.cipher.EncryptWithAAD(aad, raw)
		if err != nil {
			return err
		}

		const q = `
INSERT INTO execution_plans (
	plan_id, tenant_id, vertical_id, session_id, turn_seq, plan_hash,
	status, key_version, plan_ciphertext, created_at, resolved_at, resolved_by
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '')`
		if _, err := tx.ExecContext(ctx, q,
			plan.PlanID, plan.TenantID, plan.VerticalID, plan.SessionID, plan.TurnSeq,
			plan.PlanHash, string(plan.Status), keyVer, ct, plan.CreatedAt.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return fmt.Errorf("insert execution_plan: %w", err)
		}
		return nil
	})
}

// GetPlan retrieves and decrypts an ExecutionPlan after checking session ACL
// (owner/collaborator or security_admin) and verifying PlanHash integrity.
func (ps *PlanStore) GetPlan(ctx context.Context, actor kernel.Principal, sessionID, planID string) (kernel.ExecutionPlan, error) {
	actor.Normalize()
	if err := actor.Validate(); err != nil {
		return kernel.ExecutionPlan{}, err
	}
	sid, pid, err := validatePlanIDs("PlanStore.GetPlan", sessionID, planID)
	if err != nil {
		return kernel.ExecutionPlan{}, err
	}

	sess, err := loadSessionQuery(ctx, ps.db.SQL(), sid)
	if err != nil {
		return kernel.ExecutionPlan{}, err
	}
	if err := verifyPlanAccessQuery(ctx, ps.db.SQL(), sess, actor, "PlanStore.GetPlan"); err != nil {
		return kernel.ExecutionPlan{}, err
	}
	return ps.loadAndVerifyPlan(ctx, ps.db.SQL(), sess, pid)
}

// ResolvePlan atomically verifies ACL (owner/collaborator/security_admin),
// pending_confirmation status, and canonical PlanHash before transitioning
// the plan to approved or rejected inside BEGIN IMMEDIATE.
func (ps *PlanStore) ResolvePlan(ctx context.Context, actor kernel.Principal, sessionID, planID string, approved bool) (kernel.ExecutionPlan, error) {
	actor.Normalize()
	if err := actor.Validate(); err != nil {
		return kernel.ExecutionPlan{}, err
	}
	sid, pid, err := validatePlanIDs("PlanStore.ResolvePlan", sessionID, planID)
	if err != nil {
		return kernel.ExecutionPlan{}, err
	}

	var resolved kernel.ExecutionPlan
	err = ps.db.WriteTx(ctx, func(tx *sql.Tx) error {
		sess, err := loadSessionQuery(ctx, tx, sid)
		if err != nil {
			return err
		}
		if err := verifyPlanWriteAccessTx(ctx, tx, sess, actor, "PlanStore.ResolvePlan"); err != nil {
			return err
		}
		if err := ensureSessionActive(sess, ps.clock().UTC(), "PlanStore.ResolvePlan"); err != nil {
			return err
		}
		plan, err := ps.loadAndVerifyPlan(ctx, tx, sess, pid)
		if err != nil {
			return err
		}
		if plan.Status != kernel.PlanStatusPendingConfirmation {
			return kernel.WrapError(kernel.ErrPlanAlreadyResolved, "PlanStore.ResolvePlan", "plan status is "+string(plan.Status))
		}

		now := ps.clock().UTC()
		nextStatus := kernel.PlanStatusRejected
		if approved {
			nextStatus = kernel.PlanStatusApproved
		}
		plan.Status = nextStatus
		plan.ResolvedAt = &now
		plan.ResolvedBy = actor.ID

		raw, err := json.Marshal(plan)
		if err != nil {
			return fmt.Errorf("marshal resolved plan: %w", err)
		}
		aad := buildPlanAAD(plan.TenantID, plan.VerticalID, plan.SessionID, plan.PlanID)
		ct, keyVer, err := ps.cipher.EncryptWithAAD(aad, raw)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE execution_plans
SET status = ?, key_version = ?, plan_ciphertext = ?, resolved_at = ?, resolved_by = ?
WHERE plan_id = ?`,
			string(nextStatus), keyVer, ct, now.Format(time.RFC3339Nano), actor.ID, pid,
		); err != nil {
			return fmt.Errorf("update execution_plan: %w", err)
		}
		resolved = plan
		return nil
	})
	if err != nil {
		return kernel.ExecutionPlan{}, err
	}
	return resolved, nil
}

// MarkExecuted transitions an approved ExecutionPlan to executed status.
func (ps *PlanStore) MarkExecuted(ctx context.Context, actor kernel.Principal, sessionID, planID string) error {
	actor.Normalize()
	if err := actor.Validate(); err != nil {
		return err
	}
	sid, pid, err := validatePlanIDs("PlanStore.MarkExecuted", sessionID, planID)
	if err != nil {
		return err
	}
	return ps.db.WriteTx(ctx, func(tx *sql.Tx) error {
		sess, err := loadSessionQuery(ctx, tx, sid)
		if err != nil {
			return err
		}
		if err := verifyPlanWriteAccessTx(ctx, tx, sess, actor, "PlanStore.MarkExecuted"); err != nil {
			return err
		}
		plan, err := ps.loadAndVerifyPlan(ctx, tx, sess, pid)
		if err != nil {
			return err
		}
		if plan.Status != kernel.PlanStatusApproved {
			return kernel.WrapError(kernel.ErrPlanAlreadyResolved, "PlanStore.MarkExecuted", "plan must be approved before execution: "+string(plan.Status))
		}
		plan.Status = kernel.PlanStatusExecuted
		raw, err := json.Marshal(plan)
		if err != nil {
			return fmt.Errorf("marshal executed plan: %w", err)
		}
		aad := buildPlanAAD(plan.TenantID, plan.VerticalID, plan.SessionID, plan.PlanID)
		ct, keyVer, err := ps.cipher.EncryptWithAAD(aad, raw)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE execution_plans SET status = ?, key_version = ?, plan_ciphertext = ? WHERE plan_id = ?`,
			string(kernel.PlanStatusExecuted), keyVer, ct, plan.PlanID)
		return err
	})
}

func (ps *PlanStore) loadAndVerifyPlan(ctx context.Context, q sqlQuerier, sess kernel.Session, planID string) (kernel.ExecutionPlan, error) {
	var (
		tenantID, verticalID, sessionID, storedHash, statusStr string
		keyVer                                                 uint32
		ct                                                     []byte
	)
	err := q.QueryRowContext(ctx, `
SELECT tenant_id, vertical_id, session_id, plan_hash, status, key_version, plan_ciphertext
FROM execution_plans WHERE plan_id = ?`, planID).Scan(
		&tenantID, &verticalID, &sessionID, &storedHash, &statusStr, &keyVer, &ct,
	)
	if isNoRows(err) {
		return kernel.ExecutionPlan{}, kernel.WrapError(kernel.ErrPlanNotFound, "PlanStore.loadAndVerifyPlan", "plan "+planID)
	}
	if err != nil {
		return kernel.ExecutionPlan{}, fmt.Errorf("query execution_plan: %w", err)
	}
	if tenantID != sess.TenantID || verticalID != sess.VerticalID || sessionID != sess.SessionID {
		return kernel.ExecutionPlan{}, kernel.WrapError(kernel.ErrPermissionDenied, "PlanStore.loadAndVerifyPlan", "plan does not belong to session scope")
	}

	aad := buildPlanAAD(tenantID, verticalID, sessionID, planID)
	plain, decErr := ps.cipher.DecryptWithAAD(aad, keyVer, ct)
	if decErr != nil {
		return kernel.ExecutionPlan{}, fmt.Errorf("%w: %w", kernel.ErrPlanTampered, decErr)
	}
	var plan kernel.ExecutionPlan
	if err := json.Unmarshal(plain, &plan); err != nil {
		return kernel.ExecutionPlan{}, kernel.WrapError(kernel.ErrPlanTampered, "PlanStore.loadAndVerifyPlan", "corrupted execution plan payload")
	}

	recomputed, err := ComputePlanHash(plan.Steps)
	if err != nil {
		return kernel.ExecutionPlan{}, err
	}
	if !crypto.ConstantTimeEqual([]byte(recomputed), []byte(storedHash)) ||
		!crypto.ConstantTimeEqual([]byte(recomputed), []byte(plan.PlanHash)) {
		return kernel.ExecutionPlan{}, kernel.WrapError(kernel.ErrPlanTampered, "PlanStore.loadAndVerifyPlan", "canonical plan_hash mismatch detected")
	}
	if plan.Status != kernel.PlanStatus(statusStr) {
		return kernel.ExecutionPlan{}, kernel.WrapError(kernel.ErrPlanTampered, "PlanStore.loadAndVerifyPlan", "plan status mismatch against encrypted payload")
	}
	return plan, nil
}

func ensureSessionActive(sess kernel.Session, now time.Time, op string) error {
	if sess.Status == kernel.SessionStatusClosed {
		return kernel.WrapError(kernel.ErrSessionClosed, op, "session is closed")
	}
	if sess.Status == kernel.SessionStatusExpired || !now.Before(sess.ExpiresAt) {
		return kernel.WrapError(kernel.ErrSessionExpired, op, "session has expired")
	}
	return nil
}

func verifyPlanWriteAccessTx(ctx context.Context, tx *sql.Tx, sess kernel.Session, actor kernel.Principal, op string) error {
	return verifyPlanScopeAndRole(ctx, tx, sess, actor, op, false)
}

func verifyPlanAccessQuery(ctx context.Context, q sqlQuerier, sess kernel.Session, actor kernel.Principal, op string) error {
	return verifyPlanScopeAndRole(ctx, q, sess, actor, op, true)
}

func verifyPlanScopeAndRole(ctx context.Context, q sqlQuerier, sess kernel.Session, actor kernel.Principal, op string, allowAdminRead bool) error {
	if sess.TenantID != actor.TenantID || sess.VerticalID != actor.VerticalID {
		return kernel.WrapError(kernel.ErrPermissionDenied, op, "cross-tenant or cross-vertical plan access denied")
	}
	if allowAdminRead && actor.Role == kernel.RoleSecurityAdmin {
		return nil
	}
	if actor.Role == kernel.RoleViewer {
		return kernel.WrapError(kernel.ErrPermissionDenied, op, "viewer role cannot read or resolve execution plans")
	}
	level, ok, err := loadParticipantLevelQuery(ctx, q, sess.SessionID, actor.ID)
	if err != nil {
		return err
	}
	if !ok || !level.CanWrite() {
		return kernel.WrapError(kernel.ErrPermissionDenied, op, "plan mutations require session owner or collaborator access")
	}
	return nil
}

func validatePlanIDs(op, sessionID, planID string) (string, string, error) {
	sid := strings.TrimSpace(sessionID)
	pid := strings.TrimSpace(planID)
	if sid == "" || pid == "" {
		return "", "", kernel.WrapError(kernel.ErrInvalidInput, op, "session_id and plan_id are required")
	}
	if err := rejectAADDelimiter(op, "session_id", sid); err != nil {
		return "", "", err
	}
	if err := rejectAADDelimiter(op, "plan_id", pid); err != nil {
		return "", "", err
	}
	return sid, pid, nil
}

func buildPlanAAD(tenantID, verticalID, sessionID, planID string) []byte {
	return []byte(fmt.Sprintf("execution_plans|plan_ciphertext|%s|%s|%s|%s", tenantID, verticalID, sessionID, planID))
}
