package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

// InvalidationSummary counts pending approvals and plans invalidated during restore.
type InvalidationSummary struct {
	ApprovalsInvalidated int `json:"approvals_invalidated"`
	PlansInvalidated     int `json:"plans_invalidated"`
}

// InvalidatePendingApprovalsAndPlans actively marks every pending HITL approval
// ticket as expired and every pending_confirmation execution plan as invalidated
// (updating both indexed columns and authenticated ciphertexts) so a restored
// snapshot can never replay pre-restore approvals or nonces.
func InvalidatePendingApprovalsAndPlans(
	ctx context.Context,
	db *DB,
	cipher *FieldCipher,
	reason string,
	now time.Time,
) (InvalidationSummary, error) {
	if db == nil || cipher == nil {
		return InvalidationSummary{}, kernel.WrapError(kernel.ErrInvalidConfig, "InvalidatePendingApprovalsAndPlans", "db and cipher are required")
	}
	if strings.TrimSpace(reason) == "" {
		reason = "invalidated_by_restore"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ts := now.UTC().Format(time.RFC3339Nano)
	var summary InvalidationSummary

	err := db.WriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
UPDATE approvals
SET state = ?, resolved_by = ?, reason = ?, resolved_at = ?
WHERE state = ?`,
			string(kernel.ApprovalStateExpired), "system:restore", reason, ts, string(kernel.ApprovalStatePending),
		)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		summary.ApprovalsInvalidated = int(n)

		rows, err := tx.QueryContext(ctx, `
SELECT plan_id, tenant_id, vertical_id, session_id, key_version, plan_ciphertext
FROM execution_plans
WHERE status = ?`, string(kernel.PlanStatusPendingConfirmation))
		if err != nil {
			return err
		}
		type pendingPlan struct {
			planID, tenantID, verticalID, sessionID string
			keyVer                                  uint32
			ct                                      []byte
		}
		var plans []pendingPlan
		for rows.Next() {
			var p pendingPlan
			if err := rows.Scan(&p.planID, &p.tenantID, &p.verticalID, &p.sessionID, &p.keyVer, &p.ct); err != nil {
				_ = rows.Close()
				return err
			}
			plans = append(plans, p)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, p := range plans {
			aad := buildPlanAAD(p.tenantID, p.verticalID, p.sessionID, p.planID)
			pt, err := cipher.DecryptWithAAD(aad, p.keyVer, p.ct)
			if err != nil {
				return err
			}
			var plan kernel.ExecutionPlan
			if err := json.Unmarshal(pt, &plan); err != nil {
				return err
			}
			plan.Status = kernel.PlanStatusInvalidated
			t := now.UTC()
			plan.ResolvedAt = &t
			plan.ResolvedBy = "system:restore"
			raw, err := json.Marshal(plan)
			if err != nil {
				return err
			}
			newCT, newKeyVer, err := cipher.EncryptWithAAD(aad, raw)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
UPDATE execution_plans
SET status = ?, key_version = ?, plan_ciphertext = ?, resolved_at = ?, resolved_by = ?
WHERE plan_id = ?`,
				string(kernel.PlanStatusInvalidated), newKeyVer, newCT, ts, "system:restore", p.planID,
			); err != nil {
				return err
			}
			summary.PlansInvalidated++
		}
		return nil
	})
	return summary, err
}
