package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

// ObjectiveStore persists encrypted Objectives, immutable PlanVersions, and
// WorkflowNodeRecords in SQLite with AEAD authentication bound to scope IDs.
type ObjectiveStore struct {
	db     *DB
	cipher *FieldCipher
}

// NewObjectiveStore creates an AEAD-authenticated ObjectiveStore.
func NewObjectiveStore(db *DB, cipher *FieldCipher) *ObjectiveStore {
	return &ObjectiveStore{db: db, cipher: cipher}
}

func objRowID(tenantID, verticalID, objID string) string {
	return kernel.NormalizeTenantID(tenantID) + "/" + verticalID + "/" + objID
}

func planRowID(tenantID, verticalID, objID string, ver int) string {
	return objRowID(tenantID, verticalID, objID) + "/v" + strconv.Itoa(ver)
}

func nodeRowID(tenantID, verticalID, objID string, ver int, nodeID string) string {
	return planRowID(tenantID, verticalID, objID, ver) + "/" + nodeID
}

// CreateObjective inserts a new persistent Objective.
func (s *ObjectiveStore) CreateObjective(ctx context.Context, obj kernel.Objective) error {
	obj.Normalize()
	if obj.ObjectiveID == "" {
		return kernel.WrapError(kernel.ErrInvalidInput, "ObjectiveStore.CreateObjective", "objective_id required")
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	ct, kv, err := s.cipher.Encrypt("objectives", "record_ciphertext", objRowID(obj.TenantID, obj.VerticalID, obj.ObjectiveID), raw)
	if err != nil {
		return err
	}
	return s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO objectives (objective_id, tenant_id, vertical_id, status, active_plan_version, key_version, record_ciphertext, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			obj.ObjectiveID, obj.TenantID, obj.VerticalID, string(obj.Status), obj.ActivePlanVersion,
			kv, ct, obj.CreatedAt.UTC().Format(time.RFC3339Nano), obj.UpdatedAt.UTC().Format(time.RFC3339Nano),
		)
		return err
	})
}

// UpdateObjective updates an existing Objective's encrypted payload and indexed status.
func (s *ObjectiveStore) UpdateObjective(ctx context.Context, obj kernel.Objective) error {
	obj.Normalize()
	raw, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	ct, kv, err := s.cipher.Encrypt("objectives", "record_ciphertext", objRowID(obj.TenantID, obj.VerticalID, obj.ObjectiveID), raw)
	if err != nil {
		return err
	}
	return s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
UPDATE objectives SET status = ?, active_plan_version = ?, key_version = ?, record_ciphertext = ?, updated_at = ?
WHERE objective_id = ? AND tenant_id = ? AND vertical_id = ?`,
			string(obj.Status), obj.ActivePlanVersion, kv, ct, obj.UpdatedAt.UTC().Format(time.RFC3339Nano),
			obj.ObjectiveID, obj.TenantID, obj.VerticalID,
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return kernel.WrapError(kernel.ErrObjectiveNotFound, "ObjectiveStore.UpdateObjective", obj.ObjectiveID)
		}
		return nil
	})
}

// GetObjective fetches and decrypts a scoped Objective.
func (s *ObjectiveStore) GetObjective(ctx context.Context, tenantID, verticalID, objectiveID string) (kernel.Objective, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	var kv uint32
	var ct []byte
	err := s.db.SQL().QueryRowContext(ctx, `
SELECT key_version, record_ciphertext FROM objectives WHERE objective_id = ? AND tenant_id = ? AND vertical_id = ?`,
		objectiveID, tenantID, verticalID,
	).Scan(&kv, &ct)
	if errors.Is(err, sql.ErrNoRows) {
		return kernel.Objective{}, kernel.WrapError(kernel.ErrObjectiveNotFound, "ObjectiveStore.GetObjective", objectiveID)
	}
	if err != nil {
		return kernel.Objective{}, err
	}
	pt, err := s.cipher.Decrypt("objectives", "record_ciphertext", objRowID(tenantID, verticalID, objectiveID), kv, ct)
	if err != nil {
		return kernel.Objective{}, err
	}
	var obj kernel.Objective
	if err := json.Unmarshal(pt, &obj); err != nil {
		return kernel.Objective{}, err
	}
	return obj, nil
}

// ListObjectives enumerates scoped Objectives ordered by most recently updated.
func (s *ObjectiveStore) ListObjectives(ctx context.Context, filter kernel.ObjectiveFilter) ([]kernel.Objective, error) {
	tenantID := kernel.NormalizeTenantID(filter.TenantID)
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `SELECT objective_id, key_version, record_ciphertext FROM objectives WHERE tenant_id = ? AND vertical_id = ?`
	args := []any{tenantID, filter.VerticalID}
	if filter.Status != "" {
		query += ` AND status = ?`
		args = append(args, string(filter.Status))
	}
	query += ` ORDER BY updated_at DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.SQL().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []kernel.Objective
	for rows.Next() {
		var id string
		var kv uint32
		var ct []byte
		if err := rows.Scan(&id, &kv, &ct); err != nil {
			return nil, err
		}
		pt, err := s.cipher.Decrypt("objectives", "record_ciphertext", objRowID(tenantID, filter.VerticalID, id), kv, ct)
		if err != nil {
			return nil, err
		}
		var obj kernel.Objective
		if err := json.Unmarshal(pt, &obj); err != nil {
			return nil, err
		}
		out = append(out, obj)
	}
	return out, rows.Err()
}

// CreatePlanVersion inserts a new immutable PlanVersion (fails if version exists).
func (s *ObjectiveStore) CreatePlanVersion(ctx context.Context, pv kernel.PlanVersion) error {
	pv.TenantID = kernel.NormalizeTenantID(pv.TenantID)
	if pv.ObjectiveID == "" || pv.PlanVersion <= 0 {
		return kernel.WrapError(kernel.ErrInvalidInput, "ObjectiveStore.CreatePlanVersion", "objective_id and plan_version > 0 required")
	}
	raw, err := json.Marshal(pv)
	if err != nil {
		return err
	}
	ct, kv, err := s.cipher.Encrypt("objective_plans", "plan_ciphertext", planRowID(pv.TenantID, pv.VerticalID, pv.ObjectiveID, pv.PlanVersion), raw)
	if err != nil {
		return err
	}
	return s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO objective_plans (objective_id, plan_version, tenant_id, vertical_id, plan_hash, workflow_status, key_version, plan_ciphertext, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			pv.ObjectiveID, pv.PlanVersion, pv.TenantID, pv.VerticalID, pv.PlanHash, string(pv.WorkflowStatus),
			kv, ct, pv.CreatedAt.UTC().Format(time.RFC3339Nano), pv.UpdatedAt.UTC().Format(time.RFC3339Nano),
		)
		return err
	})
}

// UpdatePlanStatus updates workflow lifecycle status and approval metadata on an
// existing PlanVersion without ever mutating its immutable DAG or hashes.
func (s *ObjectiveStore) UpdatePlanStatus(ctx context.Context, tenantID, verticalID, objectiveID string, version int, status kernel.WorkflowStatus, approvalIDs, approvedBy []string, completedAt *time.Time) error {
	pv, err := s.GetPlanVersion(ctx, tenantID, verticalID, objectiveID, version)
	if err != nil {
		return err
	}
	pv.WorkflowStatus = status
	if len(approvalIDs) > 0 {
		pv.ApprovalIDs = approvalIDs
	}
	if len(approvedBy) > 0 {
		pv.ApprovedBy = approvedBy
	}
	pv.UpdatedAt = time.Now().UTC()
	if completedAt != nil {
		pv.CompletedAt = completedAt
	}
	raw, err := json.Marshal(pv)
	if err != nil {
		return err
	}
	ct, kv, err := s.cipher.Encrypt("objective_plans", "plan_ciphertext", planRowID(pv.TenantID, pv.VerticalID, pv.ObjectiveID, pv.PlanVersion), raw)
	if err != nil {
		return err
	}
	return s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
UPDATE objective_plans SET workflow_status = ?, key_version = ?, plan_ciphertext = ?, updated_at = ?
WHERE objective_id = ? AND plan_version = ? AND tenant_id = ? AND vertical_id = ?`,
			string(status), kv, ct, pv.UpdatedAt.UTC().Format(time.RFC3339Nano),
			objectiveID, version, pv.TenantID, verticalID,
		)
		return err
	})
}

// GetPlanVersion fetches one immutable PlanVersion.
func (s *ObjectiveStore) GetPlanVersion(ctx context.Context, tenantID, verticalID, objectiveID string, version int) (kernel.PlanVersion, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	var kv uint32
	var ct []byte
	err := s.db.SQL().QueryRowContext(ctx, `
SELECT key_version, plan_ciphertext FROM objective_plans
WHERE objective_id = ? AND plan_version = ? AND tenant_id = ? AND vertical_id = ?`,
		objectiveID, version, tenantID, verticalID,
	).Scan(&kv, &ct)
	if errors.Is(err, sql.ErrNoRows) {
		return kernel.PlanVersion{}, kernel.WrapError(kernel.ErrPlanNotFound, "ObjectiveStore.GetPlanVersion", fmt.Sprintf("%s/v%d", objectiveID, version))
	}
	if err != nil {
		return kernel.PlanVersion{}, err
	}
	pt, err := s.cipher.Decrypt("objective_plans", "plan_ciphertext", planRowID(tenantID, verticalID, objectiveID, version), kv, ct)
	if err != nil {
		return kernel.PlanVersion{}, err
	}
	var pv kernel.PlanVersion
	if err := json.Unmarshal(pt, &pv); err != nil {
		return kernel.PlanVersion{}, err
	}
	return pv, nil
}

// ListPlanVersions returns all immutable PlanVersions of an Objective ordered 1..N.
func (s *ObjectiveStore) ListPlanVersions(ctx context.Context, tenantID, verticalID, objectiveID string) ([]kernel.PlanVersion, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	rows, err := s.db.SQL().QueryContext(ctx, `
SELECT plan_version, key_version, plan_ciphertext FROM objective_plans
WHERE objective_id = ? AND tenant_id = ? AND vertical_id = ? ORDER BY plan_version ASC`,
		objectiveID, tenantID, verticalID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []kernel.PlanVersion
	for rows.Next() {
		var ver int
		var kv uint32
		var ct []byte
		if err := rows.Scan(&ver, &kv, &ct); err != nil {
			return nil, err
		}
		pt, err := s.cipher.Decrypt("objective_plans", "plan_ciphertext", planRowID(tenantID, verticalID, objectiveID, ver), kv, ct)
		if err != nil {
			return nil, err
		}
		var pv kernel.PlanVersion
		if err := json.Unmarshal(pt, &pv); err != nil {
			return nil, err
		}
		out = append(out, pv)
	}
	return out, rows.Err()
}
