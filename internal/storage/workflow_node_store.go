package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

// UpsertWorkflowNode persists a node's runtime state inside a PlanVersion.
func (s *ObjectiveStore) UpsertWorkflowNode(ctx context.Context, rec kernel.WorkflowNodeRecord) error {
	rec.TenantID = kernel.NormalizeTenantID(rec.TenantID)
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	ct, kv, err := s.cipher.Encrypt("workflow_nodes", "node_ciphertext", nodeRowID(rec.TenantID, rec.VerticalID, rec.ObjectiveID, rec.PlanVersion, rec.NodeID), raw)
	if err != nil {
		return err
	}
	return s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO workflow_nodes (objective_id, plan_version, node_id, tenant_id, vertical_id, status, operation_id, key_version, node_ciphertext, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(objective_id, plan_version, node_id) DO UPDATE SET
	status = excluded.status, operation_id = excluded.operation_id, key_version = excluded.key_version, node_ciphertext = excluded.node_ciphertext, updated_at = excluded.updated_at`,
			rec.ObjectiveID, rec.PlanVersion, rec.NodeID, rec.TenantID, rec.VerticalID,
			string(rec.Status), rec.OperationID, kv, ct, rec.UpdatedAt.UTC().Format(time.RFC3339Nano),
		)
		return err
	})
}

// GetWorkflowNode fetches one workflow node record.
func (s *ObjectiveStore) GetWorkflowNode(ctx context.Context, tenantID, verticalID, objectiveID string, version int, nodeID string) (kernel.WorkflowNodeRecord, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	var kv uint32
	var ct []byte
	err := s.db.SQL().QueryRowContext(ctx, `
SELECT key_version, node_ciphertext FROM workflow_nodes
WHERE objective_id = ? AND plan_version = ? AND node_id = ? AND tenant_id = ? AND vertical_id = ?`,
		objectiveID, version, nodeID, tenantID, verticalID,
	).Scan(&kv, &ct)
	if errors.Is(err, sql.ErrNoRows) {
		return kernel.WorkflowNodeRecord{}, kernel.WrapError(kernel.ErrObjectiveNotFound, "ObjectiveStore.GetWorkflowNode", nodeID)
	}
	if err != nil {
		return kernel.WorkflowNodeRecord{}, err
	}
	pt, err := s.cipher.Decrypt("workflow_nodes", "node_ciphertext", nodeRowID(tenantID, verticalID, objectiveID, version, nodeID), kv, ct)
	if err != nil {
		return kernel.WorkflowNodeRecord{}, err
	}
	var rec kernel.WorkflowNodeRecord
	if err := json.Unmarshal(pt, &rec); err != nil {
		return kernel.WorkflowNodeRecord{}, err
	}
	return rec, nil
}

// ListWorkflowNodes returns all node records for an Objective's PlanVersion.
func (s *ObjectiveStore) ListWorkflowNodes(ctx context.Context, tenantID, verticalID, objectiveID string, version int) ([]kernel.WorkflowNodeRecord, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	rows, err := s.db.SQL().QueryContext(ctx, `
SELECT node_id, key_version, node_ciphertext FROM workflow_nodes
WHERE objective_id = ? AND plan_version = ? AND tenant_id = ? AND vertical_id = ? ORDER BY node_id ASC`,
		objectiveID, version, tenantID, verticalID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []kernel.WorkflowNodeRecord
	for rows.Next() {
		var nid string
		var kv uint32
		var ct []byte
		if err := rows.Scan(&nid, &kv, &ct); err != nil {
			return nil, err
		}
		pt, err := s.cipher.Decrypt("workflow_nodes", "node_ciphertext", nodeRowID(tenantID, verticalID, objectiveID, version, nid), kv, ct)
		if err != nil {
			return nil, err
		}
		var rec kernel.WorkflowNodeRecord
		if err := json.Unmarshal(pt, &rec); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// MarkInterruptedWorkflowNodesOnBoot transitions any workflow nodes left in
// "running" across an unclean process crash to "indeterminate" so they are
// never silently re-executed without explicit reconciliation.
func (s *ObjectiveStore) MarkInterruptedWorkflowNodesOnBoot(ctx context.Context, now time.Time) (int, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `
SELECT objective_id, plan_version, node_id, tenant_id, vertical_id, key_version, node_ciphertext
FROM workflow_nodes WHERE status = ?`, string(kernel.NodeRunning))
	if err != nil {
		return 0, err
	}
	var affected []kernel.WorkflowNodeRecord
	for rows.Next() {
		var oid, nid, tid, vid string
		var ver int
		var kv uint32
		var ct []byte
		if err := rows.Scan(&oid, &ver, &nid, &tid, &vid, &kv, &ct); err != nil {
			rows.Close()
			return 0, err
		}
		pt, err := s.cipher.Decrypt("workflow_nodes", "node_ciphertext", nodeRowID(tid, vid, oid, ver, nid), kv, ct)
		if err != nil {
			rows.Close()
			return 0, err
		}
		var rec kernel.WorkflowNodeRecord
		if err := json.Unmarshal(pt, &rec); err != nil {
			rows.Close()
			return 0, err
		}
		rec.Status = kernel.NodeIndeterminate
		rec.Error = "interrupted by unclean daemon crash; reconciliation required"
		rec.UpdatedAt = now.UTC()
		affected = append(affected, rec)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, rec := range affected {
		if err := s.UpsertWorkflowNode(ctx, rec); err != nil {
			return 0, err
		}
	}
	return len(affected), nil
}

// ClaimWorkflowNodeForRun atomically transitions a workflow node from
// ('pending', 'ready') -> 'running' inside BEGIN IMMEDIATE using SQLite CAS.
// Returns claimed=false if another concurrent ResumeObjective/worker already claimed it.
func (s *ObjectiveStore) ClaimWorkflowNodeForRun(ctx context.Context, rec kernel.WorkflowNodeRecord) (bool, error) {
	rec.TenantID = kernel.NormalizeTenantID(rec.TenantID)
	rec.Status = kernel.NodeRunning
	raw, err := json.Marshal(rec)
	if err != nil {
		return false, err
	}
	ct, kv, err := s.cipher.Encrypt("workflow_nodes", "node_ciphertext", nodeRowID(rec.TenantID, rec.VerticalID, rec.ObjectiveID, rec.PlanVersion, rec.NodeID), raw)
	if err != nil {
		return false, err
	}
	var claimed bool
	err = s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
UPDATE workflow_nodes
SET status = ?, attempt = attempt + 1, operation_id = ?, key_version = ?, node_ciphertext = ?, updated_at = ?
WHERE objective_id = ? AND plan_version = ? AND node_id = ? AND tenant_id = ? AND vertical_id = ?
  AND status IN (?, ?)`,
			string(kernel.NodeRunning), rec.OperationID, kv, ct, rec.UpdatedAt.UTC().Format(time.RFC3339Nano),
			rec.ObjectiveID, rec.PlanVersion, rec.NodeID, rec.TenantID, rec.VerticalID,
			string(kernel.NodePending), string(kernel.NodeReady),
		)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		claimed = n == 1
		return nil
	})
	return claimed, err
}

// CommitNodeAndOperationAtomic updates both operations and workflow_nodes in a
// single BEGIN IMMEDIATE SQLite transaction so a crash cannot leave OpStore
// completed while workflow_nodes remains running/indeterminate.
func (s *ObjectiveStore) CommitNodeAndOperationAtomic(ctx context.Context, opRec kernel.OperationRecord, nodeRec kernel.WorkflowNodeRecord) error {
	opRec.Normalize()
	if opRec.UpdatedAt.IsZero() {
		opRec.UpdatedAt = time.Now().UTC()
	}
	opRaw, err := json.Marshal(opRec)
	if err != nil {
		return kernel.WrapError(kernel.ErrCryptoFailure, "CommitNodeAndOperationAtomic", err.Error())
	}
	opCT, opKV, err := s.cipher.Encrypt(operationTableName, "record", opRowID(opRec.TenantID, opRec.VerticalID, opRec.OperationID), opRaw)
	if err != nil {
		return err
	}

	nodeRec.TenantID = kernel.NormalizeTenantID(nodeRec.TenantID)
	nodeRaw, err := json.Marshal(nodeRec)
	if err != nil {
		return err
	}
	nodeCT, nodeKV, err := s.cipher.Encrypt("workflow_nodes", "node_ciphertext", nodeRowID(nodeRec.TenantID, nodeRec.VerticalID, nodeRec.ObjectiveID, nodeRec.PlanVersion, nodeRec.NodeID), nodeRaw)
	if err != nil {
		return err
	}

	return s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
UPDATE operations
SET authorization_state = ?, execution_state = ?, external_effect_state = ?, reconciliation_state = ?,
    key_version = ?, record_ciphertext = ?, updated_at = ?
WHERE operation_id = ? AND tenant_id = ? AND vertical_id = ?`,
			string(opRec.AuthorizationState), string(opRec.ExecutionState), string(opRec.ExternalEffectState), string(opRec.ReconciliationState),
			opKV, opCT, opRec.UpdatedAt.UTC().Format(time.RFC3339Nano),
			opRec.OperationID, opRec.TenantID, opRec.VerticalID,
		); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
INSERT INTO workflow_nodes (objective_id, plan_version, node_id, tenant_id, vertical_id, status, operation_id, key_version, node_ciphertext, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(objective_id, plan_version, node_id) DO UPDATE SET
	status = excluded.status, operation_id = excluded.operation_id, key_version = excluded.key_version, node_ciphertext = excluded.node_ciphertext, updated_at = excluded.updated_at`,
			nodeRec.ObjectiveID, nodeRec.PlanVersion, nodeRec.NodeID, nodeRec.TenantID, nodeRec.VerticalID,
			string(nodeRec.Status), nodeRec.OperationID, nodeKV, nodeCT, nodeRec.UpdatedAt.UTC().Format(time.RFC3339Nano),
		)
		return err
	})
}
