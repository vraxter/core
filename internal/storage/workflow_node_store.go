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
