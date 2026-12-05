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

const operationTableName = "operations"

// OperationStore persists four-state OperationRecords with AEAD encryption
// bound to (tenant_id, vertical_id, operation_id) and supports startup crash recovery.
type OperationStore struct {
	db     *DB
	cipher *FieldCipher
}

// NewOperationStore builds an encrypted OperationStore backed by SQLite WAL.
func NewOperationStore(db *DB, cipher *FieldCipher) (*OperationStore, error) {
	if db == nil || cipher == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewOperationStore", "db and cipher are required")
	}
	return &OperationStore{db: db, cipher: cipher}, nil
}

// Create inserts a new four-state OperationRecord durably.
func (s *OperationStore) Create(ctx context.Context, rec kernel.OperationRecord) error {
	rec.Normalize()
	if err := validateOperationRecord(rec); err != nil {
		return err
	}
	now := rec.CreatedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
		rec.CreatedAt = now
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = now
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return kernel.WrapError(kernel.ErrCryptoFailure, "OperationStore.Create", err.Error())
	}
	ct, keyVer, err := s.cipher.Encrypt(operationTableName, "record", opRowID(rec.TenantID, rec.VerticalID, rec.OperationID), raw)
	if err != nil {
		return err
	}
	return s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO operations (
	operation_id, proposal_id, tenant_id, vertical_id, target, action_hash, idempotency_key,
	authorization_state, execution_state, external_effect_state, reconciliation_state,
	key_version, record_ciphertext, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rec.OperationID, rec.ProposalID, rec.TenantID, rec.VerticalID, rec.Target, rec.ActionHash, rec.IdempotencyKey,
			string(rec.AuthorizationState), string(rec.ExecutionState), string(rec.ExternalEffectState), string(rec.ReconciliationState),
			keyVer, ct, rec.CreatedAt.UTC().Format(time.RFC3339Nano), rec.UpdatedAt.UTC().Format(time.RFC3339Nano),
		)
		return err
	})
}

// Update atomically persists state transitions of an existing OperationRecord.
func (s *OperationStore) Update(ctx context.Context, rec kernel.OperationRecord) error {
	rec.Normalize()
	if err := validateOperationRecord(rec); err != nil {
		return err
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = time.Now().UTC()
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return kernel.WrapError(kernel.ErrCryptoFailure, "OperationStore.Update", err.Error())
	}
	ct, keyVer, err := s.cipher.Encrypt(operationTableName, "record", opRowID(rec.TenantID, rec.VerticalID, rec.OperationID), raw)
	if err != nil {
		return err
	}
	return s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
UPDATE operations
SET authorization_state = ?, execution_state = ?, external_effect_state = ?, reconciliation_state = ?,
    key_version = ?, record_ciphertext = ?, updated_at = ?
WHERE operation_id = ? AND tenant_id = ? AND vertical_id = ?`,
			string(rec.AuthorizationState), string(rec.ExecutionState), string(rec.ExternalEffectState), string(rec.ReconciliationState),
			keyVer, ct, rec.UpdatedAt.UTC().Format(time.RFC3339Nano),
			rec.OperationID, rec.TenantID, rec.VerticalID,
		)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return kernel.WrapError(kernel.ErrOperationNotFound, "OperationStore.Update", rec.OperationID)
		}
		return nil
	})
}

// Get loads and authenticates a single OperationRecord strictly within scope.
func (s *OperationStore) Get(ctx context.Context, tenantID, verticalID, operationID string) (kernel.OperationRecord, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	verticalID = strings.TrimSpace(verticalID)
	operationID = strings.TrimSpace(operationID)
	var keyVer uint32
	var ct []byte
	var authS, execS, extS, recS string
	err := s.db.SQL().QueryRowContext(ctx, `
SELECT authorization_state, execution_state, external_effect_state, reconciliation_state, key_version, record_ciphertext
FROM operations
WHERE operation_id = ? AND tenant_id = ? AND vertical_id = ?`,
		operationID, tenantID, verticalID,
	).Scan(&authS, &execS, &extS, &recS, &keyVer, &ct)
	if errors.Is(err, sql.ErrNoRows) {
		return kernel.OperationRecord{}, kernel.WrapError(kernel.ErrOperationNotFound, "OperationStore.Get", operationID)
	}
	if err != nil {
		return kernel.OperationRecord{}, err
	}
	return s.decryptAndCheck(tenantID, verticalID, operationID, authS, execS, extS, recS, keyVer, ct)
}

// List returns OperationRecords matching filter strictly within scope.
func (s *OperationStore) List(ctx context.Context, filter kernel.OperationFilter) ([]kernel.OperationRecord, error) {
	tenantID := kernel.NormalizeTenantID(filter.TenantID)
	verticalID := strings.TrimSpace(filter.VerticalID)
	limit := filter.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	clauses := []string{"tenant_id = ?"}
	args := []any{tenantID}
	if verticalID != "" {
		clauses = append(clauses, "vertical_id = ?")
		args = append(args, verticalID)
	}
	if filter.ExecutionState != "" {
		clauses = append(clauses, "execution_state = ?")
		args = append(args, string(filter.ExecutionState))
	}
	if filter.ExternalEffectState != "" {
		clauses = append(clauses, "external_effect_state = ?")
		args = append(args, string(filter.ExternalEffectState))
	}
	if filter.ReconciliationState != "" {
		clauses = append(clauses, "reconciliation_state = ?")
		args = append(args, string(filter.ReconciliationState))
	}
	if filter.OnlyOrphans {
		clauses = append(clauses, "(reconciliation_state = ? OR external_effect_state = ?)")
		args = append(args, string(kernel.ReconcilePending), string(kernel.ExternalEffectUnknown))
	}
	args = append(args, limit)
	q := fmt.Sprintf(`
SELECT operation_id, tenant_id, vertical_id, authorization_state, execution_state, external_effect_state, reconciliation_state, key_version, record_ciphertext
FROM operations WHERE %s ORDER BY created_at DESC LIMIT ?`, strings.Join(clauses, " AND "))
	rows, err := s.db.SQL().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []kernel.OperationRecord
	for rows.Next() {
		var opID, tid, vid, authS, execS, extS, recS string
		var keyVer uint32
		var ct []byte
		if err := rows.Scan(&opID, &tid, &vid, &authS, &execS, &extS, &recS, &keyVer, &ct); err != nil {
			return nil, err
		}
		rec, err := s.decryptAndCheck(tid, vid, opID, authS, execS, extS, recS, keyVer, ct)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// MarkInterruptedOnBoot atomically transitions any in-flight operations left in
// intent_logged or running state after a crash to crashed + external_effect=unknown
// + reconciliation=pending so they are never silently re-executed.
func (s *OperationStore) MarkInterruptedOnBoot(ctx context.Context, tenantID, verticalID string, now time.Time) ([]kernel.OperationRecord, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	verticalID = strings.TrimSpace(verticalID)
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var updated []kernel.OperationRecord
	err := s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
SELECT operation_id, tenant_id, vertical_id, authorization_state, execution_state, external_effect_state, reconciliation_state, key_version, record_ciphertext
FROM operations
WHERE tenant_id = ? AND vertical_id = ? AND execution_state IN (?, ?)`,
			tenantID, verticalID, string(kernel.ExecStateIntentLogged), string(kernel.ExecStateRunning),
		)
		if err != nil {
			return err
		}
		var pending []kernel.OperationRecord
		for rows.Next() {
			var opID, tid, vid, authS, execS, extS, recS string
			var keyVer uint32
			var ct []byte
			if err := rows.Scan(&opID, &tid, &vid, &authS, &execS, &extS, &recS, &keyVer, &ct); err != nil {
				_ = rows.Close()
				return err
			}
			rec, err := s.decryptAndCheck(tid, vid, opID, authS, execS, extS, recS, keyVer, ct)
			if err != nil {
				_ = rows.Close()
				return err
			}
			pending = append(pending, rec)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, rec := range pending {
			rec.ExecutionState = kernel.ExecStateCrashed
			rec.ExternalEffectState = kernel.ExternalEffectUnknown
			rec.ReconciliationState = kernel.ReconcilePending
			rec.ErrorMessage = "interrupted by unexpected daemon termination; external effect unknown"
			rec.UpdatedAt = now.UTC()
			raw, err := json.Marshal(rec)
			if err != nil {
				return err
			}
			ct, keyVer, err := s.cipher.Encrypt(operationTableName, "record", opRowID(rec.TenantID, rec.VerticalID, rec.OperationID), raw)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
UPDATE operations
SET execution_state = ?, external_effect_state = ?, reconciliation_state = ?, key_version = ?, record_ciphertext = ?, updated_at = ?
WHERE operation_id = ? AND tenant_id = ? AND vertical_id = ?`,
				string(rec.ExecutionState), string(rec.ExternalEffectState), string(rec.ReconciliationState),
				keyVer, ct, rec.UpdatedAt.Format(time.RFC3339Nano),
				rec.OperationID, rec.TenantID, rec.VerticalID,
			); err != nil {
				return err
			}
			updated = append(updated, rec)
		}
		return nil
	})
	return updated, err
}

func (s *OperationStore) decryptAndCheck(tid, vid, opID, authS, execS, extS, recS string, keyVer uint32, ct []byte) (kernel.OperationRecord, error) {
	pt, err := s.cipher.Decrypt(operationTableName, "record", opRowID(tid, vid, opID), keyVer, ct)
	if err != nil {
		return kernel.OperationRecord{}, err
	}
	var rec kernel.OperationRecord
	if err := json.Unmarshal(pt, &rec); err != nil {
		return kernel.OperationRecord{}, kernel.WrapError(kernel.ErrCryptoFailure, "OperationStore.decrypt", err.Error())
	}
	if string(rec.AuthorizationState) != authS || string(rec.ExecutionState) != execS ||
		string(rec.ExternalEffectState) != extS || string(rec.ReconciliationState) != recS {
		return kernel.OperationRecord{}, kernel.WrapError(kernel.ErrCryptoFailure, "OperationStore.decrypt", "plaintext state columns diverge from authenticated ciphertext")
	}
	return rec, nil
}

func opRowID(tenantID, verticalID, opID string) string {
	return tenantID + "/" + verticalID + "/" + opID
}

func validateOperationRecord(rec kernel.OperationRecord) error {
	if rec.OperationID == "" || rec.ProposalID == "" || rec.Target == "" {
		return kernel.WrapError(kernel.ErrInvalidInput, "OperationStore", "operation_id, proposal_id, and target are required")
	}
	if err := kernel.ValidateTenantID(rec.TenantID); err != nil {
		return err
	}
	if err := kernel.ValidateVerticalID(rec.VerticalID); err != nil {
		return err
	}
	if !rec.AuthorizationState.Valid() || !rec.ExecutionState.Valid() ||
		!rec.ExternalEffectState.Valid() || !rec.ReconciliationState.Valid() {
		return kernel.WrapError(kernel.ErrInvalidInput, "OperationStore", "invalid operation state value")
	}
	return nil
}
