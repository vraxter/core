package storage

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

// IdempotencyRecord tracks a transactional reservation for ExecuteSkillDirect.
type IdempotencyRecord struct {
	TenantID       string
	VerticalID     string
	IdempotencyKey string
	RequestHash    string
	ObjectiveID    string
	State          string // in_progress | completed | failed | indeterminate
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// IdempotencyStore enforces atomic UNIQUE(tenant_id, vertical_id, idempotency_key)
// reservations inside SQLite BEGIN IMMEDIATE transactions.
type IdempotencyStore struct {
	db *DB
}

// NewIdempotencyStore constructs a persistent SQLite IdempotencyStore.
func NewIdempotencyStore(db *DB) *IdempotencyStore {
	return &IdempotencyStore{db: db}
}

// Reserve atomically inserts a new in_progress reservation for (tenant, vertical, key)
// or returns the existing record. Reusing a key with a different requestHash fails
// closed with kernel.ErrInvalidInput.
func (s *IdempotencyStore) Reserve(
	ctx context.Context,
	tenantID, verticalID, key, requestHash, objectiveID string,
	now time.Time,
) (existing *IdempotencyRecord, reserved bool, err error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	verticalID = strings.TrimSpace(verticalID)
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, false, kernel.WrapError(kernel.ErrInvalidInput, "IdempotencyStore.Reserve", "idempotency_key is required")
	}
	ts := now.UTC().Format(time.RFC3339Nano)
	err = s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		var rec IdempotencyRecord
		var createdStr, updatedStr string
		qErr := tx.QueryRowContext(ctx, `
SELECT tenant_id, vertical_id, idempotency_key, request_hash, objective_id, state, created_at, updated_at
FROM idempotency_keys
WHERE tenant_id = ? AND vertical_id = ? AND idempotency_key = ?`,
			tenantID, verticalID, key,
		).Scan(&rec.TenantID, &rec.VerticalID, &rec.IdempotencyKey, &rec.RequestHash, &rec.ObjectiveID, &rec.State, &createdStr, &updatedStr)
		if qErr == nil {
			if rec.RequestHash != requestHash {
				return kernel.WrapError(kernel.ErrInvalidInput, "IdempotencyStore.Reserve", "idempotency_key already bound to a different request payload")
			}
			rec.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
			rec.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
			existing = &rec
			reserved = false
			return nil
		}
		if !errors.Is(qErr, sql.ErrNoRows) {
			return qErr
		}
		if _, insErr := tx.ExecContext(ctx, `
INSERT INTO idempotency_keys (tenant_id, vertical_id, idempotency_key, request_hash, objective_id, state, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, 'in_progress', ?, ?)`,
			tenantID, verticalID, key, requestHash, objectiveID, ts, ts,
		); insErr != nil {
			return insErr
		}
		reserved = true
		return nil
	})
	return existing, reserved, err
}

// MarkState updates the lifecycle state of an existing idempotency reservation.
func (s *IdempotencyStore) MarkState(ctx context.Context, tenantID, verticalID, key, state string, now time.Time) error {
	tenantID = kernel.NormalizeTenantID(tenantID)
	verticalID = strings.TrimSpace(verticalID)
	key = strings.TrimSpace(key)
	return s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
UPDATE idempotency_keys SET state = ?, updated_at = ?
WHERE tenant_id = ? AND vertical_id = ? AND idempotency_key = ?`,
			state, now.UTC().Format(time.RFC3339Nano), tenantID, verticalID, key,
		)
		return err
	})
}

// MarkInterruptedOnBoot marks any in_progress idempotency reservations left over
// from an unclean crash as indeterminate so retries require reconciliation.
func (s *IdempotencyStore) MarkInterruptedOnBoot(ctx context.Context, now time.Time) (int, error) {
	var count int
	err := s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
UPDATE idempotency_keys SET state = 'indeterminate', updated_at = ?
WHERE state = 'in_progress'`, now.UTC().Format(time.RFC3339Nano))
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		count = int(n)
		return nil
	})
	return count, err
}
