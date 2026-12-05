package storage

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

// RevocationStore persists revocations of operators, mTLS certificate serials,
// trusted public keys, and active sessions in SQLite so revocations survive
// restarts and are checked fail-closed on every RPC and key verification.
type RevocationStore struct {
	db *DB
}

// NewRevocationStore constructs a persistent RevocationStore.
func NewRevocationStore(db *DB) *RevocationStore {
	return &RevocationStore{db: db}
}

// Revoke durably records a revocation (idempotent on (tenant, vertical, kind, subject)).
func (s *RevocationStore) Revoke(ctx context.Context, rec kernel.RevocationRecord) error {
	rec.Normalize()
	if !rec.Kind.Valid() || rec.Subject == "" || rec.RevocationID == "" {
		return kernel.WrapError(kernel.ErrInvalidInput, "RevocationStore.Revoke", "revocation_id, valid kind, and subject are required")
	}
	if rec.RevokedAt.IsZero() {
		rec.RevokedAt = time.Now().UTC()
	}
	return s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO revocations (revocation_id, tenant_id, vertical_id, kind, subject, revoked_by, reason, revoked_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(tenant_id, vertical_id, kind, subject) DO UPDATE SET
	revoked_by = excluded.revoked_by, reason = excluded.reason, revoked_at = excluded.revoked_at`,
			rec.RevocationID, rec.TenantID, rec.VerticalID, string(rec.Kind),
			strings.ToLower(rec.Subject), rec.RevokedBy, rec.Reason, rec.RevokedAt.UTC().Format(time.RFC3339Nano),
		)
		return err
	})
}

// IsRevoked reports whether (kind, subject) has been revoked in the given scope
// (or globally when vertical_id is empty).
func (s *RevocationStore) IsRevoked(ctx context.Context, tenantID, verticalID string, kind kernel.RevocationKind, subject string) (bool, kernel.RevocationRecord, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	subj := strings.ToLower(strings.TrimSpace(subject))
	if subj == "" {
		return false, kernel.RevocationRecord{}, nil
	}
	var rec kernel.RevocationRecord
	var kindStr, ts string
	err := s.db.SQL().QueryRowContext(ctx, `
SELECT revocation_id, tenant_id, vertical_id, kind, subject, revoked_by, reason, revoked_at
FROM revocations
WHERE tenant_id = ? AND (vertical_id = ? OR vertical_id = '') AND kind = ? AND subject = ?
LIMIT 1`,
		tenantID, strings.TrimSpace(verticalID), string(kind), subj,
	).Scan(&rec.RevocationID, &rec.TenantID, &rec.VerticalID, &kindStr, &rec.Subject, &rec.RevokedBy, &rec.Reason, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return false, kernel.RevocationRecord{}, nil
	}
	if err != nil {
		return false, kernel.RevocationRecord{}, err
	}
	rec.Kind = kernel.RevocationKind(kindStr)
	rec.RevokedAt, _ = time.Parse(time.RFC3339Nano, ts)
	return true, rec, nil
}

// List enumerates all persistent revocations in scope (optionally filtered by kind).
func (s *RevocationStore) List(ctx context.Context, tenantID, verticalID string, kind kernel.RevocationKind) ([]kernel.RevocationRecord, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	query := `SELECT revocation_id, tenant_id, vertical_id, kind, subject, revoked_by, reason, revoked_at FROM revocations WHERE tenant_id = ? AND (vertical_id = ? OR vertical_id = '')`
	args := []any{tenantID, strings.TrimSpace(verticalID)}
	if kind != "" {
		query += ` AND kind = ?`
		args = append(args, string(kind))
	}
	query += ` ORDER BY revoked_at DESC`
	rows, err := s.db.SQL().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []kernel.RevocationRecord
	for rows.Next() {
		var rec kernel.RevocationRecord
		var kindStr, ts string
		if err := rows.Scan(&rec.RevocationID, &rec.TenantID, &rec.VerticalID, &kindStr, &rec.Subject, &rec.RevokedBy, &rec.Reason, &ts); err != nil {
			return nil, err
		}
		rec.Kind = kernel.RevocationKind(kindStr)
		rec.RevokedAt, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, rec)
	}
	return out, rows.Err()
}
