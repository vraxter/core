package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

const (
	secretsTableName  = "secrets"
	secretsColumnName = "ciphertext"
)

// SecretStore persists vertical secrets encrypted per-column and strictly
// isolated by (TenantID, VerticalID, Name).
type SecretStore struct {
	db     *DB
	cipher *FieldCipher
}

// NewSecretStore constructs a multi-tenant encrypted secret repository.
func NewSecretStore(db *DB, cipher *FieldCipher) (*SecretStore, error) {
	if db == nil || cipher == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewSecretStore", "db and field cipher are required")
	}
	return &SecretStore{db: db, cipher: cipher}, nil
}

// Put encrypts and upserts a secret scoped strictly to (tenantID, verticalID, name).
func (s *SecretStore) Put(ctx context.Context, tenantID, verticalID, name string, value []byte) error {
	tenantID, verticalID, name, err := normalizeSecretScope(tenantID, verticalID, name)
	if err != nil {
		return err
	}
	if len(value) == 0 {
		return kernel.WrapError(kernel.ErrInvalidInput, "SecretStore.Put", "secret value cannot be empty")
	}
	rowID := secretRowID(tenantID, verticalID, name)
	ciphertext, version, err := s.cipher.Encrypt(secretsTableName, secretsColumnName, rowID, value)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	return s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		const q = `
INSERT INTO secrets (tenant_id, vertical_id, name, key_version, ciphertext, updated_at)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(tenant_id, vertical_id, name) DO UPDATE SET
	key_version = excluded.key_version,
	ciphertext  = excluded.ciphertext,
	updated_at  = excluded.updated_at`
		if _, err := tx.ExecContext(ctx, q, tenantID, verticalID, name, version, ciphertext, now); err != nil {
			return fmt.Errorf("upsert secret: %w", err)
		}
		return nil
	})
}

// Get fetches and decrypts a secret strictly within (tenantID, verticalID, name).
func (s *SecretStore) Get(ctx context.Context, tenantID, verticalID, name string) ([]byte, error) {
	tenantID, verticalID, name, err := normalizeSecretScope(tenantID, verticalID, name)
	if err != nil {
		return nil, err
	}
	var keyVersion uint32
	var ciphertext []byte
	const q = `SELECT key_version, ciphertext FROM secrets WHERE tenant_id = ? AND vertical_id = ? AND name = ?`
	err = s.db.SQL().QueryRowContext(ctx, q, tenantID, verticalID, name).Scan(&keyVersion, &ciphertext)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, kernel.WrapError(kernel.ErrSecretNotFound, "SecretStore.Get", name)
	}
	if err != nil {
		return nil, fmt.Errorf("query secret: %w", err)
	}
	return s.cipher.Decrypt(secretsTableName, secretsColumnName, secretRowID(tenantID, verticalID, name), keyVersion, ciphertext)
}

// Delete removes a secret within (tenantID, verticalID, name).
func (s *SecretStore) Delete(ctx context.Context, tenantID, verticalID, name string) error {
	tenantID, verticalID, name, err := normalizeSecretScope(tenantID, verticalID, name)
	if err != nil {
		return err
	}
	return s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE tenant_id = ? AND vertical_id = ? AND name = ?`, tenantID, verticalID, name)
		if err != nil {
			return fmt.Errorf("delete secret: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("delete secret rows affected: %w", err)
		}
		if n == 0 {
			return kernel.WrapError(kernel.ErrSecretNotFound, "SecretStore.Delete", name)
		}
		return nil
	})
}

// ListNames returns sorted secret reference names for (tenantID, verticalID) without exposing values.
func (s *SecretStore) ListNames(ctx context.Context, tenantID, verticalID string) ([]string, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	verticalID = strings.TrimSpace(verticalID)
	if err := kernel.ValidateTenantID(tenantID); err != nil {
		return nil, err
	}
	if err := kernel.ValidateVerticalID(verticalID); err != nil {
		return nil, err
	}
	rows, err := s.db.SQL().QueryContext(ctx, `SELECT name FROM secrets WHERE tenant_id = ? AND vertical_id = ? ORDER BY name ASC`, tenantID, verticalID)
	if err != nil {
		return nil, fmt.Errorf("list secrets: %w", err)
	}
	defer rows.Close()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("scan secret name: %w", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate secrets: %w", err)
	}
	return names, nil
}

func normalizeSecretScope(tenantID, verticalID, name string) (string, string, string, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	verticalID = strings.TrimSpace(verticalID)
	name = strings.TrimSpace(name)
	if err := kernel.ValidateTenantID(tenantID); err != nil {
		return "", "", "", err
	}
	if err := kernel.ValidateVerticalID(verticalID); err != nil {
		return "", "", "", err
	}
	if name == "" || strings.ContainsAny(name, "|/\x00") {
		return "", "", "", kernel.WrapError(kernel.ErrInvalidInput, "normalizeSecretScope", "invalid secret name")
	}
	return tenantID, verticalID, name, nil
}

func secretRowID(tenantID, verticalID, name string) string {
	return tenantID + "/" + verticalID + "/" + name
}
