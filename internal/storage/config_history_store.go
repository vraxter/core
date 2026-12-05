package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

// ConfigHistoryStore persists immutable versioned canonical configuration
// snapshots in SQLite (AEAD-encrypted) for history, canonical diff, and rollback.
type ConfigHistoryStore struct {
	db     *DB
	cipher *FieldCipher
}

// NewConfigHistoryStore creates an AEAD-authenticated ConfigHistoryStore.
func NewConfigHistoryStore(db *DB, cipher *FieldCipher) *ConfigHistoryStore {
	return &ConfigHistoryStore{db: db, cipher: cipher}
}

func cfgVerRowID(tenantID, verticalID string, version int) string {
	return kernel.NormalizeTenantID(tenantID) + "/" + verticalID + "/cfgv" + strconv.Itoa(version)
}

// RecordVersion appends the next monotonic immutable config version snapshot.
func (s *ConfigHistoryStore) RecordVersion(ctx context.Context, rec kernel.ConfigVersionRecord) (kernel.ConfigVersionRecord, error) {
	rec.TenantID = kernel.NormalizeTenantID(rec.TenantID)
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	err := s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		var maxVer int
		if err := tx.QueryRowContext(ctx, `
SELECT COALESCE(MAX(version), 0) FROM config_versions WHERE tenant_id = ? AND vertical_id = ?`,
			rec.TenantID, rec.VerticalID,
		).Scan(&maxVer); err != nil {
			return err
		}
		rec.PrevVersion = maxVer
		rec.Version = maxVer + 1
		raw, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		ct, kv, err := s.cipher.Encrypt("config_versions", "record_ciphertext", cfgVerRowID(rec.TenantID, rec.VerticalID, rec.Version), raw)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
INSERT INTO config_versions (tenant_id, vertical_id, version, config_hash, policy_hash, key_version, record_ciphertext, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			rec.TenantID, rec.VerticalID, rec.Version, rec.ConfigHash, rec.PolicyHash, kv, ct,
			rec.CreatedAt.UTC().Format(time.RFC3339Nano),
		)
		return err
	})
	return rec, err
}

// GetVersion retrieves a specific canonical config version.
func (s *ConfigHistoryStore) GetVersion(ctx context.Context, tenantID, verticalID string, version int) (kernel.ConfigVersionRecord, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	var kv uint32
	var ct []byte
	err := s.db.SQL().QueryRowContext(ctx, `
SELECT key_version, record_ciphertext FROM config_versions
WHERE tenant_id = ? AND vertical_id = ? AND version = ?`,
		tenantID, verticalID, version,
	).Scan(&kv, &ct)
	if errors.Is(err, sql.ErrNoRows) {
		return kernel.ConfigVersionRecord{}, kernel.WrapError(kernel.ErrInvalidInput, "ConfigHistoryStore.GetVersion", fmt.Sprintf("config version %d not found", version))
	}
	if err != nil {
		return kernel.ConfigVersionRecord{}, err
	}
	pt, err := s.cipher.Decrypt("config_versions", "record_ciphertext", cfgVerRowID(tenantID, verticalID, version), kv, ct)
	if err != nil {
		return kernel.ConfigVersionRecord{}, err
	}
	var rec kernel.ConfigVersionRecord
	if err := json.Unmarshal(pt, &rec); err != nil {
		return kernel.ConfigVersionRecord{}, err
	}
	return rec, nil
}

// ListVersions returns all persisted config versions ordered newest first.
func (s *ConfigHistoryStore) ListVersions(ctx context.Context, tenantID, verticalID string, limit int) ([]kernel.ConfigVersionRecord, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rows, err := s.db.SQL().QueryContext(ctx, `
SELECT version, key_version, record_ciphertext FROM config_versions
WHERE tenant_id = ? AND vertical_id = ? ORDER BY version DESC LIMIT ?`,
		tenantID, verticalID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []kernel.ConfigVersionRecord
	for rows.Next() {
		var ver int
		var kv uint32
		var ct []byte
		if err := rows.Scan(&ver, &kv, &ct); err != nil {
			return nil, err
		}
		pt, err := s.cipher.Decrypt("config_versions", "record_ciphertext", cfgVerRowID(tenantID, verticalID, ver), kv, ct)
		if err != nil {
			return nil, err
		}
		var rec kernel.ConfigVersionRecord
		if err := json.Unmarshal(pt, &rec); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// DiffCanonicalJSON computes deterministic path-by-path differences between
// two canonical JSON config representations.
func DiffCanonicalJSON(beforeJSON, afterJSON []byte) ([]kernel.ConfigDiffEntry, error) {
	var a, b any
	if err := json.Unmarshal(beforeJSON, &a); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(afterJSON, &b); err != nil {
		return nil, err
	}
	flatA := map[string]string{}
	flatB := map[string]string{}
	flattenJSON("", a, flatA)
	flattenJSON("", b, flatB)

	keys := map[string]struct{}{}
	for k := range flatA {
		keys[k] = struct{}{}
	}
	for k := range flatB {
		keys[k] = struct{}{}
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)

	var diffs []kernel.ConfigDiffEntry
	for _, k := range sorted {
		va, okA := flatA[k]
		vb, okB := flatB[k]
		switch {
		case !okA && okB:
			diffs = append(diffs, kernel.ConfigDiffEntry{Path: k, After: vb, Change: "added"})
		case okA && !okB:
			diffs = append(diffs, kernel.ConfigDiffEntry{Path: k, Before: va, Change: "removed"})
		case va != vb:
			diffs = append(diffs, kernel.ConfigDiffEntry{Path: k, Before: va, After: vb, Change: "modified"})
		}
	}
	return diffs, nil
}

func flattenJSON(prefix string, v any, out map[string]string) {
	switch tv := v.(type) {
	case map[string]any:
		for k, child := range tv {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			flattenJSON(p, child, out)
		}
	case []any:
		raw, _ := json.Marshal(tv)
		out[prefix] = string(raw)
	default:
		raw, _ := json.Marshal(tv)
		out[prefix] = string(raw)
	}
}
