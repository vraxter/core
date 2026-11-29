package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

type cachedAssetFlags struct {
	drifted       bool
	exposedPublic bool
}

// TopologyStore persists a live tenant-isolated asset graph with AES-256-GCM
// encrypted node attributes, JCS SHA-256 drift detection, bounded BFS blast
// radius traversal, and a lock-guarded in-memory index for <1ms CEL lookups.
type TopologyStore struct {
	db     *DB
	cipher *FieldCipher
	clock  func() time.Time

	upsertMu sync.Mutex
	mu       sync.RWMutex
	cache    map[string]cachedAssetFlags
}

// NewTopologyStore constructs TopologyStore and hydrates the in-memory CEL
// drift/exposure cache from SQLite.
func NewTopologyStore(ctx context.Context, db *DB, cipher *FieldCipher, clock func() time.Time) (*TopologyStore, error) {
	if db == nil || cipher == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewTopologyStore", "db and field cipher are required")
	}
	if clock == nil {
		clock = time.Now
	}
	ts := &TopologyStore{
		db:     db,
		cipher: cipher,
		clock:  clock,
		cache:  make(map[string]cachedAssetFlags),
	}
	if err := ts.hydrateCache(ctx); err != nil {
		return nil, err
	}
	return ts, nil
}

// HasDrifted returns whether nodeID drifted in the most recent snapshot (<1ms, 0 tokens).
func (ts *TopologyStore) HasDrifted(tenantID, verticalID, nodeID string) bool {
	key := topoCacheKey(tenantID, verticalID, nodeID)
	ts.mu.RLock()
	f := ts.cache[key]
	ts.mu.RUnlock()
	return f.drifted
}

// IsPublic returns whether nodeID is publicly exposed in the live topology (<1ms, 0 tokens).
func (ts *TopologyStore) IsPublic(tenantID, verticalID, nodeID string) bool {
	key := topoCacheKey(tenantID, verticalID, nodeID)
	ts.mu.RLock()
	f := ts.cache[key]
	ts.mu.RUnlock()
	return f.exposedPublic
}

// UpsertSnapshot atomically reconciles snap against the stored topology for
// (TenantID, VerticalID), computes JCS SHA-256 config_hash per node, encrypts
// attributes with AAD, updates the <1ms CEL cache, and returns DriftDelta.
func (ts *TopologyStore) UpsertSnapshot(ctx context.Context, snap kernel.TopologySnapshot) (kernel.DriftDelta, error) {
	tenantID := kernel.NormalizeTenantID(snap.TenantID)
	verticalID := strings.TrimSpace(snap.VerticalID)
	if err := kernel.ValidateTenantID(tenantID); err != nil {
		return kernel.DriftDelta{}, err
	}
	if err := kernel.ValidateVerticalID(verticalID); err != nil {
		return kernel.DriftDelta{}, err
	}

	now := ts.clock().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	delta := kernel.DriftDelta{
		TenantID:   tenantID,
		VerticalID: verticalID,
		DetectedAt: now,
	}
	nextFlags := make(map[string]cachedAssetFlags, len(snap.Nodes))
	var removedIDs []string

	ts.upsertMu.Lock()
	defer ts.upsertMu.Unlock()

	err := ts.db.WriteTx(ctx, func(tx *sql.Tx) error {
		existing := make(map[string]struct {
			hash      string
			firstSeen string
		})
		rows, err := tx.QueryContext(ctx, `
SELECT node_id, config_hash, first_seen_at
FROM asset_nodes
WHERE tenant_id = ? AND vertical_id = ?`, tenantID, verticalID)
		if err != nil {
			return fmt.Errorf("load existing asset_nodes: %w", err)
		}
		for rows.Next() {
			var nid, ch, fs string
			if err := rows.Scan(&nid, &ch, &fs); err != nil {
				_ = rows.Close()
				return err
			}
			existing[nid] = struct {
				hash      string
				firstSeen string
			}{hash: ch, firstSeen: fs}
		}
		if err := rows.Close(); err != nil {
			return err
		}

		seen := make(map[string]struct{}, len(snap.Nodes))
		for _, node := range snap.Nodes {
			nid := strings.TrimSpace(node.NodeID)
			kind := strings.TrimSpace(node.Kind)
			if nid == "" || kind == "" {
				return kernel.WrapError(kernel.ErrInvalidInput, "TopologyStore.UpsertSnapshot", "node_id and kind are required")
			}
			if err := rejectAADDelimiter("TopologyStore.UpsertSnapshot", "node_id", nid); err != nil {
				return err
			}
			attrs := node.Attributes
			if len(attrs) == 0 {
				attrs = json.RawMessage(`{}`)
			}
			if !json.Valid(attrs) {
				return kernel.WrapError(kernel.ErrInvalidInput, "TopologyStore.UpsertSnapshot", "invalid JSON attributes on node "+nid)
			}
			cfgHash, hashErr := computeAssetConfigHash(kind, node.ExposedPublic, attrs)
			if hashErr != nil {
				return hashErr
			}
			aad := buildAssetAAD(tenantID, verticalID, nid)
			ct, keyVer, encErr := ts.cipher.EncryptWithAAD(aad, attrs)
			if encErr != nil {
				return encErr
			}

			seen[nid] = struct{}{}
			prev, existed := existing[nid]
			drifted := false
			firstSeen := nowStr
			if existed {
				firstSeen = prev.firstSeen
				if !crypto.ConstantTimeEqual([]byte(prev.hash), []byte(cfgHash)) {
					drifted = true
					delta.Modified = append(delta.Modified, kernel.DriftChange{
						NodeID:        nid,
						Kind:          kind,
						ChangeType:    kernel.DriftModified,
						PrevHash:      prev.hash,
						NextHash:      cfgHash,
						ExposedPublic: node.ExposedPublic,
					})
				}
			} else {
				addedNode := node
				addedNode.TenantID = tenantID
				addedNode.VerticalID = verticalID
				addedNode.ConfigHash = cfgHash
				addedNode.FirstSeenAt = now
				addedNode.LastSeenAt = now
				delta.Added = append(delta.Added, addedNode)
			}

			const upsertNode = `
INSERT INTO asset_nodes (
	tenant_id, vertical_id, node_id, kind, config_hash, key_version,
	attributes_ciphertext, exposed_public, drifted, first_seen_at, last_seen_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (tenant_id, vertical_id, node_id) DO UPDATE SET
	kind                  = excluded.kind,
	config_hash           = excluded.config_hash,
	key_version           = excluded.key_version,
	attributes_ciphertext = excluded.attributes_ciphertext,
	exposed_public        = excluded.exposed_public,
	drifted               = excluded.drifted,
	last_seen_at          = excluded.last_seen_at`
			if _, err := tx.ExecContext(ctx, upsertNode,
				tenantID, verticalID, nid, kind, cfgHash, keyVer, ct,
				boolToInt(node.ExposedPublic), boolToInt(drifted), firstSeen, nowStr,
			); err != nil {
				return fmt.Errorf("upsert asset_node %s: %w", nid, err)
			}
			nextFlags[nid] = cachedAssetFlags{drifted: drifted, exposedPublic: node.ExposedPublic}
		}

		for prevID := range existing {
			if _, ok := seen[prevID]; !ok {
				if _, err := tx.ExecContext(ctx, `DELETE FROM asset_nodes WHERE tenant_id = ? AND vertical_id = ? AND node_id = ?`, tenantID, verticalID, prevID); err != nil {
					return fmt.Errorf("delete removed asset_node %s: %w", prevID, err)
				}
				delta.Removed = append(delta.Removed, prevID)
				removedIDs = append(removedIDs, prevID)
			}
		}

		if _, err := tx.ExecContext(ctx, `DELETE FROM asset_edges WHERE tenant_id = ? AND vertical_id = ?`, tenantID, verticalID); err != nil {
			return fmt.Errorf("reset asset_edges: %w", err)
		}
		for _, e := range snap.Edges {
			src := strings.TrimSpace(e.SrcNodeID)
			rel := strings.TrimSpace(e.Relation)
			dst := strings.TrimSpace(e.DstNodeID)
			if src == "" || rel == "" || dst == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, `
INSERT OR REPLACE INTO asset_edges (tenant_id, vertical_id, src_node_id, relation, dst_node_id, updated_at)
VALUES (?, ?, ?, ?, ?, ?)`, tenantID, verticalID, src, rel, dst, nowStr); err != nil {
				return fmt.Errorf("insert asset_edge: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return kernel.DriftDelta{}, err
	}

	ts.mu.Lock()
	for nid, f := range nextFlags {
		ts.cache[topoCacheKey(tenantID, verticalID, nid)] = f
	}
	for _, rid := range removedIDs {
		delete(ts.cache, topoCacheKey(tenantID, verticalID, rid))
	}
	ts.mu.Unlock()
	return delta, nil
}

func (ts *TopologyStore) hydrateCache(ctx context.Context) error {
	rows, err := ts.db.SQL().QueryContext(ctx, `SELECT tenant_id, vertical_id, node_id, exposed_public, drifted FROM asset_nodes`)
	if err != nil {
		return fmt.Errorf("hydrate topology cache: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var tID, vID, nID string
		var pubI, driftI int
		if err := rows.Scan(&tID, &vID, &nID, &pubI, &driftI); err != nil {
			return err
		}
		ts.cache[topoCacheKey(tID, vID, nID)] = cachedAssetFlags{
			drifted:       driftI != 0,
			exposedPublic: pubI != 0,
		}
	}
	return rows.Err()
}

func computeAssetConfigHash(kind string, exposedPublic bool, attrs json.RawMessage) (string, error) {
	var parsed any
	if err := json.Unmarshal(attrs, &parsed); err != nil {
		return "", err
	}
	return crypto.CanonicalHashValue(map[string]any{
		"kind":           kind,
		"exposed_public": exposedPublic,
		"attributes":     parsed,
	})
}

func topoCacheKey(tenantID, verticalID, nodeID string) string {
	return kernel.NormalizeTenantID(tenantID) + "|" + strings.TrimSpace(verticalID) + "|" + strings.TrimSpace(nodeID)
}

func buildAssetAAD(tenantID, verticalID, nodeID string) []byte {
	return []byte(fmt.Sprintf("asset_nodes|attributes_ciphertext|%s|%s|%s", tenantID, verticalID, nodeID))
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
