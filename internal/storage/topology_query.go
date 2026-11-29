package storage

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

// GetNode retrieves and decrypts a single AssetNode scoped strictly to (tenantID, verticalID).
func (ts *TopologyStore) GetNode(ctx context.Context, tenantID, verticalID, nodeID string) (kernel.AssetNode, error) {
	tID := kernel.NormalizeTenantID(tenantID)
	vID := strings.TrimSpace(verticalID)
	nID := strings.TrimSpace(nodeID)
	var (
		n            kernel.AssetNode
		keyVer       uint32
		ct           []byte
		pubI, driftI int
		fsStr, lsStr string
	)
	err := ts.db.SQL().QueryRowContext(ctx, `
SELECT node_id, kind, config_hash, key_version, attributes_ciphertext, exposed_public, drifted, first_seen_at, last_seen_at
FROM asset_nodes
WHERE tenant_id = ? AND vertical_id = ? AND node_id = ?`, tID, vID, nID).Scan(
		&n.NodeID, &n.Kind, &n.ConfigHash, &keyVer, &ct, &pubI, &driftI, &fsStr, &lsStr,
	)
	if isNoRows(err) {
		return kernel.AssetNode{}, kernel.WrapError(kernel.ErrInvalidInput, "TopologyStore.GetNode", "asset node not found: "+nID)
	}
	if err != nil {
		return kernel.AssetNode{}, err
	}
	plain, decErr := ts.cipher.DecryptWithAAD(buildAssetAAD(tID, vID, nID), keyVer, ct)
	if decErr != nil {
		return kernel.AssetNode{}, decErr
	}
	n.TenantID = tID
	n.VerticalID = vID
	n.Attributes = json.RawMessage(plain)
	n.ExposedPublic = pubI != 0
	n.Drifted = driftI != 0
	n.FirstSeenAt, _ = time.Parse(time.RFC3339Nano, fsStr)
	n.LastSeenAt, _ = time.Parse(time.RFC3339Nano, lsStr)
	return n, nil
}

// QueryBlastRadius performs a bounded BFS traversal starting at rootNodeID up
// to maxDepth (clamped to 1..16) strictly isolated to (tenantID, verticalID).
func (ts *TopologyStore) QueryBlastRadius(ctx context.Context, tenantID, verticalID, rootNodeID string, maxDepth int) (kernel.BlastRadiusResult, error) {
	tID := kernel.NormalizeTenantID(tenantID)
	vID := strings.TrimSpace(verticalID)
	root := strings.TrimSpace(rootNodeID)
	if maxDepth <= 0 {
		maxDepth = 3
	}
	if maxDepth > 16 {
		maxDepth = 16
	}

	rootNode, err := ts.GetNode(ctx, tID, vID, root)
	if err != nil {
		return kernel.BlastRadiusResult{}, err
	}
	res := kernel.BlastRadiusResult{
		RootNodeID:  root,
		MaxDepth:    maxDepth,
		Nodes:       []kernel.AssetNode{rootNode},
		DepthByNode: map[string]int{root: 0},
	}

	type qItem struct {
		nodeID string
		depth  int
	}
	queue := []qItem{{nodeID: root, depth: 0}}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= maxDepth {
			continue
		}
		rows, qErr := ts.db.SQL().QueryContext(ctx, `
SELECT src_node_id, relation, dst_node_id, updated_at
FROM asset_edges
WHERE tenant_id = ? AND vertical_id = ? AND src_node_id = ?`, tID, vID, cur.nodeID)
		if qErr != nil {
			return kernel.BlastRadiusResult{}, qErr
		}
		var stepEdges []kernel.AssetEdge
		for rows.Next() {
			var e kernel.AssetEdge
			var upd string
			if err := rows.Scan(&e.SrcNodeID, &e.Relation, &e.DstNodeID, &upd); err != nil {
				_ = rows.Close()
				return kernel.BlastRadiusResult{}, err
			}
			e.TenantID = tID
			e.VerticalID = vID
			e.UpdatedAt, _ = time.Parse(time.RFC3339Nano, upd)
			stepEdges = append(stepEdges, e)
		}
		_ = rows.Close()

		for _, e := range stepEdges {
			res.Edges = append(res.Edges, e)
			if _, visited := res.DepthByNode[e.DstNodeID]; visited {
				continue
			}
			res.DepthByNode[e.DstNodeID] = cur.depth + 1
			if dstNode, getErr := ts.GetNode(ctx, tID, vID, e.DstNodeID); getErr == nil {
				res.Nodes = append(res.Nodes, dstNode)
			}
			queue = append(queue, qItem{nodeID: e.DstNodeID, depth: cur.depth + 1})
		}
	}
	return res, nil
}
