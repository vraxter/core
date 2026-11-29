package kernel

import (
	"context"
	"encoding/json"
	"time"
)

// DriftChangeType classifies how an asset node changed between snapshots.
type DriftChangeType string

const (
	DriftAdded    DriftChangeType = "added"
	DriftModified DriftChangeType = "modified"
	DriftRemoved  DriftChangeType = "removed"
)

// AssetNode represents a discovered infrastructure or cloud entity tracked in
// the live topology graph, isolated strictly by (TenantID, VerticalID).
type AssetNode struct {
	NodeID        string          `json:"node_id"`
	TenantID      string          `json:"tenant_id"`
	VerticalID    string          `json:"vertical_id"`
	Kind          string          `json:"kind"`
	ConfigHash    string          `json:"config_hash"`
	Attributes    json.RawMessage `json:"attributes,omitempty"`
	ExposedPublic bool            `json:"exposed_public"`
	Drifted       bool            `json:"drifted"`
	FirstSeenAt   time.Time       `json:"first_seen_at"`
	LastSeenAt    time.Time       `json:"last_seen_at"`
}

// AssetEdge models a directed dependency/exposure relation between two assets.
type AssetEdge struct {
	TenantID   string    `json:"tenant_id"`
	VerticalID string    `json:"vertical_id"`
	SrcNodeID  string    `json:"src_node_id"`
	Relation   string    `json:"relation"`
	DstNodeID  string    `json:"dst_node_id"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// TopologySnapshot is a point-in-time inventory emitted by a discovery skill.
type TopologySnapshot struct {
	TenantID   string      `json:"tenant_id"`
	VerticalID string      `json:"vertical_id"`
	Nodes      []AssetNode `json:"nodes"`
	Edges      []AssetEdge `json:"edges"`
}

// DriftChange describes a single node configuration hash mutation.
type DriftChange struct {
	NodeID        string          `json:"node_id"`
	Kind          string          `json:"kind"`
	ChangeType    DriftChangeType `json:"change_type"`
	PrevHash      string          `json:"prev_hash,omitempty"`
	NextHash      string          `json:"next_hash,omitempty"`
	ExposedPublic bool            `json:"exposed_public"`
}

// DriftDelta summarizes all nodes added, modified, or removed by UpsertSnapshot.
type DriftDelta struct {
	TenantID   string        `json:"tenant_id"`
	VerticalID string        `json:"vertical_id"`
	Added      []AssetNode   `json:"added,omitempty"`
	Modified   []DriftChange `json:"modified,omitempty"`
	Removed    []string      `json:"removed,omitempty"`
	DetectedAt time.Time     `json:"detected_at"`
}

// HasChanges reports whether any drift was detected.
func (d DriftDelta) HasChanges() bool {
	return len(d.Added) > 0 || len(d.Modified) > 0 || len(d.Removed) > 0
}

// BlastRadiusResult captures bounded BFS/DFS reachability from RootNodeID.
type BlastRadiusResult struct {
	RootNodeID  string         `json:"root_node_id"`
	MaxDepth    int            `json:"max_depth"`
	Nodes       []AssetNode    `json:"nodes"`
	Edges       []AssetEdge    `json:"edges"`
	DepthByNode map[string]int `json:"depth_by_node"`
}

// TopologyOracle provides sub-millisecond read-only topology predicates for
// precompiled CEL Fast-Path rules (0 LLM tokens).
type TopologyOracle interface {
	HasDrifted(tenantID, verticalID, nodeID string) bool
	IsPublic(tenantID, verticalID, nodeID string) bool
}

// TopologyStore manages persistent encrypted topology graphs and drift detection.
type TopologyStore interface {
	TopologyOracle
	UpsertSnapshot(ctx context.Context, snap TopologySnapshot) (DriftDelta, error)
	QueryBlastRadius(ctx context.Context, tenantID, verticalID, rootNodeID string, maxDepth int) (BlastRadiusResult, error)
	GetNode(ctx context.Context, tenantID, verticalID, nodeID string) (AssetNode, error)
}
