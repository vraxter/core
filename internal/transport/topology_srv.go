package transport

import (
	"context"
	"encoding/json"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/kernel"
)

type topologyService struct {
	vraxterv1.UnimplementedTopologyServiceServer
	backend Backend
}

func (s *topologyService) UpsertSnapshot(ctx context.Context, req *vraxterv1.UpsertSnapshotRequest) (*vraxterv1.UpsertSnapshotResponse, error) {
	if req == nil || len(req.GetNodes()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "at least one asset node is required")
	}
	_, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.TopologyService/UpsertSnapshot", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}

	nodes := make([]kernel.AssetNode, 0, len(req.GetNodes()))
	for _, n := range req.GetNodes() {
		if n == nil || strings.TrimSpace(n.GetNodeId()) == "" {
			return nil, status.Error(codes.InvalidArgument, "each asset node must specify node_id")
		}
		attrs := n.GetAttributesJson()
		if len(attrs) > 0 && !json.Valid(attrs) {
			return nil, status.Error(codes.InvalidArgument, "asset attributes_json must be valid JSON")
		}
		nodes = append(nodes, kernel.AssetNode{
			NodeID:        strings.TrimSpace(n.GetNodeId()),
			TenantID:      tenant,
			VerticalID:    vertical,
			Kind:          strings.TrimSpace(n.GetKind()),
			ConfigHash:    strings.TrimSpace(n.GetConfigHash()),
			Attributes:    json.RawMessage(attrs),
			ExposedPublic: n.GetExposedPublic(),
		})
	}
	edges := make([]kernel.AssetEdge, 0, len(req.GetEdges()))
	for _, e := range req.GetEdges() {
		if e == nil || strings.TrimSpace(e.GetSrcNodeId()) == "" || strings.TrimSpace(e.GetDstNodeId()) == "" {
			return nil, status.Error(codes.InvalidArgument, "each asset edge must specify src_node_id and dst_node_id")
		}
		edges = append(edges, kernel.AssetEdge{
			TenantID:   tenant,
			VerticalID: vertical,
			SrcNodeID:  strings.TrimSpace(e.GetSrcNodeId()),
			Relation:   strings.TrimSpace(e.GetRelation()),
			DstNodeID:  strings.TrimSpace(e.GetDstNodeId()),
		})
	}

	delta, err := s.backend.UpsertTopologySnapshot(ctx, kernel.TopologySnapshot{
		TenantID:   tenant,
		VerticalID: vertical,
		Nodes:      nodes,
		Edges:      edges,
	})
	if err != nil {
		return nil, mapKernelError(err)
	}
	return &vraxterv1.UpsertSnapshotResponse{Delta: driftDeltaToProto(delta)}, nil
}

func (s *topologyService) QueryBlastRadius(ctx context.Context, req *vraxterv1.QueryBlastRadiusRequest) (*vraxterv1.QueryBlastRadiusResponse, error) {
	if req == nil || strings.TrimSpace(req.GetRootNodeId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "root_node_id is required")
	}
	_, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.TopologyService/QueryBlastRadius", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	res, err := s.backend.QueryBlastRadius(ctx, tenant, vertical, strings.TrimSpace(req.GetRootNodeId()), int(req.GetMaxDepth()))
	if err != nil {
		return nil, mapKernelError(err)
	}
	nodes := make([]*vraxterv1.AssetNode, 0, len(res.Nodes))
	for _, n := range res.Nodes {
		nodes = append(nodes, assetNodeToProto(n))
	}
	edges := make([]*vraxterv1.AssetEdge, 0, len(res.Edges))
	for _, e := range res.Edges {
		edges = append(edges, assetEdgeToProto(e))
	}
	depths := make(map[string]int32, len(res.DepthByNode))
	for k, v := range res.DepthByNode {
		depths[k] = int32(v)
	}
	return &vraxterv1.QueryBlastRadiusResponse{
		RootNodeId:  res.RootNodeID,
		MaxDepth:    int32(res.MaxDepth),
		Nodes:       nodes,
		Edges:       edges,
		DepthByNode: depths,
	}, nil
}

func (s *topologyService) GetNode(ctx context.Context, req *vraxterv1.GetNodeRequest) (*vraxterv1.GetNodeResponse, error) {
	if req == nil || strings.TrimSpace(req.GetNodeId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "node_id is required")
	}
	_, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.TopologyService/GetNode", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	node, err := s.backend.GetTopologyNode(ctx, tenant, vertical, strings.TrimSpace(req.GetNodeId()))
	if err != nil {
		return nil, mapKernelError(err)
	}
	return &vraxterv1.GetNodeResponse{Node: assetNodeToProto(node)}, nil
}

func assetNodeToProto(n kernel.AssetNode) *vraxterv1.AssetNode {
	return &vraxterv1.AssetNode{
		NodeId:            n.NodeID,
		TenantId:          n.TenantID,
		VerticalId:        n.VerticalID,
		Kind:              n.Kind,
		ConfigHash:        n.ConfigHash,
		AttributesJson:    []byte(n.Attributes),
		ExposedPublic:     n.ExposedPublic,
		Drifted:           n.Drifted,
		FirstSeenAtUnixNs: n.FirstSeenAt.UTC().UnixNano(),
		LastSeenAtUnixNs:  n.LastSeenAt.UTC().UnixNano(),
	}
}

func assetEdgeToProto(e kernel.AssetEdge) *vraxterv1.AssetEdge {
	return &vraxterv1.AssetEdge{
		SrcNodeId:       e.SrcNodeID,
		Relation:        e.Relation,
		DstNodeId:       e.DstNodeID,
		UpdatedAtUnixNs: e.UpdatedAt.UTC().UnixNano(),
	}
}

func driftDeltaToProto(d kernel.DriftDelta) *vraxterv1.DriftDelta {
	added := make([]*vraxterv1.AssetNode, 0, len(d.Added))
	for _, n := range d.Added {
		added = append(added, assetNodeToProto(n))
	}
	mod := make([]*vraxterv1.DriftChange, 0, len(d.Modified))
	for _, m := range d.Modified {
		mod = append(mod, &vraxterv1.DriftChange{
			NodeId:        m.NodeID,
			Kind:          m.Kind,
			ChangeType:    string(m.ChangeType),
			PrevHash:      m.PrevHash,
			NextHash:      m.NextHash,
			ExposedPublic: m.ExposedPublic,
		})
	}
	return &vraxterv1.DriftDelta{
		TenantId:         d.TenantID,
		VerticalId:       d.VerticalID,
		Added:            added,
		Modified:         mod,
		Removed:          d.Removed,
		DetectedAtUnixNs: d.DetectedAt.UTC().UnixNano(),
	}
}
