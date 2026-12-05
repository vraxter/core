package transport

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/kernel"
)

type adminService struct {
	vraxterv1.UnimplementedAdminServiceServer
	backend Backend
}

func (s *adminService) Revoke(ctx context.Context, req *vraxterv1.RevokeRequest) (*vraxterv1.RevokeResponse, error) {
	if req == nil || strings.TrimSpace(req.GetSubject()) == "" {
		return nil, status.Error(codes.InvalidArgument, "subject is required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.AdminService/Revoke", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	rec, err := s.backend.Revoke(ctx, scopedPrincipal(id, tenant, vertical), kernel.RevocationKind(req.GetKind()), req.GetSubject(), req.GetReason())
	if err != nil {
		return nil, mapKernelError(err)
	}
	raw, _ := json.Marshal(rec)
	return &vraxterv1.RevokeResponse{RevocationJson: raw}, nil
}

func (s *adminService) ListRevocations(ctx context.Context, req *vraxterv1.ListRevocationsRequest) (*vraxterv1.ListRevocationsResponse, error) {
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.AdminService/ListRevocations", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	recs, err := s.backend.ListRevocations(ctx, scopedPrincipal(id, tenant, vertical), kernel.RevocationKind(req.GetKind()))
	if err != nil {
		return nil, mapKernelError(err)
	}
	raw, _ := json.Marshal(recs)
	return &vraxterv1.ListRevocationsResponse{RevocationsJson: raw}, nil
}

func (s *adminService) ConfigHistory(ctx context.Context, req *vraxterv1.ConfigHistoryRequest) (*vraxterv1.ConfigHistoryResponse, error) {
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.AdminService/ConfigHistory", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	vers, err := s.backend.ConfigHistory(ctx, scopedPrincipal(id, tenant, vertical), int(req.GetLimit()))
	if err != nil {
		return nil, mapKernelError(err)
	}
	raw, _ := json.Marshal(vers)
	return &vraxterv1.ConfigHistoryResponse{VersionsJson: raw}, nil
}

func (s *adminService) ConfigDiff(ctx context.Context, req *vraxterv1.ConfigDiffRequest) (*vraxterv1.ConfigDiffResponse, error) {
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.AdminService/ConfigDiff", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	diffs, err := s.backend.ConfigDiff(ctx, scopedPrincipal(id, tenant, vertical), int(req.GetFromVersion()), int(req.GetToVersion()))
	if err != nil {
		return nil, mapKernelError(err)
	}
	raw, _ := json.Marshal(diffs)
	return &vraxterv1.ConfigDiffResponse{DiffsJson: raw}, nil
}

func (s *adminService) ConfigRollback(ctx context.Context, req *vraxterv1.ConfigRollbackRequest) (*vraxterv1.ConfigRollbackResponse, error) {
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.AdminService/ConfigRollback", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	rec, err := s.backend.ConfigRollback(ctx, scopedPrincipal(id, tenant, vertical), int(req.GetTargetVersion()), req.GetReason())
	if err != nil {
		return nil, mapKernelError(err)
	}
	raw, _ := json.Marshal(rec)
	return &vraxterv1.ConfigRollbackResponse{VersionJson: raw}, nil
}

func (s *adminService) ApplySignedProposal(ctx context.Context, req *vraxterv1.ApplySignedProposalRequest) (*vraxterv1.ApplySignedProposalResponse, error) {
	if req == nil || len(req.GetProposalJson()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "proposal_json is required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.AdminService/ApplySignedProposal", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	var prop kernel.ConfigProposal
	if err := json.Unmarshal(req.GetProposalJson(), &prop); err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid proposal_json")
	}
	trusted := make([]ed25519.PublicKey, 0, len(req.GetTrustedPubkeyHex()))
	for _, h := range req.GetTrustedPubkeyHex() {
		rawKey, err := hex.DecodeString(strings.TrimSpace(h))
		if err != nil || len(rawKey) != ed25519.PublicKeySize {
			return nil, status.Error(codes.InvalidArgument, "invalid trusted_pubkey_hex")
		}
		trusted = append(trusted, ed25519.PublicKey(rawKey))
	}
	rec, err := s.backend.ApplySignedConfigProposal(ctx, scopedPrincipal(id, tenant, vertical), prop, trusted)
	if err != nil {
		return nil, mapKernelError(err)
	}
	raw, _ := json.Marshal(rec)
	return &vraxterv1.ApplySignedProposalResponse{VersionJson: raw}, nil
}
