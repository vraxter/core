package transport

import (
	"context"
	"encoding/json"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/kernel"
)

type objectiveService struct {
	vraxterv1.UnimplementedObjectiveServiceServer
	backend Backend
}

func (s *objectiveService) CreateObjective(ctx context.Context, req *vraxterv1.CreateObjectiveRequest) (*vraxterv1.CreateObjectiveResponse, error) {
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.ObjectiveService/CreateObjective", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	var spec kernel.CreateObjectiveRequest
	if err := json.Unmarshal(req.GetSpecJson(), &spec); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid spec_json: %v", err)
	}
	spec.Principal = scopedPrincipal(id, tenant, vertical)
	res, err := s.backend.CreateObjective(ctx, spec)
	if err != nil {
		return nil, mapKernelError(err)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return nil, status.Error(codes.Internal, "marshal objective result failed")
	}
	return &vraxterv1.CreateObjectiveResponse{
		ObjectiveId: res.Objective.ObjectiveID,
		Status:      string(res.Objective.Status),
		ResultJson:  raw,
	}, nil
}

func (s *objectiveService) GetObjective(ctx context.Context, req *vraxterv1.GetObjectiveRequest) (*vraxterv1.GetObjectiveResponse, error) {
	if req.GetObjectiveId() == "" {
		return nil, status.Error(codes.InvalidArgument, "objective_id is required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.ObjectiveService/GetObjective", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	res, err := s.backend.GetObjective(ctx, scopedPrincipal(id, tenant, vertical), req.GetObjectiveId())
	if err != nil {
		return nil, mapKernelError(err)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return nil, status.Error(codes.Internal, "marshal objective result failed")
	}
	return &vraxterv1.GetObjectiveResponse{
		ObjectiveId: res.Objective.ObjectiveID,
		Status:      string(res.Objective.Status),
		ResultJson:  raw,
	}, nil
}

func (s *objectiveService) ListObjectives(ctx context.Context, req *vraxterv1.ListObjectivesRequest) (*vraxterv1.ListObjectivesResponse, error) {
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.ObjectiveService/ListObjectives", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	list, err := s.backend.ListObjectives(ctx, scopedPrincipal(id, tenant, vertical), kernel.ObjectiveStatus(req.GetStatus()), int(req.GetLimit()))
	if err != nil {
		return nil, mapKernelError(err)
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return nil, status.Error(codes.Internal, "marshal objectives failed")
	}
	return &vraxterv1.ListObjectivesResponse{ObjectivesJson: raw}, nil
}

func (s *objectiveService) ResumeObjective(ctx context.Context, req *vraxterv1.ResumeObjectiveRequest) (*vraxterv1.ResumeObjectiveResponse, error) {
	if req.GetObjectiveId() == "" {
		return nil, status.Error(codes.InvalidArgument, "objective_id is required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.ObjectiveService/ResumeObjective", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	res, err := s.backend.ResumeObjective(ctx, scopedPrincipal(id, tenant, vertical), req.GetObjectiveId())
	if err != nil {
		return nil, mapKernelError(err)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return nil, status.Error(codes.Internal, "marshal objective result failed")
	}
	return &vraxterv1.ResumeObjectiveResponse{
		ObjectiveId: res.Objective.ObjectiveID,
		Status:      string(res.Objective.Status),
		ResultJson:  raw,
	}, nil
}

func (s *objectiveService) AbortObjective(ctx context.Context, req *vraxterv1.AbortObjectiveRequest) (*vraxterv1.AbortObjectiveResponse, error) {
	if req.GetObjectiveId() == "" {
		return nil, status.Error(codes.InvalidArgument, "objective_id is required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.ObjectiveService/AbortObjective", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	res, err := s.backend.AbortObjective(ctx, scopedPrincipal(id, tenant, vertical), req.GetObjectiveId(), req.GetReason())
	if err != nil {
		return nil, mapKernelError(err)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return nil, status.Error(codes.Internal, "marshal objective result failed")
	}
	return &vraxterv1.AbortObjectiveResponse{
		ObjectiveId: res.Objective.ObjectiveID,
		Status:      string(res.Objective.Status),
		ResultJson:  raw,
	}, nil
}

func (s *objectiveService) ExportEvidence(ctx context.Context, req *vraxterv1.ExportEvidenceRequest) (*vraxterv1.ExportEvidenceResponse, error) {
	if req.GetObjectiveId() == "" {
		return nil, status.Error(codes.InvalidArgument, "objective_id is required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.ObjectiveService/ExportEvidence", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	ev, err := s.backend.ExportEvidenceBundle(ctx, scopedPrincipal(id, tenant, vertical), req.GetObjectiveId())
	if err != nil {
		return nil, mapKernelError(err)
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return nil, status.Error(codes.Internal, "marshal evidence bundle failed")
	}
	return &vraxterv1.ExportEvidenceResponse{
		BundleId:   ev.BundleID,
		BundleJson: raw,
	}, nil
}

func (s *objectiveService) ListCapabilities(ctx context.Context, req *vraxterv1.ListCapabilitiesRequest) (*vraxterv1.ListCapabilitiesResponse, error) {
	_, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.ObjectiveService/ListCapabilities", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	caps, err := s.backend.ListCapabilities(ctx, tenant, vertical)
	if err != nil {
		return nil, mapKernelError(err)
	}
	raw, err := json.Marshal(caps)
	if err != nil {
		return nil, status.Error(codes.Internal, "marshal capabilities failed")
	}
	return &vraxterv1.ListCapabilitiesResponse{CapabilitiesJson: raw}, nil
}
