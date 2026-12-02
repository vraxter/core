package transport

import (
	"context"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/kernel"
)

type playbookService struct {
	vraxterv1.UnimplementedPlaybookServiceServer
	backend Backend
}

func (s *playbookService) SavePlaybook(ctx context.Context, req *vraxterv1.SavePlaybookRequest) (*vraxterv1.SavePlaybookResponse, error) {
	if req == nil || strings.TrimSpace(req.GetTitle()) == "" || strings.TrimSpace(req.GetResolution()) == "" {
		return nil, status.Error(codes.InvalidArgument, "title and resolution are required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.PlaybookService/SavePlaybook", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	pb, err := s.backend.SavePlaybook(ctx, scopedPrincipal(id, tenant, vertical), kernel.SavePlaybookInput{
		TenantID:        tenant,
		VerticalID:      vertical,
		SourceSessionID: strings.TrimSpace(req.GetSourceSessionId()),
		Title:           strings.TrimSpace(req.GetTitle()),
		Tags:            req.GetTags(),
		Resolution:      strings.TrimSpace(req.GetResolution()),
	})
	if err != nil {
		return nil, mapKernelError(err)
	}
	return &vraxterv1.SavePlaybookResponse{Playbook: playbookToProto(pb)}, nil
}

func (s *playbookService) PromoteSession(ctx context.Context, req *vraxterv1.PromoteSessionRequest) (*vraxterv1.PromoteSessionResponse, error) {
	if req == nil || strings.TrimSpace(req.GetSessionId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "session_id is required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.PlaybookService/PromoteSession", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	pb, err := s.backend.PromoteSessionToPlaybook(ctx, scopedPrincipal(id, tenant, vertical), kernel.PromoteSessionInput{
		SessionID:          strings.TrimSpace(req.GetSessionId()),
		Title:              strings.TrimSpace(req.GetTitle()),
		Tags:               req.GetTags(),
		ResolutionOverride: strings.TrimSpace(req.GetResolutionOverride()),
	})
	if err != nil {
		return nil, mapKernelError(err)
	}
	return &vraxterv1.PromoteSessionResponse{Playbook: playbookToProto(pb)}, nil
}

func (s *playbookService) SearchPlaybooks(ctx context.Context, req *vraxterv1.SearchPlaybooksRequest) (*vraxterv1.SearchPlaybooksResponse, error) {
	_, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.PlaybookService/SearchPlaybooks", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	items, err := s.backend.SearchPlaybooks(ctx, tenant, vertical, strings.TrimSpace(req.GetQuery()), int(req.GetLimit()))
	if err != nil {
		return nil, mapKernelError(err)
	}
	out := make([]*vraxterv1.Playbook, 0, len(items))
	for _, pb := range items {
		out = append(out, playbookToProto(pb))
	}
	return &vraxterv1.SearchPlaybooksResponse{Playbooks: out}, nil
}

func playbookToProto(pb kernel.Playbook) *vraxterv1.Playbook {
	return &vraxterv1.Playbook{
		PlaybookId:      pb.PlaybookID,
		TenantId:        pb.TenantID,
		VerticalId:      pb.VerticalID,
		SourceSessionId: pb.SourceSessionID,
		Title:           pb.Title,
		Tags:            pb.Tags,
		Resolution:      pb.Resolution,
		VerifiedBy:      pb.VerifiedBy,
		CreatedAtUnixNs: pb.CreatedAt.UTC().UnixNano(),
	}
}
