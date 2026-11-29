package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type configService struct {
	vraxterv1.UnimplementedConfigServiceServer
	backend Backend
}

func (s *configService) GetHealth(ctx context.Context, req *vraxterv1.GetHealthRequest) (*vraxterv1.GetHealthResponse, error) {
	if _, _, _, err := authorizeDaemonScope(ctx, s.backend, "/vraxter.v1.ConfigService/GetHealth", req.GetTenantId(), req.GetVerticalId()); err != nil {
		return nil, err
	}
	h := s.backend.Health(ctx)
	return &vraxterv1.GetHealthResponse{
		Status: &vraxterv1.HealthStatus{
			Running:          h.Running,
			TenantId:         h.TenantID,
			VerticalId:       h.VerticalID,
			AirgapMode:       h.AirgapMode,
			AuditValid:       h.AuditValid,
			AuditEntries:     h.AuditEntries,
			CognitiveCircuit: h.CognitiveCircuit,
		},
	}, nil
}

func (s *configService) GetConfig(ctx context.Context, req *vraxterv1.GetConfigRequest) (*vraxterv1.GetConfigResponse, error) {
	if _, _, _, err := authorizeDaemonScope(ctx, s.backend, "/vraxter.v1.ConfigService/GetConfig", req.GetTenantId(), req.GetVerticalId()); err != nil {
		return nil, err
	}
	cfg := s.backend.Config()
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, status.Error(codes.Internal, "failed serializing configuration")
	}
	return &vraxterv1.GetConfigResponse{
		TenantId:   cfg.TenantID,
		VerticalId: cfg.VerticalID,
		AirgapMode: cfg.Security.AirgapMode,
		ConfigJson: raw,
	}, nil
}

func authorizeDaemonScope(ctx context.Context, backend Backend, method, reqTenant, reqVertical string) (PeerIdentity, string, string, error) {
	id, tenant, vertical, err := authorizeScope(ctx, backend, method, reqTenant, reqVertical)
	if err != nil {
		return PeerIdentity{}, "", "", err
	}
	cfg := backend.Config()
	if tenant != cfg.TenantID || vertical != cfg.VerticalID {
		reason := fmt.Sprintf("principal %s (%s/%s) does not match active daemon scope %s/%s", id.Principal.ID, tenant, vertical, cfg.TenantID, cfg.VerticalID)
		if _, auditErr := backend.AppendAudit(ctx, kernel.AuditEntryInput{
			TenantID:      cfg.TenantID,
			VerticalID:    cfg.VerticalID,
			PrincipalID:   id.Principal.ID,
			PrincipalRole: id.Principal.Role,
			Kind:          kernel.AuditAccessDenied,
			Summary:       fmt.Sprintf("daemon scope denied (%s): %s", method, reason),
		}); auditErr != nil {
			return PeerIdentity{}, "", "", status.Error(codes.Internal, "fail-closed audit ledger failure")
		}
		return PeerIdentity{}, "", "", status.Error(codes.PermissionDenied, reason)
	}
	return id, tenant, vertical, nil
}

func (s *configService) UpdateConfig(ctx context.Context, req *vraxterv1.UpdateConfigRequest) (*vraxterv1.UpdateConfigResponse, error) {
	if len(req.GetConfigJson()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "config_json is required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.ConfigService/UpdateConfig", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	var nextCfg config.VerticalConfig
	dec := json.NewDecoder(bytes.NewReader(req.GetConfigJson()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&nextCfg); err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid config_json: "+err.Error())
	}
	nextCfg.Normalize()
	if nextCfg.TenantID != tenant || nextCfg.VerticalID != vertical {
		return nil, status.Error(codes.PermissionDenied, "config_json tenant_id/vertical_id does not match authorized scope")
	}
	if err := s.backend.UpdateConfig(ctx, scopedPrincipal(id, tenant, vertical), nextCfg); err != nil {
		return nil, mapKernelError(err)
	}
	return &vraxterv1.UpdateConfigResponse{
		Updated:    true,
		AirgapMode: nextCfg.Security.AirgapMode,
	}, nil
}
