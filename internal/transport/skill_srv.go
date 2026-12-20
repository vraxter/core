package transport

import (
	"context"
	"encoding/json"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/kernel"
)

type skillService struct {
	vraxterv1.UnimplementedSkillServiceServer
	backend Backend
}

func (s *skillService) InspectSkill(ctx context.Context, req *vraxterv1.InspectSkillRequest) (*vraxterv1.InspectSkillResponse, error) {
	if req.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "skill name is required")
	}
	_, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.SkillService/InspectSkill", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	info, err := s.backend.InspectSkill(ctx, tenant, vertical, req.GetName())
	if err != nil {
		return nil, mapKernelError(err)
	}
	return &vraxterv1.InspectSkillResponse{Skill: skillInfoToProto(info)}, nil
}

func (s *skillService) VerifySkill(ctx context.Context, req *vraxterv1.VerifySkillRequest) (*vraxterv1.VerifySkillResponse, error) {
	_, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.SkillService/VerifySkill", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	bundle, err := decodeSkillBundle(req.GetManifestJson(), req.GetWasmBytes(), tenant, vertical)
	if err != nil {
		return &vraxterv1.VerifySkillResponse{Valid: false, Reason: err.Error()}, nil
	}
	if err := s.backend.VerifySkill(ctx, bundle); err != nil {
		return &vraxterv1.VerifySkillResponse{Valid: false, Reason: err.Error()}, nil
	}
	return &vraxterv1.VerifySkillResponse{Valid: true}, nil
}

func (s *skillService) LoadBundle(ctx context.Context, req *vraxterv1.LoadBundleRequest) (*vraxterv1.LoadBundleResponse, error) {
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.SkillService/LoadBundle", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	bundle, err := decodeSkillBundle(req.GetManifestJson(), req.GetWasmBytes(), tenant, vertical)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	info, err := s.backend.LoadSkill(ctx, scopedPrincipal(id, tenant, vertical), bundle)
	if err != nil {
		return nil, mapKernelError(err)
	}
	return &vraxterv1.LoadBundleResponse{Skill: skillInfoToProto(info)}, nil
}

func (s *skillService) ListSkills(ctx context.Context, req *vraxterv1.ListSkillsRequest) (*vraxterv1.ListSkillsResponse, error) {
	_, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.SkillService/ListSkills", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	list, err := s.backend.ListSkills(ctx, tenant, vertical)
	if err != nil {
		return nil, mapKernelError(err)
	}
	out := make([]*vraxterv1.SkillInfo, 0, len(list))
	for _, info := range list {
		out = append(out, skillInfoToProto(info))
	}
	return &vraxterv1.ListSkillsResponse{Skills: out}, nil
}

func (s *skillService) ExecuteSkill(ctx context.Context, req *vraxterv1.ExecuteSkillRequest) (*vraxterv1.ExecuteSkillResponse, error) {
	if req.GetSkillName() == "" {
		return nil, status.Error(codes.InvalidArgument, "skill_name is required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.SkillService/ExecuteSkill", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	res, err := s.backend.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{
		Principal:      scopedPrincipal(id, tenant, vertical),
		SkillName:      req.GetSkillName(),
		Input:          json.RawMessage(req.GetInputJson()),
		SecretRefs:     req.GetSecretRefs(),
		IdempotencyKey: req.GetIdempotencyKey(),
	})
	if err != nil {
		return nil, mapKernelError(err)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return nil, status.Error(codes.Internal, "marshal execute result failed")
	}
	return &vraxterv1.ExecuteSkillResponse{
		ObjectiveId: res.Objective.ObjectiveID,
		Status:      string(res.Objective.Status),
		ResultJson:  raw,
	}, nil
}

const reusableHubVerticalID = "vraxter-sentinel"

// canAcceptBundleScope mirrors sandbox.canLoadBundleForScope: exact
// (TenantID, VerticalID) match or canonical reusable Vraxter Hub scope
// ("default" / "vraxter-sentinel"). Private cross-tenant bundles fail closed.
func canAcceptBundleScope(manifestTenant, manifestVertical, expectedTenant, expectedVertical string) bool {
	if manifestTenant == expectedTenant && manifestVertical == expectedVertical {
		return true
	}
	return manifestTenant == kernel.DefaultTenantID && manifestVertical == reusableHubVerticalID
}

func decodeSkillBundle(rawManifest, wasmBytes []byte, expectedTenant, expectedVertical string) (kernel.SkillBundle, error) {
	if len(rawManifest) == 0 || len(wasmBytes) == 0 {
		return kernel.SkillBundle{}, kernel.WrapError(kernel.ErrInvalidInput, "decodeSkillBundle", "manifest_json and wasm_bytes are required")
	}
	var m kernel.SkillManifest
	if err := json.Unmarshal(rawManifest, &m); err != nil {
		return kernel.SkillBundle{}, kernel.WrapError(kernel.ErrInvalidInput, "decodeSkillBundle", "invalid manifest JSON")
	}
	m.Normalize()
	if !canAcceptBundleScope(m.TenantID, m.VerticalID, expectedTenant, expectedVertical) {
		return kernel.SkillBundle{}, kernel.WrapError(kernel.ErrPermissionDenied, "decodeSkillBundle", "bundle manifest tenant/vertical mismatch")
	}
	return kernel.SkillBundle{
		Manifest:    m,
		RawManifest: rawManifest,
		WasmBytes:   wasmBytes,
	}, nil
}

func skillInfoToProto(info kernel.SkillInfo) *vraxterv1.SkillInfo {
	return &vraxterv1.SkillInfo{
		Name:           info.Name,
		Version:        info.Version,
		TenantId:       info.TenantID,
		VerticalId:     info.VerticalID,
		TrustTier:      string(info.TrustTier),
		WasmSha256:     info.WasmSHA256,
		LoadedAtUnixNs: info.LoadedAt.UTC().UnixNano(),
	}
}
