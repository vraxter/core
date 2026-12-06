package transport

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/kernel"
)

func (s *sessionService) Converse(ctx context.Context, req *vraxterv1.ConverseRequest) (*vraxterv1.ConverseResponse, error) {
	if req == nil || req.GetMessage() == "" {
		return nil, status.Error(codes.InvalidArgument, "message is required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.SessionService/Converse", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	p := scopedPrincipal(id, tenant, vertical)
	resp, err := s.backend.ConverseStream(ctx, kernel.ConverseRequest{
		TenantID:             tenant,
		VerticalID:           vertical,
		SessionID:            req.GetSessionId(),
		Principal:            p,
		Role:                 p.Role,
		Message:              req.GetMessage(),
		ModelProfileOverride: req.GetModelProfileOverride(),
		PlanMode:             kernel.PlanMode(req.GetPlanMode()),
	}, nil)
	if err != nil {
		return nil, mapKernelError(err)
	}
	return converseResponseToProto(resp, p.Role.CanResolveApprovals()), nil
}

func (s *sessionService) ConverseStream(req *vraxterv1.ConverseRequest, stream vraxterv1.SessionService_ConverseStreamServer) error {
	if req == nil || req.GetMessage() == "" {
		return status.Error(codes.InvalidArgument, "message is required")
	}
	ctx := stream.Context()
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.SessionService/ConverseStream", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return err
	}
	p := scopedPrincipal(id, tenant, vertical)
	includeNonce := p.Role.CanResolveApprovals()

	var sendErr error
	_, err = s.backend.ConverseStream(ctx, kernel.ConverseRequest{
		TenantID:             tenant,
		VerticalID:           vertical,
		SessionID:            req.GetSessionId(),
		Principal:            p,
		Role:                 p.Role,
		Message:              req.GetMessage(),
		ModelProfileOverride: req.GetModelProfileOverride(),
		PlanMode:             kernel.PlanMode(req.GetPlanMode()),
	}, func(ev kernel.ConverseProgressEvent) {
		if sendErr != nil {
			return
		}
		if sErr := stream.Send(progressEventToProto(ev, includeNonce)); sErr != nil {
			sendErr = sErr
		}
	})
	if err != nil {
		return mapKernelError(err)
	}
	return sendErr
}

func (s *sessionService) ResolvePlan(req *vraxterv1.ResolvePlanRequest, stream vraxterv1.SessionService_ResolvePlanServer) error {
	if req == nil || req.GetSessionId() == "" || req.GetPlanId() == "" {
		return status.Error(codes.InvalidArgument, "session_id and plan_id are required")
	}
	ctx := stream.Context()
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.SessionService/ResolvePlan", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return err
	}
	p := scopedPrincipal(id, tenant, vertical)
	includeNonce := p.Role.CanResolveApprovals()

	var sendErr error
	_, err = s.backend.ResolvePlan(ctx, kernel.ResolvePlanRequest{
		TenantID:                     tenant,
		VerticalID:                   vertical,
		SessionID:                    req.GetSessionId(),
		PlanID:                       req.GetPlanId(),
		ExpectedPlanHash:             firstHeaderMD(ctx, "x-vraxter-expected-plan-hash"),
		ExpectedPolicyHash:           firstHeaderMD(ctx, "x-vraxter-expected-policy-hash"),
		ExpectedExecutionContextHash: firstHeaderMD(ctx, "x-vraxter-expected-exec-context-hash"),
		Principal:                    p,
		Role:                         p.Role,
		Approved:                     req.GetApproved(),
	}, func(ev kernel.ConverseProgressEvent) {
		if sendErr != nil {
			return
		}
		if sErr := stream.Send(progressEventToProto(ev, includeNonce)); sErr != nil {
			sendErr = sErr
		}
	})
	if err != nil {
		return mapKernelError(err)
	}
	return sendErr
}

func planToProto(p *kernel.ExecutionPlan) *vraxterv1.ExecutionPlan {
	if p == nil {
		return nil
	}
	steps := make([]*vraxterv1.PlannedStep, 0, len(p.Steps))
	for _, st := range p.Steps {
		steps = append(steps, &vraxterv1.PlannedStep{
			StepIndex:      int32(st.StepIndex),
			Kind:           string(st.Kind),
			Target:         st.Target,
			SpecialistId:   st.SpecialistID,
			RequiresHitl:   st.RequiresHITL,
			Rationale:      st.Rationale,
			ParametersJson: append([]byte(nil), st.Proposal.Parameters...),
			SecretRefs:     append([]string(nil), st.Proposal.SecretRefs...),
		})
	}
	return &vraxterv1.ExecutionPlan{
		PlanId:          p.PlanID,
		SessionId:       p.SessionID,
		TurnSeq:         p.TurnSeq,
		CorrelationId:   p.CorrelationID,
		PlanHash:        p.PlanHash,
		Summary:         p.Summary,
		Steps:           steps,
		Status:          string(p.Status),
		CreatedAtUnixNs: p.CreatedAt.UTC().UnixNano(),
	}
}

func converseResponseToProto(r *kernel.ConverseResponse, includeNonce bool) *vraxterv1.ConverseResponse {
	if r == nil {
		return nil
	}
	acts := make([]*vraxterv1.ActionResult, 0, len(r.ExecutedActions))
	for _, a := range r.ExecutedActions {
		acts = append(acts, actionResultToProto(a))
	}
	tickets := make([]*vraxterv1.ApprovalTicket, 0, len(r.PendingApprovals))
	for _, t := range r.PendingApprovals {
		tickets = append(tickets, ticketToProto(t, includeNonce))
	}
	artifacts := make([]*vraxterv1.ArtifactOutput, 0, len(r.Artifacts))
	for _, a := range r.Artifacts {
		artifacts = append(artifacts, &vraxterv1.ArtifactOutput{
			ArtifactId:      a.ArtifactID,
			Filename:        a.Filename,
			MediaType:       a.MediaType,
			Sha256:          a.SHA256,
			ByteSize:        a.ByteSize,
			StoragePath:     a.StoragePath,
			CreatedAtUnixNs: a.CreatedAt.UTC().UnixNano(),
		})
	}
	return &vraxterv1.ConverseResponse{
		SessionId:        r.SessionID,
		TurnSeq:          r.TurnSeq,
		CorrelationId:    r.CorrelationID,
		AssistantMessage: r.AssistantMessage,
		ExecutedActions:  acts,
		PendingApprovals: tickets,
		Plan:             planToProto(r.Plan),
		Artifacts:        artifacts,
	}
}

func progressEventToProto(ev kernel.ConverseProgressEvent, includeNonce bool) *vraxterv1.ConverseProgressEvent {
	return &vraxterv1.ConverseProgressEvent{
		SessionId:     ev.SessionID,
		TurnSeq:       ev.TurnSeq,
		CorrelationId: ev.CorrelationID,
		Stage:         string(ev.Stage),
		StepIndex:     int32(ev.StepIndex),
		TotalSteps:    int32(ev.TotalSteps),
		Target:        ev.Target,
		Detail:        ev.Detail,
		DurationMs:    ev.DurationMs,
		Plan:          planToProto(ev.Plan),
		FinalResponse: converseResponseToProto(ev.FinalResponse, includeNonce),
	}
}
