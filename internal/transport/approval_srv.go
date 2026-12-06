package transport

import (
	"context"
	"encoding/json"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/kernel"
)

type approvalService struct {
	vraxterv1.UnimplementedApprovalServiceServer
	backend Backend
}

func (s *approvalService) ListPending(ctx context.Context, req *vraxterv1.ListPendingRequest) (*vraxterv1.ListPendingResponse, error) {
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.ApprovalService/ListPending", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	tickets, err := s.backend.ListPendingApprovals(ctx, scopedPrincipal(id, tenant, vertical), tenant, vertical)
	if err != nil {
		return nil, mapKernelError(err)
	}
	includeNonce := id.Principal.Role.CanResolveApprovals()
	out := make([]*vraxterv1.ApprovalTicket, 0, len(tickets))
	for _, t := range tickets {
		out = append(out, ticketToProto(t, includeNonce))
	}
	return &vraxterv1.ListPendingResponse{Tickets: out}, nil
}

func (s *approvalService) GetApproval(ctx context.Context, req *vraxterv1.GetApprovalRequest) (*vraxterv1.GetApprovalResponse, error) {
	if req.GetApprovalId() == "" {
		return nil, status.Error(codes.InvalidArgument, "approval_id is required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.ApprovalService/GetApproval", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	ticket, err := s.backend.GetApproval(ctx, scopedPrincipal(id, tenant, vertical), req.GetApprovalId())
	if err != nil {
		return nil, mapKernelError(err)
	}
	return &vraxterv1.GetApprovalResponse{
		Ticket: ticketToProto(ticket, id.Principal.Role.CanResolveApprovals()),
	}, nil
}

func (s *approvalService) ResolveApproval(ctx context.Context, req *vraxterv1.ResolveApprovalRequest) (*vraxterv1.ResolveApprovalResponse, error) {
	if req.GetApprovalId() == "" || req.GetNonce() == "" {
		return nil, status.Error(codes.InvalidArgument, "approval_id and nonce are required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.ApprovalService/ResolveApproval", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	var signedObj *kernel.SignedApprovalObject
	if len(req.GetSignedApprovalJson()) > 0 {
		var tmp kernel.SignedApprovalObject
		if err := json.Unmarshal(req.GetSignedApprovalJson(), &tmp); err != nil {
			return nil, status.Error(codes.InvalidArgument, "invalid signed_approval_json")
		}
		signedObj = &tmp
	}
	res, actRes, err := s.backend.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID:                   req.GetApprovalId(),
		TenantID:                     tenant,
		VerticalID:                   vertical,
		Nonce:                        req.GetNonce(),
		ExpectedActionHash:           firstHeaderMD(ctx, "x-vraxter-expected-action-hash"),
		ExpectedPolicyHash:           firstHeaderMD(ctx, "x-vraxter-expected-policy-hash"),
		ExpectedExecutionContextHash: firstHeaderMD(ctx, "x-vraxter-expected-exec-context-hash"),
		Decision:                     kernel.ApprovalDecision(req.GetDecision()),
		Approver:                     scopedPrincipal(id, tenant, vertical),
		Reason:                       req.GetReason(),
		SignedApproval:               signedObj,
	})
	if err != nil {
		return nil, mapKernelError(err)
	}
	resp := &vraxterv1.ResolveApprovalResponse{
		Ticket: ticketToProto(res.Ticket, false),
	}
	if actRes != nil {
		resp.ActionResult = actionResultToProto(*actRes)
	}
	return resp, nil
}

func scopedPrincipal(id PeerIdentity, tenant, vertical string) kernel.Principal {
	p := id.Principal
	p.TenantID = tenant
	p.VerticalID = vertical
	return p
}

func ticketToProto(t kernel.ApprovalTicket, includeNonce bool) *vraxterv1.ApprovalTicket {
	nonce := ""
	if includeNonce {
		nonce = t.Nonce
	}
	var resolvedNS int64
	if t.ResolvedAt != nil {
		resolvedNS = t.ResolvedAt.UTC().UnixNano()
	}
	return &vraxterv1.ApprovalTicket{
		ApprovalId:  t.ApprovalID,
		TenantId:    t.TenantID,
		VerticalId:  t.VerticalID,
		DecisionId:  t.DecisionID,
		ActionHash:  t.ActionHash,
		Nonce:       nonce,
		State:       string(t.State),
		RequestedBy: t.RequestedBy,
		ResolvedBy:  t.ResolvedBy,
		Reason:      t.Reason,
		Proposal: &vraxterv1.ActionProposal{
			ProposalId:     t.Proposal.ProposalID,
			TenantId:       t.Proposal.TenantID,
			VerticalId:     t.Proposal.VerticalID,
			EventId:        t.Proposal.EventID,
			Origin:         string(t.Proposal.Origin),
			ActionKind:     string(t.Proposal.ActionKind),
			Target:         t.Proposal.Target,
			ParametersJson: t.Proposal.Parameters,
			SecretRefs:     t.Proposal.SecretRefs,
			Rationale:      t.Proposal.Rationale,
			ParentEventId:  t.Proposal.ParentEventID,
			CorrelationId:  t.Proposal.CorrelationID,
		},
		CreatedAtUnixNs:  t.CreatedAt.UTC().UnixNano(),
		ExpiresAtUnixNs:  t.ExpiresAt.UTC().UnixNano(),
		ResolvedAtUnixNs: resolvedNS,
	}
}
