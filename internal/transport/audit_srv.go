package transport

import (
	"context"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/kernel"
)

type auditService struct {
	vraxterv1.UnimplementedAuditServiceServer
	backend Backend
}

func (s *auditService) QueryAudit(ctx context.Context, req *vraxterv1.QueryAuditRequest) (*vraxterv1.QueryAuditResponse, error) {
	_, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.AuditService/QueryAudit", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	entries, err := s.backend.QueryAudit(ctx, kernel.AuditFilter{
		TenantID:   tenant,
		VerticalID: vertical,
		Kind:       kernel.AuditEventKind(req.GetKind()),
		AfterSeq:   req.GetAfterSeq(),
		Limit:      int(req.GetLimit()),
	})
	if err != nil {
		return nil, mapKernelError(err)
	}
	out := make([]*vraxterv1.AuditEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, &vraxterv1.AuditEntry{
			Seq:             e.Seq,
			Id:              e.ID,
			TimestampUnixNs: e.Timestamp.UTC().UnixNano(),
			PrevHash:        e.PrevHash,
			EntryHash:       e.EntryHash,
			Signature:       e.Signature,
			TenantId:        e.TenantID,
			VerticalId:      e.VerticalID,
			PrincipalId:     e.PrincipalID,
			PrincipalRole:   string(e.PrincipalRole),
			Kind:            string(e.Kind),
			DecisionId:      e.DecisionID,
			ApprovalId:      e.ApprovalID,
			ActionHash:      e.ActionHash,
			Summary:         e.Summary,
			PayloadJson:     e.Payload,
			ParentEventId:   e.ParentEventID,
			CorrelationId:   e.CorrelationID,
		})
	}
	return &vraxterv1.QueryAuditResponse{Entries: out}, nil
}

func (s *auditService) VerifyChain(ctx context.Context, req *vraxterv1.VerifyChainRequest) (*vraxterv1.VerifyChainResponse, error) {
	if _, _, _, err := authorizeDaemonScope(ctx, s.backend, "/vraxter.v1.AuditService/VerifyChain", req.GetTenantId(), req.GetVerticalId()); err != nil {
		return nil, err
	}
	report, err := s.backend.VerifyAudit(ctx)
	if err != nil {
		return nil, mapKernelError(err)
	}
	return &vraxterv1.VerifyChainResponse{
		Valid:              report.Valid,
		EntriesChecked:     report.EntriesChecked,
		FirstSeq:           report.FirstSeq,
		LastSeq:            report.LastSeq,
		LastHash:           report.LastHash,
		BrokenAtSeq:        report.BrokenAtSeq,
		FailureReason:      report.FailureReason,
		DualSinkConsistent: report.DualSinkConsistent,
	}, nil
}
