package transport

import (
	"context"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/kernel"
)

type sessionService struct {
	vraxterv1.UnimplementedSessionServiceServer
	backend Backend
}

func (s *sessionService) CreateSession(ctx context.Context, req *vraxterv1.CreateSessionRequest) (*vraxterv1.CreateSessionResponse, error) {
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.SessionService/CreateSession", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	sess, err := s.backend.CreateSession(ctx, scopedPrincipal(id, tenant, vertical), kernel.CreateSessionInput{
		TenantID:      tenant,
		VerticalID:    vertical,
		CorrelationID: req.GetCorrelationId(),
		Title:         req.GetTitle(),
		MaxTurns:      int(req.GetMaxTurns()),
		TTL:           time.Duration(req.GetTtlNs()),
	})
	if err != nil {
		return nil, mapKernelError(err)
	}
	return &vraxterv1.CreateSessionResponse{Session: sessionToProto(sess)}, nil
}

func (s *sessionService) GetSession(ctx context.Context, req *vraxterv1.GetSessionRequest) (*vraxterv1.GetSessionResponse, error) {
	if req.GetSessionId() == "" {
		return nil, status.Error(codes.InvalidArgument, "session_id is required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.SessionService/GetSession", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	sess, err := s.backend.GetSession(ctx, scopedPrincipal(id, tenant, vertical), req.GetSessionId(), int(req.GetLastTurns()))
	if err != nil {
		return nil, mapKernelError(err)
	}
	return &vraxterv1.GetSessionResponse{Session: sessionToProto(sess)}, nil
}

func (s *sessionService) ListSessions(ctx context.Context, req *vraxterv1.ListSessionsRequest) (*vraxterv1.ListSessionsResponse, error) {
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.SessionService/ListSessions", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	list, err := s.backend.ListSessions(ctx, scopedPrincipal(id, tenant, vertical), tenant, vertical)
	if err != nil {
		return nil, mapKernelError(err)
	}
	out := make([]*vraxterv1.Session, 0, len(list))
	for _, sess := range list {
		out = append(out, sessionToProto(sess))
	}
	return &vraxterv1.ListSessionsResponse{Sessions: out}, nil
}

func (s *sessionService) AppendTurn(ctx context.Context, req *vraxterv1.AppendTurnRequest) (*vraxterv1.AppendTurnResponse, error) {
	if req.GetSessionId() == "" || req.GetContent() == "" {
		return nil, status.Error(codes.InvalidArgument, "session_id and content are required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.SessionService/AppendTurn", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	kind := kernel.SessionTurnKind(req.GetKind())
	if kind == "" {
		kind = kernel.TurnKindUser
	}
	turn, err := s.backend.AppendSessionTurn(ctx, scopedPrincipal(id, tenant, vertical), kernel.AppendTurnInput{
		SessionID:   req.GetSessionId(),
		Kind:        kind,
		Content:     req.GetContent(),
		ExpectedSeq: req.ExpectedSeq,
	})
	if err != nil {
		return nil, mapKernelError(err)
	}
	return &vraxterv1.AppendTurnResponse{Turn: turnToProto(turn)}, nil
}

func (s *sessionService) ShareSession(ctx context.Context, req *vraxterv1.ShareSessionRequest) (*vraxterv1.ShareSessionResponse, error) {
	if req.GetSessionId() == "" || req.GetTargetPrincipal() == "" {
		return nil, status.Error(codes.InvalidArgument, "session_id and target_principal are required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.SessionService/ShareSession", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	part, err := s.backend.ShareSession(ctx, scopedPrincipal(id, tenant, vertical), kernel.ShareSessionInput{
		SessionID:        req.GetSessionId(),
		TargetPrincipal:  req.GetTargetPrincipal(),
		TargetTenantID:   req.GetTargetTenantId(),
		TargetVerticalID: req.GetTargetVerticalId(),
		AccessLevel:      kernel.SessionAccessLevel(req.GetAccessLevel()),
	})
	if err != nil {
		return nil, mapKernelError(err)
	}
	return &vraxterv1.ShareSessionResponse{Participant: participantToProto(part)}, nil
}

func (s *sessionService) RevokeParticipant(ctx context.Context, req *vraxterv1.RevokeParticipantRequest) (*vraxterv1.RevokeParticipantResponse, error) {
	if req.GetSessionId() == "" || req.GetTargetPrincipal() == "" {
		return nil, status.Error(codes.InvalidArgument, "session_id and target_principal are required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.SessionService/RevokeParticipant", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	if err := s.backend.RevokeSessionParticipant(ctx, scopedPrincipal(id, tenant, vertical), kernel.RevokeParticipantInput{
		SessionID:       req.GetSessionId(),
		TargetPrincipal: req.GetTargetPrincipal(),
	}); err != nil {
		return nil, mapKernelError(err)
	}
	return &vraxterv1.RevokeParticipantResponse{Revoked: true}, nil
}

func (s *sessionService) CloseSession(ctx context.Context, req *vraxterv1.CloseSessionRequest) (*vraxterv1.CloseSessionResponse, error) {
	if req.GetSessionId() == "" {
		return nil, status.Error(codes.InvalidArgument, "session_id is required")
	}
	id, tenant, vertical, err := authorizeScope(ctx, s.backend, "/vraxter.v1.SessionService/CloseSession", req.GetTenantId(), req.GetVerticalId())
	if err != nil {
		return nil, err
	}
	sess, err := s.backend.CloseSession(ctx, scopedPrincipal(id, tenant, vertical), req.GetSessionId())
	if err != nil {
		return nil, mapKernelError(err)
	}
	return &vraxterv1.CloseSessionResponse{Session: sessionToProto(sess)}, nil
}

func sessionToProto(s kernel.Session) *vraxterv1.Session {
	parts := make([]*vraxterv1.SessionParticipant, 0, len(s.Participants))
	for _, p := range s.Participants {
		parts = append(parts, participantToProto(p))
	}
	turns := make([]*vraxterv1.SessionTurn, 0, len(s.Turns))
	for _, t := range s.Turns {
		turns = append(turns, turnToProto(t))
	}
	return &vraxterv1.Session{
		SessionId:       s.SessionID,
		TenantId:        s.TenantID,
		VerticalId:      s.VerticalID,
		CorrelationId:   s.CorrelationID,
		Title:           s.Title,
		OwnerPrincipal:  s.OwnerPrincipal,
		Status:          string(s.Status),
		NextSeq:         s.NextSeq,
		MaxTurns:        int32(s.MaxTurns),
		ExpiresAtUnixNs: s.ExpiresAt.UTC().UnixNano(),
		CreatedAtUnixNs: s.CreatedAt.UTC().UnixNano(),
		UpdatedAtUnixNs: s.UpdatedAt.UTC().UnixNano(),
		Participants:    parts,
		Turns:           turns,
	}
}

func participantToProto(p kernel.SessionParticipant) *vraxterv1.SessionParticipant {
	return &vraxterv1.SessionParticipant{
		SessionId:       p.SessionID,
		Principal:       p.Principal,
		AccessLevel:     string(p.AccessLevel),
		GrantedBy:       p.GrantedBy,
		GrantedAtUnixNs: p.GrantedAt.UTC().UnixNano(),
	}
}

func turnToProto(t kernel.SessionTurn) *vraxterv1.SessionTurn {
	return &vraxterv1.SessionTurn{
		SessionId:       t.SessionID,
		TurnSeq:         t.TurnSeq,
		AuthorPrincipal: t.AuthorPrincipal,
		AuthorRole:      string(t.AuthorRole),
		Kind:            string(t.Kind),
		Content:         t.Content,
		CreatedAtUnixNs: t.CreatedAt.UTC().UnixNano(),
	}
}
