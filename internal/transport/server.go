package transport

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// HealthSnapshot mirrors kernel health status without importing pkg/runtime.
type HealthSnapshot struct {
	Running          bool
	TenantID         string
	VerticalID       string
	AirgapMode       bool
	AuditValid       bool
	AuditEntries     uint64
	CognitiveCircuit string
}

// Backend is the narrow interface satisfied by pkg/runtime.Kernel so
// internal/transport stays cleanly decoupled from internal/* implementations.
type Backend interface {
	Config() config.VerticalConfig
	Health(ctx context.Context) HealthSnapshot
	SubmitEvent(ctx context.Context, ev kernel.Event) error
	ProcessEventSync(ctx context.Context, ev kernel.Event) ([]kernel.ActionResult, error)
	ListPendingApprovals(ctx context.Context, principal kernel.Principal, tenantID, verticalID string) ([]kernel.ApprovalTicket, error)
	GetApproval(ctx context.Context, principal kernel.Principal, approvalID string) (kernel.ApprovalTicket, error)
	ResolveApproval(ctx context.Context, req kernel.ApprovalResolution) (kernel.ApprovalResolutionResult, *kernel.ActionResult, error)
	InspectSkill(ctx context.Context, tenantID, verticalID, name string) (kernel.SkillInfo, error)
	ListSkills(ctx context.Context, tenantID, verticalID string) ([]kernel.SkillInfo, error)
	VerifySkill(ctx context.Context, bundle kernel.SkillBundle) error
	LoadSkill(ctx context.Context, principal kernel.Principal, bundle kernel.SkillBundle) (kernel.SkillInfo, error)
	QueryAudit(ctx context.Context, filter kernel.AuditFilter) ([]kernel.AuditEntry, error)
	VerifyAudit(ctx context.Context) (kernel.VerificationReport, error)
	AppendAudit(ctx context.Context, input kernel.AuditEntryInput) (kernel.AuditEntry, error)
	UpdateConfig(ctx context.Context, principal kernel.Principal, nextCfg config.VerticalConfig) error
	RegisterTelemetrySink(sink kernel.TelemetrySink)
	CreateSession(ctx context.Context, principal kernel.Principal, in kernel.CreateSessionInput) (kernel.Session, error)
	GetSession(ctx context.Context, principal kernel.Principal, sessionID string, lastTurns int) (kernel.Session, error)
	ListSessions(ctx context.Context, principal kernel.Principal, tenantID, verticalID string) ([]kernel.Session, error)
	AppendSessionTurn(ctx context.Context, principal kernel.Principal, in kernel.AppendTurnInput) (kernel.SessionTurn, error)
	ShareSession(ctx context.Context, principal kernel.Principal, in kernel.ShareSessionInput) (kernel.SessionParticipant, error)
	RevokeSessionParticipant(ctx context.Context, principal kernel.Principal, in kernel.RevokeParticipantInput) error
	CloseSession(ctx context.Context, principal kernel.Principal, sessionID string) (kernel.Session, error)
	ConverseStream(ctx context.Context, req kernel.ConverseRequest, sink func(kernel.ConverseProgressEvent)) (*kernel.ConverseResponse, error)
	ResolvePlan(ctx context.Context, req kernel.ResolvePlanRequest, sink func(kernel.ConverseProgressEvent)) (*kernel.ConverseResponse, error)
	UpsertTopologySnapshot(ctx context.Context, snap kernel.TopologySnapshot) (kernel.DriftDelta, error)
	QueryBlastRadius(ctx context.Context, tenantID, verticalID, rootNodeID string, maxDepth int) (kernel.BlastRadiusResult, error)
	GetTopologyNode(ctx context.Context, tenantID, verticalID, nodeID string) (kernel.AssetNode, error)
	SavePlaybook(ctx context.Context, principal kernel.Principal, in kernel.SavePlaybookInput) (kernel.Playbook, error)
	PromoteSessionToPlaybook(ctx context.Context, principal kernel.Principal, in kernel.PromoteSessionInput) (kernel.Playbook, error)
	SearchPlaybooks(ctx context.Context, tenantID, verticalID, query string, limit int) ([]kernel.Playbook, error)
	ExecuteSkill(ctx context.Context, req kernel.ExecuteSkillRequest) (kernel.ObjectiveRunResult, error)
	CreateObjective(ctx context.Context, req kernel.CreateObjectiveRequest) (kernel.ObjectiveRunResult, error)
	GetObjective(ctx context.Context, principal kernel.Principal, objectiveID string) (kernel.ObjectiveRunResult, error)
	ListObjectives(ctx context.Context, principal kernel.Principal, status kernel.ObjectiveStatus, limit int) ([]kernel.Objective, error)
	ResumeObjective(ctx context.Context, principal kernel.Principal, objectiveID string) (kernel.ObjectiveRunResult, error)
	AbortObjective(ctx context.Context, principal kernel.Principal, objectiveID, reason string) (kernel.ObjectiveRunResult, error)
	ExportEvidenceBundle(ctx context.Context, principal kernel.Principal, objectiveID string) (kernel.EvidenceBundle, error)
	ListCapabilities(ctx context.Context, tenantID, verticalID string) ([]kernel.CapabilityMetadata, error)
	Revoke(ctx context.Context, principal kernel.Principal, kind kernel.RevocationKind, subject, reason string) (kernel.RevocationRecord, error)
	IsRevoked(ctx context.Context, tenantID, verticalID string, kind kernel.RevocationKind, subject string) (bool, error)
	ListRevocations(ctx context.Context, principal kernel.Principal, kind kernel.RevocationKind) ([]kernel.RevocationRecord, error)
	ConfigHistory(ctx context.Context, principal kernel.Principal, limit int) ([]kernel.ConfigVersionRecord, error)
	ConfigDiff(ctx context.Context, principal kernel.Principal, fromVersion, toVersion int) ([]kernel.ConfigDiffEntry, error)
	ConfigRollback(ctx context.Context, principal kernel.Principal, targetVersion int, reason string) (kernel.ConfigVersionRecord, error)
	ApplySignedConfigProposal(ctx context.Context, principal kernel.Principal, prop kernel.ConfigProposal, trustedPubKeys []ed25519.PublicKey) (kernel.ConfigVersionRecord, error)
}

// ServerConfig configures the segregated gRPC listeners (UDS and/or TCP mTLS 1.3).
type ServerConfig struct {
	Transport    config.TransportConfig
	PeerMappings []PeerCredMapping
}

// Server manages concurrent multi-user gRPC listeners on UDS and TCP mTLS 1.3.
type Server struct {
	cfg      ServerConfig
	backend  Backend
	hub      *TelemetryHub
	auth     *authInterceptor
	udsSrv   *grpc.Server
	mtlsSrv  *grpc.Server
	udsLn    net.Listener
	mtlsLn   net.Listener
	udsPath  string
	mtlsAddr string
	wg       sync.WaitGroup
	stopOnce sync.Once
}

// NewServer constructs a hardened gRPC Server hosting all 5 segregated services.
func NewServer(backend Backend, cfg ServerConfig) (*Server, error) {
	if backend == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "transport.NewServer", "backend is required")
	}
	if !cfg.Transport.UDS.Enabled && !cfg.Transport.MTLS.Enabled {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "transport.NewServer", "at least one listener (UDS or mTLS) must be enabled")
	}
	vCfg := backend.Config()
	hub := NewTelemetryHub()
	backend.RegisterTelemetrySink(hub)

	return &Server{
		cfg:     cfg,
		backend: backend,
		hub:     hub,
		auth:    newAuthInterceptor(backend, vCfg.TenantID, vCfg.VerticalID),
	}, nil
}

// Start binds UDS and/or TCP mTLS 1.3 listeners and begins serving gRPC traffic.
func (s *Server) Start() error {
	if s.cfg.Transport.UDS.Enabled {
		mapper := NewPeerMapper(s.cfg.PeerMappings)
		udsCreds, err := NewUDSTransportCredentials(mapper)
		if err != nil {
			return err
		}
		ln, err := listenUDS(s.cfg.Transport.UDS)
		if err != nil {
			return err
		}
		s.udsLn = ln
		s.udsPath = s.cfg.Transport.UDS.SocketPath
		s.udsSrv = s.buildGRPCServer(udsCreds)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			_ = s.udsSrv.Serve(ln)
		}()
	}

	if s.cfg.Transport.MTLS.Enabled {
		mtlsCreds, err := NewMTLSServerCredentials(s.cfg.Transport.MTLS)
		if err != nil {
			s.Stop()
			return err
		}
		ln, err := net.Listen("tcp", s.cfg.Transport.MTLS.ListenAddr)
		if err != nil {
			s.Stop()
			return err
		}
		s.mtlsLn = ln
		s.mtlsAddr = ln.Addr().String()
		s.mtlsSrv = s.buildGRPCServer(mtlsCreds)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			_ = s.mtlsSrv.Serve(ln)
		}()
	}
	return nil
}

// UDSPath returns the bound UDS socket path (empty if disabled).
func (s *Server) UDSPath() string { return s.udsPath }

// MTLSAddr returns the bound TCP mTLS address (useful when ListenAddr uses ":0").
func (s *Server) MTLSAddr() string { return s.mtlsAddr }

// RevokePrincipalStream immediately terminates any live telemetry streams owned
// by principalID when an operator or credential is revoked.
func (s *Server) RevokePrincipalStream(principalID string) int {
	if s.hub == nil {
		return 0
	}
	return s.hub.RevokePrincipal(principalID)
}

const defaultGracefulStopTimeout = 5 * time.Second

// Stop closes active telemetry streams, attempts GracefulStop with a bounded
// timeout before forcing Stop, closes listeners, and removes the UDS socket file.
func (s *Server) Stop() {
	s.stopOnce.Do(func() {
		if s.hub != nil {
			s.hub.Close()
		}
		if s.udsSrv != nil {
			stopGRPCServerBounded(s.udsSrv, defaultGracefulStopTimeout)
		}
		if s.mtlsSrv != nil {
			stopGRPCServerBounded(s.mtlsSrv, defaultGracefulStopTimeout)
		}
		if s.udsLn != nil {
			_ = s.udsLn.Close()
		}
		if s.mtlsLn != nil {
			_ = s.mtlsLn.Close()
		}
		s.wg.Wait()
		if s.udsPath != "" {
			if err := os.Remove(s.udsPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				_ = err
			}
		}
	})
}

func stopGRPCServerBounded(srv *grpc.Server, timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		srv.GracefulStop()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		srv.Stop()
		<-done
	}
}

func (s *Server) buildGRPCServer(creds credentials.TransportCredentials) *grpc.Server {
	maxRecv := s.cfg.Transport.MaxRecvMsgBytes
	if maxRecv <= 0 {
		maxRecv = config.DefaultMaxRecvMsgBytes
	}
	maxSend := s.cfg.Transport.MaxSendMsgBytes
	if maxSend <= 0 {
		maxSend = config.DefaultMaxSendMsgBytes
	}
	opts := []grpc.ServerOption{
		grpc.Creds(creds),
		grpc.MaxRecvMsgSize(maxRecv),
		grpc.MaxSendMsgSize(maxSend),
		grpc.UnaryInterceptor(s.auth.unary()),
		grpc.StreamInterceptor(s.auth.stream()),
	}
	if s.cfg.Transport.MaxConcurrentStreams > 0 {
		opts = append(opts, grpc.MaxConcurrentStreams(s.cfg.Transport.MaxConcurrentStreams))
	}

	srv := grpc.NewServer(opts...)
	vraxterv1.RegisterEventServiceServer(srv, &eventService{backend: s.backend, hub: s.hub})
	vraxterv1.RegisterApprovalServiceServer(srv, &approvalService{backend: s.backend})
	vraxterv1.RegisterSkillServiceServer(srv, &skillService{backend: s.backend})
	vraxterv1.RegisterAuditServiceServer(srv, &auditService{backend: s.backend})
	vraxterv1.RegisterConfigServiceServer(srv, &configService{backend: s.backend})
	vraxterv1.RegisterSessionServiceServer(srv, &sessionService{backend: s.backend})
	vraxterv1.RegisterTopologyServiceServer(srv, &topologyService{backend: s.backend})
	vraxterv1.RegisterPlaybookServiceServer(srv, &playbookService{backend: s.backend})
	vraxterv1.RegisterObjectiveServiceServer(srv, &objectiveService{backend: s.backend})
	vraxterv1.RegisterAdminServiceServer(srv, &adminService{backend: s.backend})
	return srv
}
