package runtime

import (
	"context"
	"crypto/ed25519"

	"github.com/vraxter/core/internal/audit"
	"github.com/vraxter/core/internal/ooda"
	"github.com/vraxter/core/internal/sandbox"
	"github.com/vraxter/core/internal/transport"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// PeerMapping binds verified local OS UDS peer credentials (UID/GID on Unix,
// SID on Windows) to an explicit RBAC Principal and allowed tenants.
type PeerMapping = transport.PeerCredMapping

// CurrentLocalPeerMapping creates a PeerMapping bound to the current OS user's
// kernel-verified identity (UID on Unix, SID on Windows).
func CurrentLocalPeerMapping(principalID, tenantID, verticalID string, role kernel.Role, allowedTenants []string) (PeerMapping, error) {
	return transport.CurrentLocalPeerMapping(principalID, tenantID, verticalID, role, allowedTenants)
}

// GRPCServer wraps the segregated multi-user UDS/mTLS gRPC server bound to a Kernel.
type GRPCServer struct {
	inner *transport.Server
}

// Start binds UDS and/or TCP mTLS 1.3 listeners and starts serving RPC traffic.
func (s *GRPCServer) Start() error { return s.inner.Start() }

// Stop gracefully drains gRPC connections and cleans up UDS sockets.
func (s *GRPCServer) Stop() { s.inner.Stop() }

// UDSPath returns the bound Unix Domain Socket path.
func (s *GRPCServer) UDSPath() string { return s.inner.UDSPath() }

// MTLSAddr returns the bound TCP mTLS address.
func (s *GRPCServer) MTLSAddr() string { return s.inner.MTLSAddr() }

// NewGRPCServer constructs a hardened gRPC Server exposing EventService,
// ApprovalService, SkillService, AuditService, and ConfigService over UDS/mTLS.
func (k *Kernel) NewGRPCServer(tCfg config.TransportConfig, peerMappings []PeerMapping) (*GRPCServer, error) {
	srv, err := transport.NewServer(&kernelTransportAdapter{k: k}, transport.ServerConfig{
		Transport:    tCfg,
		PeerMappings: peerMappings,
	})
	if err != nil {
		return nil, err
	}
	k.RegisterRevocationHook(func(kind kernel.RevocationKind, subject string) {
		if kind == kernel.RevocationPrincipal {
			srv.RevokePrincipalStream(subject)
		}
	})
	return &GRPCServer{inner: srv}, nil
}

// SignSkillManifest computes the WASM SHA-256 (if absent) and signs manifest
// canonically with Ed25519 so external verticals never import internal/sandbox.
func SignSkillManifest(priv ed25519.PrivateKey, manifest *kernel.SkillManifest, wasmBytes []byte) error {
	return sandbox.SignManifest(priv, manifest, wasmBytes)
}

// VerifyAuditOffline runs standalone read-only cryptographic verification of
// SQLite WAL + rotating JSONL audit logs using only the Ed25519 public key.
func VerifyAuditOffline(ctx context.Context, sqlitePath, jsonlPath string, maxBackups int, pubKey ed25519.PublicKey) (kernel.VerificationReport, error) {
	return audit.VerifyOffline(ctx, sqlitePath, jsonlPath, maxBackups, pubKey)
}

type kernelTransportAdapter struct {
	k *Kernel
}

func (a *kernelTransportAdapter) Config() config.VerticalConfig { return a.k.Config() }

func (a *kernelTransportAdapter) Health(ctx context.Context) transport.HealthSnapshot {
	h := a.k.Health(ctx)
	return transport.HealthSnapshot{
		Running:          h.Running,
		TenantID:         h.TenantID,
		VerticalID:       h.VerticalID,
		AirgapMode:       h.AirgapMode,
		AuditValid:       h.AuditValid,
		AuditEntries:     h.AuditEntries,
		CognitiveCircuit: h.CognitiveCircuit,
	}
}

func (a *kernelTransportAdapter) SubmitEvent(ctx context.Context, ev kernel.Event) error {
	if id, ok := transport.PeerIdentityFromContext(ctx); ok {
		p := id.Principal
		p.TenantID = ev.TenantID
		p.VerticalID = ev.VerticalID
		ctx = ooda.WithCallerPrincipal(ctx, p)
	}
	return a.k.SubmitEvent(ctx, ev)
}

func (a *kernelTransportAdapter) ProcessEventSync(ctx context.Context, ev kernel.Event) ([]kernel.ActionResult, error) {
	if id, ok := transport.PeerIdentityFromContext(ctx); ok {
		p := id.Principal
		p.TenantID = ev.TenantID
		p.VerticalID = ev.VerticalID
		ctx = ooda.WithCallerPrincipal(ctx, p)
	}
	fp, _, err := a.k.ProcessEventSync(ctx, ev, false)
	return fp.ActionResults, err
}

func (a *kernelTransportAdapter) ListPendingApprovals(ctx context.Context, p kernel.Principal, tenantID, verticalID string) ([]kernel.ApprovalTicket, error) {
	return a.k.ListPendingApprovals(ctx, p, tenantID, verticalID)
}

func (a *kernelTransportAdapter) GetApproval(ctx context.Context, p kernel.Principal, approvalID string) (kernel.ApprovalTicket, error) {
	return a.k.GetApproval(ctx, p, approvalID)
}

func (a *kernelTransportAdapter) ResolveApproval(ctx context.Context, req kernel.ApprovalResolution) (kernel.ApprovalResolutionResult, *kernel.ActionResult, error) {
	return a.k.ResolveApproval(ctx, req)
}

func (a *kernelTransportAdapter) InspectSkill(ctx context.Context, tenantID, verticalID, name string) (kernel.SkillInfo, error) {
	return a.k.InspectSkill(ctx, tenantID, verticalID, name)
}

func (a *kernelTransportAdapter) ListSkills(ctx context.Context, tenantID, verticalID string) ([]kernel.SkillInfo, error) {
	return a.k.ListSkills(ctx, tenantID, verticalID)
}

func (a *kernelTransportAdapter) VerifySkill(ctx context.Context, bundle kernel.SkillBundle) error {
	return a.k.VerifySkill(ctx, bundle)
}

func (a *kernelTransportAdapter) LoadSkill(ctx context.Context, p kernel.Principal, bundle kernel.SkillBundle) (kernel.SkillInfo, error) {
	return a.k.LoadSkill(ctx, p, bundle)
}

func (a *kernelTransportAdapter) QueryAudit(ctx context.Context, filter kernel.AuditFilter) ([]kernel.AuditEntry, error) {
	return a.k.QueryAudit(ctx, filter)
}

func (a *kernelTransportAdapter) VerifyAudit(ctx context.Context) (kernel.VerificationReport, error) {
	return a.k.VerifyAudit(ctx)
}

func (a *kernelTransportAdapter) AppendAudit(ctx context.Context, input kernel.AuditEntryInput) (kernel.AuditEntry, error) {
	return a.k.ledger.Append(ctx, input)
}

func (a *kernelTransportAdapter) UpdateConfig(ctx context.Context, p kernel.Principal, nextCfg config.VerticalConfig) error {
	return a.k.UpdateConfig(ctx, p, nextCfg)
}

func (a *kernelTransportAdapter) RegisterTelemetrySink(sink kernel.TelemetrySink) {
	a.k.RegisterTelemetrySink(sink)
}

func (a *kernelTransportAdapter) CreateSession(ctx context.Context, p kernel.Principal, in kernel.CreateSessionInput) (kernel.Session, error) {
	return a.k.CreateSession(ctx, p, in)
}

func (a *kernelTransportAdapter) GetSession(ctx context.Context, p kernel.Principal, sessionID string, lastTurns int) (kernel.Session, error) {
	return a.k.GetSession(ctx, p, sessionID, lastTurns)
}

func (a *kernelTransportAdapter) ListSessions(ctx context.Context, p kernel.Principal, tenantID, verticalID string) ([]kernel.Session, error) {
	return a.k.ListSessions(ctx, p, tenantID, verticalID)
}

func (a *kernelTransportAdapter) AppendSessionTurn(ctx context.Context, p kernel.Principal, in kernel.AppendTurnInput) (kernel.SessionTurn, error) {
	return a.k.AppendSessionTurn(ctx, p, in)
}

func (a *kernelTransportAdapter) ShareSession(ctx context.Context, p kernel.Principal, in kernel.ShareSessionInput) (kernel.SessionParticipant, error) {
	return a.k.ShareSession(ctx, p, in)
}

func (a *kernelTransportAdapter) RevokeSessionParticipant(ctx context.Context, p kernel.Principal, in kernel.RevokeParticipantInput) error {
	return a.k.RevokeSessionParticipant(ctx, p, in)
}

func (a *kernelTransportAdapter) CloseSession(ctx context.Context, p kernel.Principal, sessionID string) (kernel.Session, error) {
	return a.k.CloseSession(ctx, p, sessionID)
}

func (a *kernelTransportAdapter) ConverseStream(ctx context.Context, req kernel.ConverseRequest, sink func(kernel.ConverseProgressEvent)) (*kernel.ConverseResponse, error) {
	return a.k.ConverseStream(ctx, req, sink)
}

func (a *kernelTransportAdapter) ResolvePlan(ctx context.Context, req kernel.ResolvePlanRequest, sink func(kernel.ConverseProgressEvent)) (*kernel.ConverseResponse, error) {
	return a.k.ResolvePlan(ctx, req, sink)
}

func (a *kernelTransportAdapter) UpsertTopologySnapshot(ctx context.Context, snap kernel.TopologySnapshot) (kernel.DriftDelta, error) {
	return a.k.UpsertTopologySnapshot(ctx, snap)
}

func (a *kernelTransportAdapter) QueryBlastRadius(ctx context.Context, tenantID, verticalID, rootNodeID string, maxDepth int) (kernel.BlastRadiusResult, error) {
	return a.k.QueryBlastRadius(ctx, tenantID, verticalID, rootNodeID, maxDepth)
}

func (a *kernelTransportAdapter) GetTopologyNode(ctx context.Context, tenantID, verticalID, nodeID string) (kernel.AssetNode, error) {
	return a.k.GetTopologyNode(ctx, tenantID, verticalID, nodeID)
}

func (a *kernelTransportAdapter) SavePlaybook(ctx context.Context, p kernel.Principal, in kernel.SavePlaybookInput) (kernel.Playbook, error) {
	return a.k.SavePlaybook(ctx, p, in)
}

func (a *kernelTransportAdapter) PromoteSessionToPlaybook(ctx context.Context, p kernel.Principal, in kernel.PromoteSessionInput) (kernel.Playbook, error) {
	return a.k.PromoteSessionToPlaybook(ctx, p, in)
}

func (a *kernelTransportAdapter) SearchPlaybooks(ctx context.Context, tenantID, verticalID, query string, limit int) ([]kernel.Playbook, error) {
	return a.k.SearchPlaybooks(ctx, tenantID, verticalID, query, limit)
}

func (a *kernelTransportAdapter) ExecuteSkill(ctx context.Context, req kernel.ExecuteSkillRequest) (kernel.ObjectiveRunResult, error) {
	return a.k.ExecuteSkill(ctx, req)
}

func (a *kernelTransportAdapter) CreateObjective(ctx context.Context, req kernel.CreateObjectiveRequest) (kernel.ObjectiveRunResult, error) {
	return a.k.CreateObjective(ctx, req)
}

func (a *kernelTransportAdapter) GetObjective(ctx context.Context, p kernel.Principal, objectiveID string) (kernel.ObjectiveRunResult, error) {
	return a.k.GetObjective(ctx, p, objectiveID)
}

func (a *kernelTransportAdapter) ListObjectives(ctx context.Context, p kernel.Principal, status kernel.ObjectiveStatus, limit int) ([]kernel.Objective, error) {
	return a.k.ListObjectives(ctx, p, status, limit)
}

func (a *kernelTransportAdapter) ResumeObjective(ctx context.Context, p kernel.Principal, objectiveID string) (kernel.ObjectiveRunResult, error) {
	return a.k.ResumeObjective(ctx, p, objectiveID)
}

func (a *kernelTransportAdapter) AbortObjective(ctx context.Context, p kernel.Principal, objectiveID, reason string) (kernel.ObjectiveRunResult, error) {
	return a.k.AbortObjective(ctx, p, objectiveID, reason)
}

func (a *kernelTransportAdapter) ExportEvidenceBundle(ctx context.Context, p kernel.Principal, objectiveID string) (kernel.EvidenceBundle, error) {
	return a.k.ExportAnchoredEvidenceBundle(ctx, p, objectiveID)
}

func (a *kernelTransportAdapter) ListCapabilities(ctx context.Context, tenantID, verticalID string) ([]kernel.CapabilityMetadata, error) {
	return a.k.ListCapabilities(ctx, tenantID, verticalID)
}

func (a *kernelTransportAdapter) Revoke(ctx context.Context, p kernel.Principal, kind kernel.RevocationKind, subject, reason string) (kernel.RevocationRecord, error) {
	return a.k.Revoke(ctx, p, kind, subject, reason)
}

func (a *kernelTransportAdapter) IsRevoked(ctx context.Context, tenantID, verticalID string, kind kernel.RevocationKind, subject string) (bool, error) {
	return a.k.IsRevoked(ctx, tenantID, verticalID, kind, subject)
}

func (a *kernelTransportAdapter) ListRevocations(ctx context.Context, p kernel.Principal, kind kernel.RevocationKind) ([]kernel.RevocationRecord, error) {
	return a.k.ListRevocations(ctx, p, kind)
}

func (a *kernelTransportAdapter) ConfigHistory(ctx context.Context, p kernel.Principal, limit int) ([]kernel.ConfigVersionRecord, error) {
	return a.k.ConfigHistory(ctx, p, limit)
}

func (a *kernelTransportAdapter) ConfigDiff(ctx context.Context, p kernel.Principal, fromVersion, toVersion int) ([]kernel.ConfigDiffEntry, error) {
	return a.k.ConfigDiff(ctx, p, fromVersion, toVersion)
}

func (a *kernelTransportAdapter) ConfigRollback(ctx context.Context, p kernel.Principal, targetVersion int, reason string) (kernel.ConfigVersionRecord, error) {
	return a.k.ConfigRollback(ctx, p, targetVersion, reason)
}

func (a *kernelTransportAdapter) ApplySignedConfigProposal(ctx context.Context, p kernel.Principal, prop kernel.ConfigProposal, trustedPubKeys []ed25519.PublicKey) (kernel.ConfigVersionRecord, error) {
	return a.k.ApplySignedConfigProposal(ctx, p, prop, trustedPubKeys)
}
