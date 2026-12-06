package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/vraxter/core/pkg/kernel"
)

type auditAppender interface {
	AppendAudit(ctx context.Context, input kernel.AuditEntryInput) (kernel.AuditEntry, error)
}

type revocationChecker interface {
	IsRevoked(ctx context.Context, tenantID, verticalID string, kind kernel.RevocationKind, subject string) (bool, error)
}

type authInterceptor struct {
	audit             auditAppender
	revocations       revocationChecker
	cfgProvider       configProvider
	defaultTenantID   string
	defaultVerticalID string
}

func newAuthInterceptor(audit auditAppender, defaultTenantID, defaultVerticalID string) *authInterceptor {
	var rev revocationChecker
	if r, ok := audit.(revocationChecker); ok {
		rev = r
	}
	var cp configProvider
	if c, ok := audit.(configProvider); ok {
		cp = c
	}
	return &authInterceptor{
		audit:             audit,
		revocations:       rev,
		cfgProvider:       cp,
		defaultTenantID:   kernel.NormalizeTenantID(defaultTenantID),
		defaultVerticalID: defaultVerticalID,
	}
}

func (a *authInterceptor) unary() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		defer func() {
			if r := recover(); r != nil {
				err = status.Error(codes.Internal, "internal server panic recovered")
			}
		}()

		id, authErr := a.authenticateAndAuthorize(ctx, info.FullMethod)
		if authErr != nil {
			return nil, authErr
		}
		return handler(WithPeerIdentity(ctx, id), req)
	}
}

func (a *authInterceptor) stream() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = status.Error(codes.Internal, "internal stream panic recovered")
			}
		}()

		id, authErr := a.authenticateAndAuthorize(ss.Context(), info.FullMethod)
		if authErr != nil {
			return authErr
		}
		wrapped := &authedServerStream{
			ServerStream: ss,
			ctx:          WithPeerIdentity(ss.Context(), id),
		}
		return handler(srv, wrapped)
	}
}

func (a *authInterceptor) authenticateAndAuthorize(ctx context.Context, fullMethod string) (PeerIdentity, error) {
	id, err := extractIdentityFromContext(ctx)
	if err != nil {
		if auditErr := a.recordAccessDenied(ctx, PeerIdentity{
			Principal: kernel.Principal{
				ID:         "unauthenticated",
				TenantID:   a.defaultTenantID,
				VerticalID: a.defaultVerticalID,
			},
		}, fullMethod, err.Error()); auditErr != nil {
			return PeerIdentity{}, status.Error(codes.Internal, "fail-closed audit ledger failure")
		}
		return PeerIdentity{}, status.Error(codes.Unauthenticated, "peer authentication failed")
	}

	id, err = a.applyUDSDelegation(ctx, id, fullMethod)
	if err != nil {
		return PeerIdentity{}, err
	}

	if a.revocations != nil {
		revoked, revErr := a.revocations.IsRevoked(ctx, id.Principal.TenantID, id.Principal.VerticalID, kernel.RevocationPrincipal, id.Principal.ID)
		if revErr != nil {
			return PeerIdentity{}, status.Error(codes.Internal, "fail-closed revocation lookup failure")
		}
		if revoked {
			reason := fmt.Sprintf("principal %q has been revoked", id.Principal.ID)
			if auditErr := a.recordAccessDenied(ctx, id, fullMethod, reason); auditErr != nil {
				return PeerIdentity{}, status.Error(codes.Internal, "fail-closed audit ledger failure")
			}
			return PeerIdentity{}, status.Error(codes.PermissionDenied, reason)
		}
		if id.CertSerial != "" {
			certRev, certErr := a.revocations.IsRevoked(ctx, id.Principal.TenantID, id.Principal.VerticalID, kernel.RevocationCertSerial, id.CertSerial)
			if certErr != nil {
				return PeerIdentity{}, status.Error(codes.Internal, "fail-closed cert revocation lookup failure")
			}
			if certRev {
				reason := fmt.Sprintf("certificate serial %q has been revoked", id.CertSerial)
				if auditErr := a.recordAccessDenied(ctx, id, fullMethod, reason); auditErr != nil {
					return PeerIdentity{}, status.Error(codes.Internal, "fail-closed audit ledger failure")
				}
				return PeerIdentity{}, status.Error(codes.PermissionDenied, reason)
			}
		}
	}

	if !isRoleAllowedForMethod(id.Principal.Role, fullMethod) {
		reason := fmt.Sprintf("role %q is not authorized for %s", id.Principal.Role, fullMethod)
		if auditErr := a.recordAccessDenied(ctx, id, fullMethod, reason); auditErr != nil {
			return PeerIdentity{}, status.Error(codes.Internal, "fail-closed audit ledger failure")
		}
		return PeerIdentity{}, status.Error(codes.PermissionDenied, reason)
	}
	return id, nil
}

func (a *authInterceptor) recordAccessDenied(ctx context.Context, id PeerIdentity, method, reason string) error {
	if a.audit == nil {
		return nil
	}
	tenant := id.Principal.TenantID
	if tenant == "" {
		tenant = a.defaultTenantID
	}
	vertical := id.Principal.VerticalID
	if vertical == "" {
		vertical = a.defaultVerticalID
	}
	payload, _ := json.Marshal(map[string]any{
		"method":      method,
		"auth_method": id.Principal.AuthMethod,
		"reason":      reason,
	})
	_, err := a.audit.AppendAudit(ctx, kernel.AuditEntryInput{
		TenantID:      tenant,
		VerticalID:    vertical,
		PrincipalID:   id.Principal.ID,
		PrincipalRole: id.Principal.Role,
		Kind:          kernel.AuditAccessDenied,
		Summary:       fmt.Sprintf("gRPC access denied (%s): %s", method, reason),
		Payload:       payload,
	})
	return err
}

func extractIdentityFromContext(ctx context.Context) (PeerIdentity, error) {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil || p.AuthInfo == nil {
		return PeerIdentity{}, kernel.WrapError(kernel.ErrPermissionDenied, "extractIdentityFromContext", "missing transport auth info")
	}
	switch info := p.AuthInfo.(type) {
	case UDSAuthInfo:
		if err := info.Identity.Principal.Validate(); err != nil {
			return PeerIdentity{}, err
		}
		return info.Identity, nil
	case credentials.TLSInfo:
		return ExtractMTLSIdentity(info)
	default:
		return PeerIdentity{}, kernel.WrapError(kernel.ErrPermissionDenied, "extractIdentityFromContext", "unsupported transport auth type")
	}
}

// isRoleAllowedForMethod implements strict default-deny RBAC per RPC method.
func isRoleAllowedForMethod(role kernel.Role, fullMethod string) bool {
	allowed := allowedRolesForMethod(fullMethod)
	if len(allowed) == 0 {
		return false
	}
	return slices.Contains(allowed, role)
}

func allowedRolesForMethod(fullMethod string) []kernel.Role {
	allRoles := []kernel.Role{
		kernel.RoleViewer, kernel.RoleOperator, kernel.RoleIdentityAdmin,
		kernel.RolePolicyAdmin, kernel.RoleCryptoAdmin, kernel.RoleSecurityAdmin,
	}
	opAndAdmin := []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin}
	policyAdmins := []kernel.Role{kernel.RolePolicyAdmin, kernel.RoleSecurityAdmin}
	revokeAdmins := []kernel.Role{kernel.RoleIdentityAdmin, kernel.RoleCryptoAdmin, kernel.RoleSecurityAdmin}
	bundleAdmins := []kernel.Role{kernel.RolePolicyAdmin, kernel.RoleCryptoAdmin, kernel.RoleSecurityAdmin}

	switch fullMethod {
	case "/vraxter.v1.ConfigService/GetHealth",
		"/vraxter.v1.ConfigService/GetConfig",
		"/vraxter.v1.EventService/SubscribeTelemetry",
		"/vraxter.v1.ApprovalService/ListPending",
		"/vraxter.v1.ApprovalService/GetApproval",
		"/vraxter.v1.SkillService/InspectSkill",
		"/vraxter.v1.SkillService/VerifySkill",
		"/vraxter.v1.SkillService/ListSkills",
		"/vraxter.v1.AuditService/QueryAudit",
		"/vraxter.v1.AuditService/VerifyChain",
		"/vraxter.v1.SessionService/GetSession",
		"/vraxter.v1.SessionService/ListSessions",
		"/vraxter.v1.TopologyService/QueryBlastRadius",
		"/vraxter.v1.TopologyService/GetNode",
		"/vraxter.v1.PlaybookService/SearchPlaybooks",
		"/vraxter.v1.ObjectiveService/GetObjective",
		"/vraxter.v1.ObjectiveService/ListObjectives",
		"/vraxter.v1.ObjectiveService/ExportEvidence",
		"/vraxter.v1.ObjectiveService/ListCapabilities",
		"/vraxter.v1.AdminService/ListRevocations",
		"/vraxter.v1.AdminService/ConfigHistory",
		"/vraxter.v1.AdminService/ConfigDiff":
		return allRoles
	case "/vraxter.v1.EventService/IngestEvent",
		"/vraxter.v1.ApprovalService/ResolveApproval",
		"/vraxter.v1.SkillService/ExecuteSkill",
		"/vraxter.v1.ObjectiveService/CreateObjective",
		"/vraxter.v1.ObjectiveService/ResumeObjective",
		"/vraxter.v1.ObjectiveService/AbortObjective",
		"/vraxter.v1.SessionService/CreateSession",
		"/vraxter.v1.SessionService/AppendTurn",
		"/vraxter.v1.SessionService/ShareSession",
		"/vraxter.v1.SessionService/RevokeParticipant",
		"/vraxter.v1.SessionService/CloseSession",
		"/vraxter.v1.SessionService/Converse",
		"/vraxter.v1.SessionService/ConverseStream",
		"/vraxter.v1.SessionService/ResolvePlan",
		"/vraxter.v1.TopologyService/UpsertSnapshot",
		"/vraxter.v1.PlaybookService/SavePlaybook",
		"/vraxter.v1.PlaybookService/PromoteSession":
		return opAndAdmin
	case "/vraxter.v1.AdminService/Revoke":
		return revokeAdmins
	case "/vraxter.v1.ConfigService/UpdateConfig",
		"/vraxter.v1.AdminService/ConfigRollback",
		"/vraxter.v1.AdminService/ApplySignedProposal":
		return policyAdmins
	case "/vraxter.v1.SkillService/LoadBundle":
		return bundleAdmins
	default:
		return nil
	}
}

func authorizeScope(ctx context.Context, audit auditAppender, method, reqTenant, reqVertical string) (PeerIdentity, string, string, error) {
	id, ok := PeerIdentityFromContext(ctx)
	if !ok {
		return PeerIdentity{}, "", "", status.Error(codes.Unauthenticated, "missing authenticated identity")
	}
	tenant := kernel.NormalizeTenantID(reqTenant)
	if reqTenant == "" {
		tenant = id.Principal.TenantID
	}
	vertical := reqVertical
	if vertical == "" {
		vertical = id.Principal.VerticalID
	}
	if !id.CanAccessTenant(tenant) || vertical != id.Principal.VerticalID {
		reason := fmt.Sprintf("principal %s (%s/%s) cannot access scope %s/%s", id.Principal.ID, id.Principal.TenantID, id.Principal.VerticalID, tenant, vertical)
		if audit != nil {
			if _, err := audit.AppendAudit(ctx, kernel.AuditEntryInput{
				TenantID:      id.Principal.TenantID,
				VerticalID:    id.Principal.VerticalID,
				PrincipalID:   id.Principal.ID,
				PrincipalRole: id.Principal.Role,
				Kind:          kernel.AuditAccessDenied,
				Summary:       fmt.Sprintf("scope denied (%s): %s", method, reason),
			}); err != nil {
				return PeerIdentity{}, "", "", status.Error(codes.Internal, "fail-closed audit ledger failure")
			}
		}
		return PeerIdentity{}, "", "", status.Error(codes.PermissionDenied, reason)
	}
	return id, tenant, vertical, nil
}

func mapKernelError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, kernel.ErrPermissionDenied), errors.Is(err, kernel.ErrDenied), errors.Is(err, kernel.ErrAirgapViolation),
		errors.Is(err, kernel.ErrSSRFBlocked), errors.Is(err, kernel.ErrNetworkDenied),
		errors.Is(err, kernel.ErrDNSRebindingDetected), errors.Is(err, kernel.ErrRedirectBlocked),
		errors.Is(err, kernel.ErrRevoked):
		return status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, kernel.ErrInvalidInput), errors.Is(err, kernel.ErrInvalidConfig),
		errors.Is(err, kernel.ErrInvalidTenant), errors.Is(err, kernel.ErrInvalidVertical),
		errors.Is(err, kernel.ErrSchemaViolation), errors.Is(err, kernel.ErrApprovalInvalidNonce):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, kernel.ErrApprovalNotFound), errors.Is(err, kernel.ErrSecretNotFound), errors.Is(err, kernel.ErrSessionNotFound), errors.Is(err, kernel.ErrPlanNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, kernel.ErrSessionConflict):
		return status.Error(codes.Aborted, err.Error())
	case errors.Is(err, kernel.ErrApprovalExpired), errors.Is(err, kernel.ErrApprovalAlreadyConsumed),
		errors.Is(err, kernel.ErrApprovalTampered), errors.Is(err, kernel.ErrSkillSignatureInvalid),
		errors.Is(err, kernel.ErrSkillHashMismatch), errors.Is(err, kernel.ErrForbiddenImport),
		errors.Is(err, kernel.ErrSessionClosed), errors.Is(err, kernel.ErrSessionExpired),
		errors.Is(err, kernel.ErrPlanTampered), errors.Is(err, kernel.ErrPlanAlreadyResolved),
		errors.Is(err, kernel.ErrCognitiveInvalidOutput), errors.Is(err, kernel.ErrApprovalSignatureInvalid),
		errors.Is(err, kernel.ErrLicenseInvalid), errors.Is(err, kernel.ErrVerticalIncompatible),
		errors.Is(err, kernel.ErrAnchorForkDetected), errors.Is(err, kernel.ErrConfigSignatureInvalid):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, kernel.ErrRateLimited), errors.Is(err, kernel.ErrConcurrencyLimit), errors.Is(err, kernel.ErrTokenBudgetExceeded):
		return status.Error(codes.ResourceExhausted, err.Error())
	case errors.Is(err, kernel.ErrCircuitOpen):
		return status.Error(codes.Unavailable, err.Error())
	case errors.Is(err, kernel.ErrExecutionTimeout), errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, err.Error())
	case errors.Is(err, kernel.ErrAuditFailure), errors.Is(err, kernel.ErrAuditTampered):
		return status.Error(codes.Internal, "forensic audit ledger failure")
	default:
		return status.Error(codes.Internal, "internal kernel error")
	}
}

type authedServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (w *authedServerStream) Context() context.Context {
	return w.ctx
}
