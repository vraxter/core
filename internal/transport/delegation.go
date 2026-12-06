package transport

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

const (
	// MetadataActAsPrincipal attributes an RPC from an explicitly authorized
	// local UDS delegator (e.g. colocated BFF) to an RBAC-bound principal.
	MetadataActAsPrincipal = "x-vraxter-act-as"
	// MetadataActAsExpiry optionally carries an RFC3339 or Unix-seconds expiry
	// timestamp bounded by SecurityConfig.Impersonation.MaxTTL.
	MetadataActAsExpiry = "x-vraxter-act-as-exp"

	defaultImpersonationMaxTTL = 5 * time.Minute
	impersonationClockSkew     = 30 * time.Second
)

type configProvider interface {
	Config() config.VerticalConfig
}

func rolePrivilegeRank(r kernel.Role) int {
	switch r {
	case kernel.RoleViewer:
		return 1
	case kernel.RoleOperator:
		return 2
	case kernel.RoleIdentityAdmin, kernel.RolePolicyAdmin, kernel.RoleCryptoAdmin:
		return 3
	case kernel.RoleSecurityAdmin:
		return 4
	default:
		return 0
	}
}

func isMutatingRPCMethod(fullMethod string) bool {
	switch fullMethod {
	case "/vraxter.v1.ConfigService/GetHealth",
		"/vraxter.v1.ConfigService/GetConfig",
		"/vraxter.v1.AuditService/QueryAudit",
		"/vraxter.v1.AuditService/VerifyChain",
		"/vraxter.v1.AuditService/ListOrphans",
		"/vraxter.v1.ApprovalService/ListPending",
		"/vraxter.v1.SkillService/InspectSkill",
		"/vraxter.v1.SkillService/VerifySkill",
		"/vraxter.v1.SkillService/ListSkills",
		"/vraxter.v1.EventService/SubscribeTelemetry",
		"/vraxter.v1.SessionService/ListSessions",
		"/vraxter.v1.SessionService/GetSession",
		"/vraxter.v1.TopologyService/GetTopology",
		"/vraxter.v1.TopologyService/QueryBlastRadius",
		"/vraxter.v1.PlaybookService/SearchPlaybooks",
		"/vraxter.v1.ObjectiveService/ListCapabilities",
		"/vraxter.v1.ObjectiveService/GetObjective",
		"/vraxter.v1.ObjectiveService/ListObjectives",
		"/vraxter.v1.ObjectiveService/ExportEvidence",
		"/vraxter.v1.AdminService/ListRevocations",
		"/vraxter.v1.AdminService/ConfigHistory",
		"/vraxter.v1.AdminService/ConfigDiff":
		return false
	default:
		return true
	}
}

func (a *authInterceptor) denyDelegation(ctx context.Context, id PeerIdentity, fullMethod, reason string) (PeerIdentity, error) {
	if auditErr := a.recordAccessDenied(ctx, id, fullMethod, reason); auditErr != nil {
		return PeerIdentity{}, status.Error(codes.Internal, "fail-closed audit ledger failure")
	}
	return PeerIdentity{}, status.Error(codes.PermissionDenied, reason)
}

func (a *authInterceptor) applyUDSDelegation(ctx context.Context, id PeerIdentity, fullMethod string) (PeerIdentity, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return id, nil
	}
	vals := md.Get(MetadataActAsPrincipal)
	if len(vals) == 0 {
		return id, nil
	}
	actAs := strings.TrimSpace(vals[0])
	if actAs == "" {
		return id, nil
	}

	// SECURITY (A2-SEC-03): Fail closed whenever x-vraxter-act-as is sent over
	// non-UDS transport (e.g. mTLS) or without an explicit Impersonation policy.
	isUDS := id.Principal.AuthMethod == "uds" || id.Principal.AuthMethod == "uds_peercred"
	if !isUDS {
		return a.denyDelegation(ctx, id, fullMethod, "identity delegation via x-vraxter-act-as is forbidden over non-UDS transport")
	}
	if a.cfgProvider == nil {
		return a.denyDelegation(ctx, id, fullMethod, "identity delegation denied: config provider unavailable")
	}
	cfg := a.cfgProvider.Config()
	imp := cfg.Security.Impersonation
	if !imp.Enabled {
		return a.denyDelegation(ctx, id, fullMethod, "identity delegation is disabled (security.impersonation.enabled=false)")
	}
	if !containsFold(imp.AllowedDelegators, id.Principal.ID) {
		return a.denyDelegation(ctx, id, fullMethod, fmt.Sprintf("principal %q is not listed in security.impersonation.allowed_delegators", id.Principal.ID))
	}
	if len(imp.AllowedTenants) > 0 && !slices.Contains(imp.AllowedTenants, id.Principal.TenantID) {
		return a.denyDelegation(ctx, id, fullMethod, fmt.Sprintf("impersonation not permitted for tenant %q", id.Principal.TenantID))
	}
	if len(imp.AllowedVerticals) > 0 && !slices.Contains(imp.AllowedVerticals, id.Principal.VerticalID) {
		return a.denyDelegation(ctx, id, fullMethod, fmt.Sprintf("impersonation not permitted for vertical %q", id.Principal.VerticalID))
	}
	if len(imp.AllowedMethods) > 0 && !slices.Contains(imp.AllowedMethods, fullMethod) {
		return a.denyDelegation(ctx, id, fullMethod, fmt.Sprintf("impersonation not permitted for method %q", fullMethod))
	}
	if imp.AllowMutations != nil && !*imp.AllowMutations && isMutatingRPCMethod(fullMethod) {
		return a.denyDelegation(ctx, id, fullMethod, "impersonation policy forbids mutating operations")
	}
	if err := validateDelegationExpiry(md.Get(MetadataActAsExpiry), imp.MaxTTL, time.Now().UTC()); err != nil {
		return a.denyDelegation(ctx, id, fullMethod, err.Error())
	}

	if strings.EqualFold(actAs, id.Principal.ID) {
		return id, nil
	}
	for _, b := range cfg.Security.RBAC.Bindings {
		if !strings.EqualFold(strings.TrimSpace(b.PrincipalID), actAs) {
			continue
		}
		if b.TenantID != "" && b.TenantID != id.Principal.TenantID {
			continue
		}
		if b.VerticalID != "" && b.VerticalID != id.Principal.VerticalID {
			continue
		}
		// Never allow delegation to escalate above the delegator's own role or MaxRole.
		if rolePrivilegeRank(b.Role) > rolePrivilegeRank(id.Principal.Role) {
			return a.denyDelegation(ctx, id, fullMethod, fmt.Sprintf("impersonation privilege escalation denied: target role %q exceeds delegator role %q", b.Role, id.Principal.Role))
		}
		if imp.MaxRole != "" && rolePrivilegeRank(b.Role) > rolePrivilegeRank(imp.MaxRole) {
			return a.denyDelegation(ctx, id, fullMethod, fmt.Sprintf("impersonation denied: target role %q exceeds impersonation max_role %q", b.Role, imp.MaxRole))
		}
		delegated := id
		delegated.OrigPrincipalID = id.Principal.ID
		delegated.OrigRole = id.Principal.Role
		delegated.OrigAuthMethod = id.Principal.AuthMethod
		delegated.Principal.ID = b.PrincipalID
		delegated.Principal.Role = b.Role
		delegated.Principal.AuthMethod = "uds_delegated"
		return delegated, nil
	}
	return a.denyDelegation(ctx, id, fullMethod, fmt.Sprintf("delegated principal %q is not bound in signed RBAC config", actAs))
}

func validateDelegationExpiry(vals []string, maxTTL time.Duration, now time.Time) error {
	if len(vals) == 0 || strings.TrimSpace(vals[0]) == "" {
		return nil
	}
	raw := strings.TrimSpace(vals[0])
	var exp time.Time
	if secs, err := strconv.ParseInt(raw, 10, 64); err == nil {
		exp = time.Unix(secs, 0).UTC()
	} else if t, err := time.Parse(time.RFC3339, raw); err == nil {
		exp = t.UTC()
	} else {
		return fmt.Errorf("malformed %s header", MetadataActAsExpiry)
	}
	if now.After(exp.Add(impersonationClockSkew)) {
		return fmt.Errorf("delegated identity assertion has expired")
	}
	if maxTTL <= 0 {
		maxTTL = defaultImpersonationMaxTTL
	}
	if exp.After(now.Add(maxTTL + impersonationClockSkew)) {
		return fmt.Errorf("delegated identity expiry exceeds impersonation max_ttl (%s)", maxTTL)
	}
	return nil
}

func containsFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(target)) {
			return true
		}
	}
	return false
}
