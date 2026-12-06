package transport

import (
	"context"
	"fmt"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// MetadataActAsPrincipal is the gRPC incoming metadata key used by a local UDS
// security_admin BFF (e.g. vraxter web) to attribute calls to an explicitly
// signed RBAC principal without ever bypassing revocation or method RBAC.
const MetadataActAsPrincipal = "x-vraxter-act-as"

type configProvider interface {
	Config() config.VerticalConfig
}

func (a *authInterceptor) applyUDSDelegation(ctx context.Context, id PeerIdentity, fullMethod string) (PeerIdentity, error) {
	isUDS := id.Principal.AuthMethod == "uds" || id.Principal.AuthMethod == "uds_peercred"
	if a.cfgProvider == nil || !isUDS || id.Principal.Role != kernel.RoleSecurityAdmin {
		return id, nil
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return id, nil
	}
	vals := md.Get(MetadataActAsPrincipal)
	if len(vals) == 0 {
		return id, nil
	}
	actAs := strings.TrimSpace(vals[0])
	if actAs == "" || strings.EqualFold(actAs, id.Principal.ID) {
		return id, nil
	}
	cfg := a.cfgProvider.Config()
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
		delegated := id
		delegated.Principal.ID = b.PrincipalID
		delegated.Principal.Role = b.Role
		delegated.Principal.AuthMethod = "uds_delegated"
		return delegated, nil
	}
	reason := fmt.Sprintf("delegated principal %q is not bound in signed RBAC config", actAs)
	if auditErr := a.recordAccessDenied(ctx, id, fullMethod, reason); auditErr != nil {
		return PeerIdentity{}, status.Error(codes.Internal, "fail-closed audit ledger failure")
	}
	return PeerIdentity{}, status.Error(codes.PermissionDenied, reason)
}
