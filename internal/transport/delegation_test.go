package transport

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type delegationMockBackend struct {
	cfg     config.VerticalConfig
	revoked map[string]bool
	denied  []kernel.AuditEntryInput
}

func (m *delegationMockBackend) Config() config.VerticalConfig { return m.cfg }
func (m *delegationMockBackend) AppendAudit(_ context.Context, in kernel.AuditEntryInput) (kernel.AuditEntry, error) {
	m.denied = append(m.denied, in)
	return kernel.AuditEntry{Seq: uint64(len(m.denied))}, nil
}
func (m *delegationMockBackend) IsRevoked(_ context.Context, _, _ string, _ kernel.RevocationKind, subject string) (bool, error) {
	return m.revoked[subject], nil
}

func udsAdminCtx(actAs string) context.Context {
	p := &peer.Peer{
		AuthInfo: UDSAuthInfo{
			Identity: PeerIdentity{
				Principal: kernel.Principal{
					ID:         "local-admin",
					TenantID:   "default",
					VerticalID: "vraxter-sentinel",
					Role:       kernel.RoleSecurityAdmin,
					AuthMethod: "uds",
				},
			},
		},
	}
	ctx := peer.NewContext(context.Background(), p)
	if actAs != "" {
		ctx = metadata.NewIncomingContext(ctx, metadata.Pairs(MetadataActAsPrincipal, actAs))
	}
	return ctx
}

func TestUDSPrincipalDelegation(t *testing.T) {
	mb := &delegationMockBackend{
		cfg: config.VerticalConfig{
			TenantID:   "default",
			VerticalID: "vraxter-sentinel",
			Security: config.SecurityConfig{
				RBAC: config.RBACConfig{
					Bindings: []config.RoleBinding{
						{PrincipalID: "local-admin", TenantID: "default", VerticalID: "vraxter-sentinel", Role: kernel.RoleSecurityAdmin},
						{PrincipalID: "red.ops", TenantID: "default", VerticalID: "vraxter-sentinel", Role: kernel.RoleOperator},
						{PrincipalID: "id.admin", TenantID: "default", VerticalID: "vraxter-sentinel", Role: kernel.RoleIdentityAdmin},
					},
				},
			},
		},
		revoked: map[string]bool{},
	}
	ai := newAuthInterceptor(mb, "default", "vraxter-sentinel")

	// 1. Valid delegation to operator for operator RPC succeeds with attributed principal.
	id, err := ai.authenticateAndAuthorize(udsAdminCtx("red.ops"), "/vraxter.v1.SessionService/CreateSession")
	if err != nil {
		t.Fatalf("expected red.ops allowed on CreateSession, got %v", err)
	}
	if id.Principal.ID != "red.ops" || id.Principal.Role != kernel.RoleOperator || id.Principal.AuthMethod != "uds_delegated" {
		t.Fatalf("unexpected delegated identity: %+v", id.Principal)
	}

	// 2. Delegated operator cannot call Revoke (enforced at kernel gRPC boundary).
	_, err = ai.authenticateAndAuthorize(udsAdminCtx("red.ops"), "/vraxter.v1.AdminService/Revoke")
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for red.ops on Revoke, got %v", err)
	}

	// 3. Delegated identity_admin CAN call Revoke.
	idAdmin, err := ai.authenticateAndAuthorize(udsAdminCtx("id.admin"), "/vraxter.v1.AdminService/Revoke")
	if err != nil || idAdmin.Principal.ID != "id.admin" {
		t.Fatalf("expected id.admin allowed on Revoke, got id=%+v err=%v", idAdmin.Principal, err)
	}

	// 4. Unbound principal fails closed.
	_, err = ai.authenticateAndAuthorize(udsAdminCtx("ghost@evil.com"), "/vraxter.v1.ConfigService/GetHealth")
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for unbound principal, got %v", err)
	}

	// 5. Revoked delegated principal fails closed.
	mb.revoked["red.ops"] = true
	_, err = ai.authenticateAndAuthorize(udsAdminCtx("red.ops"), "/vraxter.v1.SessionService/CreateSession")
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for revoked delegated principal, got %v", err)
	}
}
