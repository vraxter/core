package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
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

func udsPeerCtx(principalID string, role kernel.Role, authMethod string, actAs, exp string) context.Context {
	p := &peer.Peer{
		AuthInfo: UDSAuthInfo{
			Identity: PeerIdentity{
				Principal: kernel.Principal{
					ID:         principalID,
					TenantID:   "default",
					VerticalID: "vraxter-sentinel",
					Role:       role,
					AuthMethod: authMethod,
				},
				UID: 1000,
				PID: 4242,
			},
		},
	}
	ctx := peer.NewContext(context.Background(), p)
	pairs := []string{}
	if actAs != "" {
		pairs = append(pairs, MetadataActAsPrincipal, actAs)
	}
	if exp != "" {
		pairs = append(pairs, MetadataActAsExpiry, exp)
	}
	if len(pairs) > 0 {
		ctx = metadata.NewIncomingContext(ctx, metadata.Pairs(pairs...))
	}
	return ctx
}

func TestUDSPrincipalDelegation_ExplicitContractAndRevocation(t *testing.T) {
	baseCfg := config.VerticalConfig{
		TenantID:   "default",
		VerticalID: "vraxter-sentinel",
		Security: config.SecurityConfig{
			RBAC: config.RBACConfig{
				Bindings: []config.RoleBinding{
					{PrincipalID: "local-admin", TenantID: "default", VerticalID: "vraxter-sentinel", Role: kernel.RoleSecurityAdmin},
					{PrincipalID: "bff-svc", TenantID: "default", VerticalID: "vraxter-sentinel", Role: kernel.RoleIdentityAdmin},
					{PrincipalID: "red.ops", TenantID: "default", VerticalID: "vraxter-sentinel", Role: kernel.RoleOperator},
					{PrincipalID: "id.admin", TenantID: "default", VerticalID: "vraxter-sentinel", Role: kernel.RoleIdentityAdmin},
				},
			},
		},
	}

	// 0. Default-deny: RoleSecurityAdmin alone CANNOT impersonate when security.impersonation.enabled=false!
	mbOff := &delegationMockBackend{cfg: baseCfg, revoked: map[string]bool{}}
	aiOff := newAuthInterceptor(mbOff, "default", "vraxter-sentinel")
	if _, err := aiOff.authenticateAndAuthorize(udsPeerCtx("local-admin", kernel.RoleSecurityAdmin, "uds", "red.ops", ""), "/vraxter.v1.SessionService/CreateSession"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("SECURITY VIOLATION: expected default-deny impersonation for security_admin when disabled, got %v", err)
	}

	// Enable explicit ImpersonationConfig for local-admin & bff-svc.
	cfgOn := baseCfg
	cfgOn.Security.Impersonation = config.ImpersonationConfig{
		Enabled:           true,
		AllowedDelegators: []string{"local-admin", "bff-svc"},
		AllowedTenants:    []string{"default"},
		AllowedVerticals:  []string{"vraxter-sentinel"},
		MaxTTL:            2 * time.Minute,
	}
	mb := &delegationMockBackend{cfg: cfgOn, revoked: map[string]bool{}}
	ai := newAuthInterceptor(mb, "default", "vraxter-sentinel")

	// 1. Valid delegation preserves OrigPrincipalID and attributes effective principal.
	expOK := time.Now().UTC().Add(1 * time.Minute).Format(time.RFC3339)
	id, err := ai.authenticateAndAuthorize(udsPeerCtx("local-admin", kernel.RoleSecurityAdmin, "uds", "red.ops", expOK), "/vraxter.v1.SessionService/CreateSession")
	if err != nil {
		t.Fatalf("expected red.ops allowed on CreateSession, got %v", err)
	}
	if id.Principal.ID != "red.ops" || id.Principal.Role != kernel.RoleOperator || id.OrigPrincipalID != "local-admin" || id.OrigAuthMethod != "uds" {
		t.Fatalf("unexpected delegated identity: %+v", id)
	}

	// 2. Delegated operator cannot call Revoke.
	if _, err := ai.authenticateAndAuthorize(udsPeerCtx("local-admin", kernel.RoleSecurityAdmin, "uds", "red.ops", expOK), "/vraxter.v1.AdminService/Revoke"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for red.ops on Revoke, got %v", err)
	}

	// 3. Privilege escalation denied: bff-svc (identity_admin) cannot act as local-admin (security_admin)!
	if _, err := ai.authenticateAndAuthorize(udsPeerCtx("bff-svc", kernel.RoleIdentityAdmin, "uds", "local-admin", expOK), "/vraxter.v1.ConfigService/GetHealth"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("SECURITY VIOLATION: expected privilege escalation denied, got %v", err)
	}

	// 4. Non-UDS (mTLS) transport sending x-vraxter-act-as fails closed!
	if _, err := ai.authenticateAndAuthorize(udsPeerCtx("local-admin", kernel.RoleSecurityAdmin, "mtls", "red.ops", expOK), "/vraxter.v1.ConfigService/GetHealth"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("SECURITY VIOLATION: expected mTLS act-as rejected fail-closed, got %v", err)
	}

	// 5. Expired assertion or expiry exceeding MaxTTL fails closed!
	expOld := time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339)
	if _, err := ai.authenticateAndAuthorize(udsPeerCtx("local-admin", kernel.RoleSecurityAdmin, "uds", "red.ops", expOld), "/vraxter.v1.ConfigService/GetHealth"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected expired delegation rejected, got %v", err)
	}
	expTooFar := time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339)
	if _, err := ai.authenticateAndAuthorize(udsPeerCtx("local-admin", kernel.RoleSecurityAdmin, "uds", "red.ops", expTooFar), "/vraxter.v1.ConfigService/GetHealth"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected over-TTL delegation rejected, got %v", err)
	}

	// 6. A2-SEC-03 CRITICAL: Revoked underlying UDS admin CANNOT bypass own revocation via x-vraxter-act-as!
	mb.revoked["local-admin"] = true
	if _, err := ai.authenticateAndAuthorize(udsPeerCtx("local-admin", kernel.RoleSecurityAdmin, "uds", "red.ops", expOK), "/vraxter.v1.SessionService/CreateSession"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("SECURITY VIOLATION (A2-SEC-03): revoked UDS admin bypassed own revocation via act-as: %v", err)
	}
	delete(mb.revoked, "local-admin")

	// 7. Revoked delegated target fails closed.
	mb.revoked["red.ops"] = true
	if _, err := ai.authenticateAndAuthorize(udsPeerCtx("local-admin", kernel.RoleSecurityAdmin, "uds", "red.ops", expOK), "/vraxter.v1.SessionService/CreateSession"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for revoked delegated principal, got %v", err)
	}

	// 8. AllowMutations=false blocks mutating RPCs while allowing read-only RPCs.
	noMut := false
	mb.cfg.Security.Impersonation.AllowMutations = &noMut
	delete(mb.revoked, "red.ops")
	if _, err := ai.authenticateAndAuthorize(udsPeerCtx("local-admin", kernel.RoleSecurityAdmin, "uds", "red.ops", expOK), "/vraxter.v1.ConfigService/GetHealth"); err != nil {
		t.Fatalf("expected read-only allowed when AllowMutations=false, got %v", err)
	}
	if _, err := ai.authenticateAndAuthorize(udsPeerCtx("local-admin", kernel.RoleSecurityAdmin, "uds", "red.ops", expOK), "/vraxter.v1.SessionService/CreateSession"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected mutating RPC denied when AllowMutations=false, got %v", err)
	}
}

type applyPropStubBackend struct {
	Backend
	cfg            config.VerticalConfig
	receivedPubKey []ed25519.PublicKey
}

func (s *applyPropStubBackend) Config() config.VerticalConfig { return s.cfg }
func (s *applyPropStubBackend) AppendAudit(_ context.Context, _ kernel.AuditEntryInput) (kernel.AuditEntry, error) {
	return kernel.AuditEntry{Seq: 1}, nil
}
func (s *applyPropStubBackend) ApplySignedConfigProposal(_ context.Context, _ kernel.Principal, _ kernel.ConfigProposal, trusted []ed25519.PublicKey) (kernel.ConfigVersionRecord, error) {
	s.receivedPubKey = trusted
	return kernel.ConfigVersionRecord{Version: 2}, nil
}

func TestApplySignedProposal_IgnoresCallerSuppliedTrustedPubkeyHex(t *testing.T) {
	daemonPub, _, _ := ed25519.GenerateKey(rand.Reader)
	roguePub, _, _ := ed25519.GenerateKey(rand.Reader)
	stub := &applyPropStubBackend{
		cfg: config.VerticalConfig{
			TenantID:   "default",
			VerticalID: "vraxter-sentinel",
			Security: config.SecurityConfig{
				TrustedConfigPubKeys: []string{hex.EncodeToString(daemonPub)},
			},
		},
	}
	svc := &adminService{backend: stub}
	ctx := WithPeerIdentity(context.Background(), PeerIdentity{
		Principal: kernel.Principal{ID: "pol-admin", TenantID: "default", VerticalID: "vraxter-sentinel", Role: kernel.RolePolicyAdmin, AuthMethod: "uds"},
	})
	propBytes, _ := json.Marshal(kernel.ConfigProposal{ProposalID: "p-1"})
	_, err := svc.ApplySignedProposal(ctx, &vraxterv1.ApplySignedProposalRequest{
		TenantId:         "default",
		VerticalId:       "vraxter-sentinel",
		ProposalJson:     propBytes,
		TrustedPubkeyHex: []string{hex.EncodeToString(roguePub)}, // Attacker tries to inject rogue key!
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(stub.receivedPubKey) != 1 || !stub.receivedPubKey[0].Equal(daemonPub) {
		t.Fatalf("SECURITY VIOLATION (A2-SEC-01): expected daemon trusted key only, got %x", stub.receivedPubKey)
	}

	// When daemon has NO trusted_config_pub_keys configured, must fail closed!
	stub.cfg.Security.TrustedConfigPubKeys = nil
	if _, err := svc.ApplySignedProposal(ctx, &vraxterv1.ApplySignedProposalRequest{
		TenantId:         "default",
		VerticalId:       "vraxter-sentinel",
		ProposalJson:     propBytes,
		TrustedPubkeyHex: []string{hex.EncodeToString(roguePub)},
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition when daemon has no trusted_config_pub_keys, got %v", err)
	}
}
