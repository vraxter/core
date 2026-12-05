package runtime_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/vraxter/core/internal/observability"
	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

func TestP2_RoleSeparation_OfflineSignedConfigProposal_HistoryDiffRollback(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	skillPub, _, _ := ed25519.GenerateKey(rand.Reader)
	_, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	cfgPub, cfgPriv, _ := ed25519.GenerateKey(rand.Reader)
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	cfg := baseP1Config(skillPub, nil, config.ProfileSingleOperator)
	k := buildP1Kernel(t, dir, masterKey, auditPriv, cfg, nil, nil)
	defer k.Stop(ctx)

	idAdmin := kernel.Principal{ID: "id-admin", TenantID: "default", VerticalID: "secops", Role: kernel.RoleIdentityAdmin, AuthMethod: "uds_peercred"}
	polAdmin := kernel.Principal{ID: "pol-admin", TenantID: "default", VerticalID: "secops", Role: kernel.RolePolicyAdmin, AuthMethod: "uds_peercred"}
	cryAdmin := kernel.Principal{ID: "cry-admin", TenantID: "default", VerticalID: "secops", Role: kernel.RoleCryptoAdmin, AuthMethod: "uds_peercred"}

	// Prepare -> Sign Offline -> Apply (config_admin.key never on host)
	nextCfg := k.Config()
	nextCfg.Security.Policy.DefaultEffect = kernel.EffectDeny
	nextCfg.Security.Policy.Rules = []config.PolicyRuleConfig{{
		ID:           "allow-health-check",
		Effect:       kernel.EffectAllow,
		AllowedRoles: []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
		ActionKinds:  []kernel.ActionKind{kernel.ActionKindWASMSkill},
		Targets:      []string{"health_check"},
	}}
	prop, err := runtime.PrepareConfigProposal(k.Config(), nextCfg, "pol-admin", "enable health_check rule")
	if err != nil {
		t.Fatalf("PrepareConfigProposal: %v", err)
	}
	signedProp, err := runtime.SignConfigProposalOffline(prop, cfgPriv)
	if err != nil {
		t.Fatalf("SignConfigProposalOffline: %v", err)
	}

	// Role separation: identity_admin and crypto_admin CANNOT apply policy changes.
	if _, err := k.ApplySignedConfigProposal(ctx, idAdmin, signedProp, []ed25519.PublicKey{cfgPub}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for identity_admin applying config, got %v", err)
	}
	if _, err := k.ApplySignedConfigProposal(ctx, cryAdmin, signedProp, []ed25519.PublicKey{cfgPub}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for crypto_admin applying config, got %v", err)
	}

	// policy_admin CAN apply offline-signed config proposal.
	v2, err := k.ApplySignedConfigProposal(ctx, polAdmin, signedProp, []ed25519.PublicKey{cfgPub})
	if err != nil {
		t.Fatalf("policy_admin ApplySignedConfigProposal failed: %v", err)
	}
	if v2.Version != 2 || v2.ValidationStatus != "valid_offline_signed" {
		t.Fatalf("unexpected v2 record: %+v", v2)
	}

	// ConfigHistory & ConfigDiff
	hist, err := k.ConfigHistory(ctx, polAdmin, 10)
	if err != nil || len(hist) < 2 {
		t.Fatalf("ConfigHistory expected >=2 versions, got %d err=%v", len(hist), err)
	}
	diffs, err := k.ConfigDiff(ctx, polAdmin, 1, 2)
	if err != nil || len(diffs) == 0 {
		t.Fatalf("ConfigDiff(1,2) expected non-empty canonical diffs, got %v err=%v", diffs, err)
	}

	// Role separation: identity_admin CANNOT rollback config.
	if _, err := k.ConfigRollback(ctx, idAdmin, 1, "unauthorized"); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for identity_admin rollback, got %v", err)
	}
	// policy_admin CAN rollback to v1 -> produces v3 and audits AUDIT_CONFIG_ROLLED_BACK.
	v3, err := k.ConfigRollback(ctx, polAdmin, 1, "revert rule change")
	if err != nil {
		t.Fatalf("ConfigRollback failed: %v", err)
	}
	if v3.Version != 3 {
		t.Fatalf("expected rollback version 3, got %d", v3.Version)
	}
	audits, err := k.QueryAudit(ctx, kernel.AuditFilter{TenantID: "default", VerticalID: "secops", Kind: kernel.AuditConfigRolledBack})
	if err != nil || len(audits) == 0 {
		t.Fatalf("expected AuditConfigRolledBack entry, got %d err=%v", len(audits), err)
	}

	// Role separation on Revoke:
	if _, err := k.Revoke(ctx, polAdmin, kernel.RevocationPrincipal, "eve", "test"); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for policy_admin revoking principal, got %v", err)
	}
	if _, err := k.Revoke(ctx, idAdmin, kernel.RevocationPublicKey, hex.EncodeToString(cfgPub), "test"); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for identity_admin revoking pubkey, got %v", err)
	}
	// crypto_admin CAN revoke config_admin public key -> future proposals signed by it fail closed with ErrRevoked!
	if _, err := k.Revoke(ctx, cryAdmin, kernel.RevocationPublicKey, hex.EncodeToString(cfgPub), "compromised offline key"); err != nil {
		t.Fatalf("crypto_admin revoke pubkey failed: %v", err)
	}
	prop2, _ := runtime.PrepareConfigProposal(k.Config(), nextCfg, "pol-admin", "post-revoke attempt")
	signedProp2, _ := runtime.SignConfigProposalOffline(prop2, cfgPriv)
	if _, err := k.ApplySignedConfigProposal(ctx, polAdmin, signedProp2, []ed25519.PublicKey{cfgPub}); !errors.Is(err, kernel.ErrRevoked) {
		t.Fatalf("expected ErrRevoked for proposal signed by revoked config_admin key, got %v", err)
	}
}

func TestP2_RealRevocation_SurvivesRestart_ClosesActiveStream(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	skillPub, _, _ := ed25519.GenerateKey(rand.Reader)
	_, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	cfg := baseP1Config(skillPub, nil, config.ProfileSingleOperator)
	k := buildP1Kernel(t, dir, masterKey, auditPriv, cfg, nil, nil)
	stopped := false
	defer func() {
		if !stopped {
			_ = k.Stop(ctx)
		}
	}()

	sockDir, err := os.MkdirTemp("", "vxr")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "r.sock")
	pm, err := runtime.CurrentLocalPeerMapping("op-alice", "default", "secops", kernel.RoleOperator, []string{"default"})
	if err != nil {
		t.Fatalf("CurrentLocalPeerMapping: %v", err)
	}
	srv, err := k.NewGRPCServer(config.TransportConfig{
		UDS: config.UDSConfig{Enabled: true, SocketPath: sockPath},
	}, []runtime.PeerMapping{pm})
	if err != nil {
		t.Fatalf("NewGRPCServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}

	conn, err := grpc.NewClient("passthrough:///uds",
		grpc.WithContextDialer(func(dCtx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(dCtx, "unix", sockPath)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	evClient := vraxterv1.NewEventServiceClient(conn)
	cfgClient := vraxterv1.NewConfigServiceClient(conn)

	if _, err := cfgClient.GetHealth(ctx, &vraxterv1.GetHealthRequest{TenantId: "default", VerticalId: "secops"}); err != nil {
		t.Fatalf("GetHealth before revoke failed: %v", err)
	}

	streamCtx, cancelStream := context.WithTimeout(ctx, 5*time.Second)
	defer cancelStream()
	stream, err := evClient.SubscribeTelemetry(streamCtx, &vraxterv1.SubscribeTelemetryRequest{TenantId: "default", VerticalId: "secops"})
	if err != nil {
		t.Fatalf("SubscribeTelemetry failed: %v", err)
	}
	streamClosed := make(chan error, 1)
	go func() {
		_, rErr := stream.Recv()
		streamClosed <- rErr
	}()
	time.Sleep(80 * time.Millisecond)

	// Revoke op-alice via identity_admin -> active stream MUST close immediately!
	idAdmin := kernel.Principal{ID: "id-admin", TenantID: "default", VerticalID: "secops", Role: kernel.RoleIdentityAdmin, AuthMethod: "uds_peercred"}
	if _, err := k.Revoke(ctx, idAdmin, kernel.RevocationPrincipal, "op-alice", "offboarded"); err != nil {
		t.Fatalf("Revoke op-alice failed: %v", err)
	}
	select {
	case <-streamClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("active SubscribeTelemetry stream was NOT closed after principal revocation")
	}

	_, err = cfgClient.GetHealth(ctx, &vraxterv1.GetHealthRequest{TenantId: "default", VerticalId: "secops"})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected codes.PermissionDenied for revoked principal, got %v", err)
	}

	_ = conn.Close()
	srv.Stop()
	_ = k.Stop(ctx)
	stopped = true

	// Restart Kernel on same storageDir -> revocation MUST survive restart!
	k2 := buildP1Kernel(t, dir, masterKey, auditPriv, cfg, nil, nil)
	defer k2.Stop(ctx)
	revoked, err := k2.IsRevoked(ctx, "default", "secops", kernel.RevocationPrincipal, "op-alice")
	if err != nil || !revoked {
		t.Fatalf("expected revocation to persist across restart, got revoked=%v err=%v", revoked, err)
	}
}

func TestP2_PersonalEd25519SignedApproval_AndCrossContextReplayRejection(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	bobPub, bobPriv, _ := ed25519.GenerateKey(rand.Reader)
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	mutSkill := makeSignedP1Skill(t, skillPriv, "rotate_secret", `{"rotated":true}`, `{"type":"object"}`, kernel.IdempotencyContract{
		Idempotent: false, RetrySafe: false,
	})
	cfg := baseP1Config(skillPub, []config.PolicyRuleConfig{{
		ID:                 "hitl-rotate",
		Effect:             kernel.EffectRequireApproval,
		RequireApprovalTTL: 5 * time.Minute,
		AllowedRoles:       []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
		ActionKinds:        []kernel.ActionKind{kernel.ActionKindWASMSkill},
		Targets:            []string{"rotate_secret"},
	}}, config.ProfileProduction)
	cfg.Security.RBAC.Bindings = []config.RoleBinding{
		{PrincipalID: "alice", Role: kernel.RoleOperator, TenantID: "default", VerticalID: "secops"},
		{PrincipalID: "bob", Role: kernel.RoleOperator, TenantID: "default", VerticalID: "secops", ApproverPubKeyHex: hex.EncodeToString(bobPub)},
	}

	k := buildP1Kernel(t, dir, masterKey, auditPriv, cfg, []kernel.SkillBundle{mutSkill}, nil)
	defer k.Stop(ctx)

	alice := kernel.Principal{ID: "alice", TenantID: "default", VerticalID: "secops", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	bob := kernel.Principal{ID: "bob", TenantID: "default", VerticalID: "secops", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}

	res1, err := k.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{
		Principal: alice, SkillName: "rotate_secret", Input: json.RawMessage(`{"key":"k1"}`),
	})
	if err != nil || res1.Objective.Status != kernel.ObjectivePausedHITL {
		t.Fatalf("expected paused_hitl, got status=%s err=%v", res1.Objective.Status, err)
	}
	tickets, _ := k.ListPendingApprovals(ctx, bob, "default", "secops")
	if len(tickets) != 1 {
		t.Fatalf("expected 1 pending ticket, got %d", len(tickets))
	}
	t1 := tickets[0]

	// Enrolled approver WITHOUT personal Ed25519 signature MUST fail closed.
	if _, _, err := k.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: t1.ApprovalID, TenantID: "default", VerticalID: "secops",
		Nonce: t1.Nonce, Decision: kernel.ApprovalApprove, Approver: bob, Reason: "unsigned attempt",
	}); !errors.Is(err, kernel.ErrApprovalSignatureInvalid) {
		t.Fatalf("expected ErrApprovalSignatureInvalid for unsigned approval by enrolled approver, got %v", err)
	}

	// Valid personal SignedApprovalObject (vraxter.approval.v1).
	signedObj1, err := runtime.SignApprovalObject(bobPriv, kernel.SignedApprovalObject{
		DomainSeparator:      kernel.ApprovalDomainSeparator,
		ApprovalID:           t1.ApprovalID,
		TenantID:             t1.TenantID,
		VerticalID:           t1.VerticalID,
		PolicyHash:           t1.PolicyHash,
		ExecutionContextHash: t1.ExecutionContextHash,
		ActionHash:           t1.ActionHash,
		Nonce:                t1.Nonce,
		Decision:             kernel.ApprovalApprove,
		RequestedBy:          t1.RequestedBy,
		ApprovedBy:           bob.ID,
		ExpiresAt:            t1.ExpiresAt.UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatalf("SignApprovalObject: %v", err)
	}
	resolved, _, err := k.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: t1.ApprovalID, TenantID: "default", VerticalID: "secops",
		Nonce: t1.Nonce, Decision: kernel.ApprovalApprove, Approver: bob, Reason: "verified change ticket",
		SignedApproval: &signedObj1,
	})
	if err != nil {
		t.Fatalf("ResolveApproval with valid personal signature failed: %v", err)
	}
	if resolved.Ticket.ApproverSignature == "" || resolved.Ticket.ApproverPubKey != hex.EncodeToString(bobPub) {
		t.Fatalf("expected approver signature/pubkey persisted on ticket, got %+v", resolved.Ticket)
	}

	// Run 2 -> replay signedObj1 against a different ticket MUST fail with ErrApprovalSignatureInvalid!
	_, _ = k.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{
		Principal: alice, SkillName: "rotate_secret", Input: json.RawMessage(`{"key":"k2"}`),
	})
	tickets2, _ := k.ListPendingApprovals(ctx, bob, "default", "secops")
	if len(tickets2) != 1 {
		t.Fatalf("expected 1 pending ticket for run 2, got %d", len(tickets2))
	}
	t2 := tickets2[0]
	if _, _, err := k.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: t2.ApprovalID, TenantID: "default", VerticalID: "secops",
		Nonce: t2.Nonce, Decision: kernel.ApprovalApprove, Approver: bob, Reason: "replay attack",
		SignedApproval: &signedObj1,
	}); !errors.Is(err, kernel.ErrApprovalSignatureInvalid) {
		t.Fatalf("expected ErrApprovalSignatureInvalid on cross-ticket replay, got %v", err)
	}
}

func TestP2_VerticalPackage_SecretFree_AndSemanticCapabilityCompat(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	vertPub, vertPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	mutSkill := makeSignedP1Skill(t, skillPriv, "patch_host", `{"patched":true}`, `{"type":"object"}`, kernel.IdempotencyContract{
		Mutating: true, Idempotent: false, RetrySafe: false,
	})
	roSkill := makeSignedP1Skill(t, skillPriv, "scan_host", `{"ok":true}`, `{"type":"object"}`, kernel.IdempotencyContract{
		Idempotent: true, RetrySafe: true,
	})
	cfg := baseP1Config(skillPub, nil, config.ProfileSingleOperator)
	k := buildP1Kernel(t, dir, masterKey, auditPriv, cfg, []kernel.SkillBundle{mutSkill, roSkill}, nil)
	defer k.Stop(ctx)

	// 1. Secret embedded in vertical package MUST be rejected fail-closed at pack time.
	secretManifest := kernel.VerticalPackageManifest{
		FormatVersion: 1, Name: "bad-vert", Version: "1.0.0", ABIVersion: "v1", MinCoreVersion: "1.0.0",
		Description: "contains -----BEGIN PRIVATE KEY----- oops",
	}
	if _, err := runtime.PackVerticalPackage(secretManifest, vertPriv); !errors.Is(err, kernel.ErrVerticalIncompatible) {
		t.Fatalf("expected ErrVerticalIncompatible for secret-bearing vertical, got %v", err)
	}

	// 2. Semantic capability incompatibility: requires ReadOnly on a non-idempotent/mutating skill -> rejected!
	incompatManifest := kernel.VerticalPackageManifest{
		FormatVersion: 1, Name: "secops-bad-compat", Version: "1.0.0", ABIVersion: "v1", MinCoreVersion: "1.0.0",
		RequiredCapabilities: []kernel.CapabilityRequirement{
			{CapabilityID: "patch_host", MinVersion: "1.0.0", RequiredReadOnly: true},
		},
	}
	rawIncompat, err := runtime.PackVerticalPackage(incompatManifest, vertPriv)
	if err != nil {
		t.Fatalf("PackVerticalPackage(incompat): %v", err)
	}
	polAdmin := kernel.Principal{ID: "pol-admin", TenantID: "default", VerticalID: "secops", Role: kernel.RolePolicyAdmin, AuthMethod: "uds_peercred"}
	if _, err := k.InstallVerticalPackage(ctx, polAdmin, rawIncompat, []ed25519.PublicKey{vertPub}); !errors.Is(err, kernel.ErrVerticalIncompatible) {
		t.Fatalf("expected ErrVerticalIncompatible when RequiredReadOnly mismatches mutating skill, got %v", err)
	}

	// 3. Valid compatible vertical installs cleanly and registers its workflow!
	validManifest := kernel.VerticalPackageManifest{
		FormatVersion: 1, Name: "secops-pack", Version: "1.0.0", ABIVersion: "v1", MinCoreVersion: "1.0.0",
		RequiredCapabilities: []kernel.CapabilityRequirement{
			{CapabilityID: "scan_host", MinVersion: "1.0.0", RequiredReadOnly: true},
		},
		Workflows: []kernel.WorkflowDAGSpec{{
			Nodes: []kernel.WorkflowNodeSpec{{
				NodeID: "n1", Capability: "scan_host", Target: "scan_host",
			}},
		}},
	}
	rawValid, err := runtime.PackVerticalPackage(validManifest, vertPriv)
	if err != nil {
		t.Fatalf("PackVerticalPackage(valid): %v", err)
	}
	installed, err := k.InstallVerticalPackage(ctx, polAdmin, rawValid, []ed25519.PublicKey{vertPub})
	if err != nil {
		t.Fatalf("InstallVerticalPackage(valid) failed: %v", err)
	}
	if installed.Name != "secops-pack" || len(installed.Workflows) != 1 {
		t.Fatalf("unexpected installed vertical: %+v", installed)
	}
}

func TestP2_OfflineLicense_ThreeLevelClock_NonDestructive(t *testing.T) {
	licPub, licPriv, _ := ed25519.GenerateKey(rand.Reader)
	baseTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	lf, err := runtime.SignOfflineLicense(kernel.LicensePayload{
		FormatVersion: 1, LicenseID: "lic-ent-001", Licensee: "Acme Airgap", Product: "vraxter", Edition: "enterprise",
		IssuedAt:  baseTime.Add(-24 * time.Hour),
		ExpiresAt: baseTime.Add(30 * 24 * time.Hour),
		GraceDays: 7,
	}, licPriv)
	if err != nil {
		t.Fatalf("SignOfflineLicense: %v", err)
	}

	st, hwm, err := runtime.VerifyOfflineLicense(lf, []ed25519.PublicKey{licPub}, baseTime, time.Time{})
	if err != nil || !st.Valid || st.ClockLevel != kernel.ClockNormal || st.NonDestructivePolicy == "" {
		t.Fatalf("expected valid ClockNormal, got st=%+v err=%v", st, err)
	}

	// Level 1: Minor backward drift (-5m <= 15m) -> audit & continue, NOT blocked.
	st1, _, err := runtime.VerifyOfflineLicense(lf, []ed25519.PublicKey{licPub}, baseTime.Add(-5*time.Minute), hwm)
	if err != nil || !st1.Valid || st1.ClockLevel != kernel.ClockMinorAdjustment {
		t.Fatalf("expected valid ClockMinorAdjustment, got st=%+v err=%v", st1, err)
	}

	// Level 2: Significant backward jump (-2h > 15m) -> alert & grace period, non-destructive.
	st2, _, err := runtime.VerifyOfflineLicense(lf, []ed25519.PublicKey{licPub}, baseTime.Add(-2*time.Hour), hwm)
	if err != nil || !st2.Valid || !st2.InGracePeriod || st2.ClockLevel != kernel.ClockAnomalyGrace {
		t.Fatalf("expected ClockAnomalyGrace with InGracePeriod=true, got st=%+v err=%v", st2, err)
	}

	// Level 3: Expired past grace -> Valid=false, NonDestructivePolicy non-empty (preserves data/audit/authorized ops).
	st3, _, err := runtime.VerifyOfflineLicense(lf, []ed25519.PublicKey{licPub}, baseTime.Add(45*24*time.Hour), hwm)
	if err != nil || st3.Valid || !st3.Expired || st3.NonDestructivePolicy == "" || st3.ClockLevel != kernel.ClockUntrustedExpired {
		t.Fatalf("expected ClockUntrustedExpired non-destructive, got st=%+v err=%v", st3, err)
	}
}

func TestP2_ExternalWORMAnchor_ForkDetection_AndObservabilityGuardrails(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	auditPub, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	anchorPub, anchorPriv, _ := ed25519.GenerateKey(rand.Reader)
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	roSkill := makeSignedP1Skill(t, skillPriv, "ping_check", `{"alive":true}`, `{"type":"object"}`, kernel.IdempotencyContract{
		Idempotent: true, RetrySafe: true,
	})
	cfg := baseP1Config(skillPub, []config.PolicyRuleConfig{{
		ID:           "allow-ping",
		Effect:       kernel.EffectAllow,
		AllowedRoles: []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
		ActionKinds:  []kernel.ActionKind{kernel.ActionKindWASMSkill},
		Targets:      []string{"ping_check"},
	}}, config.ProfileSingleOperator)
	k := buildP1Kernel(t, dir, masterKey, auditPriv, cfg, []kernel.SkillBundle{roSkill}, nil)
	defer k.Stop(ctx)

	op := kernel.Principal{ID: "op-1", TenantID: "default", VerticalID: "secops", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	cryAdmin := kernel.Principal{ID: "cry-1", TenantID: "default", VerticalID: "secops", Role: kernel.RoleCryptoAdmin, AuthMethod: "uds_peercred"}

	runRes, err := k.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{
		Principal: op, SkillName: "ping_check", Input: json.RawMessage(`{}`),
	})
	if err != nil || runRes.Objective.Status != kernel.ObjectiveCompleted {
		t.Fatalf("ExecuteSkill failed: status=%s err=%v", runRes.Objective.Status, err)
	}

	evBefore, err := k.ExportAnchoredEvidenceBundle(ctx, op, runRes.Objective.ObjectiveID)
	if err != nil || evBefore.AssuranceLevel != kernel.AssuranceLocalHostKey {
		t.Fatalf("expected local_host_key before anchor, got %q err=%v", evBefore.AssuranceLevel, err)
	}

	sink, err := runtime.NewLocalWORMSink(anchorPriv)
	if err != nil {
		t.Fatalf("NewLocalWORMSink: %v", err)
	}
	receipt, err := k.AnchorLedgerHead(ctx, cryAdmin, sink)
	if err != nil {
		t.Fatalf("AnchorLedgerHead failed: %v", err)
	}
	if err := runtime.VerifyAnchorReceipt(receipt, []ed25519.PublicKey{anchorPub}); err != nil {
		t.Fatalf("VerifyAnchorReceipt failed: %v", err)
	}
	evAfter, err := k.ExportAnchoredEvidenceBundle(ctx, op, runRes.Objective.ObjectiveID)
	if err != nil || evAfter.AssuranceLevel != kernel.AssuranceExternallyAnchored {
		t.Fatalf("expected externally_anchored after WORM anchor, got %q err=%v", evAfter.AssuranceLevel, err)
	}
	if err := runtime.VerifyEvidenceBundle(evAfter, []ed25519.PublicKey{auditPub}); err != nil {
		t.Fatalf("re-signed externally_anchored EvidenceBundle failed offline verification: %v", err)
	}

	// Simulate ledger fork (conflicting entry_hash at same seq) -> MUST fail closed!
	forkPayload := receipt.Payload
	forkPayload.EntryHash = "deadbeef00000000000000000000000000000000000000000000000000000000"
	if _, err := sink.Anchor(forkPayload); !errors.Is(err, kernel.ErrAnchorForkDetected) {
		t.Fatalf("expected ErrAnchorForkDetected on forked entry_hash, got %v", err)
	}
	// Simulate ledger truncation (seq regresses) -> MUST fail closed!
	truncPayload := receipt.Payload
	if truncPayload.Seq > 1 {
		truncPayload.Seq--
	}
	if _, err := sink.Anchor(truncPayload); !errors.Is(err, kernel.ErrAnchorForkDetected) {
		t.Fatalf("expected ErrAnchorForkDetected on truncated seq, got %v", err)
	}

	// Observability guardrails: minimal /healthz & /readyz, low-cardinality /metrics.
	h := k.NewObservabilityHandler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"status":"ok"}` {
		t.Fatalf("unexpected /healthz response: %d %s", rec.Code, rec.Body.String())
	}
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec2.Code != http.StatusOK || strings.TrimSpace(rec2.Body.String()) != `{"status":"ready"}` {
		t.Fatalf("unexpected /readyz response: %d %s", rec2.Code, rec2.Body.String())
	}
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec3.Code != http.StatusOK || !strings.Contains(rec3.Body.String(), "vraxter_anchors_total") {
		t.Fatalf("unexpected /metrics response: %d %s", rec3.Code, rec3.Body.String())
	}

	reg := observability.NewMetricsRegistry()
	for _, forbidden := range []string{"objective_id", "session_id", "principal_id", "approval_id"} {
		if err := reg.IncCounter("vraxter_test_total", map[string]string{forbidden: "high-card-val"}, 1); err == nil {
			t.Fatalf("expected error for forbidden high-cardinality label %q", forbidden)
		}
	}
}
