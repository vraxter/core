package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type p0DummyActuator struct {
	name  string
	calls int
}

func (a *p0DummyActuator) Name() string { return a.name }
func (a *p0DummyActuator) Execute(ctx context.Context, dec kernel.PolicyDecision, params json.RawMessage) (json.RawMessage, error) {
	a.calls++
	return json.RawMessage(`{"ok":true}`), nil
}

func p0TestConfig(dir string, prod bool) config.VerticalConfig {
	gov := config.GovernanceConfig{Profile: config.ProfileDev}
	if prod {
		gov = config.GovernanceConfig{
			Profile: config.ProfileProduction,
			Approval: config.ApprovalGovernanceConfig{
				FourEyes: config.FourEyesConfig{
					Enabled:     true,
					Enforcement: config.FourEyesMandatory,
				},
			},
		}
	}
	cfg := config.VerticalConfig{
		TenantID:    "default",
		VerticalID:  "p0-sentinel",
		DisplayName: "P0 Sentinel",
		Governance:  gov,
		OODA:        config.OODAConfig{MaxParallelActions: 4},
		StateLimits: config.StateLimitsConfig{MaxEntities: 100, MaxRecentEvents: 100, MaxEntityBytes: 1024},
		FastPathRules: []config.FastPathRuleConfig{
			{
				ID:                 "fp-hitl",
				EventKind:          "p0.mutate",
				Expression:         "true",
				ActionKind:         kernel.ActionKindNativeActuator,
				Target:             "mut-act",
				ParametersTemplate: json.RawMessage(`{"op":"mutate"}`),
			},
		},
		Cognitive: config.CognitiveConfig{Enabled: false},
		Security: config.SecurityConfig{
			AirgapMode:          true,
			RequireSignedConfig: false,
			RBAC: config.RBACConfig{
				Bindings: []config.RoleBinding{
					{PrincipalID: "alice", TenantID: "default", VerticalID: "p0-sentinel", Role: kernel.RoleOperator},
					{PrincipalID: "bob", TenantID: "default", VerticalID: "p0-sentinel", Role: kernel.RoleOperator},
					{PrincipalID: "secadmin", TenantID: "default", VerticalID: "p0-sentinel", Role: kernel.RoleSecurityAdmin},
				},
			},
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{
						ID:                 "pol-mut-hitl",
						Description:        "mutating actuator requires HITL",
						Effect:             kernel.EffectRequireApproval,
						AllowedRoles:       []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:        []kernel.ActionKind{kernel.ActionKindNativeActuator},
						Targets:            []string{"mut-act"},
						RequireApprovalTTL: 10 * time.Minute,
					},
				},
			},
			Network: config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto: config.CryptoConfig{
				SQLitePath:        filepath.Join(dir, "state.db"),
				AuditJSONLPath:    filepath.Join(dir, "audit.jsonl"),
				AuditMaxFileBytes: 10 << 20,
				AuditMaxBackups:   5,
				SandboxWorkDir:    filepath.Join(dir, "sandbox"),
			},
		},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 10_000_000, MaxMemoryPages: 64, Timeout: 5 * time.Second,
			MaxDiskBytes: 1 << 20, MaxFiles: 16, MaxFileBytes: 256 << 10,
			MaxStdoutBytes: 64 << 10, MaxStderrBytes: 16 << 10,
		},
		Transport: config.TransportConfig{UDS: config.UDSConfig{Enabled: true, SocketPath: filepath.Join(dir, "vraxterd.sock")}},
	}
	cfg.Normalize()
	return cfg
}

func TestP0FourStateCrashRecoveryAndReconciliation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	masterKey := bytes.Repeat([]byte{0x11}, 32)
	_, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	cfg := p0TestConfig(dir, false)

	// 1. Boot kernel #1 and insert an in-flight running operation (simulating crash before outcome).
	k1, err := NewBuilder(
		WithVerticalConfig(cfg),
		WithMasterKey(masterKey),
		WithAuditSigningKey(auditPriv),
		WithSQLiteQuickCheck(true),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Build k1: %v", err)
	}
	inFlight := kernel.OperationRecord{
		OperationID:         "op-crash-001",
		ProposalID:          "prop-crash-001",
		DecisionID:          "dec-crash-001",
		TenantID:            "default",
		VerticalID:          "p0-sentinel",
		ActionKind:          kernel.ActionKindWASMSkill,
		Target:              "webhook-incident-dispatch",
		ActionHash:          "deadbeef",
		RequestedBy:         "alice",
		Contract:            kernel.IdempotencyContract{Mutating: true, Idempotent: false, RetrySafe: true, RequiresReconciliation: true},
		AuthorizationState:  kernel.AuthStateApproved,
		ExecutionState:      kernel.ExecStateRunning,
		ExternalEffectState: kernel.ExternalEffectUnknown,
		ReconciliationState: kernel.ReconcileNotRequired,
	}
	if err := k1.operationStore.Create(ctx, inFlight); err != nil {
		t.Fatalf("seed in-flight operation: %v", err)
	}
	// Create an orphan sandbox directory left behind by a crash.
	orphanDir := filepath.Join(cfg.Security.Crypto.SandboxWorkDir, "vraxter-orphan-run")
	if err := os.MkdirAll(orphanDir, 0o700); err != nil {
		t.Fatalf("mkdir orphan dir: %v", err)
	}
	if err := k1.Stop(ctx); err != nil {
		t.Fatalf("Stop k1: %v", err)
	}

	// 2. Restart kernel #2 -> RecoveryManager MUST mark crashed + unknown + pending reconciliation & clean orphan dir.
	k2, err := NewBuilder(
		WithVerticalConfig(cfg),
		WithMasterKey(masterKey),
		WithAuditSigningKey(auditPriv),
		WithSQLiteQuickCheck(true),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Build k2: %v", err)
	}
	defer func() { _ = k2.Stop(ctx) }()

	rep := k2.RecoveryReport()
	if rep.OperationsMarkedUnknown != 1 || rep.OrphanSandboxDirsCleaned != 1 {
		t.Fatalf("unexpected recovery report: %+v", rep)
	}
	if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
		t.Fatalf("expected orphan sandbox dir to be cleaned")
	}

	alice := kernel.Principal{ID: "alice", TenantID: "default", VerticalID: "p0-sentinel", Role: kernel.RoleOperator, AuthMethod: "uds"}
	orphans, err := k2.ListOrphanOperations(ctx, alice)
	if err != nil || len(orphans) != 1 {
		t.Fatalf("ListOrphanOperations: len=%d err=%v", len(orphans), err)
	}
	op := orphans[0]
	if op.ExecutionState != kernel.ExecStateCrashed || op.ExternalEffectState != kernel.ExternalEffectUnknown || op.ReconciliationState != kernel.ReconcilePending {
		t.Fatalf("unexpected recovered states: %+v", op)
	}
	if op.CanAutoRetry() {
		t.Fatal("operation with external_effect_state=unknown MUST NOT allow CanAutoRetry even if RetrySafe=true")
	}

	// 3. Reconcile explicitly and verify audit trail integrity.
	reconciled, err := k2.ReconcileOperation(ctx, alice, op.OperationID, kernel.ReconcileActionMarkReconciled, "verified webhook received in SIEM")
	if err != nil {
		t.Fatalf("ReconcileOperation: %v", err)
	}
	if reconciled.ReconciliationState != kernel.ReconcileReconciled || reconciled.ExternalEffectState != kernel.ExternalEffectConfirmed {
		t.Fatalf("unexpected reconciled state: %+v", reconciled)
	}
	ver, err := k2.VerifyAudit(ctx)
	if err != nil || !ver.Valid || !ver.DualSinkConsistent {
		t.Fatalf("VerifyAudit after recovery+reconcile failed: rep=%+v err=%v", ver, err)
	}
}

func TestP0GovernanceFourEyesAndThreeHashApprovalBinding(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	masterKey := bytes.Repeat([]byte{0x22}, 32)
	_, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	cfg := p0TestConfig(dir, true)
	act := &p0DummyActuator{name: "mut-act"}

	k, err := NewBuilder(
		WithVerticalConfig(cfg),
		WithMasterKey(masterKey),
		WithAuditSigningKey(auditPriv),
		WithActuator(act),
		WithServiceProfileFloor(config.ProfileProduction),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Build prod kernel: %v", err)
	}
	defer func() { _ = k.Stop(ctx) }()

	alice := kernel.Principal{ID: "alice", TenantID: "default", VerticalID: "p0-sentinel", Role: kernel.RoleOperator, AuthMethod: "uds"}
	bob := kernel.Principal{ID: "bob", TenantID: "default", VerticalID: "p0-sentinel", Role: kernel.RoleOperator, AuthMethod: "uds"}
	secAdmin := kernel.Principal{ID: "secadmin", TenantID: "default", VerticalID: "p0-sentinel", Role: kernel.RoleSecurityAdmin, AuthMethod: "uds"}

	// Trigger HITL ticket requested by alice.
	_, _, err = k.ProcessEventSync(ctx, kernel.Event{
		ID: "ev-1", TenantID: "default", VerticalID: "p0-sentinel",
		Source: "alice", Kind: "p0.mutate", Timestamp: time.Now().UTC(),
		Payload: json.RawMessage(`{"k":"v"}`),
	}, false)
	if err != nil {
		t.Fatalf("ProcessEventSync: %v", err)
	}
	pending, err := k.ListPendingApprovals(ctx, alice, "default", "p0-sentinel")
	if err != nil || len(pending) != 1 {
		t.Fatalf("ListPendingApprovals: len=%d err=%v", len(pending), err)
	}
	tk := pending[0]
	if tk.PolicyHash == "" || tk.ExecutionContextHash == "" {
		t.Fatalf("expected policy_hash and execution_context_hash bound on ticket: %+v", tk)
	}

	// 1. Operational-only config change (cognitive.request_timeout) MUST NOT invalidate pending ticket!
	nextTimeout := cfg
	nextTimeout.Cognitive.RequestTimeout = 90 * time.Second
	if err := k.UpdateConfig(ctx, secAdmin, nextTimeout); err != nil {
		t.Fatalf("UpdateConfig timeout: %v", err)
	}

	// 2. Self-approval by requester under production four-eyes MUST fail with ErrFourEyesViolation.
	sameReq := kernel.Principal{ID: tk.RequestedBy, TenantID: "default", VerticalID: "p0-sentinel", Role: kernel.RoleOperator, AuthMethod: "uds"}
	_, _, selfErr := k.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: tk.ApprovalID, TenantID: "default", VerticalID: "p0-sentinel",
		Nonce: tk.Nonce, Decision: kernel.ApprovalApprove, Approver: sameReq,
	})
	if !errors.Is(selfErr, kernel.ErrFourEyesViolation) {
		t.Fatalf("expected ErrFourEyesViolation on self-approval, got %v", selfErr)
	}

	// 3. Different operator (bob) CAN approve after timeout change because policy_hash & execution_context_hash are unchanged!
	res, actRes, err := k.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: tk.ApprovalID, TenantID: "default", VerticalID: "p0-sentinel",
		Nonce: tk.Nonce, ExpectedActionHash: tk.ActionHash, ExpectedPolicyHash: tk.PolicyHash,
		ExpectedExecutionContextHash: tk.ExecutionContextHash,
		Decision: kernel.ApprovalApprove, Approver: bob, Reason: "peer reviewed",
	})
	if err != nil || res.Ticket.State != kernel.ApprovalStateConsumed || actRes == nil || actRes.Status != kernel.ActionStatusSucceeded {
		t.Fatalf("expected peer approval to succeed after timeout-only change: res=%+v actRes=%+v err=%v", res, actRes, err)
	}

	// 4. Attempting to downgrade production profile via UpdateConfig under service floor MUST be rejected!
	weak := nextTimeout
	weak.Governance.Profile = config.ProfileDev
	weak.Governance.Approval.FourEyes = config.FourEyesConfig{Enabled: false}
	if err := k.UpdateConfig(ctx, secAdmin, weak); !errors.Is(err, kernel.ErrGovernanceDowngrade) {
		t.Fatalf("expected ErrGovernanceDowngrade under production floor, got %v", err)
	}
}

func TestP0ConsistentBackupRestoreAndExternalGenerationInvalidation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	backupDir := filepath.Join(t.TempDir(), "snap-1")
	masterKey := bytes.Repeat([]byte{0x33}, 32)
	auditPub, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	cfg := p0TestConfig(dir, false)

	k, err := NewBuilder(
		WithVerticalConfig(cfg),
		WithMasterKey(masterKey),
		WithAuditSigningKey(auditPriv),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	secAdmin := kernel.Principal{ID: "secadmin", TenantID: "default", VerticalID: "p0-sentinel", Role: kernel.RoleSecurityAdmin, AuthMethod: "uds"}
	bob := kernel.Principal{ID: "bob", TenantID: "default", VerticalID: "p0-sentinel", Role: kernel.RoleOperator, AuthMethod: "uds"}

	// Mint a pending HITL ticket BEFORE taking the backup.
	_, _, _ = k.ProcessEventSync(ctx, kernel.Event{
		ID: "ev-bak", TenantID: "default", VerticalID: "p0-sentinel",
		Source: "alice", Kind: "p0.mutate", Timestamp: time.Now().UTC(),
		Payload: json.RawMessage(`{"action":"rotate"}`),
	}, false)
	pending, err := k.ListPendingApprovals(ctx, bob, "default", "p0-sentinel")
	if err != nil || len(pending) != 1 {
		t.Fatalf("ListPendingApprovals: %d %v", len(pending), err)
	}
	preBackupTicket := pending[0]

	// Create verified consistent backup at gen=1.
	man, err := k.CreateConsistentBackup(ctx, secAdmin, backupDir, auditPriv)
	if err != nil {
		t.Fatalf("CreateConsistentBackup: %v", err)
	}
	if man.NodeGeneration != 1 || man.LastAuditSeq == 0 {
		t.Fatalf("unexpected backup manifest: %+v", man)
	}

	// Advance external generation to simulate later host progress (e.g. gen=5), then stop kernel.
	if err := SaveNodeGeneration(dir, NodeGeneration{Generation: 5}); err != nil {
		t.Fatalf("SaveNodeGeneration: %v", err)
	}
	if err := k.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	// Restore backup into the same host -> new generation MUST be max(5, 1)+1 = 6 and pending ticket invalidated!
	restRep, err := RestoreConsistentBackup(ctx, backupDir, dir, masterKey, auditPriv, auditPub)
	if err != nil {
		t.Fatalf("RestoreConsistentBackup: %v", err)
	}
	if restRep.NewGeneration != 6 || restRep.ApprovalsInvalidated != 1 {
		t.Fatalf("unexpected restore report: %+v", restRep)
	}

	// Reboot kernel after restore and prove pre-backup nonce is rejected as expired/invalidated!
	k2, err := NewBuilder(
		WithVerticalConfig(cfg),
		WithMasterKey(masterKey),
		WithAuditSigningKey(auditPriv),
		WithSQLiteQuickCheck(true),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Build post-restore: %v", err)
	}
	defer func() { _ = k2.Stop(ctx) }()

	_, _, replayErr := k2.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: preBackupTicket.ApprovalID, TenantID: "default", VerticalID: "p0-sentinel",
		Nonce: preBackupTicket.Nonce, Decision: kernel.ApprovalApprove, Approver: bob,
	})
	if !errors.Is(replayErr, kernel.ErrApprovalExpired) {
		t.Fatalf("expected ErrApprovalExpired on pre-restore ticket replay, got %v", replayErr)
	}
	ver, err := k2.VerifyAudit(ctx)
	if err != nil || !ver.Valid || !ver.DualSinkConsistent {
		t.Fatalf("VerifyAudit post-restore failed: %+v %v", ver, err)
	}
}
