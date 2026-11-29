package adversarial_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vraxter/core/internal/audit"
	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/ooda"
	"github.com/vraxter/core/internal/policy"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

type countingActuator struct {
	calls atomic.Int32
}

func (a *countingActuator) Name() string { return "isolate-workload" }
func (a *countingActuator) Execute(_ context.Context, dec kernel.PolicyDecision, _ json.RawMessage) (json.RawMessage, error) {
	if !dec.Allowed || dec.DecisionID == "" {
		return nil, kernel.ErrDenied
	}
	a.calls.Add(1)
	return json.RawMessage(`{"isolated":true}`), nil
}

// TestAdversarialFailClosedAuditDiskFailureAndTamperedRestart verifies two core
// fail-closed invariants:
//  1. A simulated disk/fsync failure in AuditLedger aborts ExecutionPipeline
//     with ErrAuditFailure and guarantees ZERO actuator side effects while
//     keeping the dual-sink chain cryptographically intact on recovery.
//  2. Modifying a single byte of audit.jsonl on disk blocks Kernel restart
//     fail-closed with ErrAuditTampered.
func TestAdversarialFailClosedAuditDiskFailureAndTamperedRestart(t *testing.T) {
	ctx := context.Background()

	t.Run("disk_fsync_failure_aborts_execution_with_zero_side_effects", func(t *testing.T) {
		dir := t.TempDir()
		masterKey := make([]byte, 32)
		_, _ = rand.Read(masterKey)

		db, err := storage.Open(ctx, filepath.Join(dir, "state.db"))
		if err != nil {
			t.Fatalf("storage.Open: %v", err)
		}
		defer db.Close()

		salt, err := db.LoadOrInitSalt(ctx)
		if err != nil {
			t.Fatalf("LoadOrInitSalt: %v", err)
		}
		kr, err := crypto.NewKeyRing(masterKey, salt)
		if err != nil {
			t.Fatalf("NewKeyRing: %v", err)
		}
		defer kr.Close()

		dbAEAD, err := kr.DBFieldAEAD()
		if err != nil {
			t.Fatalf("DBFieldAEAD: %v", err)
		}
		fc, err := storage.NewFieldCipher(dbAEAD, 1)
		if err != nil {
			t.Fatalf("NewFieldCipher: %v", err)
		}
		approvalStore, err := storage.NewApprovalStore(db, fc)
		if err != nil {
			t.Fatalf("NewApprovalStore: %v", err)
		}

		jsonlSink, err := audit.OpenJSONLSink(filepath.Join(dir, "audit.jsonl"), 4<<20, 3)
		if err != nil {
			t.Fatalf("OpenJSONLSink: %v", err)
		}
		ledger, err := audit.NewLedger(ctx, db, jsonlSink, kr.AuditSigningKey(), audit.NewRedactor())
		if err != nil {
			t.Fatalf("NewLedger: %v", err)
		}
		defer ledger.Close()

		hitlMgr, err := policy.NewHITLManager(approvalStore, nil)
		if err != nil {
			t.Fatalf("NewHITLManager: %v", err)
		}
		gate := policy.NewGate(policy.GateConfig{HITL: hitlMgr})
		cfg := config.VerticalConfig{
			TenantID:   "acme",
			VerticalID: "cloud-sentinel",
			Security: config.SecurityConfig{
				AirgapMode: true,
				Policy: config.PolicyConfig{
					DefaultEffect: kernel.EffectDeny,
					Rules: []config.PolicyRuleConfig{
						{
							ID:           "allow-isolate",
							Effect:       kernel.EffectAllow,
							AllowedRoles: []kernel.Role{kernel.RoleOperator},
							ActionKinds:  []kernel.ActionKind{kernel.ActionKindNativeActuator},
							Targets:      []string{"isolate-workload"},
						},
					},
				},
			},
		}
		cfg.Normalize()
		if err := gate.RegisterVertical(cfg); err != nil {
			t.Fatalf("RegisterVertical: %v", err)
		}

		act := &countingActuator{}
		pipe, err := ooda.NewExecutionPipeline(ooda.PipelineConfig{
			PolicyGate:  gate,
			AuditLedger: ledger,
			Actuators:   []kernel.Actuator{act},
		})
		if err != nil {
			t.Fatalf("NewExecutionPipeline: %v", err)
		}

		// Inject deterministic disk/fsync fault into the JSONL audit sink.
		jsonlSink.SetSyncFunc(func(*os.File) error {
			return errors.New("ENOSPC: simulated audit volume full")
		})

		principal := kernel.Principal{
			ID: "ops-1", TenantID: "acme", VerticalID: "cloud-sentinel", Role: kernel.RoleOperator, AuthMethod: "mtls",
		}
		prop := kernel.ActionProposal{
			ProposalID: "prop-fail-closed-1",
			TenantID:   "acme", VerticalID: "cloud-sentinel",
			Origin:     kernel.OriginFastPath,
			ActionKind: kernel.ActionKindNativeActuator, Target: "isolate-workload",
			Parameters: json.RawMessage(`{"host":"prod-01"}`),
		}

		ev := kernel.Event{TenantID: "acme", VerticalID: "cloud-sentinel"}
		snap := kernel.StateSnapshot{TenantID: "acme", VerticalID: "cloud-sentinel"}
		res, err := pipe.ExecuteProposal(ctx, principal, prop, &ev, &snap)
		if !errors.Is(err, kernel.ErrAuditFailure) {
			t.Fatalf("expected ErrAuditFailure on simulated disk fault, got res=%+v err=%v", res, err)
		}
		if act.calls.Load() != 0 {
			t.Fatalf("FAIL-CLOSED VIOLATION: actuator executed %d times despite audit failure", act.calls.Load())
		}

		// Restore disk health and reopen Ledger: startup reconciliation must recover
		// the single validated trailing SQLite entry into JSONL cleanly.
		jsonlSink.SetSyncFunc(nil)
		_ = ledger.Close()
		reopenedJSONL, err := audit.OpenJSONLSink(filepath.Join(dir, "audit.jsonl"), 1<<20, 5)
		if err != nil {
			t.Fatalf("reopen JSONL: %v", err)
		}
		defer reopenedJSONL.Close()
		reconciled, err := audit.NewLedger(ctx, db, reopenedJSONL, kr.AuditSigningKey(), audit.NewRedactor())
		if err != nil {
			t.Fatalf("reconciled NewLedger failed: %v", err)
		}
		defer reconciled.Close()
		rep, err := reconciled.Verify(ctx)
		if err != nil || !rep.Valid || !rep.DualSinkConsistent || rep.EntriesChecked != 1 {
			t.Fatalf("expected intact dual-sink chain after startup reconciliation, got report=%+v err=%v", rep, err)
		}
	})

	t.Run("tampered_audit_jsonl_blocks_kernel_restart_fail_closed", func(t *testing.T) {
		dir := t.TempDir()
		cfgPub, cfgPriv, _ := ed25519.GenerateKey(rand.Reader)
		skillPub, _, _ := ed25519.GenerateKey(rand.Reader)
		masterKey := make([]byte, 32)
		_, _ = rand.Read(masterKey)

		cfg := config.VerticalConfig{
			TenantID:   "acme",
			VerticalID: "cloud-sentinel",
			StateLimits: config.StateLimitsConfig{
				MaxEntities: 32, MaxRecentEvents: 32, MaxEntityBytes: 1024,
			},
			Cognitive: config.CognitiveConfig{Enabled: false},
			Security: config.SecurityConfig{
				AirgapMode:           true,
				RequireSignedConfig:  true,
				TrustedConfigPubKeys: []string{hex.EncodeToString(cfgPub)},
				TrustedSkillPubKeys:  []string{hex.EncodeToString(skillPub)},
				Policy:               config.PolicyConfig{DefaultEffect: kernel.EffectDeny},
				Network:              config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
				Crypto: config.CryptoConfig{
					SQLitePath:        filepath.Join(dir, "state.db"),
					AuditJSONLPath:    filepath.Join(dir, "audit.jsonl"),
					AuditMaxFileBytes: 4 << 20,
					AuditMaxBackups:   3,
					SandboxWorkDir:    filepath.Join(dir, "sandbox"),
				},
			},
			DefaultSandboxLimits: kernel.ResourceLimits{
				MaxFuel: 1_000_000, MaxMemoryPages: 64, Timeout: 5 * time.Second,
				MaxDiskBytes: 1 << 20, MaxFiles: 8, MaxFileBytes: 256 << 10,
				MaxStdoutBytes: 32 << 10, MaxStderrBytes: 16 << 10,
			},
		}
		cfg.Normalize()
		cfgBytes, _ := json.MarshalIndent(cfg, "", "  ")
		cfgPath := filepath.Join(dir, "config.json")
		_ = os.WriteFile(cfgPath, cfgBytes, 0o600)
		_ = os.WriteFile(cfgPath+".sig", []byte(hex.EncodeToString(ed25519.Sign(cfgPriv, cfgBytes))), 0o600)

		k1, err := runtime.NewBuilder(
			runtime.WithConfigFile(cfgPath),
			runtime.WithRequireSignedConfig(cfgPub),
			runtime.WithMasterKey(masterKey),
		).Build(ctx)
		if err != nil {
			t.Fatalf("initial Build failed: %v", err)
		}
		if err := k1.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		// Write at least one audit record via denied UpdateConfig before stopping.
		_ = k1.UpdateConfig(ctx, kernel.Principal{ID: "v", TenantID: "acme", VerticalID: "cloud-sentinel", Role: kernel.RoleViewer, AuthMethod: "mtls"}, cfg)
		if err := k1.Stop(ctx); err != nil {
			t.Fatalf("Stop: %v", err)
		}

		// Tamper 1 byte in audit.jsonl on disk.
		raw, err := os.ReadFile(cfg.Security.Crypto.AuditJSONLPath)
		if err != nil || len(raw) < 10 {
			t.Fatalf("expected non-empty audit.jsonl, len=%d err=%v", len(raw), err)
		}
		raw[len(raw)/2] ^= 0x01
		if err := os.WriteFile(cfg.Security.Crypto.AuditJSONLPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}

		// Rebooting Kernel MUST fail closed with ErrAuditTampered!
		if _, err := runtime.NewBuilder(
			runtime.WithConfigFile(cfgPath),
			runtime.WithRequireSignedConfig(cfgPub),
			runtime.WithMasterKey(masterKey),
		).Build(ctx); !errors.Is(err, kernel.ErrAuditTampered) {
			t.Fatalf("expected ErrAuditTampered on tampered audit log reboot, got %v", err)
		}
	})
}
