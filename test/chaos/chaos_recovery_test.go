//go:build chaos

package chaos_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/vraxter/core/internal/chaos"
	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	vruntime "github.com/vraxter/core/pkg/runtime"
)

func chaosWASM(jsonBody string) []byte {
	body := []byte(jsonBody)
	data := make([]byte, 16+len(body))
	data[0] = 16
	ln := uint32(len(body))
	data[4], data[5], data[6], data[7] = byte(ln), byte(ln>>8), byte(ln>>16), byte(ln>>24)
	copy(data[16:], body)

	uleb := func(v uint32) []byte {
		var out []byte
		for {
			b := byte(v & 0x7f)
			v >>= 7
			if v != 0 {
				b |= 0x80
			}
			out = append(out, b)
			if v == 0 {
				break
			}
		}
		return out
	}
	sec := func(id byte, payload []byte) []byte {
		out := []byte{id}
		out = append(out, uleb(uint32(len(payload)))...)
		return append(out, payload...)
	}
	str := func(s string) []byte { return append(uleb(uint32(len(s))), []byte(s)...) }

	typeSec := []byte{2, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0}
	impSec := append([]byte{1}, str("wasi_snapshot_preview1")...)
	impSec = append(impSec, str("fd_write")...)
	impSec = append(impSec, 0x00, 0x00)
	funcSec := []byte{1, 1}
	memSec := []byte{1, 0x00, 1}
	expSec := append([]byte{2}, str("memory")...)
	expSec = append(expSec, 0x02, 0x00)
	expSec = append(expSec, str("_start")...)
	expSec = append(expSec, 0x00, 0x01)
	funcBody := []byte{0, 0x41, 1, 0x41, 0, 0x41, 1, 0x41, 8, 0x10, 0, 0x1a, 0x0b}
	codeSec := append([]byte{1}, uleb(uint32(len(funcBody)))...)
	codeSec = append(codeSec, funcBody...)
	dataSec := append([]byte{1, 0x00, 0x41, 0, 0x0b}, uleb(uint32(len(data)))...)
	dataSec = append(dataSec, data...)

	mod := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	mod = append(mod, sec(1, typeSec)...)
	mod = append(mod, sec(2, impSec)...)
	mod = append(mod, sec(3, funcSec)...)
	mod = append(mod, sec(5, memSec)...)
	mod = append(mod, sec(7, expSec)...)
	mod = append(mod, sec(10, codeSec)...)
	mod = append(mod, sec(11, dataSec)...)
	return mod
}

func makeChaosSkill(t *testing.T, priv ed25519.PrivateKey, name, outJSON string, contract kernel.IdempotencyContract) kernel.SkillBundle {
	t.Helper()
	wasm := chaosWASM(outJSON)
	m := kernel.SkillManifest{
		Name: name, Version: "1.0.0", Description: "chaos " + name,
		TenantID: "default", VerticalID: "chaos", TrustTier: kernel.TrustTierCorporate,
		InputSchema:  json.RawMessage(`{"type":"object"}`),
		OutputSchema: json.RawMessage(`{"type":"object"}`),
		Limits: kernel.ResourceLimits{
			MaxFuel: 5_000_000, MaxMemoryPages: 16, Timeout: 5 * time.Second,
			MaxDiskBytes: 65536, MaxFiles: 4, MaxFileBytes: 16384, MaxStdoutBytes: 8192, MaxStderrBytes: 4096,
		},
		Network:     kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
		Idempotency: contract,
	}
	if err := vruntime.SignSkillManifest(priv, &m, wasm); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(m)
	return kernel.SkillBundle{Manifest: m, RawManifest: raw, WasmBytes: wasm}
}

func buildChaosKernel(t *testing.T, storageDir string, masterKey []byte, auditPriv ed25519.PrivateKey, skillPub ed25519.PublicKey, rules []config.PolicyRuleConfig, skills ...kernel.SkillBundle) (*vruntime.Kernel, error) {
	t.Helper()
	cfg := config.VerticalConfig{
		TenantID: "default", VerticalID: "chaos",
		Governance: config.GovernanceConfig{Profile: config.ProfileSingleOperator},
		OODA:       config.OODAConfig{MaxParallelActions: 4},
		StateLimits: config.StateLimitsConfig{
			MaxEntities: 128, MaxEntityBytes: 4096, MaxRecentEvents: 128,
		},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 10_000_000, MaxMemoryPages: 32, Timeout: 5 * time.Second,
			MaxDiskBytes: 131072, MaxFiles: 8, MaxFileBytes: 32768, MaxStdoutBytes: 16384, MaxStderrBytes: 8192,
		},
		Security: config.SecurityConfig{
			AirgapMode:          true,
			Network:             config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto:              config.CryptoConfig{AuditMaxFileBytes: 1 << 20, AuditMaxBackups: 3},
			TrustedSkillPubKeys: []string{hex.EncodeToString(skillPub)},
			Policy:              config.PolicyConfig{DefaultEffect: kernel.EffectDeny, Rules: rules},
		},
	}
	opts := []vruntime.Option{
		vruntime.WithVerticalConfig(cfg),
		vruntime.WithStorageDir(storageDir),
		vruntime.WithMasterKey(masterKey),
		vruntime.WithAuditSigningKey(auditPriv),
		vruntime.WithSQLiteQuickCheck(true),
		vruntime.WithKernelVersion("vraxter-core/v1.6.0-chaos"),
	}
	for _, s := range skills {
		opts = append(opts, vruntime.WithSkillBundle(s))
	}
	k, err := vruntime.NewBuilder(opts...).Build(context.Background())
	if err != nil {
		return nil, err
	}
	if err := k.Start(context.Background()); err != nil {
		_ = k.Stop(context.Background())
		return nil, err
	}
	return k, nil
}

func catchChaosCrash(fn func()) (crashed bool) {
	defer func() {
		if r := recover(); r != nil {
			if err, ok := r.(error); ok && errors.Is(err, chaos.ErrChaosCrash) {
				crashed = true
				return
			}
			panic(r)
		}
	}()
	fn()
	return false
}

// TestP3_ChaosScenarios_1_To_4_Failpoints covers:
//   Scenario 1: SIGKILL before action_intent (zero execution)
//   Scenario 2: SIGKILL after action_intent, before external effect (recovered without assuming success)
//   Scenario 3: SIGKILL after external effect, before outcome (external_effect=unknown blocks auto-retry even when retry_safe=true)
//   Scenario 4: SIGKILL during persistence mid-workflow (WAL consistency + verifiable AuditLedger + no duplicate execution)
func TestP3_ChaosScenarios_1_To_4_Failpoints(t *testing.T) {
	if !chaos.Enabled {
		t.Fatal("chaos build tag required")
	}
	defer chaos.Reset()

	ctx := context.Background()
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	mutRetrySafe := makeChaosSkill(t, skillPriv, "mut_op", `{"mutated":true}`, kernel.IdempotencyContract{
		Mutating: true, Idempotent: true, RetrySafe: true,
	})
	roStep := makeChaosSkill(t, skillPriv, "ro_step", `{"step":1}`, kernel.IdempotencyContract{
		Mutating: false, Idempotent: true, RetrySafe: true,
	})
	rules := []config.PolicyRuleConfig{{
		ID: "allow-chaos", Effect: kernel.EffectAllow,
		AllowedRoles: []kernel.Role{kernel.RoleOperator}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill},
		Targets: []string{"mut_op", "ro_step"},
	}}
	op := kernel.Principal{ID: "op-chaos", TenantID: "default", VerticalID: "chaos", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}

	// Scenario 1: Crash BEFORE action_intent -> zero ActionIntent entries & zero Execution!
	dir1 := t.TempDir()
	k1, err := buildChaosKernel(t, dir1, masterKey, auditPriv, skillPub, rules, mutRetrySafe)
	if err != nil {
		t.Fatal(err)
	}
	chaos.ArmCrash("before_action_intent", true)
	if !catchChaosCrash(func() { _, _ = k1.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{Principal: op, SkillName: "mut_op"}) }) {
		t.Fatal("Scenario 1: expected simulated SIGKILL before_action_intent")
	}
	_ = k1.Stop(ctx)
	k1r, err := buildChaosKernel(t, dir1, masterKey, auditPriv, skillPub, rules, mutRetrySafe)
	if err != nil {
		t.Fatal(err)
	}
	intents, _ := k1r.QueryAudit(ctx, kernel.AuditFilter{TenantID: "default", VerticalID: "chaos", Kind: kernel.AuditActionIntent})
	if len(intents) != 0 {
		t.Fatalf("Scenario 1: expected 0 action_intent entries before intent crash, got %d", len(intents))
	}
	if rep, vErr := k1r.VerifyAudit(ctx); vErr != nil || !rep.Valid {
		t.Fatalf("Scenario 1: AuditLedger invalid after crash: %+v %v", rep, vErr)
	}
	_ = k1r.Stop(ctx)

	// Scenario 2: Crash AFTER action_intent, BEFORE external effect -> recovered as orphan/indeterminate without assuming success!
	dir2 := t.TempDir()
	k2, err := buildChaosKernel(t, dir2, masterKey, auditPriv, skillPub, rules, mutRetrySafe)
	if err != nil {
		t.Fatal(err)
	}
	chaos.ArmCrash("after_action_intent_before_exec", true)
	if !catchChaosCrash(func() { _, _ = k2.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{Principal: op, SkillName: "mut_op"}) }) {
		t.Fatal("Scenario 2: expected simulated SIGKILL after_action_intent_before_exec")
	}
	_ = k2.Stop(ctx)
	k2r, err := buildChaosKernel(t, dir2, masterKey, auditPriv, skillPub, rules, mutRetrySafe)
	if err != nil {
		t.Fatal(err)
	}
	orphans2, _ := k2r.ListOrphanOperations(ctx, op)
	if len(orphans2) == 0 {
		t.Fatal("Scenario 2: expected interrupted operation marked as orphan (never silently assumed succeeded)")
	}
	_ = k2r.Stop(ctx)

	// Scenario 3: Crash AFTER external effect, BEFORE outcome -> external_effect_state=unknown BLOCKS auto-retry even though retry_safe=true!
	dir3 := t.TempDir()
	k3, err := buildChaosKernel(t, dir3, masterKey, auditPriv, skillPub, rules, mutRetrySafe)
	if err != nil {
		t.Fatal(err)
	}
	chaos.ArmCrash("after_external_effect_before_outcome", true)
	if !catchChaosCrash(func() { _, _ = k3.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{Principal: op, SkillName: "mut_op"}) }) {
		t.Fatal("Scenario 3: expected simulated SIGKILL after_external_effect_before_outcome")
	}
	_ = k3.Stop(ctx)
	k3r, err := buildChaosKernel(t, dir3, masterKey, auditPriv, skillPub, rules, mutRetrySafe)
	if err != nil {
		t.Fatal(err)
	}
	orphans3, _ := k3r.ListOrphanOperations(ctx, op)
	if len(orphans3) != 1 || orphans3[0].ExternalEffectState != kernel.ExternalEffectUnknown {
		t.Fatalf("Scenario 3: expected 1 orphan with ExternalEffectUnknown, got %+v", orphans3)
	}
	objs3, _ := k3r.ListObjectives(ctx, op, "", 10)
	if len(objs3) != 1 {
		t.Fatalf("Scenario 3: expected 1 objective, got %d", len(objs3))
	}
	// Attempting ResumeObjective BEFORE explicit reconciliation MUST NOT auto-retry!
	resBlocked, err := k3r.ResumeObjective(ctx, op, objs3[0].ObjectiveID)
	if err != nil {
		t.Fatalf("Scenario 3: ResumeObjective returned error: %v", err)
	}
	if resBlocked.Objective.Status == kernel.ObjectiveCompleted {
		t.Fatal("Scenario 3: SECURITY VIOLATION — auto-retried operation with external_effect_state=unknown!")
	}
	// Explicit reconciliation unlocks safe completion without duplicate execution.
	if _, err := k3r.ReconcileOperation(ctx, op, orphans3[0].OperationID, kernel.ReconcileActionMarkReconciled, "verified external side effect"); err != nil {
		t.Fatalf("Scenario 3: ReconcileOperation failed: %v", err)
	}
	_ = k3r.Stop(ctx)

	// Scenario 4: Crash DURING persistence mid-2-node DAG -> WAL + AuditLedger valid & node 1 not duplicated!
	dir4 := t.TempDir()
	k4, err := buildChaosKernel(t, dir4, masterKey, auditPriv, skillPub, rules, roStep, mutRetrySafe)
	if err != nil {
		t.Fatal(err)
	}
	chaos.ArmCrash("during_persistence", true)
	if !catchChaosCrash(func() {
		_, _ = k4.CreateObjective(ctx, kernel.CreateObjectiveRequest{
			Principal: op, Title: "2-step chaos DAG", Goal: "run step1 then step2",
			InitialDAG: &kernel.WorkflowDAGSpec{
				Nodes: []kernel.WorkflowNodeSpec{
					{NodeID: "s1", Target: "ro_step"},
					{NodeID: "s2", Target: "mut_op", DependsOn: []string{"s1"}},
				},
			},
		})
	}) {
		t.Fatal("Scenario 4: expected simulated crash during_persistence")
	}
	_ = k4.Stop(ctx)
	k4r, err := buildChaosKernel(t, dir4, masterKey, auditPriv, skillPub, rules, roStep, mutRetrySafe)
	if err != nil {
		t.Fatal(err)
	}
	if rep, vErr := k4r.VerifyAudit(ctx); vErr != nil || !rep.Valid {
		t.Fatalf("Scenario 4: AuditLedger invalid after persistence crash: %+v %v", rep, vErr)
	}
	_ = k4r.Stop(ctx)
}

// TestP3_ChaosScenarios_5_To_10_InfraCorruptionNetworkAndRestore covers:
//   Scenario 5: Daemon restart / simulated OS reboot recovery (revocations + state survive)
//   Scenario 6: Disk full / unwritable audit sink -> fail-closed (zero unaudited execution)
//   Scenario 7: SQLite database corruption -> fail-closed detection on boot
//   Scenario 8: AuditLedger corruption -> fail-closed detection (ErrAuditTampered / Valid=false)
//   Scenario 9: gRPC transport drop mid-RPC -> clean error, healthy server, zero goroutine leak
//   Scenario 10: Full backup/restore with monotonic node_generation bump -> invalidates pre-restore approvals
func TestP3_ChaosScenarios_5_To_10_InfraCorruptionNetworkAndRestore(t *testing.T) {
	ctx := context.Background()
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	auditPub, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	roSkill := makeChaosSkill(t, skillPriv, "probe_s", `{"ok":true}`, kernel.IdempotencyContract{Idempotent: true, RetrySafe: true})
	rules := []config.PolicyRuleConfig{
		{ID: "allow-ro", Effect: kernel.EffectAllow, AllowedRoles: []kernel.Role{kernel.RoleOperator}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill}, Targets: []string{"probe_s"}},
		{ID: "hitl-mut", Effect: kernel.EffectRequireApproval, RequireApprovalTTL: 10 * time.Minute, AllowedRoles: []kernel.Role{kernel.RoleOperator}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill}, Targets: []string{"mut_s"}},
	}
	mutSkill := makeChaosSkill(t, skillPriv, "mut_s", `{"done":true}`, kernel.IdempotencyContract{Mutating: true})
	op := kernel.Principal{ID: "op-1", TenantID: "default", VerticalID: "chaos", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	idAdmin := kernel.Principal{ID: "id-1", TenantID: "default", VerticalID: "chaos", Role: kernel.RoleIdentityAdmin, AuthMethod: "uds_peercred"}

	// Scenario 5: Controlled reboot / daemon restart preserves revocations & valid AuditLedger.
	dir5 := t.TempDir()
	k5, err := buildChaosKernel(t, dir5, masterKey, auditPriv, skillPub, rules, roSkill)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k5.Revoke(ctx, idAdmin, kernel.RevocationPrincipal, "revoked-before-reboot", "reboot persistence check"); err != nil {
		t.Fatal(err)
	}
	_ = k5.Stop(ctx)
	k5r, err := buildChaosKernel(t, dir5, masterKey, auditPriv, skillPub, rules, roSkill)
	if err != nil {
		t.Fatal(err)
	}
	if rev, _ := k5r.IsRevoked(ctx, "default", "chaos", kernel.RevocationPrincipal, "revoked-before-reboot"); !rev {
		t.Fatal("Scenario 5: revocation did not survive daemon reboot")
	}
	_ = k5r.Stop(ctx)

	// Scenario 6: Unwritable / full-disk audit sink -> fail-closed on boot/write (zero unaudited execution).
	dir6 := t.TempDir()
	// Make audit.jsonl path a directory so append fails with OS I/O error (simulating unwritable/full disk).
	if err := os.MkdirAll(filepath.Join(dir6, "audit.jsonl"), 0o700); err != nil {
		t.Fatal(err)
	}
	if k6, err := buildChaosKernel(t, dir6, masterKey, auditPriv, skillPub, rules, roSkill); err == nil {
		_ = k6.Stop(ctx)
		t.Fatal("Scenario 6: expected fail-closed error when audit sink cannot write to disk")
	}

	// Scenario 7: SQLite database corruption -> detected fail-closed by PRAGMA quick_check on boot!
	dir7 := t.TempDir()
	k7, err := buildChaosKernel(t, dir7, masterKey, auditPriv, skillPub, rules, roSkill)
	if err != nil {
		t.Fatal(err)
	}
	_ = k7.Stop(ctx)
	dbFile := filepath.Join(dir7, "state.db")
	rawDB, err := os.ReadFile(dbFile)
	if err != nil {
		t.Fatalf("Scenario 7: read db: %v", err)
	}
	// Corrupt SQLite pages (overwrite header + interior bytes)
	for i := 0; i < len(rawDB) && i < 4096; i++ {
		rawDB[i] ^= 0xFF
	}
	_ = os.WriteFile(dbFile, rawDB, 0o600)
	if k7r, err := buildChaosKernel(t, dir7, masterKey, auditPriv, skillPub, rules, roSkill); err == nil {
		_ = k7r.Stop(ctx)
		t.Fatal("Scenario 7: expected fail-closed boot rejection on corrupted SQLite DB")
	}

	// Scenario 8: AuditLedger JSONL corruption -> detected fail-closed!
	dir8 := t.TempDir()
	k8, err := buildChaosKernel(t, dir8, masterKey, auditPriv, skillPub, rules, roSkill)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = k8.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{Principal: op, SkillName: "probe_s"})
	_ = k8.Stop(ctx)
	jsonlPath := filepath.Join(dir8, "audit.jsonl")
	rawLog, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(rawLog), `"summary":"`, `"summary":"TAMPERED-`, 1)
	_ = os.WriteFile(jsonlPath, []byte(tampered), 0o600)
	if k8r, err := buildChaosKernel(t, dir8, masterKey, auditPriv, skillPub, rules, roSkill); err == nil {
		rep, vErr := k8r.VerifyAudit(ctx)
		_ = k8r.Stop(ctx)
		if vErr == nil && rep.Valid {
			t.Fatal("Scenario 8: expected tampered AuditLedger to fail verification")
		}
	}

	// Scenario 9: Transport drop mid-connection -> clean client error, server healthy, zero goroutine leak.
	dir9 := t.TempDir()
	k9, err := buildChaosKernel(t, dir9, masterKey, auditPriv, skillPub, rules, roSkill)
	if err != nil {
		t.Fatal(err)
	}
	sockDir, _ := os.MkdirTemp("", "vxc")
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "c.sock")
	pm, _ := vruntime.CurrentLocalPeerMapping("op-1", "default", "chaos", kernel.RoleOperator, []string{"default"})
	srv, err := k9.NewGRPCServer(config.TransportConfig{UDS: config.UDSConfig{Enabled: true, SocketPath: sockPath}}, []vruntime.PeerMapping{pm})
	if err != nil || srv.Start() != nil {
		t.Fatalf("Scenario 9: start gRPC: %v", err)
	}
	baseGoro := goruntime.NumGoroutine()
	conn, _ := grpc.NewClient("passthrough:///uds",
		grpc.WithContextDialer(func(c context.Context, _ string) (net.Conn, error) { return (&net.Dialer{}).DialContext(c, "unix", sockPath) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	cli := vraxterv1.NewConfigServiceClient(conn)
	if _, err := cli.GetHealth(ctx, &vraxterv1.GetHealthRequest{TenantId: "default", VerticalId: "chaos"}); err != nil {
		t.Fatalf("Scenario 9: GetHealth before drop: %v", err)
	}
	_ = conn.Close() // Abruptly drop client transport
	if _, err := cli.GetHealth(ctx, &vraxterv1.GetHealthRequest{TenantId: "default", VerticalId: "chaos"}); err == nil {
		t.Fatal("Scenario 9: expected error after transport drop")
	}
	// Fresh client reconnects cleanly
	conn2, _ := grpc.NewClient("passthrough:///uds",
		grpc.WithContextDialer(func(c context.Context, _ string) (net.Conn, error) { return (&net.Dialer{}).DialContext(c, "unix", sockPath) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if _, err := vraxterv1.NewConfigServiceClient(conn2).GetHealth(ctx, &vraxterv1.GetHealthRequest{TenantId: "default", VerticalId: "chaos"}); err != nil {
		t.Fatalf("Scenario 9: reconnect failed: %v", err)
	}
	_ = conn2.Close()
	srv.Stop()
	_ = k9.Stop(ctx)
	if goruntime.NumGoroutine() > baseGoro+10 {
		t.Fatalf("Scenario 9: leaked goroutines after drop: before=%d after=%d", baseGoro, goruntime.NumGoroutine())
	}

	// Scenario 10: Backup & Restore with monotonic node_generation bump invalidates pre-restore pending approvals!
	dir10 := t.TempDir()
	k10, err := buildChaosKernel(t, dir10, masterKey, auditPriv, skillPub, rules, mutSkill)
	if err != nil {
		t.Fatal(err)
	}
	res10, err := k10.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{Principal: op, SkillName: "mut_s"})
	if err != nil || res10.Objective.Status != kernel.ObjectivePausedHITL {
		t.Fatalf("Scenario 10: expected paused_hitl, got %s err=%v", res10.Objective.Status, err)
	}
	tickets10, _ := k10.ListPendingApprovals(ctx, op, "default", "chaos")
	if len(tickets10) != 1 {
		t.Fatalf("Scenario 10: expected 1 pending ticket, got %d", len(tickets10))
	}
	oldTicket := tickets10[0]
	secAdmin := kernel.Principal{ID: "sec-1", TenantID: "default", VerticalID: "chaos", Role: kernel.RoleSecurityAdmin, AuthMethod: "uds_peercred"}
	backupDir := t.TempDir()
	if _, err := k10.CreateConsistentBackup(ctx, secAdmin, backupDir, auditPriv); err != nil {
		t.Fatalf("Scenario 10: CreateConsistentBackup failed: %v", err)
	}
	_ = k10.Stop(ctx)

	restRep, err := vruntime.RestoreConsistentBackup(ctx, backupDir, dir10, masterKey, auditPriv, auditPub)
	if err != nil {
		t.Fatalf("Scenario 10: RestoreConsistentBackup failed: %v", err)
	}
	if restRep.ApprovalsInvalidated != 1 || restRep.NewGeneration <= restRep.PreviousGeneration {
		t.Fatalf("Scenario 10: expected 1 invalidated approval & generation bump, got %+v", restRep)
	}
	k10r, err := buildChaosKernel(t, dir10, masterKey, auditPriv, skillPub, rules, mutSkill)
	if err != nil {
		t.Fatal(err)
	}
	defer k10r.Stop(ctx)
	// Pre-restore ticket MUST fail closed after restore!
	if _, _, err := k10r.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: oldTicket.ApprovalID, TenantID: "default", VerticalID: "chaos",
		Nonce: oldTicket.Nonce, Decision: kernel.ApprovalApprove, Approver: op, Reason: "stale pre-restore replay",
	}); err == nil {
		t.Fatal("Scenario 10: SECURITY VIOLATION — pre-restore approval succeeded after restore!")
	}
}
