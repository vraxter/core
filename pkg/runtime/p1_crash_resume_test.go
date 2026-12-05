package runtime

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

func minimalStartWASMWithOutput(jsonBody string) []byte {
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
	bodyOps := []byte{0, 0x41, 1, 0x41, 0, 0x41, 1, 0x41, 8, 0x10, 0, 0x1a, 0x0b}
	codeSec := append([]byte{1}, uleb(uint32(len(bodyOps)))...)
	codeSec = append(codeSec, bodyOps...)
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

func makeSignedSkillInternal(t *testing.T, priv ed25519.PrivateKey, name, outJSON string, idemp kernel.IdempotencyContract) kernel.SkillBundle {
	t.Helper()
	wasm := minimalStartWASMWithOutput(outJSON)
	m := kernel.SkillManifest{
		Name: name, Version: "1.0.0", Description: "test " + name,
		TenantID: "default", VerticalID: "secops", TrustTier: kernel.TrustTierCorporate,
		InputSchema: json.RawMessage(`{"type":"object"}`), OutputSchema: json.RawMessage(`{"type":"object"}`),
		Limits: kernel.ResourceLimits{
			MaxFuel: 5_000_000, MaxMemoryPages: 16, Timeout: 5 * time.Second,
			MaxDiskBytes: 65536, MaxFiles: 4, MaxFileBytes: 16384, MaxStdoutBytes: 8192, MaxStderrBytes: 4096,
		},
		Network: kernel.NetworkPolicy{Mode: kernel.NetworkModeNone}, Idempotency: idemp,
	}
	if err := SignSkillManifest(priv, &m, wasm); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(m)
	return kernel.SkillBundle{Manifest: m, RawManifest: raw, WasmBytes: wasm}
}

func TestP1CrashMidWorkflowIndeterminateBlocksAutoRetryAndResumeNoDuplicates(t *testing.T) {
	ctx := context.Background()
	storageDir := filepath.Join(t.TempDir(), "data")
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	auditPub, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)

	sA := makeSignedSkillInternal(t, skillPriv, "step-a", `{"step":"a"}`, kernel.IdempotencyContract{Idempotent: true})
	// step-b declares Mutating=true AND RetrySafe=true: P1 Gate Demo 3 requires that
	// external_effect_state=unknown STILL blocks auto-retry despite RetrySafe=true!
	sB := makeSignedSkillInternal(t, skillPriv, "step-b", `{"step":"b"}`, kernel.IdempotencyContract{Mutating: true, RetrySafe: true, RequiresReconciliation: true})
	sC := makeSignedSkillInternal(t, skillPriv, "step-c", `{"step":"c","done":true}`, kernel.IdempotencyContract{Idempotent: true})

	cfg := config.VerticalConfig{
		TenantID: "default", VerticalID: "secops",
		Governance: config.GovernanceConfig{Profile: config.ProfileSingleOperator},
		OODA:       config.OODAConfig{MaxParallelActions: 2},
		StateLimits: config.StateLimitsConfig{
			MaxEntities: 100, MaxEntityBytes: 4096, MaxRecentEvents: 100,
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
			RBAC: config.RBACConfig{Bindings: []config.RoleBinding{
				{PrincipalID: "alice", TenantID: "default", VerticalID: "secops", Role: kernel.RoleSecurityAdmin},
			}},
			Policy: config.PolicyConfig{DefaultEffect: kernel.EffectDeny, Rules: []config.PolicyRuleConfig{
				{ID: "allow-steps", Effect: kernel.EffectAllow, AllowedRoles: []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill}, Targets: []string{"step-a", "step-b", "step-c"}},
			}},
		},
	}

	buildK := func() *Kernel {
		k, err := NewBuilder(
			WithVerticalConfig(cfg),
			WithStorageDir(storageDir),
			WithMasterKey(append([]byte(nil), masterKey...)),
			WithAuditSigningKey(append(ed25519.PrivateKey(nil), auditPriv...)),
			WithSkillBundle(sA), WithSkillBundle(sB), WithSkillBundle(sC),
		).Build(ctx)
		if err != nil {
			t.Fatalf("Build kernel: %v", err)
		}
		if err := k.Start(ctx); err != nil {
			t.Fatalf("Start kernel: %v", err)
		}
		return k
	}

	// 1. Persist a mid-flight 3-step workflow: step-a succeeded (1 attempt),
	// step-b crashed mid-execution (NodeRunning + ExecStateRunning), step-c pending.
	k1 := buildK()
	now := time.Now().UTC()
	objID := "obj-crash-demo-3"
	dag := kernel.WorkflowDAGSpec{
		Nodes: []kernel.WorkflowNodeSpec{
			{NodeID: "step_a", Target: "step-a", ActionKind: kernel.ActionKindWASMSkill},
			{NodeID: "step_b", Target: "step-b", ActionKind: kernel.ActionKindWASMSkill, DependsOn: []string{"step_a"}, MaxRetries: 3},
			{NodeID: "step_c", Target: "step-c", ActionKind: kernel.ActionKindWASMSkill, DependsOn: []string{"step_b"}},
		},
	}
	if err := k1.objectiveStore.CreateObjective(ctx, kernel.Objective{
		ObjectiveID: objID, TenantID: "default", VerticalID: "secops",
		Title: "Crash Recovery Demo 3", Goal: "Resume safely without duplicate side effects",
		RequestedBy: "alice", Status: kernel.ObjectiveRunning, ActivePlanVersion: 1,
		TerminationPolicy: kernel.TerminationFailFast,
		Budget:            kernel.ObjectiveBudget{MaxRounds: 1, MaxNodeExecutions: 10},
		InitialDAG:        &dag, NodeExecutions: 2, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := k1.objectiveStore.CreatePlanVersion(ctx, kernel.PlanVersion{
		ObjectiveID: objID, PlanVersion: 1, TenantID: "default", VerticalID: "secops",
		PlanHash: "plan-hash-crash-1", PlannerID: "deterministic", PlannerVersion: "1.0.0",
		DAG: dag, WorkflowStatus: kernel.WorkflowRunning, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	opB := kernel.OperationRecord{
		OperationID: "op-step-b-crashed", ProposalID: "prop-b", TenantID: "default", VerticalID: "secops",
		ObjectiveID: objID, PlanHash: "plan-hash-crash-1", ActionKind: kernel.ActionKindWASMSkill, Target: "step-b",
		ActionHash: "hash-b", RequestedBy: "alice",
		Contract:            kernel.IdempotencyContract{Mutating: true, RetrySafe: true, RequiresReconciliation: true},
		AuthorizationState:  kernel.AuthStateApproved,
		ExecutionState:      kernel.ExecStateRunning,
		ExternalEffectState: kernel.ExternalEffectNone,
		ReconciliationState: kernel.ReconcileNotRequired,
		CreatedAt:           now, UpdatedAt: now,
	}
	if err := k1.operationStore.Create(ctx, opB); err != nil {
		t.Fatal(err)
	}
	_ = k1.objectiveStore.UpsertWorkflowNode(ctx, kernel.WorkflowNodeRecord{
		ObjectiveID: objID, PlanVersion: 1, NodeID: "step_a", TenantID: "default", VerticalID: "secops",
		Status: kernel.NodeSucceeded, Attempts: 1, Output: json.RawMessage(`{"step":"a"}`), UpdatedAt: now,
	})
	_ = k1.objectiveStore.UpsertWorkflowNode(ctx, kernel.WorkflowNodeRecord{
		ObjectiveID: objID, PlanVersion: 1, NodeID: "step_b", TenantID: "default", VerticalID: "secops",
		Status: kernel.NodeRunning, OperationID: opB.OperationID, OperationIDs: []string{opB.OperationID}, Attempts: 1, UpdatedAt: now,
	})
	_ = k1.objectiveStore.UpsertWorkflowNode(ctx, kernel.WorkflowNodeRecord{
		ObjectiveID: objID, PlanVersion: 1, NodeID: "step_c", TenantID: "default", VerticalID: "secops",
		Status: kernel.NodePending, UpdatedAt: now,
	})
	_ = k1.Stop(ctx)

	// 2. Reboot Kernel -> startup recovery MUST transition op-step-b to crashed/unknown/pending
	// AND workflow node step_b to indeterminate!
	k2 := buildK()
	defer func() { _ = k2.Stop(ctx) }()

	alice := kernel.Principal{ID: "alice", TenantID: "default", VerticalID: "secops", Role: kernel.RoleSecurityAdmin}
	orphans, err := k2.ListOrphanOperations(ctx, alice)
	if err != nil || len(orphans) != 1 || orphans[0].OperationID != opB.OperationID {
		t.Fatalf("expected 1 crashed orphan operation, got %+v (%v)", orphans, err)
	}
	if orphans[0].ExternalEffectState != kernel.ExternalEffectUnknown || orphans[0].CanAutoRetry() {
		t.Fatalf("external_effect_state=unknown MUST block CanAutoRetry() even with RetrySafe=true: %+v", orphans[0])
	}

	// 3. Attempting ResumeObjective BEFORE explicit reconciliation MUST pause (zero auto-retry, zero duplicate step_a)!
	paused, err := k2.ResumeObjective(ctx, alice, objID)
	if err != nil || paused.Objective.Status != kernel.ObjectivePausedHITL {
		t.Fatalf("expected ResumeObjective to remain paused_hitl until reconciled, got status=%s err=%v", paused.Objective.Status, err)
	}
	for _, n := range paused.Nodes {
		if n.NodeID == "step_a" && n.Attempts != 1 {
			t.Fatalf("step_a MUST NOT be re-executed on recovery (attempts=%d)", n.Attempts)
		}
		if n.NodeID == "step_b" && (n.Status != kernel.NodeIndeterminate || n.Attempts != 1) {
			t.Fatalf("step_b MUST remain indeterminate with 1 attempt, got status=%s attempts=%d", n.Status, n.Attempts)
		}
	}

	// 4. Operator reconciles step_b (mark_reconciled) -> ResumeObjective runs ONLY step_c -> COMPLETED!
	if _, err := k2.ReconcileOperation(ctx, alice, opB.OperationID, kernel.ReconcileActionMarkReconciled, "verified effect applied externally"); err != nil {
		t.Fatalf("ReconcileOperation failed: %v", err)
	}
	done, err := k2.ResumeObjective(ctx, alice, objID)
	if err != nil || done.Objective.Status != kernel.ObjectiveCompleted || done.Evidence == nil {
		t.Fatalf("expected completed after reconciliation & resume, got status=%s reason=%s err=%v", done.Objective.Status, done.Objective.FailureReason, err)
	}
	for _, n := range done.Nodes {
		switch n.NodeID {
		case "step_a":
			if n.Attempts != 1 {
				t.Fatalf("step_a duplicated: attempts=%d", n.Attempts)
			}
		case "step_b":
			if n.Status != kernel.NodeReconciled || n.Attempts != 1 {
				t.Fatalf("step_b should be reconciled without re-execution: status=%s attempts=%d", n.Status, n.Attempts)
			}
		case "step_c":
			if n.Status != kernel.NodeSucceeded || n.Attempts != 1 {
				t.Fatalf("step_c should execute once and succeed: status=%s attempts=%d", n.Status, n.Attempts)
			}
		}
	}
	if err := VerifyEvidenceBundle(*done.Evidence, []ed25519.PublicKey{auditPub}); err != nil {
		t.Fatalf("post-recovery evidence verification failed: %v", err)
	}
}
