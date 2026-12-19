package soak_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	vruntime "github.com/vraxter/core/pkg/runtime"
)

var (
	soakDuration = flag.Duration("soak.duration", 2*time.Second, "soak test duration (e.g. 30s, 72h, 168h)")
	soakWorkers  = flag.Int("soak.workers", 4, "concurrent soak worker goroutines")
	soakOutDir   = flag.String("soak.outdir", "", "optional directory to save soak report JSON and pprof snapshots")
)

func soakWASM(jsonBody string) []byte {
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

func makeSoakSkill(t *testing.T, priv ed25519.PrivateKey, name, outJSON string, mutating bool) kernel.SkillBundle {
	t.Helper()
	wasm := soakWASM(outJSON)
	m := kernel.SkillManifest{
		Name: name, Version: "1.0.0", Description: "soak " + name,
		TenantID: "default", VerticalID: "soak", TrustTier: kernel.TrustTierCorporate,
		InputSchema:  json.RawMessage(`{"type":"object"}`),
		OutputSchema: json.RawMessage(`{"type":"object"}`),
		Limits: kernel.ResourceLimits{
			MaxFuel: 5_000_000, MaxMemoryPages: 16, Timeout: 5 * time.Second,
			MaxDiskBytes: 65536, MaxFiles: 4, MaxFileBytes: 16384, MaxStdoutBytes: 8192, MaxStderrBytes: 4096,
		},
		Network:     kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
		Idempotency: kernel.IdempotencyContract{Mutating: mutating, Idempotent: !mutating, RetrySafe: !mutating},
	}
	if err := vruntime.SignSkillManifest(priv, &m, wasm); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(m)
	return kernel.SkillBundle{Manifest: m, RawManifest: raw, WasmBytes: wasm}
}

type soakWindowMetric struct {
	ElapsedSec   float64 `json:"elapsed_sec"`
	HeapAllocKB  uint64  `json:"heap_alloc_kb"`
	HeapInuseKB  uint64  `json:"heap_inuse_kb"`
	SysMemKB     uint64  `json:"sys_mem_kb"`
	Goroutines   int     `json:"goroutines"`
	AuditEntries uint64  `json:"audit_entries"`
	AuditValid   bool    `json:"audit_valid"`
	StorageKB    int64   `json:"storage_kb"`
}

type soakReport struct {
	DurationSec       float64            `json:"duration_sec"`
	Workers           int                `json:"workers"`
	ObjectivesOK      int64              `json:"objectives_ok"`
	DAGWorkflowsOK    int64              `json:"dag_workflows_ok"`
	PolicyDeniedOK    int64              `json:"policy_denied_ok"`
	HITLSignedOK      int64              `json:"hitl_signed_ok"`
	AnchorsOK         int64              `json:"anchors_ok"`
	UnexpectedErrors  int64              `json:"unexpected_errors"`
	P50LatencyMS      float64            `json:"p50_latency_ms"`
	P95LatencyMS      float64            `json:"p95_latency_ms"`
	P99LatencyMS      float64            `json:"p99_latency_ms"`
	StartGoroutines   int                `json:"start_goroutines"`
	EndGoroutines     int                `json:"end_goroutines"`
	FinalAuditEntries uint64             `json:"final_audit_entries"`
	FinalAuditValid   bool               `json:"final_audit_valid"`
	AuditRotations    int                `json:"audit_rotations_observed"`
	Windows           []soakWindowMetric `json:"windows"`
}

// TestP3_SoakSustainedMixedWorkload exercises real mixed Vraxter workloads
// continuously (DAG workflows, direct skills, policy denials, personal Ed25519
// HITL approvals, audit.jsonl rotations, WORM anchoring, and periodic ledger
// verification) while capturing pprof heap/goroutine snapshots and bounded-memory
// telemetry. Set -soak.duration=72h or 168h for full production endurance runs.
func TestP3_SoakSustainedMixedWorkload(t *testing.T) {
	ctx := context.Background()
	storageDir := t.TempDir()
	outDir := *soakOutDir
	if outDir == "" {
		outDir = filepath.Join(t.TempDir(), "soak-artifacts")
	}
	_ = os.MkdirAll(outDir, 0o755)

	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	auditPub, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	bobPub, bobPriv, _ := ed25519.GenerateKey(rand.Reader)
	anchorPub, anchorPriv, _ := ed25519.GenerateKey(rand.Reader)
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	sScan := makeSoakSkill(t, skillPriv, "soak_scan", `{"target":"svc-1","risk":"high"}`, false)
	sReport := makeSoakSkill(t, skillPriv, "soak_report", `{"reported":true,"score":99}`, false)
	sMutate := makeSoakSkill(t, skillPriv, "soak_mutate", `{"applied":true}`, true)
	sBlocked := makeSoakSkill(t, skillPriv, "soak_blocked", `{"nope":true}`, false)

	cfg := config.VerticalConfig{
		TenantID: "default", VerticalID: "soak",
		Governance: config.GovernanceConfig{
			Profile: config.ProfileProduction,
			Approval: config.ApprovalGovernanceConfig{
				FourEyes: config.FourEyesConfig{Enabled: true, Enforcement: config.FourEyesMandatory},
			},
		},
		OODA: config.OODAConfig{MaxParallelActions: 8},
		StateLimits: config.StateLimitsConfig{
			MaxEntities: 1024, MaxEntityBytes: 4096, MaxRecentEvents: 1024,
		},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 10_000_000, MaxMemoryPages: 32, Timeout: 5 * time.Second,
			MaxDiskBytes: 131072, MaxFiles: 8, MaxFileBytes: 32768, MaxStdoutBytes: 16384, MaxStderrBytes: 8192,
		},
		Security: config.SecurityConfig{
			AirgapMode: true,
			Network:    config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			// Small 64 KB threshold so real audit.jsonl log rotations occur continuously during soak!
			Crypto:              config.CryptoConfig{AuditMaxFileBytes: 64 * 1024, AuditMaxBackups: 5},
			TrustedSkillPubKeys: []string{hex.EncodeToString(skillPub)},
			RBAC: config.RBACConfig{
				Bindings: []config.RoleBinding{
					{PrincipalID: "alice", TenantID: "default", VerticalID: "soak", Role: kernel.RoleOperator},
					{PrincipalID: "bob", TenantID: "default", VerticalID: "soak", Role: kernel.RoleOperator, ApproverPubKeyHex: hex.EncodeToString(bobPub)},
					{PrincipalID: "cry", TenantID: "default", VerticalID: "soak", Role: kernel.RoleCryptoAdmin},
				},
			},
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{ID: "allow-ro", Effect: kernel.EffectAllow, AllowedRoles: []kernel.Role{kernel.RoleOperator}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill}, Targets: []string{"soak_scan", "soak_report"}},
					{ID: "hitl-mut", Effect: kernel.EffectRequireApproval, RequireApprovalTTL: 5 * time.Minute, AllowedRoles: []kernel.Role{kernel.RoleOperator}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill}, Targets: []string{"soak_mutate"}},
					{ID: "deny-blk", Effect: kernel.EffectDeny, AllowedRoles: []kernel.Role{kernel.RoleOperator}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill}, Targets: []string{"soak_blocked"}},
				},
			},
		},
	}

	k, err := vruntime.NewBuilder(
		vruntime.WithVerticalConfig(cfg),
		vruntime.WithStorageDir(storageDir),
		vruntime.WithMasterKey(masterKey),
		vruntime.WithAuditSigningKey(auditPriv),
		vruntime.WithKernelVersion("vraxter-core/v1.6.0-soak"),
		vruntime.WithSkillBundle(sScan),
		vruntime.WithSkillBundle(sReport),
		vruntime.WithSkillBundle(sMutate),
		vruntime.WithSkillBundle(sBlocked),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Build soak kernel: %v", err)
	}
	if err := k.Start(ctx); err != nil {
		t.Fatalf("Start soak kernel: %v", err)
	}
	defer func() { _ = k.Stop(context.Background()) }()

	sink, err := vruntime.NewLocalWORMSink(anchorPriv)
	if err != nil {
		t.Fatalf("NewLocalWORMSink: %v", err)
	}

	alice := kernel.Principal{ID: "alice", TenantID: "default", VerticalID: "soak", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	bob := kernel.Principal{ID: "bob", TenantID: "default", VerticalID: "soak", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	cry := kernel.Principal{ID: "cry", TenantID: "default", VerticalID: "soak", Role: kernel.RoleCryptoAdmin, AuthMethod: "uds_peercred"}

	runtime.GC()
	startGoro := runtime.NumGoroutine()
	writeHeapProfile(filepath.Join(outDir, "heap_start.pprof"))

	var (
		objOK, dagOK, deniedOK, hitlOK, anchorsOK, errCount atomic.Int64
		latMu                                               sync.Mutex
		latencies                                           []time.Duration
		windows                                             []soakWindowMetric
	)

	start := time.Now()
	stopAt := start.Add(*soakDuration)
	runCtx, cancel := context.WithDeadline(ctx, stopAt)
	defer cancel()

	// Sampler + periodic WORM anchor + periodic AuditLedger verifier goroutine
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sampleEvery := *soakDuration / 4
		if sampleEvery < 500*time.Millisecond {
			sampleEvery = 500 * time.Millisecond
		}
		ticker := time.NewTicker(sampleEvery)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				rec, aErr := k.AnchorLedgerHead(ctx, cry, sink)
				if aErr == nil && vruntime.VerifyAnchorReceipt(rec, []ed25519.PublicKey{anchorPub}) == nil {
					anchorsOK.Add(1)
				} else if aErr != nil {
					errCount.Add(1)
				}
				rep, vErr := k.VerifyAudit(ctx)
				var ms runtime.MemStats
				runtime.ReadMemStats(&ms)
				windows = append(windows, soakWindowMetric{
					ElapsedSec:   time.Since(start).Seconds(),
					HeapAllocKB:  ms.HeapAlloc / 1024,
					HeapInuseKB:  ms.HeapInuse / 1024,
					SysMemKB:     ms.Sys / 1024,
					Goroutines:   runtime.NumGoroutine(),
					AuditEntries: rep.EntriesChecked,
					AuditValid:   vErr == nil && rep.Valid,
					StorageKB:    dirSizeKB(storageDir),
				})
			}
		}
	}()

	// Dedicated HITL approval + personal Ed25519 signing worker.
	// Always execute at least one full iteration even on slow -race CI runners
	// where the first WASM + Ed25519 cycle can exceed a short soak window.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for iter := 0; iter == 0 || runCtx.Err() == nil; iter++ {
			res, err := k.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{
				Principal: alice, SkillName: "soak_mutate", Input: json.RawMessage(`{"k":"v"}`),
			})
			if err != nil || res.Objective.Status != kernel.ObjectivePausedHITL {
				errCount.Add(1)
				continue
			}
			tickets, tErr := k.ListPendingApprovals(ctx, bob, "default", "soak")
			if tErr != nil {
				errCount.Add(1)
				continue
			}
			for _, tk := range tickets {
				signed, sErr := vruntime.SignApprovalObject(bobPriv, kernel.SignedApprovalObject{
					DomainSeparator: kernel.ApprovalDomainSeparator, ApprovalID: tk.ApprovalID,
					TenantID: tk.TenantID, VerticalID: tk.VerticalID, PolicyHash: tk.PolicyHash,
					ExecutionContextHash: tk.ExecutionContextHash, ActionHash: tk.ActionHash,
					Nonce: tk.Nonce, RequestedBy: tk.RequestedBy, ApprovedBy: bob.ID,
					Decision: kernel.ApprovalApprove, ExpiresAt: tk.ExpiresAt.UTC().Format(time.RFC3339Nano),
				})
				if sErr != nil {
					errCount.Add(1)
					continue
				}
				if _, _, rErr := k.ResolveApproval(ctx, kernel.ApprovalResolution{
					ApprovalID: tk.ApprovalID, TenantID: tk.TenantID, VerticalID: tk.VerticalID,
					Nonce: tk.Nonce, Decision: kernel.ApprovalApprove, Approver: bob,
					Reason: "soak four-eyes approval", SignedApproval: &signed,
				}); rErr != nil {
					errCount.Add(1)
					continue
				}
				resumed, resErr := k.ResumeObjective(ctx, alice, res.Objective.ObjectiveID)
				if resErr != nil || resumed.Objective.Status != kernel.ObjectiveCompleted {
					errCount.Add(1)
					continue
				}
				hitlOK.Add(1)
			}
		}
	}()

	// Concurrent mixed workload workers (direct skills, 2-node DAGs, denied skills).
	// Partition across 3 classes (mod 3) and guarantee each worker runs enough
	// initial iterations so all 3 workload classes always execute even under
	// heavy -race instrumentation on slow CI runners.
	workers := *soakWorkers
	if workers < 1 {
		workers = 1
	}
	minIters := 1
	if workers < 3 {
		minIters = 3
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < minIters || runCtx.Err() == nil; i++ {
				t0 := time.Now()
				switch (i + id) % 3 {
				case 0:
					res, err := k.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{
						Principal: alice, SkillName: "soak_scan", Input: json.RawMessage(`{}`),
					})
					if err != nil || res.Objective.Status != kernel.ObjectiveCompleted {
						errCount.Add(1)
					} else {
						objOK.Add(1)
					}
				case 1:
					res, err := k.CreateObjective(ctx, kernel.CreateObjectiveRequest{
						Principal: alice, Title: fmt.Sprintf("soak-dag-%d-%d", id, i), Goal: "soak DAG",
						AcceptanceCriteria: []kernel.AcceptanceCriterion{
							{ID: "ok", NodeID: "report", Expression: `output.reported == true`, Required: true},
						},
						InitialDAG: &kernel.WorkflowDAGSpec{
							Nodes: []kernel.WorkflowNodeSpec{
								{NodeID: "scan", Target: "soak_scan"},
								{
									NodeID: "report", Target: "soak_report", DependsOn: []string{"scan"},
									WhenExpr: `nodes["scan"].output.risk == "high"`,
									Mappings: []kernel.FieldMapping{{SourceNode: "scan", SourcePath: "target", TargetField: "dst", Required: true}},
								},
							},
						},
					})
					if err != nil || res.Objective.Status != kernel.ObjectiveCompleted || res.Evidence == nil {
						errCount.Add(1)
					} else if vruntime.VerifyEvidenceBundle(*res.Evidence, []ed25519.PublicKey{auditPub}) != nil {
						errCount.Add(1)
					} else {
						dagOK.Add(1)
					}
				case 2:
					res, err := k.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{
						Principal: alice, SkillName: "soak_blocked",
					})
					if err != nil || res.Objective.Status != kernel.ObjectiveFailed {
						errCount.Add(1)
					} else {
						deniedOK.Add(1)
					}
				}
				d := time.Since(t0)
				latMu.Lock()
				latencies = append(latencies, d)
				latMu.Unlock()
			}
		}(w)
	}

	wg.Wait()
	finalRep, err := k.VerifyAudit(ctx)
	if err != nil || !finalRep.Valid {
		t.Fatalf("FINAL AuditLedger verification failed after soak: %+v err=%v", finalRep, err)
	}
	runtime.GC()
	endGoro := runtime.NumGoroutine()
	writeHeapProfile(filepath.Join(outDir, "heap_end.pprof"))

	rotations, _ := filepath.Glob(filepath.Join(storageDir, "audit.jsonl.*"))
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	pct := func(p int) float64 {
		if len(latencies) == 0 {
			return 0
		}
		idx := (len(latencies) * p) / 100
		if idx >= len(latencies) {
			idx = len(latencies) - 1
		}
		return float64(latencies[idx].Microseconds()) / 1000.0
	}

	report := soakReport{
		DurationSec:       time.Since(start).Seconds(),
		Workers:           workers,
		ObjectivesOK:      objOK.Load(),
		DAGWorkflowsOK:    dagOK.Load(),
		PolicyDeniedOK:    deniedOK.Load(),
		HITLSignedOK:      hitlOK.Load(),
		AnchorsOK:         anchorsOK.Load(),
		UnexpectedErrors:  errCount.Load(),
		P50LatencyMS:      pct(50),
		P95LatencyMS:      pct(95),
		P99LatencyMS:      pct(99),
		StartGoroutines:   startGoro,
		EndGoroutines:     endGoro,
		FinalAuditEntries: finalRep.EntriesChecked,
		FinalAuditValid:   finalRep.Valid,
		AuditRotations:    len(rotations),
		Windows:           windows,
	}
	raw, _ := json.MarshalIndent(report, "", "  ")
	_ = os.WriteFile(filepath.Join(outDir, "soak_report.json"), raw, 0o644)
	t.Logf("SOAK REPORT:\n%s", string(raw))

	if report.UnexpectedErrors > 0 {
		t.Fatalf("soak test observed %d unexpected errors", report.UnexpectedErrors)
	}
	if report.ObjectivesOK == 0 || report.DAGWorkflowsOK == 0 || report.HITLSignedOK == 0 || report.PolicyDeniedOK == 0 {
		t.Fatalf("soak test did not exercise all workload classes: %+v", report)
	}
	if report.EndGoroutines > report.StartGoroutines+12 {
		t.Fatalf("goroutine leak detected: start=%d end=%d", report.StartGoroutines, report.EndGoroutines)
	}
}

func writeHeapProfile(path string) {
	f, err := os.Create(path)
	if err != nil {
		return
	}
	defer f.Close()
	_ = pprof.WriteHeapProfile(f)
}

func dirSizeKB(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, iErr := d.Info(); iErr == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total / 1024
}
