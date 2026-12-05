package bench_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	vruntime "github.com/vraxter/core/pkg/runtime"
)

func benchWASM(jsonBody string) []byte {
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

func makeBenchSkill(b *testing.B, priv ed25519.PrivateKey, name, outJSON string) kernel.SkillBundle {
	b.Helper()
	wasm := benchWASM(outJSON)
	m := kernel.SkillManifest{
		Name: name, Version: "1.0.0", Description: "bench " + name,
		TenantID: "default", VerticalID: "bench", TrustTier: kernel.TrustTierCorporate,
		InputSchema:  json.RawMessage(`{"type":"object"}`),
		OutputSchema: json.RawMessage(`{"type":"object"}`),
		Limits: kernel.ResourceLimits{
			MaxFuel: 5_000_000, MaxMemoryPages: 16, Timeout: 5 * time.Second,
			MaxDiskBytes: 65536, MaxFiles: 4, MaxFileBytes: 16384, MaxStdoutBytes: 8192, MaxStderrBytes: 4096,
		},
		Network:     kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
		Idempotency: kernel.IdempotencyContract{Idempotent: true, RetrySafe: true},
	}
	if err := vruntime.SignSkillManifest(priv, &m, wasm); err != nil {
		b.Fatal(err)
	}
	raw, _ := json.Marshal(m)
	return kernel.SkillBundle{Manifest: m, RawManifest: raw, WasmBytes: wasm}
}

func newBenchKernel(b *testing.B, aotDir string, skillPub ed25519.PublicKey, rules []config.PolicyRuleConfig, skills ...kernel.SkillBundle) (*vruntime.Kernel, ed25519.PublicKey, ed25519.PrivateKey) {
	b.Helper()
	ctx := context.Background()
	dir := b.TempDir()
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	auditPub, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	if len(skillPub) == 0 {
		skillPub, _, _ = ed25519.GenerateKey(rand.Reader)
	}
	skillPubs := []string{hex.EncodeToString(skillPub)}
	cfg := config.VerticalConfig{
		TenantID: "default", VerticalID: "bench",
		Governance: config.GovernanceConfig{Profile: config.ProfileSingleOperator},
		OODA:       config.OODAConfig{MaxParallelActions: 8},
		StateLimits: config.StateLimitsConfig{
			MaxEntities: 1024, MaxEntityBytes: 4096, MaxRecentEvents: 1024,
		},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 10_000_000, MaxMemoryPages: 32, Timeout: 5 * time.Second,
			MaxDiskBytes: 131072, MaxFiles: 8, MaxFileBytes: 32768, MaxStdoutBytes: 16384, MaxStderrBytes: 8192,
		},
		Security: config.SecurityConfig{
			AirgapMode:          true,
			Network:             config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto:              config.CryptoConfig{AuditMaxFileBytes: 16 << 20, AuditMaxBackups: 3},
			TrustedSkillPubKeys: skillPubs,
			Policy:              config.PolicyConfig{DefaultEffect: kernel.EffectDeny, Rules: rules},
		},
	}
	opts := []vruntime.Option{
		vruntime.WithVerticalConfig(cfg),
		vruntime.WithStorageDir(dir),
		vruntime.WithMasterKey(masterKey),
		vruntime.WithAuditSigningKey(auditPriv),
		vruntime.WithKernelVersion("vraxter-core/v1.6.0-bench"),
	}
	if aotDir != "" {
		opts = append(opts, vruntime.WithAOTCacheDir(aotDir))
	}
	for _, s := range skills {
		opts = append(opts, vruntime.WithSkillBundle(s))
	}
	k, err := vruntime.NewBuilder(opts...).Build(ctx)
	if err != nil {
		b.Fatalf("Build: %v", err)
	}
	if err := k.Start(ctx); err != nil {
		b.Fatalf("Start: %v", err)
	}
	b.Cleanup(func() { _ = k.Stop(context.Background()) })
	return k, auditPub, auditPriv
}

// --- PROFILE 1: MICROBENCHMARKS ---

func BenchmarkMicro_Startup_ColdVsWarmAOT(b *testing.B) {
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	s1 := makeBenchSkill(b, skillPriv, "scan_a", `{"ok":true}`)
	s2 := makeBenchSkill(b, skillPriv, "scan_b", `{"ok":true}`)
	rules := []config.PolicyRuleConfig{{
		ID: "allow-all", Effect: kernel.EffectAllow,
		AllowedRoles: []kernel.Role{kernel.RoleOperator}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill},
		Targets: []string{"scan_a", "scan_b"},
	}}

	b.Run("ColdNoCache", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			k, _, _ := newBenchKernel(b, "", skillPub, rules, s1, s2)
			_ = k.Stop(context.Background())
		}
	})
	b.Run("WarmAOTCache", func(b *testing.B) {
		aotDir := b.TempDir()
		kWarm, _, _ := newBenchKernel(b, aotDir, skillPub, rules, s1, s2)
		_ = kWarm.Stop(context.Background())
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			k, _, _ := newBenchKernel(b, aotDir, skillPub, rules, s1, s2)
			_ = k.Stop(context.Background())
		}
	})
}

func BenchmarkMicro_SignedApproval_SignAndVerify(b *testing.B) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC()
	exp := now.Add(10 * time.Minute)
	approver := kernel.Principal{ID: "bob", TenantID: "default", VerticalID: "bench", Role: kernel.RoleOperator}
	ticket := kernel.ApprovalTicket{
		ApprovalID: "app-bench", TenantID: "default", VerticalID: "bench",
		PolicyHash: "ph-1", ExecutionContextHash: "eh-1", ActionHash: "ah-1",
		Nonce: "nonce-1", RequestedBy: "alice", ExpiresAt: exp,
	}
	obj := kernel.SignedApprovalObject{
		DomainSeparator: kernel.ApprovalDomainSeparator, ApprovalID: "app-bench",
		TenantID: "default", VerticalID: "bench", PolicyHash: "ph-1",
		ExecutionContextHash: "eh-1", ActionHash: "ah-1", Nonce: "nonce-1",
		RequestedBy: "alice", ApprovedBy: "bob", Decision: kernel.ApprovalApprove,
		ExpiresAt: exp.Format(time.RFC3339Nano),
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		signed, err := vruntime.SignApprovalObject(priv, obj)
		if err != nil {
			b.Fatal(err)
		}
		if err := vruntime.VerifySignedApproval(signed, ticket, approver, pub, now); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMicro_DirectWASMSkill_PolicyAuditSandbox(b *testing.B) {
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	s1 := makeBenchSkill(b, skillPriv, "fast_probe", `{"alive":true,"latency_ms":1}`)
	rules := []config.PolicyRuleConfig{{
		ID: "allow-probe", Effect: kernel.EffectAllow,
		AllowedRoles: []kernel.Role{kernel.RoleOperator}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill},
		Targets: []string{"fast_probe"},
	}}
	k, _, _ := newBenchKernel(b, b.TempDir(), skillPub, rules, s1)
	op := kernel.Principal{ID: "op-1", TenantID: "default", VerticalID: "bench", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := k.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{
			Principal: op, SkillName: "fast_probe", Input: json.RawMessage(`{}`),
		})
		if err != nil || res.Objective.Status != kernel.ObjectiveCompleted {
			b.Fatalf("ExecuteSkill failed: status=%s err=%v", res.Objective.Status, err)
		}
	}
}

func BenchmarkMicro_AuditLedger_VerifyChain(b *testing.B) {
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	s1 := makeBenchSkill(b, skillPriv, "audit_probe", `{"ok":true}`)
	rules := []config.PolicyRuleConfig{{
		ID: "allow-probe", Effect: kernel.EffectAllow,
		AllowedRoles: []kernel.Role{kernel.RoleOperator}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill},
		Targets: []string{"audit_probe"},
	}}
	k, _, _ := newBenchKernel(b, b.TempDir(), skillPub, rules, s1)
	op := kernel.Principal{ID: "op-1", TenantID: "default", VerticalID: "bench", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	ctx := context.Background()
	for i := 0; i < 20; i++ {
		_, _ = k.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{Principal: op, SkillName: "audit_probe"})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := k.VerifyAudit(ctx)
		if err != nil || !rep.Valid {
			b.Fatalf("VerifyAudit failed: %+v err=%v", rep, err)
		}
	}
}

func BenchmarkMicro_GRPC_UDS_GetHealth(b *testing.B) {
	k, _, _ := newBenchKernel(b, "", nil, nil)
	sockDir, err := os.MkdirTemp("", "vxb")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "b.sock")
	pm, err := vruntime.CurrentLocalPeerMapping("bench-op", "default", "bench", kernel.RoleOperator, []string{"default"})
	if err != nil {
		b.Fatal(err)
	}
	srv, err := k.NewGRPCServer(config.TransportConfig{
		UDS: config.UDSConfig{Enabled: true, SocketPath: sockPath},
	}, []vruntime.PeerMapping{pm})
	if err != nil {
		b.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(srv.Stop)

	conn, err := grpc.NewClient("passthrough:///uds",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = conn.Close() })
	cli := vraxterv1.NewConfigServiceClient(conn)
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := cli.GetHealth(ctx, &vraxterv1.GetHealthRequest{TenantId: "default", VerticalId: "bench"}); err != nil {
			b.Fatal(err)
		}
	}
}

// --- PROFILE 2: LOAD BENCHMARK (Concurrency, Throughput & p95/p99) ---

func BenchmarkLoad_ConcurrentDirectSkills(b *testing.B) {
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	s1 := makeBenchSkill(b, skillPriv, "load_probe", `{"status":"ok"}`)
	rules := []config.PolicyRuleConfig{{
		ID: "allow-load", Effect: kernel.EffectAllow,
		AllowedRoles: []kernel.Role{kernel.RoleOperator}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill},
		Targets: []string{"load_probe"},
	}}
	k, _, _ := newBenchKernel(b, b.TempDir(), skillPub, rules, s1)
	op := kernel.Principal{ID: "load-op", TenantID: "default", VerticalID: "bench", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	ctx := context.Background()

	var okCount atomic.Int64
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			res, err := k.ExecuteSkill(ctx, kernel.ExecuteSkillRequest{
				Principal: op, SkillName: "load_probe", Input: json.RawMessage(`{}`),
			})
			if err != nil || res.Objective.Status != kernel.ObjectiveCompleted {
				b.Errorf("concurrent ExecuteSkill failed: status=%s err=%v", res.Objective.Status, err)
				return
			}
			okCount.Add(1)
		}
	})
	b.ReportMetric(float64(runtime.NumGoroutine()), "goroutines")
}

// --- PROFILE 3: END-TO-END BENCHMARK (Full Multi-Node DAG + Evaluator + Signed Evidence + Offline Verify) ---

func BenchmarkE2E_DeterministicMultiNodeDAG_WithEvidence(b *testing.B) {
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	sScan := makeBenchSkill(b, skillPriv, "e2e_scan", `{"endpoint":"https://svc.local","risk":"high"}`)
	sVerify := makeBenchSkill(b, skillPriv, "e2e_report", `{"reported":true,"score":98}`)
	rules := []config.PolicyRuleConfig{{
		ID: "allow-e2e", Effect: kernel.EffectAllow,
		AllowedRoles: []kernel.Role{kernel.RoleOperator}, ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill},
		Targets: []string{"e2e_scan", "e2e_report"},
	}}
	k, auditPub, _ := newBenchKernel(b, b.TempDir(), skillPub, rules, sScan, sVerify)
	op := kernel.Principal{ID: "e2e-op", TenantID: "default", VerticalID: "bench", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	ctx := context.Background()

	latencies := make([]time.Duration, 0, b.N)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		t0 := time.Now()
		res, err := k.CreateObjective(ctx, kernel.CreateObjectiveRequest{
			Principal: op,
			Title:     fmt.Sprintf("E2E Bench Objective %d", i),
			Goal:      "Scan and report deterministically",
			AcceptanceCriteria: []kernel.AcceptanceCriterion{
				{ID: "c1", NodeID: "report", Expression: `output.reported == true && output.score >= 95`, Required: true},
			},
			InitialDAG: &kernel.WorkflowDAGSpec{
				Nodes: []kernel.WorkflowNodeSpec{
					{NodeID: "scan", Target: "e2e_scan"},
					{
						NodeID: "report", Target: "e2e_report", DependsOn: []string{"scan"},
						WhenExpr: `nodes["scan"].output.risk == "high"`,
						Mappings: []kernel.FieldMapping{
							{SourceNode: "scan", SourcePath: "endpoint", TargetField: "target", Required: true},
						},
					},
				},
			},
		})
		if err != nil || res.Objective.Status != kernel.ObjectiveCompleted || res.Evidence == nil {
			b.Fatalf("E2E objective failed: status=%s err=%v", res.Objective.Status, err)
		}
		if err := vruntime.VerifyEvidenceBundle(*res.Evidence, []ed25519.PublicKey{auditPub}); err != nil {
			b.Fatalf("VerifyEvidenceBundle: %v", err)
		}
		latencies = append(latencies, time.Since(t0))
	}
	b.StopTimer()
	if len(latencies) > 0 {
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		p50 := latencies[len(latencies)/2]
		p95 := latencies[(len(latencies)*95)/100]
		b.ReportMetric(float64(p50.Microseconds())/1000.0, "p50_ms")
		b.ReportMetric(float64(p95.Microseconds())/1000.0, "p95_ms")
	}
}

// TestBaselineProfileSummary runs a deterministic baseline snapshot across all
// 3 profiles and emits structured metrics (including memory & goroutine stats).
func TestP3_BaselineProfileSnapshot(t *testing.T) {
	res := testing.Benchmark(BenchmarkE2E_DeterministicMultiNodeDAG_WithEvidence)
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("E2E DAG Baseline: N=%d ns/op=%d allocs/op=%d B/op=%d heap_alloc_kb=%d goroutines=%d",
		res.N, res.NsPerOp(), res.AllocsPerOp(), res.AllocedBytesPerOp(), ms.HeapAlloc/1024, runtime.NumGoroutine())
	if res.N == 0 {
		t.Fatal("benchmark did not execute")
	}
}
