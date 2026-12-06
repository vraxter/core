package runtime_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/llm"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

type panicOrErrDecider struct {
	fn func(ctx context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error)
}

func (d panicOrErrDecider) Decide(ctx context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	return d.fn(ctx, req)
}

func TestPhase4_LLMBudget_PanicSafeAndChargesInvalidOutput(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	// 1. Panic inside inner decider MUST release reservation via defer (zero leak).
	budget, err := llm.NewTokenBudget(llm.BudgetConfig{
		MaxTokensPerCycle: 100, WindowTokenBudget: 200, WindowDuration: time.Minute, MaxCallsPerWindow: 5,
	}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	gdPanic, _ := llm.NewGuardedDecider("test", panicOrErrDecider{
		fn: func(context.Context, kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
			panic("simulated adapter panic")
		},
	}, budget, nil)
	func() {
		defer func() { _ = recover() }()
		_, _ = gdPanic.Decide(ctx, kernel.CognitiveRequest{TenantID: "default", VerticalID: "v1", MaxTokens: 100})
	}()
	used, calls := budget.UsedInWindow("default", "v1")
	if used != 0 || calls != 0 {
		t.Fatalf("panicking Decide leaked token budget: used=%d calls=%d", used, calls)
	}

	// 2. ErrCognitiveInvalidOutput MUST charge upstream tokens (not refund!).
	gdInvalid, _ := llm.NewGuardedDecider("test", panicOrErrDecider{
		fn: func(context.Context, kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
			return kernel.CognitiveResponse{Usage: kernel.TokenUsage{TotalTokens: 85}},
				kernel.WrapError(kernel.ErrCognitiveInvalidOutput, "validator", "schema violation")
		},
	}, budget, nil)
	if _, err := gdInvalid.Decide(ctx, kernel.CognitiveRequest{TenantID: "default", VerticalID: "v1", MaxTokens: 100}); !errors.Is(err, kernel.ErrCognitiveInvalidOutput) {
		t.Fatalf("expected ErrCognitiveInvalidOutput, got %v", err)
	}
	used, calls = budget.UsedInWindow("default", "v1")
	if used != 85 || calls != 1 {
		t.Fatalf("ErrCognitiveInvalidOutput must charge actual upstream tokens: got used=%d calls=%d, want 85/1", used, calls)
	}
}

func TestPhase4_SQLiteCAS_IdempotencyAndPersistentDedup(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	dir := t.TempDir()
	db, err := storage.Open(ctx, filepath.Join(dir, "p4.db"))
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	aead, err := crypto.NewAEAD(masterKey)
	if err != nil {
		t.Fatalf("NewAEAD: %v", err)
	}
	cipher, err := storage.NewFieldCipher(aead, 1)
	if err != nil {
		t.Fatalf("NewFieldCipher: %v", err)
	}

	// 1. Transactional IdempotencyStore: 8 concurrent reserves for same key -> strictly 1 wins!
	idem := storage.NewIdempotencyStore(db)
	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, reserved, rErr := idem.Reserve(ctx, "default", "v1", "idem-001", "hash-aaa", "obj-winner", now)
			if rErr != nil {
				t.Errorf("Reserve[%d]: %v", idx, rErr)
				return
			}
			if reserved {
				winners.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("expected strictly 1 idempotency winner, got %d", winners.Load())
	}
	// Same key + DIFFERENT payload hash MUST fail closed!
	if _, _, err := idem.Reserve(ctx, "default", "v1", "idem-001", "hash-DIFFERENT", "obj-2", now); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("conflicting idempotency payload must fail ErrInvalidInput, got %v", err)
	}

	// 2. Persistent EventDedupStore: Reserve -> Release allows retry, Reserve persists across new store instance.
	dedup := storage.NewEventDedupStore(db)
	dup, err := dedup.Reserve(ctx, "default|v1|ev-1", now, now.Add(time.Minute))
	if err != nil || dup {
		t.Fatalf("first Reserve failed: dup=%v err=%v", dup, err)
	}
	if err := dedup.Release(ctx, "default|v1|ev-1"); err != nil {
		t.Fatalf("Release: %v", err)
	}
	// After Release (e.g. backpressure rejection), retry MUST succeed (dup == false)!
	dup, err = dedup.Reserve(ctx, "default|v1|ev-1", now, now.Add(time.Minute))
	if err != nil || dup {
		t.Fatalf("retry after Release must not be deduplicated: dup=%v err=%v", dup, err)
	}
	// Fresh store over same DB (simulating restart) MUST see ev-1 as duplicate!
	dedupRestarted := storage.NewEventDedupStore(db)
	dup, err = dedupRestarted.Reserve(ctx, "default|v1|ev-1", now.Add(time.Second), now.Add(time.Minute))
	if err != nil || !dup {
		t.Fatalf("restarted dedup store must still deduplicate ev-1: dup=%v err=%v", dup, err)
	}

	// 3. Persistent SQLite CAS on workflow_nodes: 8 concurrent claims -> strictly 1 wins!
	objStore := storage.NewObjectiveStore(db, cipher)
	nodeRec := kernel.WorkflowNodeRecord{
		ObjectiveID: "obj-cas", PlanVersion: 1, NodeID: "step_1",
		TenantID: "default", VerticalID: "v1", Status: kernel.NodePending, UpdatedAt: now,
	}
	if err := objStore.UpsertWorkflowNode(ctx, nodeRec); err != nil {
		t.Fatalf("UpsertWorkflowNode: %v", err)
	}
	var casWinners atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			claimed, cErr := objStore.ClaimWorkflowNodeForRun(ctx, nodeRec)
			if cErr != nil {
				t.Errorf("ClaimWorkflowNodeForRun: %v", cErr)
				return
			}
			if claimed {
				casWinners.Add(1)
			}
		}()
	}
	wg.Wait()
	if casWinners.Load() != 1 {
		t.Fatalf("expected strictly 1 SQLite CAS winner for workflow node, got %d", casWinners.Load())
	}
}

func TestPhase4_ExportEvidence_OODAOperationFallback(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	cfg := config.VerticalConfig{
		TenantID: "default", VerticalID: "ooda-ev", DisplayName: "OODA Ev",
		Governance:  config.GovernanceConfig{Profile: config.ProfileDev},
		OODA:        config.OODAConfig{MaxParallelActions: 2},
		StateLimits: config.StateLimitsConfig{MaxEntities: 32, MaxRecentEvents: 32, MaxEntityBytes: 1024},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 100000, MaxMemoryPages: 64, Timeout: 5 * time.Second,
			MaxDiskBytes: 1 << 20, MaxFiles: 16, MaxFileBytes: 1 << 20,
			MaxStdoutBytes: 64 << 10, MaxStderrBytes: 64 << 10,
		},
		FastPathRules: []config.FastPathRuleConfig{{
			ID: "fp-ev", EventKind: "alert", Expression: "true",
			ActionKind: kernel.ActionKindNativeActuator, Target: "ev-act",
			ParametersTemplate: json.RawMessage(`{"op":"check"}`),
		}},
		Security: config.SecurityConfig{
			AirgapMode: true,
			Network:    config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto:     config.CryptoConfig{AuditMaxFileBytes: 1 << 20, AuditMaxBackups: 3},
			RBAC: config.RBACConfig{
				Bindings: []config.RoleBinding{
					{PrincipalID: "alice", TenantID: "default", VerticalID: "ooda-ev", Role: kernel.RoleOperator},
				},
			},
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{{
					ID: "allow-ev", Effect: kernel.EffectAllow,
					ActionKinds: []kernel.ActionKind{kernel.ActionKindNativeActuator}, Targets: []string{"ev-act"},
				}},
			},
		},
	}
	act := &guardedTestActuator{name: "ev-act"}
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	k, err := runtime.NewBuilder(
		runtime.WithVerticalConfig(cfg),
		runtime.WithStorageDir(t.TempDir()),
		runtime.WithMasterKey(masterKey),
		runtime.WithActuator(act),
		runtime.WithClock(func() time.Time { return now }),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer func() { _ = k.Stop(ctx) }()

	ev := kernel.Event{
		ID: "evt-ooda-evidence-1", TenantID: "default", VerticalID: "ooda-ev",
		Source: "siem", Kind: "alert", Timestamp: now, Payload: json.RawMessage(`{"sev":"high"}`),
	}
	fpOut, _, err := k.ProcessEventSync(ctx, ev, false)
	if err != nil || len(fpOut.ActionResults) != 1 || fpOut.ActionResults[0].Status != kernel.ActionStatusSucceeded {
		t.Fatalf("ProcessEventSync failed: out=%+v err=%v", fpOut, err)
	}

	alice := kernel.Principal{ID: "alice", TenantID: "default", VerticalID: "ooda-ev", Role: kernel.RoleOperator, AuthMethod: "mtls"}
	bundle, err := k.ExportEvidenceBundle(ctx, alice, "evt-ooda-evidence-1")
	if err != nil {
		t.Fatalf("ExportEvidenceBundle OODA fallback failed: %v", err)
	}
	if bundle.ExecutionKind != "ooda_operation" || bundle.EventID != "evt-ooda-evidence-1" || len(bundle.Nodes) != 1 {
		t.Fatalf("unexpected OODA evidence bundle: %+v", bundle)
	}
	if err := runtime.VerifyEvidenceBundle(bundle, []ed25519.PublicKey{k.AuditPublicKey()}); err != nil {
		t.Fatalf("VerifyEvidenceBundle on OODA bundle failed: %v", err)
	}
}
