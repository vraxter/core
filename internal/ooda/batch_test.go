package ooda_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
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
)

type parallelProbeActuator struct {
	name    string
	delay   time.Duration
	inFlight atomic.Int32
	peak    atomic.Int32
	total   atomic.Int32
}

func (a *parallelProbeActuator) Name() string { return a.name }

func (a *parallelProbeActuator) Execute(_ context.Context, dec kernel.PolicyDecision, params json.RawMessage) (json.RawMessage, error) {
	if !dec.Allowed || dec.DecisionID == "" {
		return nil, kernel.ErrDenied
	}
	cur := a.inFlight.Add(1)
	defer a.inFlight.Add(-1)
	for {
		prev := a.peak.Load()
		if cur <= prev || a.peak.CompareAndSwap(prev, cur) {
			break
		}
	}
	time.Sleep(a.delay)
	a.total.Add(1)
	return json.Marshal(map[string]any{"ok": true, "params": json.RawMessage(params)})
}

func TestExecuteBatchBoundedParallelFanOutLimiterAndAuditLineage(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	db, err := storage.Open(ctx, filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	salt, err := db.LoadOrInitSalt(ctx)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := crypto.NewKeyRing(masterKey, salt)
	if err != nil {
		t.Fatal(err)
	}
	defer kr.Close()

	dbAEAD, err := kr.DBFieldAEAD()
	if err != nil {
		t.Fatal(err)
	}
	fc, err := storage.NewFieldCipher(dbAEAD, 1)
	if err != nil {
		t.Fatal(err)
	}
	approvalStore, err := storage.NewApprovalStore(db, fc)
	if err != nil {
		t.Fatal(err)
	}
	jsonlSink, err := audit.OpenJSONLSink(filepath.Join(dir, "audit.jsonl"), 4<<20, 3)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := audit.NewLedger(ctx, db, jsonlSink, kr.AuditSigningKey(), audit.NewRedactor())
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()

	hitlMgr, err := policy.NewHITLManager(approvalStore, nil)
	if err != nil {
		t.Fatal(err)
	}
	gate := policy.NewGate(policy.GateConfig{
		HITL:    hitlMgr,
		Limiter: policy.NewLimiter(nil),
	})

	cfg := config.VerticalConfig{
		TenantID:   "acme",
		VerticalID: "fanout-vertical",
		OODA:       config.OODAConfig{MaxParallelActions: 4},
		Security: config.SecurityConfig{
			AirgapMode: true,
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{
						ID:             "allow-parallel-probe",
						Effect:         kernel.EffectAllow,
						AllowedRoles:   []kernel.Role{kernel.RoleOperator},
						ActionKinds:    []kernel.ActionKind{kernel.ActionKindNativeActuator},
						Targets:        []string{"parallel-probe"},
						MaxConcurrency: 4,
					},
					{
						ID:             "capped-concurrency-probe",
						Effect:         kernel.EffectAllow,
						AllowedRoles:   []kernel.Role{kernel.RoleOperator},
						ActionKinds:    []kernel.ActionKind{kernel.ActionKindNativeActuator},
						Targets:        []string{"capped-probe"},
						MaxConcurrency: 2,
					},
				},
			},
		},
	}
	cfg.Normalize()
	if err := gate.RegisterVertical(cfg); err != nil {
		t.Fatal(err)
	}

	// Reject MaxParallelActions > 32 fail-closed.
	if _, err := ooda.NewExecutionPipeline(ooda.PipelineConfig{
		PolicyGate:         gate,
		AuditLedger:        ledger,
		MaxParallelActions: 33,
	}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for MaxParallelActions=33, got %v", err)
	}

	probe := &parallelProbeActuator{name: "parallel-probe", delay: 40 * time.Millisecond}
	capped := &parallelProbeActuator{name: "capped-probe", delay: 80 * time.Millisecond}
	pipe, err := ooda.NewExecutionPipeline(ooda.PipelineConfig{
		PolicyGate:         gate,
		AuditLedger:        ledger,
		Actuators:          []kernel.Actuator{probe, capped},
		HashAction:         policy.ComputeActionHash,
		AttachEvalContext:  policy.WithEvalContext,
		AcquireConcurrency: gate.AcquireExecutionSlot,
		MaxParallelActions: 4,
	})
	if err != nil {
		t.Fatal(err)
	}

	principal := kernel.Principal{
		ID: "ops-1", TenantID: "acme", VerticalID: "fanout-vertical", Role: kernel.RoleOperator, AuthMethod: "internal_ooda",
	}
	ev := kernel.Event{
		ID:         "evt-root-001",
		TenantID:   "acme",
		VerticalID: "fanout-vertical",
		Source:     "sensor",
		Kind:       "burst",
		Metadata:   map[string]string{"correlation_id": "corr-tree-42"},
	}
	snap := kernel.StateSnapshot{TenantID: "acme", VerticalID: "fanout-vertical"}

	// 1. Dispatch 8 independent proposals under MaxParallelActions=4.
	proposals := make([]kernel.ActionProposal, 8)
	for i := range proposals {
		proposals[i] = kernel.ActionProposal{
			ProposalID: fmt.Sprintf("prop-%02d", i),
			TenantID:   "acme",
			VerticalID: "fanout-vertical",
			Origin:     kernel.OriginFastPath,
			ActionKind: kernel.ActionKindNativeActuator,
			Target:     "parallel-probe",
			Parameters: json.RawMessage(fmt.Sprintf(`{"branch":%d}`, i)),
		}
	}

	results, errs := pipe.ExecuteBatch(ctx, principal, proposals, &ev, &snap)
	if len(results) != 8 || len(errs) != 8 {
		t.Fatalf("expected 8 results/errs, got %d/%d", len(results), len(errs))
	}
	for i := range results {
		if errs[i] != nil || results[i].Status != kernel.ActionStatusSucceeded || results[i].ProposalID != fmt.Sprintf("prop-%02d", i) {
			t.Fatalf("branch %d failed or out-of-order: res=%+v err=%v", i, results[i], errs[i])
		}
	}
	if peak := probe.peak.Load(); peak < 2 || peak > 4 {
		t.Fatalf("expected bounded parallel peak in [2..4], got %d", peak)
	}

	// Verify ParentEventID and CorrelationID lineage across every forensic audit record!
	entries, err := ledger.Query(ctx, kernel.AuditFilter{
		TenantID:      "acme",
		VerticalID:    "fanout-vertical",
		CorrelationID: "corr-tree-42",
	})
	if err != nil {
		t.Fatalf("QueryAudit by CorrelationID: %v", err)
	}
	if len(entries) != 16 { // 8 INTENT + 8 OUTCOME
		t.Fatalf("expected 16 correlated audit entries (8 intent + 8 outcome), got %d", len(entries))
	}
	for _, e := range entries {
		if e.ParentEventID != "evt-root-001" || e.CorrelationID != "corr-tree-42" {
			t.Fatalf("audit lineage mismatch on seq=%d: parent=%q corr=%q", e.Seq, e.ParentEventID, e.CorrelationID)
		}
	}

	// 2. Verify Limiter MaxConcurrency=2 caps in-flight branches even when worker pool is 4!
	cappedProps := make([]kernel.ActionProposal, 4)
	for i := range cappedProps {
		cappedProps[i] = kernel.ActionProposal{
			ProposalID: fmt.Sprintf("cap-%02d", i),
			TenantID:   "acme",
			VerticalID: "fanout-vertical",
			Origin:     kernel.OriginFastPath,
			ActionKind: kernel.ActionKindNativeActuator,
			Target:     "capped-probe",
			Parameters: json.RawMessage(fmt.Sprintf(`{"slot":%d}`, i)),
		}
	}
	capRes, capErrs := pipe.ExecuteBatch(ctx, principal, cappedProps, &ev, &snap)
	if peak := capped.peak.Load(); peak > 2 {
		t.Fatalf("Limiter MaxConcurrency=2 violated: peak concurrency was %d", peak)
	}
	var capSucceeded, capDenied int
	for i := range capRes {
		if capErrs[i] == nil && capRes[i].Status == kernel.ActionStatusSucceeded {
			capSucceeded++
		} else if errors.Is(capErrs[i], kernel.ErrConcurrencyLimit) {
			capDenied++
		}
	}
	if capSucceeded < 2 || capDenied == 0 {
		t.Fatalf("expected >=2 succeeded and >=1 ErrConcurrencyLimit under MaxConcurrency=2, got ok=%d denied=%d", capSucceeded, capDenied)
	}

	rep, err := ledger.Verify(ctx)
	if err != nil || !rep.Valid || !rep.DualSinkConsistent {
		t.Fatalf("dual-sink audit chain verification failed after parallel fan-out: report=%+v err=%v", rep, err)
	}
}
