package ooda_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vraxter/core/internal/ooda"
	"github.com/vraxter/core/internal/policy"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

func TestBoundedProjectorConstantMemoryUnderBurst(t *testing.T) {
	ctx := context.Background()
	proj, err := ooda.NewBoundedProjector(config.StateLimitsConfig{
		MaxEntities:     16,
		MaxRecentEvents: 32,
		MaxEntityBytes:  128,
	})
	if err != nil {
		t.Fatalf("NewBoundedProjector: %v", err)
	}

	snap := kernel.StateSnapshot{TenantID: "acme", VerticalID: "sentinel"}
	oversizedPayload := json.RawMessage(fmt.Sprintf(`{"blob":%q}`, strings.Repeat("X", 4096)))
	baseTime := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	for i := 0; i < 500; i++ {
		ev := kernel.Event{
			ID:         fmt.Sprintf("evt-%04d", i),
			TenantID:   "acme",
			VerticalID: "sentinel",
			Source:     "os-sensor",
			Kind:       "process_exec",
			Timestamp:  baseTime.Add(time.Duration(i) * time.Millisecond),
			Payload:    oversizedPayload,
			Metadata:   map[string]string{"entity_id": fmt.Sprintf("host-%04d", i)},
		}
		prevVersion := snap.Version
		next, err := proj.Project(ctx, snap, ev)
		if err != nil {
			t.Fatalf("Project #%d failed: %v", i, err)
		}
		if snap.Version != prevVersion {
			t.Fatal("Project mutated caller's input StateSnapshot")
		}
		snap = next

		if len(snap.Entities) > 16 {
			t.Fatalf("Entities exceeded MaxEntities=16 at step %d: got %d", i, len(snap.Entities))
		}
		if len(snap.RecentEventIDs) > 32 {
			t.Fatalf("RecentEventIDs exceeded MaxRecentEvents=32 at step %d: got %d", i, len(snap.RecentEventIDs))
		}
	}

	if snap.Version != 500 || snap.Counters["total_events"] != 500 || snap.Counters["kind:process_exec"] != 500 {
		t.Fatalf("unexpected final counters: version=%d counters=%+v", snap.Version, snap.Counters)
	}
	if _, stillHasOldest := snap.Entities["host-0000"]; stillHasOldest {
		t.Fatal("FIFO eviction failed: oldest entity host-0000 was not evicted")
	}
	if _, hasNewest := snap.Entities["host-0499"]; !hasNewest {
		t.Fatal("newest entity host-0499 missing from snapshot")
	}
	for k, raw := range snap.Entities {
		if len(raw) > 128 {
			t.Fatalf("entity %q exceeded MaxEntityBytes=128: got %d bytes", k, len(raw))
		}
		if !json.Valid(raw) {
			t.Fatalf("truncated entity %q is not valid JSON: %s", k, string(raw))
		}
	}
}

func TestRuleEngineFastPathActionsAndCognitiveEscalation(t *testing.T) {
	ctx := context.Background()
	engine := ooda.NewRuleEngine()

	rules := []config.FastPathRuleConfig{
		{
			ID:                "contain-critical-exec",
			EventKind:         "process_exec",
			Expression:        `event.payload.severity == "critical" && state.counters["total_events"] >= 1`,
			ActionKind:        kernel.ActionKindWASMSkill,
			Target:            "quarantine-process",
			SecretRefs:        []string{"EDR_TOKEN"},
			EscalateCognitive: true,
			Priority:          100,
		},
		{
			ID:                "escalate-medium-anomaly",
			EventKind:         "process_exec",
			Expression:        `event.payload.severity == "medium"`,
			EscalateCognitive: true,
			Priority:          50,
		},
	}
	if err := engine.RegisterVertical("acme", "sentinel", rules); err != nil {
		t.Fatalf("RegisterVertical: %v", err)
	}

	snap := kernel.StateSnapshot{
		TenantID:   "acme",
		VerticalID: "sentinel",
		Version:    1,
		Counters:   map[string]int64{"total_events": 1},
	}

	// 1. Critical event triggers immediate fast-path proposal AND parallel cognitive escalation.
	critEv := kernel.Event{
		ID:         "evt-1",
		TenantID:   "acme",
		VerticalID: "sentinel",
		Source:     "edr",
		Kind:       "process_exec",
		Timestamp:  time.Now().UTC(),
		Payload:    json.RawMessage(`{"severity":"critical","pid":1337}`),
	}
	res, err := engine.Evaluate(ctx, critEv, snap)
	if err != nil {
		t.Fatalf("Evaluate critical event: %v", err)
	}
	if len(res.Proposals) != 1 || res.Proposals[0].Origin != kernel.OriginFastPath || res.Proposals[0].Target != "quarantine-process" {
		t.Fatalf("expected 1 fast_path proposal for quarantine-process, got %+v", res.Proposals)
	}
	if !res.EscalateCognitive || len(res.EscalationReasons) != 1 || res.EscalationReasons[0] != "contain-critical-exec" {
		t.Fatalf("expected parallel cognitive escalation, got %+v", res)
	}

	// 2. Medium event escalates to cognitive without emitting an immediate action.
	medEv := critEv
	medEv.ID = "evt-2"
	medEv.Payload = json.RawMessage(`{"severity":"medium","pid":42}`)
	resMed, err := engine.Evaluate(ctx, medEv, snap)
	if err != nil {
		t.Fatalf("Evaluate medium event: %v", err)
	}
	if len(resMed.Proposals) != 0 || !resMed.EscalateCognitive {
		t.Fatalf("expected 0 proposals and EscalateCognitive=true, got %+v", resMed)
	}

	// 3. Multi-tenant isolation: identical critical event for tenant "globex" does NOT match acme rules.
	globexEv := critEv
	globexEv.TenantID = "globex"
	resGlobex, err := engine.Evaluate(ctx, globexEv, snap)
	if err != nil {
		t.Fatalf("Evaluate globex event: %v", err)
	}
	if len(resGlobex.Proposals) != 0 || resGlobex.EscalateCognitive {
		t.Fatalf("cross-tenant rules must never match globex event, got %+v", resGlobex)
	}

	// 4. Invalid non-boolean CEL fails closed at registration.
	if err := engine.RegisterVertical("acme", "broken", []config.FastPathRuleConfig{
		{ID: "bad", EventKind: "x", Expression: `1 + 2`, EscalateCognitive: true},
	}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("non-boolean CEL must fail with ErrInvalidConfig, got %v", err)
	}
}

func TestFastPathSubMillisecondLatency(t *testing.T) {
	ctx := context.Background()
	proj, ruleEngine, gate, op, ev, snap := setupFastPathBench(t)

	const iterations = 200
	start := time.Now()
	for i := 0; i < iterations; i++ {
		nextSnap, err := proj.Project(ctx, snap, ev)
		if err != nil {
			t.Fatal(err)
		}
		fp, err := ruleEngine.Evaluate(ctx, ev, nextSnap)
		if err != nil || len(fp.Proposals) != 1 {
			t.Fatalf("RuleEngine.Evaluate failed: fp=%+v err=%v", fp, err)
		}
		evalCtx := policy.WithEvalContext(ctx, &ev, &nextSnap)
		dec, err := gate.Evaluate(evalCtx, op, fp.Proposals[0], "")
		if err != nil || !dec.Allowed {
			t.Fatalf("PolicyGate.Evaluate failed: dec=%+v err=%v", dec, err)
		}
	}
	avg := time.Since(start) / iterations
	t.Logf("Fast-Path full pipeline (Orient + CEL RuleEngine + CEL PolicyGate) avg latency: %v/op", avg)
	if avg >= time.Millisecond {
		t.Fatalf("Fast-Path average latency %v exceeded 1ms SLO", avg)
	}
}

func BenchmarkFastPathCELAndPolicyGate(b *testing.B) {
	ctx := context.Background()
	proj, ruleEngine, gate, op, ev, snap := setupFastPathBench(b)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		nextSnap, err := proj.Project(ctx, snap, ev)
		if err != nil {
			b.Fatal(err)
		}
		fp, err := ruleEngine.Evaluate(ctx, ev, nextSnap)
		if err != nil || len(fp.Proposals) != 1 {
			b.Fatalf("RuleEngine failed: %v", err)
		}
		evalCtx := policy.WithEvalContext(ctx, &ev, &nextSnap)
		dec, err := gate.Evaluate(evalCtx, op, fp.Proposals[0], "")
		if err != nil || !dec.Allowed {
			b.Fatalf("PolicyGate failed: %v", err)
		}
	}
}

func setupFastPathBench(tb testing.TB) (
	*ooda.BoundedProjector,
	*ooda.RuleEngine,
	*policy.Gate,
	kernel.Principal,
	kernel.Event,
	kernel.StateSnapshot,
) {
	tb.Helper()
	proj, err := ooda.NewBoundedProjector(config.StateLimitsConfig{
		MaxEntities: 64, MaxRecentEvents: 64, MaxEntityBytes: 512,
	})
	if err != nil {
		tb.Fatal(err)
	}
	re := ooda.NewRuleEngine()
	if err := re.RegisterVertical("acme", "sentinel", []config.FastPathRuleConfig{
		{
			ID:         "block-c2",
			EventKind:  "net_beacon",
			Expression: `event.payload.confidence >= 90 && state.counters["total_events"] >= 1`,
			ActionKind: kernel.ActionKindWASMSkill,
			Target:     "drop-egress",
			Priority:   100,
		},
	}); err != nil {
		tb.Fatal(err)
	}

	gate := policy.NewGate(policy.GateConfig{})
	cfg := config.VerticalConfig{
		TenantID:   "acme",
		VerticalID: "sentinel",
		Security: config.SecurityConfig{
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{
						ID:            "allow-drop-egress",
						Effect:        kernel.EffectAllow,
						AllowedRoles:  []kernel.Role{kernel.RoleOperator},
						ActionKinds:   []kernel.ActionKind{kernel.ActionKindWASMSkill},
						Targets:       []string{"drop-egress"},
						CELExpression: `proposal.parameters.confidence >= 90 && event.kind == "net_beacon"`,
					},
				},
			},
		},
	}
	if err := gate.RegisterVertical(cfg); err != nil {
		tb.Fatal(err)
	}
	op := kernel.Principal{ID: "sentinel-bot", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
	ev := kernel.Event{
		ID:         "01937000-0000-7000-8000-000000000123",
		TenantID:   "acme",
		VerticalID: "sentinel",
		Source:     "ebpf-sensor",
		Kind:       "net_beacon",
		Timestamp:  time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC),
		Payload:    json.RawMessage(`{"confidence":95,"dst":"198.51.100.10"}`),
		Metadata:   map[string]string{"entity_id": "host-01"},
	}
	snap := kernel.StateSnapshot{
		TenantID:   "acme",
		VerticalID: "sentinel",
		Version:    1,
		Counters:   map[string]int64{"total_events": 1},
	}
	return proj, re, gate, op, ev, snap
}
