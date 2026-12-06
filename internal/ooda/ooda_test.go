package ooda_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vraxter/core/internal/llm"
	"github.com/vraxter/core/internal/ooda"
	"github.com/vraxter/core/internal/policy"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type stubAuditLedger struct {
	mu            sync.Mutex
	failOnKind    kernel.AuditEventKind
	entries       []kernel.AuditEntry
}

func (s *stubAuditLedger) Append(_ context.Context, in kernel.AuditEntryInput) (kernel.AuditEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failOnKind != "" && in.Kind == s.failOnKind {
		return kernel.AuditEntry{}, io.ErrShortWrite
	}
	e := kernel.AuditEntry{
		Seq:        uint64(len(s.entries) + 1),
		TenantID:   in.TenantID,
		VerticalID: in.VerticalID,
		Kind:       in.Kind,
		DecisionID: in.DecisionID,
		Summary:    in.Summary,
	}
	s.entries = append(s.entries, e)
	return e, nil
}

func (s *stubAuditLedger) Query(context.Context, kernel.AuditFilter) ([]kernel.AuditEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]kernel.AuditEntry(nil), s.entries...), nil
}

func (s *stubAuditLedger) Verify(context.Context) (kernel.VerificationReport, error) {
	return kernel.VerificationReport{Valid: true}, nil
}

type countingExecutor struct {
	calls atomic.Int32
}

func (e *countingExecutor) Kind() kernel.ActionKind { return kernel.ActionKindWASMSkill }

func (e *countingExecutor) Execute(_ context.Context, dec kernel.PolicyDecision, prop kernel.ActionProposal) (kernel.ActionResult, error) {
	e.calls.Add(1)
	return kernel.ActionResult{
		ProposalID:  prop.ProposalID,
		DecisionID:  dec.DecisionID,
		Status:      kernel.ActionStatusSucceeded,
		Output:      json.RawMessage(`{"executed":true}`),
		CompletedAt: time.Now().UTC(),
	}, nil
}

type countingActuator struct {
	name  string
	calls atomic.Int32
}

func (a *countingActuator) Name() string { return a.name }

func (a *countingActuator) Execute(_ context.Context, _ kernel.PolicyDecision, _ json.RawMessage) (json.RawMessage, error) {
	a.calls.Add(1)
	return json.RawMessage(`{"actuated":true}`), nil
}

type stubDecider struct {
	fn func(context.Context, kernel.CognitiveRequest) (kernel.CognitiveResponse, error)
}

func (d stubDecider) Decide(ctx context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	return d.fn(ctx, req)
}

type oneShotEventSource struct {
	events []kernel.Event
}

func (s *oneShotEventSource) Name() string       { return "test-source" }
func (s *oneShotEventSource) TenantID() string   { return "acme" }
func (s *oneShotEventSource) VerticalID() string { return "sentinel" }
func (s *oneShotEventSource) Start(ctx context.Context, emit func(kernel.Event) error) error {
	for _, ev := range s.events {
		if err := emit(ev); err != nil {
			return err
		}
	}
	<-ctx.Done()
	return nil
}

func TestAdversarialAuditFailClosedAbortsBeforeAnyExecution(t *testing.T) {
	ctx := context.Background()
	gate := policy.NewGate(policy.GateConfig{})
	cfg := config.VerticalConfig{
		TenantID:   "acme",
		VerticalID: "sentinel",
		Security: config.SecurityConfig{
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{
						ID:          "allow-all-test-targets",
						Effect:      kernel.EffectAllow,
						ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill, kernel.ActionKindNativeActuator},
						Targets:     []string{"wasm-skill", "native-act"},
					},
				},
			},
		},
	}
	if err := gate.RegisterVertical(cfg); err != nil {
		t.Fatal(err)
	}

	failingAudit := &stubAuditLedger{failOnKind: kernel.AuditActionIntent}
	wasmExec := &countingExecutor{}
	nativeAct := &countingActuator{name: "native-act"}

	pipeline, err := ooda.NewExecutionPipeline(ooda.PipelineConfig{
		PolicyGate:   gate,
		AuditLedger:  failingAudit,
		WASMExecutor: wasmExec,
		Actuators:    []kernel.Actuator{nativeAct},
		HashAction:   policy.ComputeActionHash,
	})
	if err != nil {
		t.Fatal(err)
	}

	op := kernel.Principal{ID: "ops-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}

	// 1. WASM skill MUST NOT execute when AUDIT_ACTION_INTENT fails.
	wasmProp := kernel.ActionProposal{
		ProposalID: "p-wasm", TenantID: "acme", VerticalID: "sentinel", EventID: "e-1",
		Origin: kernel.OriginFastPath, ActionKind: kernel.ActionKindWASMSkill,
		Target: "wasm-skill", Parameters: json.RawMessage(`{}`),
	}
	resWasm, err := pipeline.ExecuteProposal(ctx, op, wasmProp, nil, nil)
	if !errors.Is(err, kernel.ErrAuditFailure) || resWasm.Status != kernel.ActionStatusAborted {
		t.Fatalf("WASM proposal must abort fail-closed with ErrAuditFailure, got res=%+v err=%v", resWasm, err)
	}

	// 2. Native Actuator MUST NOT execute when AUDIT_ACTION_INTENT fails.
	actProp := kernel.ActionProposal{
		ProposalID: "p-act", TenantID: "acme", VerticalID: "sentinel", EventID: "e-2",
		Origin: kernel.OriginFastPath, ActionKind: kernel.ActionKindNativeActuator,
		Target: "native-act", Parameters: json.RawMessage(`{}`),
	}
	resAct, err := pipeline.ExecuteProposal(ctx, op, actProp, nil, nil)
	if !errors.Is(err, kernel.ErrAuditFailure) || resAct.Status != kernel.ActionStatusAborted {
		t.Fatalf("Actuator proposal must abort fail-closed with ErrAuditFailure, got res=%+v err=%v", resAct, err)
	}

	if wasmExec.calls.Load() != 0 || nativeAct.calls.Load() != 0 {
		t.Fatalf("FAIL-CLOSED VIOLATION: executors ran despite AuditLedger failure! wasm=%d native=%d", wasmExec.calls.Load(), nativeAct.calls.Load())
	}
}

func TestAdversarialCognitiveFailureNeverDegradesFastPath(t *testing.T) {
	ctx := context.Background()

	gate := policy.NewGate(policy.GateConfig{})
	cfg := config.VerticalConfig{
		TenantID:   "acme",
		VerticalID: "sentinel",
		Security: config.SecurityConfig{
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{
						ID:          "allow-fast-contain",
						Effect:      kernel.EffectAllow,
						ActionKinds: []kernel.ActionKind{kernel.ActionKindNativeActuator},
						Targets:     []string{"fast-contain"},
					},
				},
			},
		},
	}
	if err := gate.RegisterVertical(cfg); err != nil {
		t.Fatal(err)
	}

	auditStub := &stubAuditLedger{}
	fastAct := &countingActuator{name: "fast-contain"}
	pipeline, err := ooda.NewExecutionPipeline(ooda.PipelineConfig{
		PolicyGate:  gate,
		AuditLedger: auditStub,
		Actuators:   []kernel.Actuator{fastAct},
		HashAction:  policy.ComputeActionHash,
	})
	if err != nil {
		t.Fatal(err)
	}

	proj, err := ooda.NewBoundedProjector(config.StateLimitsConfig{MaxEntities: 32, MaxRecentEvents: 32, MaxEntityBytes: 512})
	if err != nil {
		t.Fatal(err)
	}
	re := ooda.NewRuleEngine()
	if err := re.RegisterVertical("acme", "sentinel", []config.FastPathRuleConfig{
		{
			ID:                 "contain-and-escalate",
			EventKind:          "intrusion",
			Expression:         `event.payload.critical == true`,
			ActionKind:         kernel.ActionKindNativeActuator,
			Target:             "fast-contain",
			ParametersTemplate: json.RawMessage(`{"action":"contain"}`),
			EscalateCognitive:  true,
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Guarded decider with a broken LLM that opens CircuitBreaker after 2 failures AND small TokenBudget.
	budget, _ := llm.NewTokenBudget(llm.BudgetConfig{MaxTokensPerCycle: 100, WindowTokenBudget: 200, WindowDuration: time.Minute}, nil)
	breaker := llm.NewCircuitBreaker(config.CircuitBreakerConfig{FailureThreshold: 2, ResetTimeout: time.Minute, MaxRetries: 0}, nil)
	brokenDecider, _ := llm.NewGuardedDecider("vllm", stubDecider{
		fn: func(context.Context, kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
			return kernel.CognitiveResponse{}, errors.New("vLLM GPU OOM 500")
		},
	}, budget, breaker)

	router, err := ooda.NewDualPathRouter(proj, re, pipeline)
	if err != nil {
		t.Fatal(err)
	}
	router.SetCognitiveRoute("acme", "sentinel", ooda.CognitiveRoute{
		Decider:   brokenDecider,
		MaxTokens: 100,
	})

	engine, err := ooda.NewEngine(router, ooda.EngineConfig{FastQueueSize: 32, SlowQueueSize: 16, FastWorkers: 2, SlowWorkers: 1})
	if err != nil {
		t.Fatal(err)
	}

	// Process 10 critical events: CircuitBreaker opens on cognitive side, yet ALL 10 Fast-Path actions succeed!
	for i := 0; i < 10; i++ {
		ev := kernel.Event{
			ID: fmt.Sprintf("evt-%d", i), TenantID: "acme", VerticalID: "sentinel",
			Source: "edr", Kind: "intrusion", Timestamp: time.Now().UTC(),
			Payload: json.RawMessage(`{"critical":true}`),
		}
		fpOut, _, cogErr := engine.ProcessEventSync(ctx, ev, true)
		if len(fpOut.ActionResults) != 1 || fpOut.ActionResults[0].Status != kernel.ActionStatusSucceeded {
			t.Fatalf("Fast-Path degraded on event %d: out=%+v", i, fpOut)
		}
		if i >= 2 && !errors.Is(cogErr, kernel.ErrCircuitOpen) {
			t.Fatalf("expected cognitive CircuitBreaker Open on event %d, got %v", i, cogErr)
		}
	}

	if fastAct.calls.Load() != 10 {
		t.Fatalf("expected all 10 deterministic Fast-Path executions to succeed, got %d", fastAct.calls.Load())
	}
	if breaker.State("acme", "sentinel", "vllm") != llm.CircuitOpen {
		t.Fatalf("expected cognitive breaker Open, got %s", breaker.State("acme", "sentinel", "vllm"))
	}
}

func TestEngineEventSourceAndGracefulShutdown(t *testing.T) {
	ctx := context.Background()
	gate := policy.NewGate(policy.GateConfig{})
	if err := gate.RegisterVertical(config.VerticalConfig{
		TenantID: "acme", VerticalID: "sentinel",
		Security: config.SecurityConfig{
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{ID: "allow-act", Effect: kernel.EffectAllow, ActionKinds: []kernel.ActionKind{kernel.ActionKindNativeActuator}, Targets: []string{"echo-act"}},
				},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	act := &countingActuator{name: "echo-act"}
	pipeline, _ := ooda.NewExecutionPipeline(ooda.PipelineConfig{
		PolicyGate: gate, AuditLedger: &stubAuditLedger{}, Actuators: []kernel.Actuator{act},
	})
	proj, _ := ooda.NewBoundedProjector(config.StateLimitsConfig{MaxEntities: 16, MaxRecentEvents: 16, MaxEntityBytes: 256})
	re := ooda.NewRuleEngine()
	_ = re.RegisterVertical("acme", "sentinel", []config.FastPathRuleConfig{
		{ID: "r1", EventKind: "ping", Expression: `true`, ActionKind: kernel.ActionKindNativeActuator, Target: "echo-act", ParametersTemplate: json.RawMessage(`{"ping":true}`)},
	})
	router, _ := ooda.NewDualPathRouter(proj, re, pipeline)
	engine, _ := ooda.NewEngine(router, ooda.EngineConfig{FastQueueSize: 16, SlowQueueSize: 8, FastWorkers: 2, SlowWorkers: 1})

	var events []kernel.Event
	for i := 0; i < 5; i++ {
		events = append(events, kernel.Event{
			ID: fmt.Sprintf("ping-%d", i), TenantID: "acme", VerticalID: "sentinel",
			Source: "test-source", Kind: "ping", Timestamp: time.Now().UTC(),
			Payload: json.RawMessage(`{}`),
		})
	}
	if err := engine.RegisterEventSource(&oneShotEventSource{events: events}); err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(ctx); err != nil {
		t.Fatalf("Engine.Start: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for act.calls.Load() < 5 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	stopCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := engine.Stop(stopCtx); err != nil {
		t.Fatalf("Engine.Stop: %v", err)
	}
	if act.calls.Load() != 5 {
		t.Fatalf("expected 5 processed events before graceful shutdown, got %d", act.calls.Load())
	}
}
