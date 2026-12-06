package ooda_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vraxter/core/internal/audit"
	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/llm"
	"github.com/vraxter/core/internal/ooda"
	"github.com/vraxter/core/internal/policy"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type stubConverseDecider struct {
	mu            sync.Mutex
	calls         int
	lastCatalog   []kernel.TargetSpec
	lastSpecs     []kernel.SpecialistProfile
	lastSynth     []kernel.ActionResult
	planProposals []kernel.ActionProposal
}

func (d *stubConverseDecider) Decide(_ context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls++
	if len(req.SynthesisResults) > 0 {
		d.lastSynth = slices.Clone(req.SynthesisResults)
		return kernel.CognitiveResponse{
			Provider:         "mock-vllm",
			Model:            "qwen-local",
			AssistantMessage: "Consolidated audit: all 2 endpoints verified healthy and certificates valid; 1 remediation parked for HITL approval.",
			Usage:            kernel.TokenUsage{PromptTokens: 40, CompletionTokens: 25, TotalTokens: 65},
		}, nil
	}
	d.lastCatalog = slices.Clone(req.AvailableTargets)
	d.lastSpecs = slices.Clone(req.Specialists)
	props := make([]kernel.ActionProposal, len(d.planProposals))
	for i, p := range d.planProposals {
		cp := p.Clone()
		cp.EventID = req.Event.ID
		props[i] = cp
	}
	return kernel.CognitiveResponse{
		Provider:          "mock-vllm",
		Model:             "qwen-local",
		Proposals:         props,
		AssistantMessage:  "Planned endpoint and certificate inspection plus remediation.",
		RequiresSynthesis: true,
		Usage:             kernel.TokenUsage{PromptTokens: 80, CompletionTokens: 40, TotalTokens: 120},
	}, nil
}

type countingNativeActuator struct {
	name  string
	calls atomic.Int32
}

func (a *countingNativeActuator) Name() string { return a.name }
func (a *countingNativeActuator) Execute(_ context.Context, dec kernel.PolicyDecision, params json.RawMessage) (json.RawMessage, error) {
	if !dec.Allowed {
		return nil, kernel.ErrDenied
	}
	a.calls.Add(1)
	time.Sleep(15 * time.Millisecond)
	return json.Marshal(map[string]any{"target": a.name, "ok": true, "params": json.RawMessage(params)})
}

func TestConverseStreamLiveTraceabilitySynthesisAndPlanFirstGate(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	db, err := storage.Open(ctx, filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	salt, _ := db.LoadOrInitSalt(ctx)
	kr, _ := crypto.NewKeyRing(masterKey, salt)
	defer kr.Close()
	aead, _ := kr.DBFieldAEAD()
	fc, _ := storage.NewFieldCipher(aead, 1)
	approvalStore, _ := storage.NewApprovalStore(db, fc)
	redactor := audit.NewRedactor()
	sessionStore, _ := storage.NewSessionStore(storage.SessionStoreConfig{DB: db, Cipher: fc, Redact: redactor.RedactString})
	planStore, _ := storage.NewPlanStore(db, fc, nil)
	jsonlSink, _ := audit.OpenJSONLSink(filepath.Join(dir, "audit.jsonl"), 4<<20, 3)
	ledger, _ := audit.NewLedger(ctx, db, jsonlSink, kr.AuditSigningKey(), redactor)
	defer ledger.Close()

	hitlMgr, _ := policy.NewHITLManager(approvalStore, nil)
	gate := policy.NewGate(policy.GateConfig{HITL: hitlMgr, Limiter: policy.NewLimiter(nil)})
	cfg := config.VerticalConfig{
		TenantID: "acme", VerticalID: "sec-ops",
		OODA:        config.OODAConfig{MaxParallelActions: 4},
		StateLimits: config.StateLimitsConfig{MaxEntities: 32, MaxRecentEvents: 32, MaxEntityBytes: 1024},
		Security: config.SecurityConfig{
			AirgapMode: true,
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{
						ID: "allow-read-checks", Effect: kernel.EffectAllow,
						AllowedRoles: []kernel.Role{kernel.RoleOperator},
						ActionKinds:  []kernel.ActionKind{kernel.ActionKindNativeActuator},
						Targets:      []string{"audit-endpoints", "verify-certs"},
					},
					{
						ID: "hitl-remediate", Effect: kernel.EffectRequireApproval,
						AllowedRoles:       []kernel.Role{kernel.RoleOperator},
						ActionKinds:        []kernel.ActionKind{kernel.ActionKindNativeActuator},
						Targets:            []string{"rotate-cert"},
						RequireApprovalTTL: 5 * time.Minute,
					},
				},
			},
		},
	}
	cfg.Normalize()
	if err := gate.RegisterVertical(cfg); err != nil {
		t.Fatal(err)
	}

	actEndpoints := &countingNativeActuator{name: "audit-endpoints"}
	actCerts := &countingNativeActuator{name: "verify-certs"}
	actRotate := &countingNativeActuator{name: "rotate-cert"}

	projector, _ := ooda.NewBoundedProjector(cfg.StateLimits)
	rules := ooda.NewRuleEngine()
	pipe, _ := ooda.NewExecutionPipeline(ooda.PipelineConfig{
		PolicyGate: gate, AuditLedger: ledger,
		Actuators:          []kernel.Actuator{actEndpoints, actCerts, actRotate},
		HashAction:         policy.ComputeActionHash,
		AttachEvalContext:  policy.WithEvalContext,
		AcquireConcurrency: gate.AcquireExecutionSlot,
		MaxParallelActions: 4,
	})
	router, _ := ooda.NewDualPathRouter(projector, rules, pipe)
	router.SetSessionStore(sessionStore)

	rawDecider := &stubConverseDecider{
		planProposals: []kernel.ActionProposal{
			{ProposalID: "p-1", TenantID: "acme", VerticalID: "sec-ops", Origin: kernel.OriginCognitive, ActionKind: kernel.ActionKindNativeActuator, Target: "audit-endpoints", Parameters: json.RawMessage(`{"scope":"prod"}`), Rationale: "check endpoint health"},
			{ProposalID: "p-2", TenantID: "acme", VerticalID: "sec-ops", Origin: kernel.OriginCognitive, ActionKind: kernel.ActionKindNativeActuator, Target: "verify-certs", Parameters: json.RawMessage(`{"scope":"prod"}`), Rationale: "verify TLS certificates"},
			{ProposalID: "p-3", TenantID: "acme", VerticalID: "sec-ops", Origin: kernel.OriginCognitive, ActionKind: kernel.ActionKindNativeActuator, Target: "rotate-cert", Parameters: json.RawMessage(`{"host":"edge-01"}`), Rationale: "remediate expiring cert"},
		},
	}
	budget, _ := llm.NewTokenBudget(llm.BudgetConfig{MaxTokensPerCycle: 512, WindowTokenBudget: 10_000, WindowDuration: time.Hour}, nil)
	guarded, _ := llm.NewGuardedDecider("mock-vllm", rawDecider, budget, nil)

	ce, err := ooda.NewConverseEngine(ooda.ConverseConfig{
		Router: router, Pipeline: pipe, Sessions: sessionStore, Plans: planStore, Audit: ledger,
		Decider: guarded, MaxTokens: 512,
		Catalog: func(context.Context, string, string) ([]kernel.TargetSpec, []kernel.SpecialistProfile) {
			return []kernel.TargetSpec{
					{ActionKind: kernel.ActionKindNativeActuator, Target: "audit-endpoints", Description: "Audit endpoints"},
					{ActionKind: kernel.ActionKindNativeActuator, Target: "verify-certs", Description: "Verify certs"},
					{ActionKind: kernel.ActionKindNativeActuator, Target: "rotate-cert", Description: "Rotate cert"},
				}, []kernel.SpecialistProfile{
					{ID: "tls-specialist", Name: "TLS Specialist", Description: "Cert auditing", Targets: []string{"verify-certs", "rotate-cert"}},
				}
		},
		PredictHITL: gate.PredictRequiresHITL,
		GetApproval: gate.GetApproval,
		HashPlan:          storage.ComputePlanHash,
		HashExecutionPlan: storage.ComputeExecutionPlanHash,
	})
	if err != nil {
		t.Fatal(err)
	}

	op := kernel.Principal{ID: "uid:1000", TenantID: "acme", VerticalID: "sec-ops", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}

	// 1. Auto mode: verify exact live stream sequence + parallel execution + HITL parking + synthesis within shared TokenBudget!
	var stages []kernel.ConverseStage
	resp, err := ce.ConverseStream(ctx, kernel.ConverseRequest{
		TenantID: "acme", VerticalID: "sec-ops", Principal: op, Role: op.Role,
		Message:  "Auditá el estado de los endpoints y verificá certificados",
		PlanMode: kernel.PlanModeAuto,
	}, func(ev kernel.ConverseProgressEvent) {
		stages = append(stages, ev.Stage)
	})
	if err != nil {
		t.Fatalf("ConverseStream auto failed: %v", err)
	}
	for _, want := range []kernel.ConverseStage{
		kernel.StageResolvingIntent, kernel.StagePlanReady,
		kernel.StageStepStarted, kernel.StageStepCompleted, kernel.StageAwaitingHITL,
		kernel.StageSynthesizing, kernel.StageCompleted,
	} {
		if !slices.Contains(stages, want) {
			t.Fatalf("missing stage %s in emitted sequence %v", want, stages)
		}
	}
	if stages[0] != kernel.StageResolvingIntent || stages[1] != kernel.StagePlanReady || stages[len(stages)-1] != kernel.StageCompleted {
		t.Fatalf("invalid stage ordering: %v", stages)
	}
	if len(resp.ExecutedActions) != 2 || len(resp.PendingApprovals) != 1 || !strings.Contains(resp.AssistantMessage, "Consolidated audit") {
		t.Fatalf("unexpected ConverseResponse: exec=%d pending=%d msg=%q", len(resp.ExecutedActions), len(resp.PendingApprovals), resp.AssistantMessage)
	}
	if actEndpoints.calls.Load() != 1 || actCerts.calls.Load() != 1 || actRotate.calls.Load() != 0 {
		t.Fatalf("unexpected actuator call counts: endpoints=%d certs=%d rotate=%d", actEndpoints.calls.Load(), actCerts.calls.Load(), actRotate.calls.Load())
	}
	if len(rawDecider.lastCatalog) != 3 || len(rawDecider.lastSpecs) != 1 || len(rawDecider.lastSynth) != 2 {
		t.Fatalf("decider did not receive catalog/specialists/synthesis results properly")
	}

	// 2. PlanFirst mode: pauses with 0 executions, persists plan, detects plan_hash tamper, executes on ResolvePlan(approved=true)!
	actEndpoints.calls.Store(0)
	actCerts.calls.Store(0)
	var pfStages []kernel.ConverseStage
	pfResp, err := ce.ConverseStream(ctx, kernel.ConverseRequest{
		TenantID: "acme", VerticalID: "sec-ops", SessionID: resp.SessionID, Principal: op, Role: op.Role,
		Message: "Repetí auditoría con confirmación previa", PlanMode: kernel.PlanModePlanFirst,
	}, func(ev kernel.ConverseProgressEvent) {
		pfStages = append(pfStages, ev.Stage)
	})
	if err != nil {
		t.Fatalf("ConverseStream plan_first failed: %v", err)
	}
	if pfResp.Plan == nil || pfResp.Plan.Status != kernel.PlanStatusPendingConfirmation || pfResp.Plan.PlanHash == "" {
		t.Fatalf("expected pending ExecutionPlan with PlanHash, got %+v", pfResp.Plan)
	}
	if !slices.Contains(pfStages, kernel.StageAwaitingPlanApproval) || actEndpoints.calls.Load() != 0 || actCerts.calls.Load() != 0 {
		t.Fatalf("plan_first MUST pause with 0 executions; stages=%v calls=%d/%d", pfStages, actEndpoints.calls.Load(), actCerts.calls.Load())
	}

	// Tamper stored plan_hash in SQLite -> ResolvePlan MUST reject with ErrPlanTampered!
	origHash := pfResp.Plan.PlanHash
	_, _ = db.SQL().ExecContext(ctx, `UPDATE execution_plans SET plan_hash = ? WHERE plan_id = ?`, "deadbeef", pfResp.Plan.PlanID)
	if _, err := ce.ResolvePlan(ctx, kernel.ResolvePlanRequest{
		TenantID: "acme", VerticalID: "sec-ops", SessionID: resp.SessionID, PlanID: pfResp.Plan.PlanID,
		Principal: op, Role: op.Role, Approved: true,
	}, nil); !errors.Is(err, kernel.ErrPlanTampered) {
		t.Fatalf("tampered plan_hash MUST return ErrPlanTampered, got %v", err)
	}

	// Restore valid hash, verify uninvited user is rejected, then approve as owner!
	_, _ = db.SQL().ExecContext(ctx, `UPDATE execution_plans SET plan_hash = ? WHERE plan_id = ?`, origHash, pfResp.Plan.PlanID)
	uninvited := kernel.Principal{ID: "uid:9999", TenantID: "acme", VerticalID: "sec-ops", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	if _, err := ce.ResolvePlan(ctx, kernel.ResolvePlanRequest{
		TenantID: "acme", VerticalID: "sec-ops", SessionID: resp.SessionID, PlanID: pfResp.Plan.PlanID,
		Principal: uninvited, Role: uninvited.Role, Approved: true,
	}, nil); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("uninvited ResolvePlan must fail with ErrPermissionDenied, got %v", err)
	}

	resResp, err := ce.ResolvePlan(ctx, kernel.ResolvePlanRequest{
		TenantID: "acme", VerticalID: "sec-ops", SessionID: resp.SessionID, PlanID: pfResp.Plan.PlanID,
		Principal: op, Role: op.Role, Approved: true,
	}, nil)
	if err != nil || len(resResp.ExecutedActions) != 2 || actEndpoints.calls.Load() != 1 || actCerts.calls.Load() != 1 {
		t.Fatalf("approved ResolvePlan failed: resp=%+v err=%v", resResp, err)
	}
}
