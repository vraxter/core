package ooda

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type mockPlanStore struct {
	mu          sync.Mutex
	plans       map[string]kernel.ExecutionPlan
	saveErr     error
	resolveErr  error
	markExecErr error
	markExecCnt int
}

func newMockPlanStore() *mockPlanStore {
	return &mockPlanStore{plans: make(map[string]kernel.ExecutionPlan)}
}

func (s *mockPlanStore) SavePlan(_ context.Context, _ kernel.Principal, plan kernel.ExecutionPlan) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saveErr != nil {
		return s.saveErr
	}
	s.plans[plan.PlanID] = plan
	return nil
}

func (s *mockPlanStore) GetPlan(_ context.Context, _ kernel.Principal, _, planID string) (kernel.ExecutionPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.plans[planID]
	if !ok {
		return kernel.ExecutionPlan{}, kernel.ErrPlanNotFound
	}
	return p, nil
}

func (s *mockPlanStore) ResolvePlan(_ context.Context, actor kernel.Principal, _, planID string, approved bool) (kernel.ExecutionPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resolveErr != nil {
		return kernel.ExecutionPlan{}, s.resolveErr
	}
	p, ok := s.plans[planID]
	if !ok {
		return kernel.ExecutionPlan{}, kernel.ErrPlanNotFound
	}
	if p.Status != kernel.PlanStatusPendingConfirmation {
		return kernel.ExecutionPlan{}, kernel.ErrPlanAlreadyResolved
	}
	if approved {
		p.Status = kernel.PlanStatusApproved
	} else {
		p.Status = kernel.PlanStatusRejected
	}
	p.ResolvedBy = actor.ID
	s.plans[planID] = p
	return p, nil
}

func (s *mockPlanStore) MarkExecuted(_ context.Context, _ kernel.Principal, _, planID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.markExecCnt++
	if s.markExecErr != nil {
		return s.markExecErr
	}
	if p, ok := s.plans[planID]; ok {
		p.Status = kernel.PlanStatusExecuted
		s.plans[planID] = p
	}
	return nil
}

type converseHarness struct {
	audit     *mockAuditLedger
	gate      *mockPolicyGate
	sessions  *mockSessionStore
	plans     *mockPlanStore
	playbooks *mockPlaybookStore
	decider   *mockDecider
	artifacts *ArtifactWriter
	actOK     *mockActuator
	actFail   *mockActuator
	cfg       ConverseConfig
}

func newConverseHarness(t *testing.T) *converseHarness {
	t.Helper()
	auditL := &mockAuditLedger{}
	gate := &mockPolicyGate{}
	actOK := &mockActuator{name: "read-check"}
	actFail := &mockActuator{
		name: "fail-check",
		fn: func(context.Context, kernel.PolicyDecision, json.RawMessage) (json.RawMessage, error) {
			return nil, errors.New("actuator execution failed")
		},
	}
	pipe, err := NewExecutionPipeline(PipelineConfig{
		PolicyGate:  gate,
		AuditLedger: auditL,
		Actuators:   []kernel.Actuator{actOK, actFail},
	})
	if err != nil {
		t.Fatal(err)
	}
	proj, _ := NewBoundedProjector(config.StateLimitsConfig{MaxEntities: 16, MaxRecentEvents: 16, MaxEntityBytes: 256})
	router, _ := NewDualPathRouter(proj, NewRuleEngine(), pipe)
	sessStore := newMockSessionStore()
	planStore := newMockPlanStore()
	pbStore := &mockPlaybookStore{}
	decider := &mockDecider{}
	artWriter, err := NewArtifactWriter(ArtifactWriterConfig{BaseDir: t.TempDir(), Audit: auditL})
	if err != nil {
		t.Fatal(err)
	}

	h := &converseHarness{
		audit:     auditL,
		gate:      gate,
		sessions:  sessStore,
		plans:     planStore,
		playbooks: pbStore,
		decider:   decider,
		artifacts: artWriter,
		actOK:     actOK,
		actFail:   actFail,
		cfg: ConverseConfig{
			Router:    router,
			Pipeline:  pipe,
			Sessions:  sessStore,
			Plans:     planStore,
			Playbooks: pbStore,
			Artifacts: artWriter,
			Audit:     auditL,
			Decider:   decider,
			MaxTokens: 256,
			HashPlan:  func(steps []kernel.PlannedStep) (string, error) { return "planhash-v1", nil },
		},
	}
	return h
}

func TestConverseEngineConfigAndPrincipalNormalizationNegative(t *testing.T) {
	h := newConverseHarness(t)

	// Missing required dependencies fail closed with ErrInvalidConfig.
	missingConfigs := []struct {
		name string
		mod  func(*ConverseConfig)
	}{
		{"nil_router", func(c *ConverseConfig) { c.Router = nil }},
		{"nil_pipeline", func(c *ConverseConfig) { c.Pipeline = nil }},
		{"nil_sessions", func(c *ConverseConfig) { c.Sessions = nil }},
		{"nil_plans", func(c *ConverseConfig) { c.Plans = nil }},
		{"nil_audit", func(c *ConverseConfig) { c.Audit = nil }},
		{"nil_hashplan", func(c *ConverseConfig) { c.HashPlan = nil }},
	}
	for _, tc := range missingConfigs {
		cfg := h.cfg
		tc.mod(&cfg)
		if _, err := NewConverseEngine(cfg); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("%s: expected ErrInvalidConfig, got %v", tc.name, err)
		}
	}

	// normalizeConversePrincipal fills missing VerticalID and Role from request fallbacks.
	norm := normalizeConversePrincipal(kernel.Principal{ID: "alice"}, "acme", " secops ", kernel.RoleOperator)
	if norm.VerticalID != "secops" || norm.Role != kernel.RoleOperator || norm.TenantID != kernel.DefaultTenantID {
		t.Fatalf("unexpected normalized principal: %+v", norm)
	}

	// shouldPauseForPlanApproval covers all PlanMode branches (empty steps, plan_first, smart thresholds, auto).
	onePlain := kernel.ExecutionPlan{Steps: []kernel.PlannedStep{{StepIndex: 1, Target: "a"}}}
	threePlain := kernel.ExecutionPlan{Steps: []kernel.PlannedStep{{StepIndex: 1}, {StepIndex: 2}, {StepIndex: 3}}}
	oneSpec := kernel.ExecutionPlan{Steps: []kernel.PlannedStep{{StepIndex: 1, SpecialistID: "spec-1"}}}
	oneHITL := kernel.ExecutionPlan{Steps: []kernel.PlannedStep{{StepIndex: 1, RequiresHITL: true}}}
	zeroSteps := kernel.ExecutionPlan{}

	if shouldPauseForPlanApproval(kernel.PlanModePlanFirst, zeroSteps) {
		t.Fatal("0 steps should never pause")
	}
	if !shouldPauseForPlanApproval(kernel.PlanModePlanFirst, onePlain) {
		t.Fatal("plan_first with steps must pause")
	}
	if shouldPauseForPlanApproval(kernel.PlanModeAuto, threePlain) {
		t.Fatal("auto mode must not pause")
	}
	if shouldPauseForPlanApproval(kernel.PlanModeSmart, onePlain) {
		t.Fatal("smart mode with <=2 plain non-HITL steps must not pause")
	}
	if !shouldPauseForPlanApproval(kernel.PlanModeSmart, threePlain) {
		t.Fatal("smart mode with >2 steps must pause")
	}
	if !shouldPauseForPlanApproval(kernel.PlanModeSmart, oneSpec) {
		t.Fatal("smart mode with specialist step must pause")
	}
	if !shouldPauseForPlanApproval(kernel.PlanModeSmart, oneHITL) {
		t.Fatal("smart mode with HITL step must pause")
	}
}

func TestConverseStreamValidationSessionACLAndPlanGateNegative(t *testing.T) {
	ctx := context.Background()
	op := validTestPrincipal()

	t.Run("input_and_decider_validation", func(t *testing.T) {
		h := newConverseHarness(t)
		h.cfg.Decider = nil
		ce, err := NewConverseEngine(h.cfg)
		if err != nil {
			t.Fatal(err)
		}

		// Invalid PlanMode (including unsupported names like require_confirm / auto_readonly).
		for _, badMode := range []kernel.PlanMode{"require_confirm", "auto_readonly", "bogus"} {
			if _, err := ce.ConverseStream(ctx, kernel.ConverseRequest{
				Principal: op, Message: "hi", PlanMode: badMode,
			}, nil); !errors.Is(err, kernel.ErrInvalidInput) {
				t.Fatalf("mode %q: expected ErrInvalidInput, got %v", badMode, err)
			}
		}

		// Empty / whitespace message.
		if _, err := ce.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, Message: "   ", PlanMode: kernel.PlanModeAuto,
		}, nil); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for empty message, got %v", err)
		}

		// Invalid principal.
		if _, err := ce.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: kernel.Principal{}, Message: "hi",
		}, nil); !errors.Is(err, kernel.ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied for empty principal, got %v", err)
		}

		// Missing cognitive decider -> ErrInvalidConfig.
		if _, err := ce.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, Message: "hi",
		}, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for nil Decider, got %v", err)
		}
	})

	t.Run("session_acl_closed_expired_and_audit_denial_errors", func(t *testing.T) {
		h := newConverseHarness(t)
		ce, _ := NewConverseEngine(h.cfg)

		// Unauthorized session access -> ErrPermissionDenied + AuditAccessDenied.
		h.sessions.getErr = kernel.ErrPermissionDenied
		if _, err := ce.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, SessionID: "sess-locked", Message: "hello",
		}, nil); !errors.Is(err, kernel.ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied, got %v", err)
		}
		if h.audit.countKind(kernel.AuditAccessDenied) != 1 {
			t.Fatalf("expected 1 AuditAccessDenied, got %d", h.audit.countKind(kernel.AuditAccessDenied))
		}

		// Unauthorized session access when AuditLedger ALSO fails -> joined ErrPermissionDenied + ErrAuditFailure.
		h.audit.failAll = errors.New("audit down")
		if _, err := ce.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, SessionID: "sess-locked", Message: "hello",
		}, nil); !errors.Is(err, kernel.ErrPermissionDenied) || !errors.Is(err, kernel.ErrAuditFailure) {
			t.Fatalf("expected joined ErrPermissionDenied+ErrAuditFailure, got %v", err)
		}
		h.audit.failAll = nil

		// Closed and expired sessions return their sentinel errors directly (no AuditAccessDenied).
		beforeDenied := h.audit.countKind(kernel.AuditAccessDenied)
		for _, sessErr := range []error{kernel.ErrSessionClosed, kernel.ErrSessionExpired} {
			h.sessions.getErr = sessErr
			if _, err := ce.ConverseStream(ctx, kernel.ConverseRequest{
				Principal: op, SessionID: "sess-1", Message: "hello",
			}, nil); !errors.Is(err, sessErr) {
				t.Fatalf("expected %v, got %v", sessErr, err)
			}
		}
		if h.audit.countKind(kernel.AuditAccessDenied) != beforeDenied {
			t.Fatal("closed/expired session errors must not emit spurious AuditAccessDenied")
		}
		h.sessions.getErr = nil

		// AppendTurn (user turn) permission denied is audited & returned.
		h.sessions.appendErr = kernel.ErrPermissionDenied
		if _, err := ce.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, Message: "observer trying to write",
		}, nil); !errors.Is(err, kernel.ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied on user AppendTurn, got %v", err)
		}
		if h.audit.countKind(kernel.AuditAccessDenied) != beforeDenied+1 {
			t.Fatal("expected AuditAccessDenied when user AppendTurn denied")
		}
		h.sessions.appendErr = nil

		// Second GetSession refresh fails after user turn persisted.
		h.sessions.getErr = errors.New("refresh read error")
		h.sessions.getErrOnCall = 1 // auto-create calls CreateSession, then GetSession #1 is the refresh
		h.sessions.getCalls = 0
		if _, err := ce.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, Message: strings.Repeat("L", 80), // also tests 64-char title truncation!
		}, nil); err == nil || !strings.Contains(err.Error(), "refresh read error") {
			t.Fatalf("expected refresh read error, got %v", err)
		}
		if len(h.sessions.lastCreateIn.Title) != 64 {
			t.Fatalf("expected auto-created session title truncated to 64 chars, got %d", len(h.sessions.lastCreateIn.Title))
		}
	})

	t.Run("playbooks_decider_hashplan_and_plan_pause_failures", func(t *testing.T) {
		h := newConverseHarness(t)
		h.playbooks.playbooks = []kernel.Playbook{{PlaybookID: "pb-conv", Title: "Check TLS"}}
		h.decider.fn = func(_ context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
			return kernel.CognitiveResponse{}, errors.New("decider offline")
		}
		ce, _ := NewConverseEngine(h.cfg)

		// Decider error returns cleanly, and PlaybookStore was queried & injected.
		if _, err := ce.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, Message: "check tls",
		}, nil); err == nil || !strings.Contains(err.Error(), "decider offline") {
			t.Fatalf("expected decider offline error, got %v", err)
		}
		if len(h.decider.requests) != 1 || len(h.decider.requests[0].RelevantPlaybooks) != 1 {
			t.Fatalf("expected recalled playbook in ConverseStream cognitive request, got %+v", h.decider.requests)
		}

		// HashPlan failure aborts buildExecutionPlan cleanly (even when PlaybookStore errors).
		h.playbooks.searchErr = errors.New("pb broken")
		h.decider.fn = func(context.Context, kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
			return kernel.CognitiveResponse{
				Proposals: []kernel.ActionProposal{validTestProposal("p1", "read-check", kernel.ActionKindNativeActuator)},
			}, nil
		}
		h.cfg.HashPlan = func([]kernel.PlannedStep) (string, error) { return "", errors.New("jcs hash error") }
		ceBadHash, _ := NewConverseEngine(h.cfg)
		if _, err := ceBadHash.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, Message: "run check", PlanMode: kernel.PlanModePlanFirst,
		}, nil); err == nil || !strings.Contains(err.Error(), "jcs hash error") {
			t.Fatalf("expected jcs hash error, got %v", err)
		}

		// Plan pause path: SavePlan failure, AuditPlanProposed failure, and default empty AssistantMessage.
		h.cfg.HashPlan = func([]kernel.PlannedStep) (string, error) { return "planhash-ok", nil }
		ceGood, _ := NewConverseEngine(h.cfg)

		h.plans.saveErr = errors.New("sqlite busy")
		if _, err := ceGood.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, Message: "pause me", PlanMode: kernel.PlanModePlanFirst,
		}, nil); err == nil || !strings.Contains(err.Error(), "sqlite busy") {
			t.Fatalf("expected SavePlan error, got %v", err)
		}
		h.plans.saveErr = nil

		h.audit.failOnKinds = map[kernel.AuditEventKind]error{kernel.AuditPlanProposed: errors.New("audit write fail")}
		if _, err := ceGood.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, Message: "pause audit fail", PlanMode: kernel.PlanModePlanFirst,
		}, nil); !errors.Is(err, kernel.ErrAuditFailure) {
			t.Fatalf("expected ErrAuditFailure when AuditPlanProposed fails, got %v", err)
		}
		h.audit.failOnKinds = nil

		// Valid plan_first pause with empty decider AssistantMessage uses default prompt message.
		resp, err := ceGood.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, Message: "pause default msg", PlanMode: kernel.PlanModePlanFirst,
		}, nil)
		if err != nil || resp.Plan == nil || !strings.Contains(resp.AssistantMessage, "Approve or reject to proceed.") {
			t.Fatalf("expected default plan-ready message, got resp=%+v err=%v", resp, err)
		}
	})
}

func TestConverseResolvePlanSynthesisAndArtifactNegative(t *testing.T) {
	ctx := context.Background()
	op := validTestPrincipal()

	t.Run("resolve_plan_validation_rejection_tamper_already_resolved_and_audit_fail", func(t *testing.T) {
		h := newConverseHarness(t)
		ce, _ := NewConverseEngine(h.cfg)

		// Invalid principal rejected.
		if _, err := ce.ResolvePlan(ctx, kernel.ResolvePlanRequest{Principal: kernel.Principal{}}, nil); !errors.Is(err, kernel.ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied for empty principal, got %v", err)
		}

		// Create a pending plan via ConverseStream(plan_first).
		h.decider.fn = func(context.Context, kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
			return kernel.CognitiveResponse{
				Proposals: []kernel.ActionProposal{validTestProposal("p1", "read-check", kernel.ActionKindNativeActuator)},
			}, nil
		}
		paused, err := ce.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, Message: "propose plan", PlanMode: kernel.PlanModePlanFirst,
		}, nil)
		if err != nil || paused.Plan == nil {
			t.Fatalf("setup plan_first failed: %v", err)
		}

		// Tampered plan_hash -> ErrPlanTampered + AuditAccessDenied.
		h.plans.resolveErr = kernel.ErrPlanTampered
		if _, err := ce.ResolvePlan(ctx, kernel.ResolvePlanRequest{
			Principal: op, SessionID: paused.SessionID, PlanID: paused.Plan.PlanID, Approved: true,
		}, nil); !errors.Is(err, kernel.ErrPlanTampered) {
			t.Fatalf("expected ErrPlanTampered, got %v", err)
		}
		if h.audit.countKind(kernel.AuditAccessDenied) != 1 {
			t.Fatalf("expected AuditAccessDenied on ErrPlanTampered")
		}

		// Unauthorized principal -> ErrPermissionDenied + AuditAccessDenied.
		h.plans.resolveErr = kernel.ErrPermissionDenied
		if _, err := ce.ResolvePlan(ctx, kernel.ResolvePlanRequest{
			Principal: op, SessionID: paused.SessionID, PlanID: paused.Plan.PlanID, Approved: true,
		}, nil); !errors.Is(err, kernel.ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied, got %v", err)
		}
		h.plans.resolveErr = nil

		// Audit failure on AuditPlanRejected -> fail-closed ErrAuditFailure.
		h.audit.failOnKinds = map[kernel.AuditEventKind]error{kernel.AuditPlanRejected: errors.New("audit fail")}
		if _, err := ce.ResolvePlan(ctx, kernel.ResolvePlanRequest{
			Principal: op, SessionID: paused.SessionID, PlanID: paused.Plan.PlanID, Approved: false,
		}, nil); !errors.Is(err, kernel.ErrAuditFailure) {
			t.Fatalf("expected ErrAuditFailure when AuditPlanRejected fails, got %v", err)
		}
		h.audit.failOnKinds = nil

		// Re-seed pending status (since mock ResolvePlan transitioned before audit failure) and test clean Rejection!
		p := h.plans.plans[paused.Plan.PlanID]
		p.Status = kernel.PlanStatusPendingConfirmation
		h.plans.plans[paused.Plan.PlanID] = p

		var rejStages []kernel.ConverseStage
		rejResp, err := ce.ResolvePlan(ctx, kernel.ResolvePlanRequest{
			Principal: op, SessionID: paused.SessionID, PlanID: paused.Plan.PlanID, Approved: false,
		}, func(ev kernel.ConverseProgressEvent) {
			rejStages = append(rejStages, ev.Stage)
		})
		if err != nil || !strings.Contains(rejResp.AssistantMessage, "rejected by alice") || h.actOK.calls.Load() != 0 {
			t.Fatalf("plan rejection failed: resp=%+v err=%v calls=%d", rejResp, err, h.actOK.calls.Load())
		}
		if !slices.Contains(rejStages, kernel.StageCompleted) || h.audit.countKind(kernel.AuditPlanRejected) != 1 {
			t.Fatalf("expected StageCompleted + AuditPlanRejected, stages=%v", rejStages)
		}

		// Already-resolved plan fails with ErrPlanAlreadyResolved!
		if _, err := ce.ResolvePlan(ctx, kernel.ResolvePlanRequest{
			Principal: op, SessionID: paused.SessionID, PlanID: paused.Plan.PlanID, Approved: true,
		}, nil); !errors.Is(err, kernel.ErrPlanAlreadyResolved) {
			t.Fatalf("expected ErrPlanAlreadyResolved on second resolution, got %v", err)
		}

		// Rejection path when AppendTurn fails propagates error.
		paused2, _ := ce.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, SessionID: paused.SessionID, Message: "propose plan 2", PlanMode: kernel.PlanModePlanFirst,
		}, nil)
		h.sessions.appendErr = errors.New("append reject turn failed")
		if _, err := ce.ResolvePlan(ctx, kernel.ResolvePlanRequest{
			Principal: op, SessionID: paused2.SessionID, PlanID: paused2.Plan.PlanID, Approved: false,
		}, nil); err == nil || !strings.Contains(err.Error(), "append reject turn failed") {
			t.Fatalf("expected append reject turn error, got %v", err)
		}
		h.sessions.appendErr = nil

		// Approval path when GetSession fails propagates error.
		paused3, _ := ce.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, SessionID: paused.SessionID, Message: "propose plan 3", PlanMode: kernel.PlanModePlanFirst,
		}, nil)
		h.sessions.getErr = kernel.ErrSessionNotFound
		if _, err := ce.ResolvePlan(ctx, kernel.ResolvePlanRequest{
			Principal: op, SessionID: paused3.SessionID, PlanID: paused3.Plan.PlanID, Approved: true,
		}, nil); !errors.Is(err, kernel.ErrSessionNotFound) {
			t.Fatalf("expected ErrSessionNotFound on ResolvePlan GetSession, got %v", err)
		}
	})

	t.Run("step_failure_synthesis_failure_artifacts_and_assistant_append_errors", func(t *testing.T) {
		h := newConverseHarness(t)
		ce, _ := NewConverseEngine(h.cfg)

		// 1. Step fails (actuator error) + synthesis fails -> emits StageStepFailed and propagates synthErr!
		synthErr := errors.New("synthesis token budget exceeded")
		h.decider.fn = func(_ context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
			if len(req.SynthesisResults) > 0 {
				return kernel.CognitiveResponse{}, synthErr
			}
			return kernel.CognitiveResponse{
				Proposals:         []kernel.ActionProposal{validTestProposal("p-fail", "fail-check", kernel.ActionKindNativeActuator)},
				RequiresSynthesis: true,
			}, nil
		}
		var stages []kernel.ConverseStage
		if _, err := ce.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, Message: "trigger fail + synth error", PlanMode: kernel.PlanModeAuto,
		}, func(ev kernel.ConverseProgressEvent) {
			stages = append(stages, ev.Stage)
		}); !errors.Is(err, synthErr) {
			t.Fatalf("expected synthErr, got %v", err)
		}
		if !slices.Contains(stages, kernel.StageStepFailed) || !slices.Contains(stages, kernel.StageSynthesizing) {
			t.Fatalf("expected StageStepFailed and StageSynthesizing, got %v", stages)
		}

		// 2. Synthesis returns empty AssistantMessage + valid ArtifactSpec -> fallback default message + emitted artifact!
		h.decider.fn = func(_ context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
			if len(req.SynthesisResults) > 0 {
				return kernel.CognitiveResponse{
					AssistantMessage: "",
					Artifacts: []kernel.ArtifactSpec{
						{Filename: "summary.md", MediaType: "text/markdown", Content: "# Report\nAll clear."},
					},
				}, nil
			}
			return kernel.CognitiveResponse{
				Proposals:         []kernel.ActionProposal{validTestProposal("p-ok", "read-check", kernel.ActionKindNativeActuator)},
				RequiresSynthesis: true,
				AssistantMessage:  "",
			}, nil
		}
		resp, err := ce.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, Message: "run with artifact", PlanMode: kernel.PlanModeAuto,
		}, nil)
		if err != nil {
			t.Fatalf("expected success with artifact emission, got %v", err)
		}
		if !strings.Contains(resp.AssistantMessage, "Completed 1 actions") {
			t.Fatalf("expected fallback assistant summary, got %q", resp.AssistantMessage)
		}
		if len(resp.Artifacts) != 1 || resp.Artifacts[0].Filename != "summary.md" {
			t.Fatalf("expected 1 emitted artifact summary.md, got %+v", resp.Artifacts)
		}

		// 3. Artifact emission error (path traversal filename in synthesis artifact) propagates ErrInvalidInput!
		h.decider.fn = func(_ context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
			if len(req.SynthesisResults) > 0 {
				return kernel.CognitiveResponse{
					AssistantMessage: "Done",
					Artifacts: []kernel.ArtifactSpec{
						{Filename: "../../etc/passwd", Content: "pwned"},
					},
				}, nil
			}
			return kernel.CognitiveResponse{
				Proposals:         []kernel.ActionProposal{validTestProposal("p-ok2", "read-check", kernel.ActionKindNativeActuator)},
				RequiresSynthesis: true,
			}, nil
		}
		if _, err := ce.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, SessionID: resp.SessionID, Message: "evil artifact", PlanMode: kernel.PlanModeAuto,
		}, nil); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput from unsafe artifact emission, got %v", err)
		}

		// 4. ResolvePlan propagates executePlanAndSynthesize failure (e.g., assistant AppendTurn fails) without MarkExecuted!
		h.decider.fn = func(context.Context, kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
			return kernel.CognitiveResponse{
				Proposals:        []kernel.ActionProposal{validTestProposal("p-ok3", "read-check", kernel.ActionKindNativeActuator)},
				AssistantMessage: "ready",
			}, nil
		}
		paused, err := ce.ConverseStream(ctx, kernel.ConverseRequest{
			Principal: op, SessionID: resp.SessionID, Message: "plan for append fail", PlanMode: kernel.PlanModePlanFirst,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		h.sessions.appendErr = errors.New("assistant persist failed")
		beforeMark := h.plans.markExecCnt
		if _, err := ce.ResolvePlan(ctx, kernel.ResolvePlanRequest{
			Principal: op, SessionID: paused.SessionID, PlanID: paused.Plan.PlanID, Approved: true,
		}, nil); err == nil || !strings.Contains(err.Error(), "assistant persist failed") {
			t.Fatalf("expected assistant persist failed error, got %v", err)
		}
		if h.plans.markExecCnt != beforeMark {
			t.Fatal("MarkExecuted must NOT be called when executePlanAndSynthesize returns error")
		}
	})
}
