package ooda_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/vraxter/core/internal/ooda"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type stubFailingMarkExecutedPlanStore struct {
	plan kernel.ExecutionPlan
}

func (s *stubFailingMarkExecutedPlanStore) SavePlan(context.Context, kernel.Principal, kernel.ExecutionPlan) error {
	return nil
}
func (s *stubFailingMarkExecutedPlanStore) GetPlan(context.Context, kernel.Principal, string, string) (kernel.ExecutionPlan, error) {
	return s.plan, nil
}
func (s *stubFailingMarkExecutedPlanStore) ResolvePlan(_ context.Context, _ kernel.Principal, _, _ string, approved bool) (kernel.ExecutionPlan, error) {
	p := s.plan
	if approved {
		p.Status = kernel.PlanStatusApproved
	} else {
		p.Status = kernel.PlanStatusRejected
	}
	return p, nil
}
func (s *stubFailingMarkExecutedPlanStore) MarkExecuted(context.Context, kernel.Principal, string, string) error {
	return kernel.WrapError(kernel.ErrAuditFailure, "MarkExecuted", "simulated mark executed DB error")
}

type noopSessionStore struct{ sess kernel.Session }

func (n *noopSessionStore) CreateSession(context.Context, kernel.Principal, kernel.CreateSessionInput) (kernel.Session, error) {
	return n.sess, nil
}
func (n *noopSessionStore) GetSession(context.Context, kernel.Principal, string, int) (kernel.Session, error) {
	return n.sess, nil
}
func (n *noopSessionStore) ListSessions(context.Context, kernel.Principal, string, string) ([]kernel.Session, error) {
	return []kernel.Session{n.sess}, nil
}
func (n *noopSessionStore) AppendTurn(_ context.Context, p kernel.Principal, in kernel.AppendTurnInput) (kernel.SessionTurn, error) {
	return kernel.SessionTurn{SessionID: in.SessionID, TurnSeq: 1, AuthorPrincipal: p.ID, Kind: in.Kind, Content: in.Content}, nil
}
func (n *noopSessionStore) ShareSession(context.Context, kernel.Principal, kernel.ShareSessionInput) (kernel.SessionParticipant, error) {
	return kernel.SessionParticipant{}, nil
}
func (n *noopSessionStore) RevokeParticipant(context.Context, kernel.Principal, kernel.RevokeParticipantInput) error {
	return nil
}
func (n *noopSessionStore) CloseSession(context.Context, kernel.Principal, string) (kernel.Session, error) {
	return n.sess, nil
}

type allowAllGate struct{}

func (allowAllGate) Evaluate(_ context.Context, p kernel.Principal, prop kernel.ActionProposal, hash string) (kernel.PolicyDecision, error) {
	return kernel.PolicyDecision{
		DecisionID: "d-1", TenantID: prop.TenantID, VerticalID: prop.VerticalID, PrincipalID: p.ID,
		Effect: kernel.EffectAllow, Allowed: true, ActionHash: hash, RuleID: "r-1",
	}, nil
}
func (allowAllGate) ResolveApproval(context.Context, kernel.ApprovalResolution) (kernel.ApprovalResolutionResult, error) {
	return kernel.ApprovalResolutionResult{}, nil
}
func (allowAllGate) GetApproval(context.Context, kernel.Principal, string) (kernel.ApprovalTicket, error) {
	return kernel.ApprovalTicket{}, nil
}
func (allowAllGate) ListPendingApprovals(context.Context, kernel.Principal, string, string) ([]kernel.ApprovalTicket, error) {
	return nil, nil
}

type okLedger struct{}

func (okLedger) Append(_ context.Context, in kernel.AuditEntryInput) (kernel.AuditEntry, error) {
	return kernel.AuditEntry{Seq: 1, Kind: in.Kind}, nil
}
func (okLedger) Verify(context.Context) (kernel.VerificationReport, error) {
	return kernel.VerificationReport{Valid: true}, nil
}
func (okLedger) Query(context.Context, kernel.AuditFilter) ([]kernel.AuditEntry, error) { return nil, nil }

type okActuator struct{}

func (okActuator) Name() string { return "noop" }
func (okActuator) Execute(context.Context, kernel.PolicyDecision, json.RawMessage) (json.RawMessage, error) {
	return json.RawMessage(`{"ok":true}`), nil
}

type singleStepDecider struct{}

func (singleStepDecider) Decide(_ context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	return kernel.CognitiveResponse{
		AssistantMessage: "running",
		Proposals: []kernel.ActionProposal{{
			ProposalID: "p-1", TenantID: req.TenantID, VerticalID: req.VerticalID,
			Origin: kernel.OriginCognitive, ActionKind: kernel.ActionKindNativeActuator, Target: "noop",
		}},
	}, nil
}

func TestHardeningExecuteApprovedEmptyActionHashAndConverseErrorPropagation(t *testing.T) {
	ctx := context.Background()
	op := kernel.Principal{ID: "alice", TenantID: "acme", VerticalID: "secops", Role: kernel.RoleOperator, AuthMethod: "mtls"}
	prop := kernel.ActionProposal{
		ProposalID: "p-1", TenantID: "acme", VerticalID: "secops",
		Origin: kernel.OriginFastPath, ActionKind: kernel.ActionKindNativeActuator, Target: "noop",
	}

	// 1. ExecuteApproved MUST unconditionally reject empty ActionHash with ErrApprovalTampered.
	pipe, err := ooda.NewExecutionPipeline(ooda.PipelineConfig{
		PolicyGate: allowAllGate{}, AuditLedger: okLedger{}, Actuators: []kernel.Actuator{okActuator{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := pipe.ExecuteApproved(ctx, op, kernel.PolicyDecision{
		DecisionID: "d-1", TenantID: "acme", VerticalID: "secops", Allowed: true, ActionHash: "",
	}, prop)
	if !errors.Is(err, kernel.ErrApprovalTampered) || res.Status != kernel.ActionStatusAborted {
		t.Fatalf("empty ActionHash must fail with ErrApprovalTampered + Aborted, got res=%+v err=%v", res, err)
	}

	// 2. ConverseStream MUST propagate critical ErrAuditFailure from ExecuteBatchObserved.
	failPipe, err := ooda.NewExecutionPipeline(ooda.PipelineConfig{
		PolicyGate: allowAllGate{}, AuditLedger: failingAuditLedger{}, Actuators: []kernel.Actuator{okActuator{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	proj, _ := ooda.NewBoundedProjector(config.StateLimitsConfig{MaxEntities: 16, MaxRecentEvents: 16, MaxEntityBytes: 512})
	router, _ := ooda.NewDualPathRouter(proj, ooda.NewRuleEngine(), failPipe)
	sess := kernel.Session{SessionID: "s-1", TenantID: "acme", VerticalID: "secops", CorrelationID: "c-1", Status: kernel.SessionStatusOpen, ExpiresAt: time.Now().Add(time.Hour)}
	ceFailBatch, err := ooda.NewConverseEngine(ooda.ConverseConfig{
		Router: router, Pipeline: failPipe, Sessions: &noopSessionStore{sess: sess},
		Plans: &stubFailingMarkExecutedPlanStore{}, Audit: okLedger{}, Decider: singleStepDecider{},
		HashPlan: func([]kernel.PlannedStep) (string, error) { return "h1", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ceFailBatch.ConverseStream(ctx, kernel.ConverseRequest{
		SessionID: "s-1", Principal: op, Message: "run noop", PlanMode: kernel.PlanModeAuto,
	}, nil); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("ConverseStream must propagate ErrAuditFailure from batch execution, got %v", err)
	}

	// 3. ResolvePlan MUST propagate MarkExecuted error instead of silently swallowing it.
	okRouter, _ := ooda.NewDualPathRouter(proj, ooda.NewRuleEngine(), pipe)
	plan := kernel.ExecutionPlan{
		PlanID: "pl-1", TenantID: "acme", VerticalID: "secops", SessionID: "s-1", TurnSeq: 1,
		CorrelationID: "c-1", PlanHash: "h1", Status: kernel.PlanStatusPendingConfirmation,
		Steps: []kernel.PlannedStep{{StepIndex: 1, Kind: kernel.ActionKindNativeActuator, Target: "noop", Proposal: prop}},
	}
	ceMarkFail, err := ooda.NewConverseEngine(ooda.ConverseConfig{
		Router: okRouter, Pipeline: pipe, Sessions: &noopSessionStore{sess: sess},
		Plans: &stubFailingMarkExecutedPlanStore{plan: plan}, Audit: okLedger{}, Decider: singleStepDecider{},
		HashPlan: func([]kernel.PlannedStep) (string, error) { return "h1", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	var resolvedStages []kernel.ConverseStage
	if _, err := ceMarkFail.ResolvePlan(ctx, kernel.ResolvePlanRequest{
		SessionID: "s-1", PlanID: "pl-1", Principal: op, Approved: true,
	}, func(ev kernel.ConverseProgressEvent) {
		resolvedStages = append(resolvedStages, ev.Stage)
	}); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("ResolvePlan must propagate MarkExecuted error, got %v", err)
	}
	for _, st := range resolvedStages {
		if st == kernel.StageCompleted {
			t.Fatalf("ResolvePlan must NOT emit StageCompleted when MarkExecuted fails; stages=%v", resolvedStages)
		}
	}
}

func TestHardeningEngineConcurrentStopAndArtifactSymlinkProtection(t *testing.T) {
	ctx := context.Background()

	// 1. OODA Engine: rapid Start -> 8 concurrent Stop calls -> clean restart -> Stop (0 panics, 0 deadlocks).
	pipe, err := ooda.NewExecutionPipeline(ooda.PipelineConfig{
		PolicyGate: allowAllGate{}, AuditLedger: okLedger{}, Actuators: []kernel.Actuator{okActuator{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	proj, _ := ooda.NewBoundedProjector(config.StateLimitsConfig{MaxEntities: 16, MaxRecentEvents: 16, MaxEntityBytes: 512})
	router, _ := ooda.NewDualPathRouter(proj, ooda.NewRuleEngine(), pipe)
	eng, err := ooda.NewEngine(router, ooda.EngineConfig{FastWorkers: 4, SlowWorkers: 2})
	if err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 3; round++ {
		if err := eng.Start(ctx); err != nil {
			t.Fatalf("Start round %d: %v", round, err)
		}
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				stopCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				defer cancel()
				if err := eng.Stop(stopCtx); err != nil {
					t.Errorf("concurrent Stop failed: %v", err)
				}
			}()
		}
		wg.Wait()
		if eng.Running() {
			t.Fatalf("round %d: engine still reports Running() after Stop", round)
		}
	}

	// 2. ArtifactWriter: rejects "." session segment AND preserves committed artifact if overwrite audit fails!
	op := kernel.Principal{ID: "alice", TenantID: "acme", VerticalID: "secops", Role: kernel.RoleOperator, AuthMethod: "mtls"}
	baseDir := t.TempDir()
	wOK, err := ooda.NewArtifactWriter(ooda.ArtifactWriterConfig{BaseDir: baseDir, Audit: okLedger{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wOK.Emit(ctx, op, ".", "c-1", kernel.ArtifactSpec{Filename: "patch.tf", Content: "x"}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("'.' sessionID must fail with ErrInvalidInput, got %v", err)
	}
	firstOut, err := wOK.Emit(ctx, op, "sess-safe", "c-1", kernel.ArtifactSpec{Filename: "patch.tf", Content: "original-audited-content"})
	if err != nil {
		t.Fatalf("initial Emit failed: %v", err)
	}

	wFail, err := ooda.NewArtifactWriter(ooda.ArtifactWriterConfig{BaseDir: baseDir, Audit: failingAuditLedger{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wFail.Emit(ctx, op, "sess-safe", "c-2", kernel.ArtifactSpec{Filename: "patch.tf", Content: "un-audited-overwrite"}); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("overwrite under failing audit expected ErrAuditFailure, got %v", err)
	}
	gotBytes, err := os.ReadFile(firstOut.StoragePath)
	if err != nil || string(gotBytes) != "original-audited-content" {
		t.Fatalf("SECURITY FAILURE: failed audit destroyed or corrupted previously audited artifact: bytes=%q err=%v", string(gotBytes), err)
	}

	// Reject symlink if OS permits creating one in temp dir.
	outside := filepath.Join(t.TempDir(), "outside.txt")
	_ = os.WriteFile(outside, []byte("secret"), 0o600)
	symPath := filepath.Join(filepath.Dir(firstOut.StoragePath), "link.tf")
	if symErr := os.Symlink(outside, symPath); symErr == nil {
		if _, err := wOK.Emit(ctx, op, "sess-safe", "c-3", kernel.ArtifactSpec{Filename: "link.tf", Content: "pwned"}); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("symlink artifact target must be rejected with ErrInvalidInput, got %v", err)
		}
		if raw, _ := os.ReadFile(outside); string(raw) != "secret" {
			t.Fatalf("SECURITY FAILURE: symlink escape modified outside file: %q", string(raw))
		}
	}
}
