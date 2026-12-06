package ooda

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// CatalogProvider returns the live TargetSpec catalog (loaded WASM skills +
// actuators) and SpecialistProfiles for (tenantID, verticalID).
type CatalogProvider func(ctx context.Context, tenantID, verticalID string) ([]kernel.TargetSpec, []kernel.SpecialistProfile)

// HITLPredictor reports whether a planned step will require HITL approval.
type HITLPredictor func(ctx context.Context, principal kernel.Principal, proposal kernel.ActionProposal) bool

// ApprovalGetter fetches a persisted ApprovalTicket for inclusion in ConverseResponse.
type ApprovalGetter func(ctx context.Context, principal kernel.Principal, approvalID string) (kernel.ApprovalTicket, error)

// PlanHasher computes the canonical JCS SHA-256 hash of planned steps.
type PlanHasher func(steps []kernel.PlannedStep) (string, error)

// ConverseConfig wires dependencies for interactive session ConverseStream + PlanGate.
type ConverseConfig struct {
	Router      *DualPathRouter
	Pipeline    *ExecutionPipeline
	Sessions    kernel.SessionStore
	Plans       kernel.PlanStore
	Playbooks   kernel.PlaybookStore
	Artifacts   *ArtifactWriter
	Audit       kernel.AuditLedger
	Decider     kernel.StructuredDecider
	MaxTokens   int
	Catalog     CatalogProvider
	PredictHITL HITLPredictor
	GetApproval ApprovalGetter
	HashPlan          PlanHasher
	HashExecutionPlan func(kernel.ExecutionPlan) (string, error)
	ContextHashes func(tenantID, verticalID string, targets []string) config.ConfigHashes
	FourEyes      func(tenantID, verticalID string) bool
	KernelVersion string
	TokensUsed    func(tenantID, verticalID string) int
	Clock         func() time.Time
}

// ConverseEngine orchestrates natural-language sessions with real-time progress
// streaming, cryptographic PlanGate confirmation, parallel sandbox execution,
// HITL parking, and bounded synthesis within the shared TokenBudget.
type ConverseEngine struct {
	mu  sync.RWMutex
	cfg ConverseConfig
}

// UpdateCognitive atomically swaps the cognitive decider and cycle token cap
// during authorized runtime hot-reload.
func (ce *ConverseEngine) UpdateCognitive(decider kernel.StructuredDecider, maxTokens int) {
	ce.mu.Lock()
	ce.cfg.Decider = decider
	ce.cfg.MaxTokens = maxTokens
	ce.mu.Unlock()
}

func (ce *ConverseEngine) cognitiveConfig() (kernel.StructuredDecider, int) {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return ce.cfg.Decider, ce.cfg.MaxTokens
}

// NewConverseEngine constructs a ConverseEngine with explicit DI.
func NewConverseEngine(cfg ConverseConfig) (*ConverseEngine, error) {
	if cfg.Router == nil || cfg.Pipeline == nil || cfg.Sessions == nil || cfg.Plans == nil || cfg.Audit == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewConverseEngine", "router, pipeline, sessions, plans, and audit are required")
	}
	if cfg.HashPlan == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewConverseEngine", "HashPlan is required")
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return &ConverseEngine{cfg: cfg}, nil
}

// ConverseStream runs a full natural-language conversational turn inside a
// persistent encrypted session, streaming real-time ConverseProgressEvents to sink.
func (ce *ConverseEngine) ConverseStream(
	ctx context.Context,
	req kernel.ConverseRequest,
	sink func(kernel.ConverseProgressEvent),
) (*kernel.ConverseResponse, error) {
	mode := kernel.NormalizePlanMode(req.PlanMode)
	if !mode.Valid() {
		return nil, kernel.WrapError(kernel.ErrInvalidInput, "ConverseStream", "invalid plan_mode: "+string(req.PlanMode))
	}
	msg := strings.TrimSpace(req.Message)
	if msg == "" {
		return nil, kernel.WrapError(kernel.ErrInvalidInput, "ConverseStream", "message is required")
	}

	principal := normalizeConversePrincipal(req.Principal, req.TenantID, req.VerticalID, req.Role)
	if err := principal.Validate(); err != nil {
		return nil, err
	}
	decider, maxTokens := ce.cognitiveConfig()
	if decider == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "ConverseStream", "cognitive decider is not enabled for this vertical")
	}

	// 1. Validate/auto-create session and persist encrypted user turn.
	sess, err := ce.resolveOrCreateSession(ctx, principal, strings.TrimSpace(req.SessionID), msg)
	if err != nil {
		return nil, ce.auditDenialIfNeeded(ctx, principal, "ConverseStream", err)
	}
	userTurn, err := ce.cfg.Sessions.AppendTurn(ctx, principal, kernel.AppendTurnInput{
		SessionID: sess.SessionID,
		Kind:      kernel.TurnKindUser,
		Content:   msg,
	})
	if err != nil {
		return nil, ce.auditDenialIfNeeded(ctx, principal, "ConverseStream.AppendUserTurn", err)
	}

	// Refresh bounded history including the newly persisted user turn.
	sess, err = ce.cfg.Sessions.GetSession(ctx, principal, sess.SessionID, 0)
	if err != nil {
		return nil, err
	}

	emit := makeSafeEmitter(sink)
	emit(kernel.ConverseProgressEvent{
		SessionID:     sess.SessionID,
		TurnSeq:       userTurn.TurnSeq,
		CorrelationID: sess.CorrelationID,
		Stage:         kernel.StageResolvingIntent,
		Detail:        "resolving operator intent against loaded skill catalog",
	})

	// 2. Build cognitive request with attributed history + live skill/specialist catalog.
	evID, err := uuid.NewV7()
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "ConverseStream", "failed generating event UUIDv7")
	}
	ev := kernel.Event{
		ID:         evID.String(),
		TenantID:   sess.TenantID,
		VerticalID: sess.VerticalID,
		SessionID:  sess.SessionID,
		Source:     "converse:" + principal.ID,
		Kind:       "converse_message",
		Timestamp:  ce.cfg.Clock().UTC(),
		Payload:    mustMarshalJSON(map[string]any{"message": msg, "turn_seq": userTurn.TurnSeq}),
		Metadata:   map[string]string{"correlation_id": sess.CorrelationID},
	}

	history := make([]string, 0, len(sess.Turns))
	for _, t := range sess.Turns {
		history = append(history, kernel.FormatAttributedTurn(t))
	}
	var targets []kernel.TargetSpec
	var specialists []kernel.SpecialistProfile
	if ce.cfg.Catalog != nil {
		targets, specialists = ce.cfg.Catalog(ctx, sess.TenantID, sess.VerticalID)
	}
	var playbooks []kernel.Playbook
	if ce.cfg.Playbooks != nil {
		if found, pbErr := ce.cfg.Playbooks.SearchPlaybooks(ctx, sess.TenantID, sess.VerticalID, msg, 3); pbErr == nil {
			playbooks = found
		}
	}
	snap := ce.cfg.Router.Snapshot(sess.TenantID, sess.VerticalID)

	cogStart := time.Now()
	cogResp, err := decider.Decide(ctx, kernel.CognitiveRequest{
		TenantID:             sess.TenantID,
		VerticalID:           sess.VerticalID,
		SessionID:            sess.SessionID,
		SessionHistory:       history,
		Event:                ev,
		Snapshot:             snap,
		FastPathSummary:      "conversational turn from " + principal.ID,
		AvailableTargets:     targets,
		Specialists:          specialists,
		RelevantPlaybooks:    playbooks,
		ModelProfileOverride: strings.TrimSpace(req.ModelProfileOverride),
		MaxTokens:            maxTokens,
	})
	if err != nil {
		return nil, err
	}
	ce.emitCognitiveTelemetry(ctx, sess.TenantID, sess.VerticalID, ev.ID, cogResp)

	// 3. Build ExecutionPlan with canonical JCS SHA-256 PlanHash and emit plan_ready.
	plan, err := ce.buildExecutionPlan(ctx, principal, sess, userTurn.TurnSeq, ev, targets, specialists, cogResp)
	if err != nil {
		return nil, err
	}
	pauseForApproval := shouldPauseForPlanApproval(mode, plan)
	if !pauseForApproval {
		if len(plan.Steps) == 0 {
			plan.Status = kernel.PlanStatusExecuted
		} else {
			plan.Status = kernel.PlanStatusApproved
		}
	}

	emit(kernel.ConverseProgressEvent{
		SessionID:     sess.SessionID,
		TurnSeq:       userTurn.TurnSeq,
		CorrelationID: sess.CorrelationID,
		Stage:         kernel.StagePlanReady,
		TotalSteps:    len(plan.Steps),
		Detail:        plan.Summary,
		DurationMs:    time.Since(cogStart).Milliseconds(),
		Plan:          &plan,
	})

	// 4. PlanGate check: pause with 0 executions when confirmation is required.
	if pauseForApproval {
		if err := ce.cfg.Plans.SavePlan(ctx, principal, plan); err != nil {
			return nil, err
		}
		auditPayload, _ := json.Marshal(map[string]any{
			"plan_id":    plan.PlanID,
			"plan_hash":  plan.PlanHash,
			"session_id": plan.SessionID,
			"steps":      len(plan.Steps),
			"plan_mode":  mode,
		})
		if _, auditErr := ce.cfg.Audit.Append(ctx, kernel.AuditEntryInput{
			TenantID:      sess.TenantID,
			VerticalID:    sess.VerticalID,
			PrincipalID:   principal.ID,
			PrincipalRole: principal.Role,
			Kind:          kernel.AuditPlanProposed,
			ParentEventID: ev.ID,
			CorrelationID: sess.CorrelationID,
			Summary:       fmt.Sprintf("execution plan %s proposed (%d steps) awaiting operator confirmation", plan.PlanID, len(plan.Steps)),
			Payload:       auditPayload,
		}); auditErr != nil {
			return nil, kernel.WrapError(kernel.ErrAuditFailure, "ConverseStream", auditErr.Error())
		}

		assistantMsg := plan.AssistantMessage
		if assistantMsg == "" {
			assistantMsg = fmt.Sprintf("Plan %s ready (%d steps). Approve or reject to proceed.", plan.PlanID, len(plan.Steps))
		}
		resp := &kernel.ConverseResponse{
			SessionID:        sess.SessionID,
			TurnSeq:          userTurn.TurnSeq,
			CorrelationID:    sess.CorrelationID,
			AssistantMessage: assistantMsg,
			Plan:             &plan,
		}
		emit(kernel.ConverseProgressEvent{
			SessionID:     sess.SessionID,
			TurnSeq:       userTurn.TurnSeq,
			CorrelationID: sess.CorrelationID,
			Stage:         kernel.StageAwaitingPlanApproval,
			TotalSteps:    len(plan.Steps),
			Detail:        "plan persisted; awaiting explicit operator confirmation",
			Plan:          &plan,
			FinalResponse: resp,
		})
		return resp, nil
	}

	// 5. Execute immediately (auto or eligible smart plan) + optional synthesis.
	plan.Status = kernel.PlanStatusApproved
	return ce.executePlanAndSynthesize(ctx, principal, sess, userTurn.TurnSeq, ev, snap, plan, req.ModelProfileOverride, emit, nil)
}

func makeSafeEmitter(sink func(kernel.ConverseProgressEvent)) func(kernel.ConverseProgressEvent) {
	if sink == nil {
		return func(kernel.ConverseProgressEvent) {}
	}
	var mu sync.Mutex
	return func(ev kernel.ConverseProgressEvent) {
		mu.Lock()
		sink(ev)
		mu.Unlock()
	}
}

func normalizeConversePrincipal(p kernel.Principal, tenantID, verticalID string, role kernel.Role) kernel.Principal {
	p.Normalize()
	if p.TenantID == "" && tenantID != "" {
		p.TenantID = kernel.NormalizeTenantID(tenantID)
	}
	if p.VerticalID == "" && verticalID != "" {
		p.VerticalID = strings.TrimSpace(verticalID)
	}
	if p.Role == "" && role != "" {
		p.Role = role
	}
	return p
}
