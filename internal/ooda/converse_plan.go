package ooda

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/pkg/kernel"
)

// ResolvePlan re-verifies session ACL, pending_confirmation state, and canonical
// PlanHash, writes AUDIT_PLAN_APPROVED or AUDIT_PLAN_REJECTED fail-closed, and
// executes the approved parallel batch + optional bounded synthesis while
// streaming live ConverseProgressEvents.
func (ce *ConverseEngine) ResolvePlan(
	ctx context.Context,
	req kernel.ResolvePlanRequest,
	sink func(kernel.ConverseProgressEvent),
) (*kernel.ConverseResponse, error) {
	principal := normalizeConversePrincipal(req.Principal, req.TenantID, req.VerticalID, req.Role)
	if err := principal.Validate(); err != nil {
		return nil, err
	}
	if req.Approved {
		if preErr := ce.verifyPlanApprovalConstraints(ctx, principal, req); preErr != nil {
			return nil, ce.auditDenialIfNeeded(ctx, principal, "ResolvePlan:"+req.PlanID, preErr)
		}
	}

	plan, err := ce.cfg.Plans.ResolvePlan(ctx, principal, req.SessionID, req.PlanID, req.Approved)
	if err != nil {
		return nil, ce.auditDenialIfNeeded(ctx, principal, "ResolvePlan:"+req.PlanID, err)
	}

	auditKind := kernel.AuditPlanRejected
	summary := fmt.Sprintf("execution plan %s rejected by %s", plan.PlanID, principal.ID)
	approvedBy := ""
	if req.Approved {
		auditKind = kernel.AuditPlanApproved
		summary = fmt.Sprintf("execution plan %s approved by %s", plan.PlanID, principal.ID)
		approvedBy = principal.ID
	}
	auditPayload, _ := json.Marshal(map[string]any{
		"plan_id":                plan.PlanID,
		"plan_hash":              plan.PlanHash,
		"policy_hash":            plan.PolicyHash,
		"execution_context_hash": plan.ExecutionContextHash,
		"session_id":             plan.SessionID,
		"approved":               req.Approved,
	})
	if _, auditErr := ce.cfg.Audit.Append(ctx, kernel.AuditEntryInput{
		TenantID:             plan.TenantID,
		VerticalID:           plan.VerticalID,
		PrincipalID:          principal.ID,
		PrincipalRole:        principal.Role,
		Kind:                 auditKind,
		CorrelationID:        plan.CorrelationID,
		ConfigHash:           plan.ConfigHash,
		PolicyHash:           plan.PolicyHash,
		ExecutionContextHash: plan.ExecutionContextHash,
		KernelVersion:        ce.cfg.KernelVersion,
		PlanHash:             plan.PlanHash,
		RequestedBy:          plan.RequestedBy,
		ApprovedBy:           approvedBy,
		Summary:              summary,
		Payload:              auditPayload,
	}); auditErr != nil {
		return nil, kernel.WrapError(kernel.ErrAuditFailure, "ResolvePlan", auditErr.Error())
	}

	emit := makeSafeEmitter(sink)
	if !req.Approved {
		msg := fmt.Sprintf("Execution plan %s rejected by %s (0 actions executed).", plan.PlanID, principal.ID)
		if _, appendErr := ce.cfg.Sessions.AppendTurn(ctx, principal, kernel.AppendTurnInput{
			SessionID:      plan.SessionID,
			Kind:           kernel.TurnKindAssistant,
			Content:        msg,
			AuthorOverride: "assistant",
		}); appendErr != nil {
			return nil, appendErr
		}
		resp := &kernel.ConverseResponse{
			SessionID:        plan.SessionID,
			TurnSeq:          plan.TurnSeq,
			CorrelationID:    plan.CorrelationID,
			AssistantMessage: msg,
			Plan:             &plan,
		}
		emit(kernel.ConverseProgressEvent{
			SessionID:     plan.SessionID,
			TurnSeq:       plan.TurnSeq,
			CorrelationID: plan.CorrelationID,
			Stage:         kernel.StageCompleted,
			Detail:        "plan rejected",
			Plan:          &plan,
			FinalResponse: resp,
		})
		return resp, nil
	}

	sess, err := ce.cfg.Sessions.GetSession(ctx, principal, plan.SessionID, 0)
	if err != nil {
		return nil, err
	}
	evID, _ := uuid.NewV7()
	ev := kernel.Event{
		ID:         evID.String(),
		TenantID:   plan.TenantID,
		VerticalID: plan.VerticalID,
		SessionID:  plan.SessionID,
		Source:     "plan_approval:" + principal.ID,
		Kind:       "plan_approved",
		Timestamp:  ce.cfg.Clock().UTC(),
		Payload:    mustMarshalJSON(map[string]any{"plan_id": plan.PlanID}),
		Metadata:   map[string]string{"correlation_id": plan.CorrelationID},
	}
	snap := ce.cfg.Router.Snapshot(plan.TenantID, plan.VerticalID)

	resp, execErr := ce.executePlanAndSynthesize(ctx, principal, sess, plan.TurnSeq, ev, snap, plan, "", emit, func() error {
		return ce.cfg.Plans.MarkExecuted(ctx, principal, plan.SessionID, plan.PlanID)
	})
	if execErr != nil {
		return resp, execErr
	}
	return resp, nil
}

func (ce *ConverseEngine) executePlanAndSynthesize(
	ctx context.Context,
	principal kernel.Principal,
	sess kernel.Session,
	turnSeq uint64,
	ev kernel.Event,
	snap kernel.StateSnapshot,
	plan kernel.ExecutionPlan,
	modelOverride string,
	emit func(kernel.ConverseProgressEvent),
	beforeComplete func() error,
) (*kernel.ConverseResponse, error) {
	total := len(plan.Steps)
	proposals := make([]kernel.ActionProposal, total)
	for i, step := range plan.Steps {
		prop := step.Proposal.Clone()
		prop.ParentEventID = ev.ID
		prop.CorrelationID = sess.CorrelationID
		proposals[i] = prop
	}

	var (
		pendingMu        sync.Mutex
		pendingApprovals []kernel.ApprovalTicket
	)
	obs := &BatchObserver{
		OnStart: func(idx int, prop kernel.ActionProposal) {
			emit(kernel.ConverseProgressEvent{
				SessionID:     sess.SessionID,
				TurnSeq:       turnSeq,
				CorrelationID: sess.CorrelationID,
				Stage:         kernel.StageStepStarted,
				StepIndex:     idx + 1,
				TotalSteps:    total,
				Target:        prop.Target,
				Detail:        fmt.Sprintf("executing %s/%s", prop.ActionKind, prop.Target),
			})
		},
		OnDone: func(idx int, prop kernel.ActionProposal, res kernel.ActionResult, err error, dur time.Duration) {
			if res.Status == kernel.ActionStatusPendingApproval || errors.Is(err, kernel.ErrApprovalRequired) {
				if ce.cfg.GetApproval != nil && res.ApprovalID != "" {
					if ticket, tErr := ce.cfg.GetApproval(ctx, principal, res.ApprovalID); tErr == nil {
						pendingMu.Lock()
						pendingApprovals = append(pendingApprovals, ticket)
						pendingMu.Unlock()
					}
				}
				emit(kernel.ConverseProgressEvent{
					SessionID:     sess.SessionID,
					TurnSeq:       turnSeq,
					CorrelationID: sess.CorrelationID,
					Stage:         kernel.StageAwaitingHITL,
					StepIndex:     idx + 1,
					TotalSteps:    total,
					Target:        prop.Target,
					Detail:        "parked pending HITL approval " + res.ApprovalID,
					DurationMs:    dur.Milliseconds(),
				})
				return
			}
			stage := kernel.StageStepCompleted
			detail := "completed"
			if err != nil || res.Status != kernel.ActionStatusSucceeded {
				stage = kernel.StageStepFailed
				if err != nil {
					detail = err.Error()
				} else {
					detail = res.ErrorMessage
				}
			}
			emit(kernel.ConverseProgressEvent{
				SessionID:     sess.SessionID,
				TurnSeq:       turnSeq,
				CorrelationID: sess.CorrelationID,
				Stage:         stage,
				StepIndex:     idx + 1,
				TotalSteps:    total,
				Target:        prop.Target,
				Detail:        detail,
				DurationMs:    dur.Milliseconds(),
			})
		},
	}

	batchResults, batchErrs := ce.cfg.Pipeline.ExecuteBatchObserved(ctx, principal, proposals, &ev, &snap, obs)
	for i, bErr := range batchErrs {
		if bErr == nil || errors.Is(bErr, kernel.ErrApprovalRequired) {
			continue
		}
		if errors.Is(bErr, kernel.ErrAuditFailure) ||
			errors.Is(bErr, kernel.ErrAuditTampered) ||
			errors.Is(bErr, kernel.ErrCryptoFailure) ||
			(i < len(batchResults) && batchResults[i].Status == kernel.ActionStatusAborted) {
			return nil, bErr
		}
	}

	executed := make([]kernel.ActionResult, 0, len(batchResults))
	for _, r := range batchResults {
		if r.Status == kernel.ActionStatusSucceeded || r.Status == kernel.ActionStatusFailed {
			executed = append(executed, r)
		}
	}

	assistantMsg := plan.AssistantMessage
	pendingArtifacts := append([]kernel.ArtifactSpec(nil), plan.Artifacts...)
	synthDecider, synthMaxTokens := ce.cognitiveConfig()
	if len(executed) > 0 && plan.RequiresSynthesis && synthDecider != nil {
		emit(kernel.ConverseProgressEvent{
			SessionID:     sess.SessionID,
			TurnSeq:       turnSeq,
			CorrelationID: sess.CorrelationID,
			Stage:         kernel.StageSynthesizing,
			TotalSteps:    total,
			Detail:        fmt.Sprintf("synthesizing final answer from %d executed results", len(executed)),
		})
		history := make([]string, 0, len(sess.Turns))
		for _, t := range sess.Turns {
			history = append(history, kernel.FormatAttributedTurn(t))
		}
		synthResp, synthErr := synthDecider.Decide(ctx, kernel.CognitiveRequest{
			TenantID:             sess.TenantID,
			VerticalID:           sess.VerticalID,
			SessionID:            sess.SessionID,
			SessionHistory:       history,
			Event:                ev,
			Snapshot:             snap,
			FastPathSummary:      "synthesize final operator answer from executed results; emit proposals=[]",
			ModelProfileOverride: strings.TrimSpace(modelOverride),
			SynthesisResults:     executed,
			MaxTokens:            synthMaxTokens,
		})
		if synthErr != nil {
			return nil, synthErr
		}
		ce.emitCognitiveTelemetry(ctx, sess.TenantID, sess.VerticalID, ev.ID, synthResp)
		if strings.TrimSpace(synthResp.AssistantMessage) != "" {
			assistantMsg = strings.TrimSpace(synthResp.AssistantMessage)
		}
		// Security (A2-SEC-10): after PlanGate confirmation (beforeComplete != nil),
		// synthesis MUST NOT inject unapproved disk artifacts outside the approved plan_hash.
		if len(synthResp.Artifacts) > 0 && beforeComplete == nil {
			pendingArtifacts = append(pendingArtifacts, synthResp.Artifacts...)
		}
	}
	if assistantMsg == "" {
		assistantMsg = fmt.Sprintf("Completed %d actions (%d pending HITL approvals).", len(executed), len(pendingApprovals))
	}

	var emittedArtifacts []kernel.ArtifactOutput
	if len(pendingArtifacts) > 0 && ce.cfg.Artifacts != nil {
		for _, spec := range pendingArtifacts {
			outArt, artErr := ce.cfg.Artifacts.Emit(ctx, principal, sess.SessionID, sess.CorrelationID, spec)
			if artErr != nil {
				return nil, artErr
			}
			emittedArtifacts = append(emittedArtifacts, outArt)
		}
	}

	if _, err := ce.cfg.Sessions.AppendTurn(ctx, principal, kernel.AppendTurnInput{
		SessionID:      sess.SessionID,
		Kind:           kernel.TurnKindAssistant,
		Content:        assistantMsg,
		AuthorOverride: "assistant",
	}); err != nil {
		return nil, err
	}

	if beforeComplete != nil {
		if err := beforeComplete(); err != nil {
			return nil, err
		}
	}

	plan.Status = kernel.PlanStatusExecuted
	resp := &kernel.ConverseResponse{
		SessionID:        sess.SessionID,
		TurnSeq:          turnSeq,
		CorrelationID:    sess.CorrelationID,
		AssistantMessage: assistantMsg,
		ExecutedActions:  executed,
		PendingApprovals: pendingApprovals,
		Artifacts:        emittedArtifacts,
		Plan:             &plan,
	}
	emit(kernel.ConverseProgressEvent{
		SessionID:     sess.SessionID,
		TurnSeq:       turnSeq,
		CorrelationID: sess.CorrelationID,
		Stage:         kernel.StageCompleted,
		TotalSteps:    total,
		Detail:        "conversational turn completed",
		Plan:          &plan,
		FinalResponse: resp,
	})
	return resp, nil
}
