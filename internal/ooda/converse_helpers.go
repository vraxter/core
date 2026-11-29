package ooda

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"

	"github.com/vraxter/core/pkg/kernel"
)

func (ce *ConverseEngine) resolveOrCreateSession(ctx context.Context, principal kernel.Principal, sessionID, msg string) (kernel.Session, error) {
	if sessionID == "" {
		title := msg
		if len(title) > 64 {
			title = title[:64]
		}
		return ce.cfg.Sessions.CreateSession(ctx, principal, kernel.CreateSessionInput{
			TenantID:   principal.TenantID,
			VerticalID: principal.VerticalID,
			Title:      title,
		})
	}
	return ce.cfg.Sessions.GetSession(ctx, principal, sessionID, 0)
}

func (ce *ConverseEngine) buildExecutionPlan(
	ctx context.Context,
	principal kernel.Principal,
	sess kernel.Session,
	turnSeq uint64,
	ev kernel.Event,
	specialists []kernel.SpecialistProfile,
	cogResp kernel.CognitiveResponse,
) (kernel.ExecutionPlan, error) {
	planUUID, err := uuid.NewV7()
	if err != nil {
		return kernel.ExecutionPlan{}, kernel.WrapError(kernel.ErrCryptoFailure, "buildExecutionPlan", "failed generating plan UUIDv7")
	}

	steps := make([]kernel.PlannedStep, 0, len(cogResp.Proposals))
	for i, prop := range cogResp.Proposals {
		prop.ParentEventID = ev.ID
		prop.CorrelationID = sess.CorrelationID
		specID := matchSpecialistID(specialists, prop.Target)
		reqHITL := false
		if ce.cfg.PredictHITL != nil {
			reqHITL = ce.cfg.PredictHITL(ctx, principal, prop)
		}
		steps = append(steps, kernel.PlannedStep{
			StepIndex:    i + 1,
			Kind:         prop.ActionKind,
			Target:       prop.Target,
			SpecialistID: specID,
			RequiresHITL: reqHITL,
			Rationale:    prop.Rationale,
			Proposal:     prop,
		})
	}

	planHash, err := ce.cfg.HashPlan(steps)
	if err != nil {
		return kernel.ExecutionPlan{}, err
	}
	summary := fmt.Sprintf("%d planned step(s)", len(steps))
	if cogResp.AssistantMessage != "" {
		summary = cogResp.AssistantMessage
	}

	return kernel.ExecutionPlan{
		PlanID:            planUUID.String(),
		TenantID:          sess.TenantID,
		VerticalID:        sess.VerticalID,
		SessionID:         sess.SessionID,
		TurnSeq:           turnSeq,
		CorrelationID:     sess.CorrelationID,
		PlanHash:          planHash,
		Summary:           summary,
		Steps:             steps,
		Artifacts:         slices.Clone(cogResp.Artifacts),
		RequiresSynthesis: cogResp.RequiresSynthesis,
		AssistantMessage:  cogResp.AssistantMessage,
		Status:            kernel.PlanStatusPendingConfirmation,
		CreatedAt:         ce.cfg.Clock().UTC(),
	}, nil
}

func shouldPauseForPlanApproval(mode kernel.PlanMode, plan kernel.ExecutionPlan) bool {
	if len(plan.Steps) == 0 {
		return false
	}
	if mode == kernel.PlanModePlanFirst {
		return true
	}
	if mode == kernel.PlanModeSmart {
		if len(plan.Steps) > 2 {
			return true
		}
		for _, s := range plan.Steps {
			if s.SpecialistID != "" || s.RequiresHITL {
				return true
			}
		}
	}
	return false
}

func matchSpecialistID(specialists []kernel.SpecialistProfile, target string) string {
	for _, sp := range specialists {
		if slices.Contains(sp.Targets, target) {
			return sp.ID
		}
	}
	return ""
}

func (ce *ConverseEngine) auditDenialIfNeeded(ctx context.Context, principal kernel.Principal, op string, err error) error {
	if !errors.Is(err, kernel.ErrPermissionDenied) && !errors.Is(err, kernel.ErrDenied) && !errors.Is(err, kernel.ErrPlanTampered) {
		return err
	}
	if _, auditErr := ce.cfg.Audit.Append(ctx, kernel.AuditEntryInput{
		TenantID:      principal.TenantID,
		VerticalID:    principal.VerticalID,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          kernel.AuditAccessDenied,
		Summary:       fmt.Sprintf("converse/plan access denied (%s): %s", op, err.Error()),
	}); auditErr != nil {
		return errors.Join(err, kernel.WrapError(kernel.ErrAuditFailure, "ConverseEngine.auditDenial", auditErr.Error()))
	}
	return err
}
