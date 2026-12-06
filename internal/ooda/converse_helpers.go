package ooda

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/vraxter/core/pkg/config"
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
	targets []kernel.TargetSpec,
	specialists []kernel.SpecialistProfile,
	cogResp kernel.CognitiveResponse,
) (kernel.ExecutionPlan, error) {
	planUUID, err := uuid.NewV7()
	if err != nil {
		return kernel.ExecutionPlan{}, kernel.WrapError(kernel.ErrCryptoFailure, "buildExecutionPlan", "failed generating plan UUIDv7")
	}

	targetDesc := make(map[string]string, len(targets))
	for _, spec := range targets {
		targetDesc[string(spec.ActionKind)+"|"+strings.TrimSpace(spec.Target)] = strings.TrimSpace(spec.Description)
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
		rationale := strings.TrimSpace(prop.Rationale)
		if rationale == "" {
			if desc := targetDesc[string(prop.ActionKind)+"|"+strings.TrimSpace(prop.Target)]; desc != "" {
				rationale = desc
			} else {
				rationale = fmt.Sprintf("Execute %s/%s", prop.ActionKind, prop.Target)
			}
		}
		steps = append(steps, kernel.PlannedStep{
			StepIndex:    i + 1,
			Kind:         prop.ActionKind,
			Target:       prop.Target,
			SpecialistID: specID,
			RequiresHITL: reqHITL,
			Rationale:    rationale,
			Proposal:     prop,
		})
	}

	var hashes config.ConfigHashes
	if ce.cfg.ContextHashes != nil {
		stepTargets := make([]string, 0, len(steps))
		for _, s := range steps {
			stepTargets = append(stepTargets, s.Target)
		}
		hashes = ce.cfg.ContextHashes(sess.TenantID, sess.VerticalID, stepTargets)
	}
	summary := fmt.Sprintf("%d planned step(s)", len(steps))
	if cogResp.AssistantMessage != "" {
		summary = cogResp.AssistantMessage
	}

	plan := kernel.ExecutionPlan{
		PlanID:               planUUID.String(),
		TenantID:             sess.TenantID,
		VerticalID:           sess.VerticalID,
		SessionID:            sess.SessionID,
		TurnSeq:              turnSeq,
		CorrelationID:        sess.CorrelationID,
		PolicyHash:           hashes.PolicyHash,
		ExecutionContextHash: hashes.ExecutionContextHash,
		ConfigHash:           hashes.ConfigHash,
		RequestedBy:          principal.ID,
		Summary:              summary,
		Steps:                steps,
		Artifacts:            slices.Clone(cogResp.Artifacts),
		RequiresSynthesis:    cogResp.RequiresSynthesis,
		AssistantMessage:     cogResp.AssistantMessage,
		Status:               kernel.PlanStatusPendingConfirmation,
		CreatedAt:            ce.cfg.Clock().UTC(),
	}
	var planHash string
	if ce.cfg.HashExecutionPlan != nil {
		planHash, err = ce.cfg.HashExecutionPlan(plan)
	} else {
		planHash, err = ce.cfg.HashPlan(steps)
	}
	if err != nil {
		return kernel.ExecutionPlan{}, err
	}
	plan.PlanHash = planHash
	return plan, nil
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

func (ce *ConverseEngine) verifyPlanApprovalConstraints(ctx context.Context, principal kernel.Principal, req kernel.ResolvePlanRequest) error {
	plan, err := ce.cfg.Plans.GetPlan(ctx, principal, req.SessionID, req.PlanID)
	if err != nil {
		return err
	}
	if exp := strings.TrimSpace(req.ExpectedPlanHash); exp != "" && exp != plan.PlanHash {
		return kernel.WrapError(kernel.ErrPlanTampered, "ConverseEngine.ResolvePlan", "expected_plan_hash does not match persisted plan_hash")
	}
	if exp := strings.TrimSpace(req.ExpectedPolicyHash); exp != "" && plan.PolicyHash != "" && exp != plan.PolicyHash {
		return kernel.WrapError(kernel.ErrApprovalContextChanged, "ConverseEngine.ResolvePlan", "expected_policy_hash does not match plan policy_hash")
	}
	if exp := strings.TrimSpace(req.ExpectedExecutionContextHash); exp != "" && plan.ExecutionContextHash != "" && exp != plan.ExecutionContextHash {
		return kernel.WrapError(kernel.ErrApprovalContextChanged, "ConverseEngine.ResolvePlan", "expected_execution_context_hash does not match plan execution_context_hash")
	}
	if ce.cfg.FourEyes != nil && ce.cfg.FourEyes(plan.TenantID, plan.VerticalID) {
		if reqBy := strings.TrimSpace(plan.RequestedBy); reqBy != "" && strings.EqualFold(reqBy, strings.TrimSpace(principal.ID)) {
			return kernel.WrapError(kernel.ErrFourEyesViolation, "ConverseEngine.ResolvePlan", "requester "+reqBy+" cannot approve own plan under four-eyes governance")
		}
	}
	if ce.cfg.ContextHashes != nil && (plan.PolicyHash != "" || plan.ExecutionContextHash != "") {
		stepTargets := make([]string, 0, len(plan.Steps))
		for _, s := range plan.Steps {
			stepTargets = append(stepTargets, s.Target)
		}
		cur := ce.cfg.ContextHashes(plan.TenantID, plan.VerticalID, stepTargets)
		if plan.PolicyHash != "" && cur.PolicyHash != "" && plan.PolicyHash != cur.PolicyHash {
			return kernel.WrapError(kernel.ErrApprovalContextChanged, "ConverseEngine.ResolvePlan", "policy_hash changed since plan was proposed")
		}
		if plan.ExecutionContextHash != "" && cur.ExecutionContextHash != "" && plan.ExecutionContextHash != cur.ExecutionContextHash {
			return kernel.WrapError(kernel.ErrApprovalContextChanged, "ConverseEngine.ResolvePlan", "execution_context_hash changed since plan was proposed")
		}
	}
	return nil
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

func (ce *ConverseEngine) emitCognitiveTelemetry(ctx context.Context, tenantID, verticalID, eventID string, resp kernel.CognitiveResponse) {
	if ce.cfg.Pipeline == nil {
		return
	}
	delta := resp.Usage.TotalTokens
	if delta <= 0 {
		delta = resp.Usage.PromptTokens + resp.Usage.CompletionTokens
	}
	details := map[string]any{
		"provider":     resp.Provider,
		"model":        resp.Model,
		"tokens_delta": delta,
		"latency_ms":   resp.Latency.Milliseconds(),
	}
	if ce.cfg.TokensUsed != nil {
		if used := ce.cfg.TokensUsed(tenantID, verticalID); used > 0 {
			details["tokens_used"] = used
		}
	}
	ce.cfg.Pipeline.publishTelemetry(ctx, kernel.TelemetryEvent{
		TenantID:   kernel.NormalizeTenantID(tenantID),
		VerticalID: verticalID,
		Kind:       kernel.TelemetrySlowPathInvoked,
		EventID:    eventID,
		Details:    mustMarshalJSON(details),
	})
}
