package ooda

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/pkg/kernel"
)

// ProvenanceContext carries the effective hashes, kernel/skill versions, and
// policy-adjusted idempotency contract for an execution at authorization time.
type ProvenanceContext struct {
	ConfigHash           string
	PolicyHash           string
	ExecutionContextHash string
	KernelVersion        string
	SkillVersion         string
	WASMSHA256           string
	Contract             kernel.IdempotencyContract
}

// ProvenanceProvider resolves ProvenanceContext for a target action.
type ProvenanceProvider func(tenantID, verticalID, ruleID string, kind kernel.ActionKind, target string) ProvenanceContext

// RegisterActuator registers a native host actuator governed by PolicyGate and AuditLedger.
func (p *ExecutionPipeline) RegisterActuator(a kernel.Actuator) error {
	if a == nil || strings.TrimSpace(a.Name()) == "" {
		return kernel.WrapError(kernel.ErrInvalidInput, "ExecutionPipeline.RegisterActuator", "actuator name is required")
	}
	p.mu.Lock()
	p.actuators[strings.TrimSpace(a.Name())] = a
	p.mu.Unlock()
	return nil
}

// AddTelemetrySink appends a telemetry consumer safely.
func (p *ExecutionPipeline) AddTelemetrySink(s kernel.TelemetrySink) {
	if s == nil {
		return
	}
	p.mu.Lock()
	p.sinks = append(p.sinks, s)
	p.mu.Unlock()
}

func (p *ExecutionPipeline) resolveProvenance(decision kernel.PolicyDecision, proposal kernel.ActionProposal) ProvenanceContext {
	if p.provenance == nil {
		return ProvenanceContext{}
	}
	return p.provenance(proposal.TenantID, proposal.VerticalID, decision.RuleID, proposal.ActionKind, proposal.Target)
}

func (p *ExecutionPipeline) enrichAuditEntry(in kernel.AuditEntryInput, prov ProvenanceContext, decision kernel.PolicyDecision, principal kernel.Principal) kernel.AuditEntryInput {
	in.ConfigHash = prov.ConfigHash
	in.PolicyHash = prov.PolicyHash
	in.ExecutionContextHash = prov.ExecutionContextHash
	in.KernelVersion = prov.KernelVersion
	in.SkillVersion = prov.SkillVersion
	in.WASMSHA256 = prov.WASMSHA256
	if in.RequestedBy == "" {
		if strings.TrimSpace(decision.RequestedBy) != "" {
			in.RequestedBy = strings.TrimSpace(decision.RequestedBy)
		} else {
			in.RequestedBy = principal.ID
		}
	}
	if decision.ApprovalID != "" && in.ApprovedBy == "" {
		in.ApprovedBy = decision.PrincipalID
	}
	return in
}

func (p *ExecutionPipeline) beginOperation(
	ctx context.Context,
	principal kernel.Principal,
	decision kernel.PolicyDecision,
	proposal kernel.ActionProposal,
	prov ProvenanceContext,
) (*kernel.OperationRecord, error) {
	if p.operations == nil {
		return nil, nil
	}
	opUUID, err := uuid.NewV7()
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "ExecutionPipeline.beginOperation", "failed generating UUIDv7")
	}
	now := time.Now().UTC()
	rec := kernel.OperationRecord{
		OperationID:          opUUID.String(),
		ProposalID:           proposal.ProposalID,
		DecisionID:           decision.DecisionID,
		ApprovalID:           decision.ApprovalID,
		TenantID:             proposal.TenantID,
		VerticalID:           proposal.VerticalID,
		ActionKind:           proposal.ActionKind,
		Target:               proposal.Target,
		SkillVersion:         prov.SkillVersion,
		WASMSHA256:           prov.WASMSHA256,
		ActionHash:           decision.ActionHash,
		RequestedBy:          firstNonEmptyStr(decision.RequestedBy, principal.ID),
		ConfigHash:           prov.ConfigHash,
		PolicyHash:           prov.PolicyHash,
		ExecutionContextHash: prov.ExecutionContextHash,
		KernelVersion:        prov.KernelVersion,
		Contract:             prov.Contract,
		AuthorizationState:   kernel.AuthStateApproved,
		ExecutionState:       kernel.ExecStateIntentLogged,
		ExternalEffectState:  kernel.ExternalEffectNone,
		ReconciliationState:  kernel.ReconcileNotRequired,
		CorrelationID:        proposal.CorrelationID,
		ParentEventID:        proposal.ParentEventID,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	if decision.ApprovalID != "" {
		rec.ApprovedBy = decision.PrincipalID
	}
	if err := p.operations.Create(ctx, rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (p *ExecutionPipeline) markOperationRunning(ctx context.Context, rec *kernel.OperationRecord) error {
	if p.operations == nil || rec == nil {
		return nil
	}
	rec.ExecutionState = kernel.ExecStateRunning
	if rec.Contract.Mutating {
		rec.ExternalEffectState = kernel.ExternalEffectUnknown
	}
	rec.UpdatedAt = time.Now().UTC()
	return p.operations.Update(ctx, *rec)
}

func (p *ExecutionPipeline) finishOperation(ctx context.Context, rec *kernel.OperationRecord, execErr error) {
	if p.operations == nil || rec == nil {
		return
	}
	now := time.Now().UTC()
	rec.UpdatedAt = now
	if execErr == nil {
		rec.ExecutionState = kernel.ExecStateCompleted
		if rec.Contract.Mutating {
			rec.ExternalEffectState = kernel.ExternalEffectConfirmed
		} else {
			rec.ExternalEffectState = kernel.ExternalEffectNone
		}
		rec.ReconciliationState = kernel.ReconcileNotRequired
		rec.CompletedAt = &now
	} else {
		rec.ExecutionState = kernel.ExecStateFailed
		rec.ErrorMessage = strings.TrimSpace(execErr.Error())
		if rec.Contract.Mutating && !errors.Is(execErr, kernel.ErrInvalidInput) && !errors.Is(execErr, kernel.ErrSchemaViolation) {
			rec.ExternalEffectState = kernel.ExternalEffectUnknown
			rec.ReconciliationState = kernel.ReconcilePending
		} else {
			rec.ExternalEffectState = kernel.ExternalEffectFailed
			rec.ReconciliationState = kernel.ReconcileNotRequired
			rec.CompletedAt = &now
		}
	}
	_ = p.operations.Update(ctx, *rec)
}

func firstNonEmptyStr(primary, fallback string) string {
	if s := strings.TrimSpace(primary); s != "" {
		return s
	}
	return strings.TrimSpace(fallback)
}
