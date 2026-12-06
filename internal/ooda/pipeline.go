package ooda

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// ActionHasher computes the canonical SHA-256 hex digest of an ActionProposal.
type ActionHasher func(kernel.ActionProposal) (string, error)

// EvalContextAttacher attaches Event and StateSnapshot to ctx for PolicyGate CEL rules.
type EvalContextAttacher func(ctx context.Context, ev *kernel.Event, snap *kernel.StateSnapshot) context.Context

// PipelineConfig wires orthogonal kernel interfaces into ExecutionPipeline.
type PipelineConfig struct {
	PolicyGate         kernel.PolicyGate
	AuditLedger        kernel.AuditLedger
	Operations         kernel.OperationStore
	Provenance         ProvenanceProvider
	WASMExecutor       kernel.ActionExecutor
	Actuators          []kernel.Actuator
	TelemetrySinks     []kernel.TelemetrySink
	HashAction         ActionHasher
	AttachEvalContext  EvalContextAttacher
	AcquireConcurrency ConcurrencySlotAcquirer
	MaxParallelActions int
}

// ExecutionPipeline enforces the non-bypassable Act stage for every proposal
// (Fast-Path or Cognitive Slow-Path):
//
//	PolicyGate -> AuditLedger(INTENT fail-closed) -> LimiterSlot -> Executor/Actuator -> AuditLedger(OUTCOME/FAILED) -> Telemetry
type ExecutionPipeline struct {
	gate          kernel.PolicyGate
	audit         kernel.AuditLedger
	operations    kernel.OperationStore
	provenance    ProvenanceProvider
	wasmExecutor  kernel.ActionExecutor
	hashAction    ActionHasher
	attachEvalCtx EvalContextAttacher
	acquireSlot   ConcurrencySlotAcquirer

	mu          sync.RWMutex
	maxParallel int
	actuators   map[string]kernel.Actuator
	sinks       []kernel.TelemetrySink
}

// NewExecutionPipeline validates mandatory fail-closed dependencies and builds ExecutionPipeline.
func NewExecutionPipeline(cfg PipelineConfig) (*ExecutionPipeline, error) {
	if cfg.PolicyGate == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewExecutionPipeline", "PolicyGate is required")
	}
	if cfg.AuditLedger == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewExecutionPipeline", "AuditLedger is required (fail-closed)")
	}
	maxPar := cfg.MaxParallelActions
	if maxPar == 0 {
		maxPar = config.DefaultMaxParallelActions
	}
	if maxPar < 1 || maxPar > config.MaxAllowedParallelActions {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewExecutionPipeline", fmt.Sprintf("max_parallel_actions must be 1..%d", config.MaxAllowedParallelActions))
	}
	actMap := make(map[string]kernel.Actuator, len(cfg.Actuators))
	for _, a := range cfg.Actuators {
		if a == nil || strings.TrimSpace(a.Name()) == "" {
			continue
		}
		actMap[strings.TrimSpace(a.Name())] = a
	}
	sinks := make([]kernel.TelemetrySink, 0, len(cfg.TelemetrySinks))
	for _, s := range cfg.TelemetrySinks {
		if s != nil {
			sinks = append(sinks, s)
		}
	}
	return &ExecutionPipeline{
		gate:          cfg.PolicyGate,
		audit:         cfg.AuditLedger,
		operations:    cfg.Operations,
		provenance:    cfg.Provenance,
		wasmExecutor:  cfg.WASMExecutor,
		hashAction:    cfg.HashAction,
		attachEvalCtx: cfg.AttachEvalContext,
		acquireSlot:   cfg.AcquireConcurrency,
		maxParallel:   maxPar,
		actuators:     actMap,
		sinks:         sinks,
	}, nil
}

// ExecuteProposal evaluates proposal through PolicyGate and enforces fail-closed
// auditing before any side effect can occur.
func (p *ExecutionPipeline) ExecuteProposal(
	ctx context.Context,
	principal kernel.Principal,
	proposal kernel.ActionProposal,
	ev *kernel.Event,
	snap *kernel.StateSnapshot,
) (kernel.ActionResult, error) {
	proposal = populateLineage(proposal, ev)
	if err := proposal.Validate(); err != nil {
		return kernel.ActionResult{ProposalID: proposal.ProposalID, Status: kernel.ActionStatusAborted, CompletedAt: time.Now().UTC()}, err
	}

	actionHash := ""
	if p.hashAction != nil {
		h, err := p.hashAction(proposal)
		if err != nil {
			return kernel.ActionResult{ProposalID: proposal.ProposalID, Status: kernel.ActionStatusAborted, CompletedAt: time.Now().UTC()}, err
		}
		actionHash = h
	}

	evalCtx := ctx
	if p.attachEvalCtx != nil {
		evalCtx = p.attachEvalCtx(ctx, ev, snap)
	}

	dec, evalErr := p.gate.Evaluate(evalCtx, principal, proposal, actionHash)
	if dec.RequiresApproval || errors.Is(evalErr, kernel.ErrApprovalRequired) {
		if _, auditErr := p.audit.Append(ctx, kernel.AuditEntryInput{
			TenantID:      proposal.TenantID,
			VerticalID:    proposal.VerticalID,
			PrincipalID:   principal.ID,
			PrincipalRole: principal.Role,
			Kind:          kernel.AuditApprovalRequested,
			DecisionID:    dec.DecisionID,
			ApprovalID:    dec.ApprovalID,
			ActionHash:    dec.ActionHash,
			ParentEventID: proposal.ParentEventID,
			CorrelationID: proposal.CorrelationID,
			Summary:       fmt.Sprintf("HITL approval requested for %s/%s", proposal.ActionKind, proposal.Target),
			Payload:       mustMarshalJSON(map[string]any{"proposal_id": proposal.ProposalID, "target": proposal.Target, "reason": dec.Reason}),
		}); auditErr != nil {
			return kernel.ActionResult{ProposalID: proposal.ProposalID, Status: kernel.ActionStatusAborted, CompletedAt: time.Now().UTC()},
				kernel.WrapError(kernel.ErrAuditFailure, "ExecutionPipeline.ExecuteProposal", auditErr.Error())
		}
		p.publishTelemetry(ctx, kernel.TelemetryEvent{
			TenantID:   proposal.TenantID,
			VerticalID: proposal.VerticalID,
			Kind:       kernel.TelemetryApprovalPending,
			EventID:    proposal.EventID,
			ProposalID: proposal.ProposalID,
			DecisionID: dec.DecisionID,
			Details:    mustMarshalJSON(map[string]any{"approval_id": dec.ApprovalID, "target": proposal.Target}),
		})
		return kernel.ActionResult{
			ProposalID:  proposal.ProposalID,
			DecisionID:  dec.DecisionID,
			ApprovalID:  dec.ApprovalID,
			Status:      kernel.ActionStatusPendingApproval,
			CompletedAt: time.Now().UTC(),
		}, kernel.WrapError(kernel.ErrApprovalRequired, "ExecutionPipeline.ExecuteProposal", "approval "+dec.ApprovalID)
	}

	if evalErr != nil || !dec.Allowed {
		if _, auditErr := p.audit.Append(ctx, kernel.AuditEntryInput{
			TenantID:      proposal.TenantID,
			VerticalID:    proposal.VerticalID,
			PrincipalID:   principal.ID,
			PrincipalRole: principal.Role,
			Kind:          kernel.AuditPolicyDenied,
			DecisionID:    dec.DecisionID,
			ActionHash:    dec.ActionHash,
			ParentEventID: proposal.ParentEventID,
			CorrelationID: proposal.CorrelationID,
			Summary:       fmt.Sprintf("policy denied %s/%s: %s", proposal.ActionKind, proposal.Target, dec.Reason),
			Payload:       mustMarshalJSON(map[string]any{"proposal_id": proposal.ProposalID, "target": proposal.Target, "rule_id": dec.RuleID}),
		}); auditErr != nil {
			return kernel.ActionResult{ProposalID: proposal.ProposalID, Status: kernel.ActionStatusAborted, CompletedAt: time.Now().UTC()},
				kernel.WrapError(kernel.ErrAuditFailure, "ExecutionPipeline.ExecuteProposal", auditErr.Error())
		}
		if evalErr == nil {
			evalErr = kernel.WrapError(kernel.ErrDenied, "ExecutionPipeline.ExecuteProposal", "policy denied")
		}
		return kernel.ActionResult{
			ProposalID:   proposal.ProposalID,
			DecisionID:   dec.DecisionID,
			Status:       kernel.ActionStatusDenied,
			ErrorMessage: evalErr.Error(),
			CompletedAt:  time.Now().UTC(),
		}, evalErr
	}

	return p.executeAuthorized(ctx, principal, dec, proposal)
}

// ExecuteApproved executes a previously suspended HITL proposal after verifying
// that decision is valid and the canonical action_hash still matches.
func (p *ExecutionPipeline) ExecuteApproved(
	ctx context.Context,
	principal kernel.Principal,
	decision kernel.PolicyDecision,
	proposal kernel.ActionProposal,
) (kernel.ActionResult, error) {
	proposal.Normalize()
	if err := proposal.Validate(); err != nil {
		return kernel.ActionResult{ProposalID: proposal.ProposalID, Status: kernel.ActionStatusAborted, CompletedAt: time.Now().UTC()}, err
	}
	if err := p.verifyApprovedDecision(decision, proposal); err != nil {
		status := kernel.ActionStatusAborted
		if errors.Is(err, kernel.ErrDenied) {
			status = kernel.ActionStatusDenied
		}
		return kernel.ActionResult{ProposalID: proposal.ProposalID, Status: status, CompletedAt: time.Now().UTC()}, err
	}
	return p.executeAuthorized(ctx, principal, decision, proposal)
}

func (p *ExecutionPipeline) executeAuthorized(
	ctx context.Context,
	principal kernel.Principal,
	decision kernel.PolicyDecision,
	proposal kernel.ActionProposal,
) (kernel.ActionResult, error) {
	if p.acquireSlot != nil {
		release, slotErr := p.acquireSlot(decision, proposal)
		if slotErr != nil {
			if _, auditErr := p.audit.Append(ctx, kernel.AuditEntryInput{
				TenantID:      proposal.TenantID,
				VerticalID:    proposal.VerticalID,
				PrincipalID:   principal.ID,
				PrincipalRole: principal.Role,
				Kind:          kernel.AuditPolicyDenied,
				DecisionID:    decision.DecisionID,
				ApprovalID:    decision.ApprovalID,
				ActionHash:    decision.ActionHash,
				ParentEventID: proposal.ParentEventID,
				CorrelationID: proposal.CorrelationID,
				Summary:       fmt.Sprintf("concurrency limit denied %s/%s: %s", proposal.ActionKind, proposal.Target, slotErr.Error()),
			}); auditErr != nil {
				return kernel.ActionResult{ProposalID: proposal.ProposalID, Status: kernel.ActionStatusAborted, CompletedAt: time.Now().UTC()},
					kernel.WrapError(kernel.ErrAuditFailure, "ExecutionPipeline.executeAuthorized", auditErr.Error())
			}
			return kernel.ActionResult{
				ProposalID:   proposal.ProposalID,
				DecisionID:   decision.DecisionID,
				Status:       kernel.ActionStatusDenied,
				ErrorCode:    "concurrency_limit",
				ErrorMessage: slotErr.Error(),
				CompletedAt:  time.Now().UTC(),
			}, slotErr
		}
		defer release()
	}

	prov := p.resolveProvenance(decision, proposal)
	// FAIL-CLOSED GATE: AUDIT_ACTION_INTENT MUST persist BEFORE any execution.
	if _, err := p.audit.Append(ctx, p.enrichAuditEntry(kernel.AuditEntryInput{
		TenantID:      proposal.TenantID,
		VerticalID:    proposal.VerticalID,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          kernel.AuditActionIntent,
		DecisionID:    decision.DecisionID,
		ApprovalID:    decision.ApprovalID,
		ActionHash:    decision.ActionHash,
		ParentEventID: proposal.ParentEventID,
		EventID:       proposal.EventID,
		CorrelationID: proposal.CorrelationID,
		Summary:       fmt.Sprintf("intent authorized: %s/%s (%s)", proposal.ActionKind, proposal.Target, proposal.Origin),
		Payload:       proposal.Parameters,
	}, prov, decision, principal)); err != nil {
		return kernel.ActionResult{
			ProposalID:   proposal.ProposalID,
			DecisionID:   decision.DecisionID,
			Status:       kernel.ActionStatusAborted,
			ErrorCode:    "audit_failure",
			ErrorMessage: "aborted fail-closed before side effects: audit intent write failed",
			CompletedAt:  time.Now().UTC(),
		}, kernel.WrapError(kernel.ErrAuditFailure, "ExecutionPipeline.executeAuthorized", err.Error())
	}

	opRec, opErr := p.beginOperation(ctx, principal, decision, proposal, prov)
	if opErr != nil {
		return kernel.ActionResult{ProposalID: proposal.ProposalID, DecisionID: decision.DecisionID, Status: kernel.ActionStatusAborted, CompletedAt: time.Now().UTC()}, opErr
	}
	_ = p.markOperationRunning(ctx, opRec)
	res, execErr := p.dispatch(ctx, decision, proposal)
	p.finishOperation(ctx, opRec, execErr)
	res.ProposalID = proposal.ProposalID
	res.DecisionID = decision.DecisionID
	res.ApprovalID = decision.ApprovalID
	if res.CompletedAt.IsZero() {
		res.CompletedAt = time.Now().UTC()
	}

	outcomeKind := kernel.AuditActionOutcome
	outcomeSummary := fmt.Sprintf("action succeeded: %s/%s", proposal.ActionKind, proposal.Target)
	if execErr != nil {
		res.Status = kernel.ActionStatusFailed
		res.ErrorMessage = execErr.Error()
		outcomeKind = kernel.AuditActionFailed
		outcomeSummary = fmt.Sprintf("action failed: %s/%s: %s", proposal.ActionKind, proposal.Target, execErr.Error())
	} else {
		res.Status = kernel.ActionStatusSucceeded
	}

	if _, auditErr := p.audit.Append(ctx, p.enrichAuditEntry(kernel.AuditEntryInput{
		TenantID:      proposal.TenantID,
		VerticalID:    proposal.VerticalID,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          outcomeKind,
		DecisionID:    decision.DecisionID,
		ApprovalID:    decision.ApprovalID,
		ActionHash:    decision.ActionHash,
		ParentEventID: proposal.ParentEventID,
		EventID:       proposal.EventID,
		CorrelationID: proposal.CorrelationID,
		Summary:       outcomeSummary,
		Payload:       mustMarshalJSON(map[string]any{"status": res.Status, "usage": res.Usage, "output": res.Output}),
	}, prov, decision, principal)); auditErr != nil {
		return res, kernel.WrapError(kernel.ErrAuditFailure, "ExecutionPipeline.executeAuthorized", auditErr.Error())
	}

	p.publishTelemetry(ctx, kernel.TelemetryEvent{
		TenantID:   proposal.TenantID,
		VerticalID: proposal.VerticalID,
		Kind:       kernel.TelemetryActionCompleted,
		EventID:    proposal.EventID,
		ProposalID: proposal.ProposalID,
		DecisionID: decision.DecisionID,
		Details:    mustMarshalJSON(map[string]any{"status": res.Status, "target": proposal.Target, "origin": proposal.Origin}),
	})
	return res, execErr
}
