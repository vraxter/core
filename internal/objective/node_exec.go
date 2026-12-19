package objective

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/vraxter/core/internal/chaos"
	"github.com/vraxter/core/internal/policy"
	"github.com/vraxter/core/internal/workflow"
	"github.com/vraxter/core/pkg/kernel"
)

func (e *Engine) executeReadyNode(
	ctx context.Context,
	principal kernel.Principal,
	obj *kernel.Objective,
	pv kernel.PlanVersion,
	spec kernel.WorkflowNodeSpec,
	states map[string]kernel.WorkflowNodeRecord,
) {
	now := e.deps.Clock().UTC()
	rec := states[spec.NodeID]

	// 1. Evaluate pure CEL `when` condition before mapping or authorization.
	if strings.TrimSpace(spec.WhenExpr) != "" {
		vars := workflow.BuildCELContext(*obj, states, spec.NodeID)
		ok, err := workflow.EvaluatePureCELContext(ctx, spec.WhenExpr, vars)
		if err != nil {
			rec.Status, rec.Error, rec.UpdatedAt = kernel.NodeFailed, "when expression failed: "+err.Error(), now
			_ = e.deps.Store.UpsertWorkflowNode(ctx, rec)
			states[spec.NodeID] = rec
			return
		}
		if !ok {
			rec.Status, rec.UpdatedAt = kernel.NodeSkipped, now
			_ = e.deps.Store.UpsertWorkflowNode(ctx, rec)
			states[spec.NodeID] = rec
			return
		}
	}
	// 2. Resolve capability + typed FieldMappings + Draft-07 schema BEFORE PolicyGate.
	var inputSchema json.RawMessage
	var skillMeta kernel.CapabilityMetadata
	if spec.ActionKind == "" || spec.ActionKind == kernel.ActionKindWASMSkill {
		meta, err := e.deps.Capabilities.Resolve(ctx, obj.TenantID, obj.VerticalID, firstNonEmpty(spec.Target, spec.Capability))
		if err != nil {
			rec.Status, rec.Error, rec.UpdatedAt = kernel.NodeFailed, err.Error(), now
			_ = e.deps.Store.UpsertWorkflowNode(ctx, rec)
			states[spec.NodeID] = rec
			return
		}
		skillMeta, inputSchema = meta, meta.InputSchema
		rec.SkillVersion, rec.WASMSHA256 = meta.ProviderVersion, meta.WASMSHA256
	}
	resolvedInput, err := workflow.ResolveNodeInput(spec, states, inputSchema)
	if err != nil {
		rec.Status, rec.Error, rec.UpdatedAt = kernel.NodeFailed, err.Error(), now
		_ = e.deps.Store.UpsertWorkflowNode(ctx, rec)
		states[spec.NodeID] = rec
		return
	}
	rec.ResolvedInput = resolvedInput

	// 3. Single Trust Kernel PolicyGate evaluation.
	decisionID := fmt.Sprintf("obj-%s-v%d-%s", obj.ObjectiveID, pv.PlanVersion, spec.NodeID)
	proposal := kernel.ActionProposal{
		ProposalID:    uuid.NewString(),
		TenantID:      obj.TenantID,
		VerticalID:    obj.VerticalID,
		EventID:       decisionID,
		CorrelationID: obj.ObjectiveID,
		Origin:        kernel.OriginFastPath,
		ActionKind: kernel.ActionKindWASMSkill,
		Target:     firstNonEmpty(skillMeta.ProviderName, spec.Target),
		Parameters: resolvedInput,
		SecretRefs: spec.SecretRefs,
		Rationale:  fmt.Sprintf("objective %s plan v%d node %s", obj.ObjectiveID, pv.PlanVersion, spec.NodeID),
	}
	if spec.ActionKind != "" {
		proposal.ActionKind = spec.ActionKind
	}

	approvedTicket := e.checkApprovedNodeTicket(ctx, principal, *obj, pv, rec, proposal.Target)
	var decision kernel.PolicyDecision
	if approvedTicket != nil {
		decision = kernel.PolicyDecision{
			DecisionID:  "dec-hitl-" + approvedTicket.ApprovalID,
			TenantID:    obj.TenantID,
			VerticalID:  obj.VerticalID,
			PrincipalID: principal.ID,
			Allowed:     true,
			Effect:      kernel.EffectAllow,
			RuleID:      "hitl_approved:" + approvedTicket.ApprovalID,
			ApprovalID:  approvedTicket.ApprovalID,
			Reason:      "approved by " + approvedTicket.ResolvedBy,
			ActionHash:  approvedTicket.ActionHash,
			DecidedAt:   now,
		}
	} else {
		actionHash, hErr := policy.ComputeActionHash(proposal)
		if hErr != nil {
			rec.Status = kernel.NodeFailed
			rec.Error = hErr.Error()
			rec.UpdatedAt = now
			_ = e.deps.Store.UpsertWorkflowNode(ctx, rec)
			states[spec.NodeID] = rec
			return
		}
		dec, pErr := e.deps.Gate.Evaluate(ctx, principal, proposal, actionHash)
		if pErr != nil && !errors.Is(pErr, kernel.ErrApprovalRequired) {
			rec.Status = kernel.NodeFailed
			rec.Error = pErr.Error()
			rec.UpdatedAt = now
			_ = e.deps.Store.UpsertWorkflowNode(ctx, rec)
			states[spec.NodeID] = rec
			return
		}
		decision = dec
	}

	switch decision.Effect {
	case kernel.EffectDeny:
		rec.Status = kernel.NodeFailed
		rec.Error = fmt.Sprintf("policy denied (%s): %s", decision.RuleID, decision.Reason)
		rec.UpdatedAt = now
		_ = e.deps.Store.UpsertWorkflowNode(ctx, rec)
		states[spec.NodeID] = rec
		return
	case kernel.EffectRequireApproval:
		rec.Status = kernel.NodeAwaitingApproval
		rec.ApprovalID = decision.ApprovalID
		rec.UpdatedAt = now
		_ = e.deps.Store.UpsertWorkflowNode(ctx, rec)
		states[spec.NodeID] = rec
		return
	}

	// 4. Execute through Audit-Before-Act + 4-State OperationStore + WASM Sandbox.
	e.runAuthorizedNode(ctx, principal, obj, pv, spec, skillMeta, proposal, decision, approvedTicket, &rec)
	states[spec.NodeID] = rec
}

func (e *Engine) runAuthorizedNode(
	ctx context.Context,
	principal kernel.Principal,
	obj *kernel.Objective,
	pv kernel.PlanVersion,
	spec kernel.WorkflowNodeSpec,
	skillMeta kernel.CapabilityMetadata,
	proposal kernel.ActionProposal,
	decision kernel.PolicyDecision,
	approvedTicket *kernel.ApprovalTicket,
	rec *kernel.WorkflowNodeRecord,
) {
	now := e.deps.Clock().UTC()
	opID := uuid.NewString()
	approvedBy := ""
	if approvedTicket != nil {
		approvedBy = approvedTicket.ResolvedBy
	}
	hashes := e.deps.Gate.ComputeContextHashes(obj.TenantID, obj.VerticalID, []string{proposal.Target})

	opRec := kernel.OperationRecord{
		OperationID:          opID,
		ProposalID:           proposal.ProposalID,
		DecisionID:           decision.DecisionID,
		ApprovalID:           decision.ApprovalID,
		TenantID:             obj.TenantID,
		VerticalID:           obj.VerticalID,
		ObjectiveID:          obj.ObjectiveID,
		PlanHash:             pv.PlanHash,
		ActionKind:           proposal.ActionKind,
		Target:               proposal.Target,
		SkillVersion:         skillMeta.ProviderVersion,
		WASMSHA256:           skillMeta.WASMSHA256,
		ActionHash:           decision.ActionHash,
		RequestedBy:          obj.RequestedBy,
		ApprovedBy:           approvedBy,
		ConfigHash:           hashes.ConfigHash,
		PolicyHash:           hashes.PolicyHash,
		ExecutionContextHash: hashes.ExecutionContextHash,
		KernelVersion:        e.deps.KernelVersion,
		Contract:             e.deps.Gate.EffectiveIdempotencyContract(obj.TenantID, obj.VerticalID, proposal.Target, skillMeta.TrustTier, skillMeta.Idempotency),
		AuthorizationState:   kernel.AuthStateApproved,
		ExecutionState:       kernel.ExecStateIntentLogged,
		ExternalEffectState:  kernel.ExternalEffectNone,
		ReconciliationState:  kernel.ReconcileNotRequired,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	// Atomically claim node ('pending','ready') -> 'running' in SQLite CAS before
	// minting OperationRecord or AUDIT_ACTION_INTENT so concurrent ResumeObjective
	// callers can never double-execute the same workflow node (A2-DIST-07).
	rec.Status = kernel.NodeRunning
	rec.OperationID = opID
	rec.OperationIDs = append(rec.OperationIDs, opID)
	rec.Attempts++
	rec.StartedAt = &now
	rec.UpdatedAt = now
	if casStore, ok := e.deps.Store.(WorkflowNodeCASStore); ok {
		claimed, cErr := casStore.ClaimWorkflowNodeForRun(ctx, *rec)
		if cErr != nil {
			rec.Status = kernel.NodeFailed
			rec.Error = "workflow node CAS claim failed: " + cErr.Error()
			return
		}
		if !claimed {
			if fresh, gErr := e.deps.Store.GetWorkflowNode(ctx, obj.TenantID, obj.VerticalID, obj.ObjectiveID, pv.PlanVersion, spec.NodeID); gErr == nil {
				*rec = fresh
			}
			return
		}
	}

	if err := chaos.Hit("before_action_intent"); err != nil {
		rec.Status = kernel.NodeFailed
		rec.Error = err.Error()
		_ = e.deps.Store.UpsertWorkflowNode(ctx, *rec)
		return
	}
	if e.deps.OpStore != nil {
		if err := e.deps.OpStore.Create(ctx, opRec); err != nil {
			rec.Status = kernel.NodeFailed
			rec.Error = "operation intent persist failed: " + err.Error()
			rec.UpdatedAt = now
			_ = e.deps.Store.UpsertWorkflowNode(ctx, *rec)
			return
		}
	}

	if _, err := e.deps.Ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID: obj.TenantID, VerticalID: obj.VerticalID, PrincipalID: principal.ID, PrincipalRole: principal.Role,
		Kind: kernel.AuditActionIntent, DecisionID: decision.DecisionID, ActionHash: decision.ActionHash,
		ConfigHash: hashes.ConfigHash, PolicyHash: hashes.PolicyHash, ExecutionContextHash: hashes.ExecutionContextHash,
		KernelVersion: e.deps.KernelVersion, ObjectiveID: obj.ObjectiveID, PlanHash: pv.PlanHash,
		RequestedBy: obj.RequestedBy, ApprovedBy: approvedBy, SkillVersion: skillMeta.ProviderVersion, WASMSHA256: skillMeta.WASMSHA256,
		NodeID: spec.NodeID,
		Summary: fmt.Sprintf("objective %s v%d node %s intent (%s)", obj.ObjectiveID, pv.PlanVersion, spec.NodeID, proposal.Target),
	}); err != nil {
		rec.Status = kernel.NodeFailed
		rec.Error = "audit-before-act failed: " + err.Error()
		rec.UpdatedAt = now
		_ = e.deps.Store.UpsertWorkflowNode(ctx, *rec)
		return
	}

	if _, ok := e.deps.Store.(WorkflowNodeCASStore); !ok {
		_ = e.deps.Store.UpsertWorkflowNode(ctx, *rec)
	}

	obj.NodeExecutions++
	obj.UpdatedAt = now
	_ = e.deps.Store.UpdateObjective(ctx, *obj)

	opRec.ExecutionState = kernel.ExecStateRunning
	opRec.UpdatedAt = now
	if e.deps.OpStore != nil {
		_ = e.deps.OpStore.Update(ctx, opRec)
	}
	if err := chaos.Hit("after_action_intent_before_exec"); err != nil {
		rec.Status = kernel.NodeFailed
		rec.Error = err.Error()
		return
	}

	res, execErr := e.deps.Executor.Execute(ctx, decision, proposal)
	if err := chaos.Hit("after_external_effect_before_outcome"); err != nil {
		rec.Status = kernel.NodeIndeterminate
		rec.Error = err.Error()
		return
	}
	doneAt := e.deps.Clock().UTC()
	rec.CompletedAt = &doneAt
	rec.UpdatedAt = doneAt

	if execErr != nil || res.Status != kernel.ActionStatusSucceeded {
		errMsg := res.ErrorMessage
		if execErr != nil {
			errMsg = execErr.Error()
		}
		rec.Status = kernel.NodeFailed
		rec.Error = errMsg
		opRec.ExecutionState = kernel.ExecStateFailed
		if opRec.Contract.Mutating {
			opRec.ExternalEffectState = kernel.ExternalEffectUnknown
			opRec.ReconciliationState = kernel.ReconcilePending
			rec.Status = kernel.NodeIndeterminate
		} else {
			opRec.ExternalEffectState = kernel.ExternalEffectFailed
		}
		opRec.ErrorMessage = errMsg
		opRec.CompletedAt = &doneAt
		opRec.UpdatedAt = doneAt
		if e.deps.OpStore != nil {
			_ = e.deps.OpStore.Update(ctx, opRec)
		}
		_ = e.deps.Store.UpsertWorkflowNode(ctx, *rec)
		_, _ = e.deps.Ledger.Append(ctx, kernel.AuditEntryInput{
			TenantID: obj.TenantID, VerticalID: obj.VerticalID, PrincipalID: principal.ID, PrincipalRole: principal.Role,
			Kind: kernel.AuditActionFailed, DecisionID: decision.DecisionID, ActionHash: decision.ActionHash,
			ConfigHash: hashes.ConfigHash, PolicyHash: hashes.PolicyHash, ExecutionContextHash: hashes.ExecutionContextHash,
			KernelVersion: e.deps.KernelVersion, ObjectiveID: obj.ObjectiveID, PlanHash: pv.PlanHash,
			RequestedBy: obj.RequestedBy, ApprovedBy: approvedBy, SkillVersion: skillMeta.ProviderVersion, WASMSHA256: skillMeta.WASMSHA256,
			Summary: fmt.Sprintf("objective %s v%d node %s failed: %s", obj.ObjectiveID, pv.PlanVersion, spec.NodeID, errMsg),
		})
		return
	}

	rec.Status = kernel.NodeSucceeded
	rec.Output = res.Output
	rec.Error = ""
	opRec.ExecutionState = kernel.ExecStateCompleted
	if opRec.Contract.Mutating {
		opRec.ExternalEffectState = kernel.ExternalEffectConfirmed
	} else {
		opRec.ExternalEffectState = kernel.ExternalEffectNone
	}
	opRec.CompletedAt = &doneAt
	opRec.UpdatedAt = doneAt
	if err := chaos.Hit("during_persistence"); err != nil {
		return
	}
	if casStore, ok := e.deps.Store.(WorkflowNodeCASStore); ok && e.deps.OpStore != nil {
		_ = casStore.CommitNodeAndOperationAtomic(ctx, opRec, *rec)
	} else {
		if e.deps.OpStore != nil {
			_ = e.deps.OpStore.Update(ctx, opRec)
		}
		_ = e.deps.Store.UpsertWorkflowNode(ctx, *rec)
	}
	_, _ = e.deps.Ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID: obj.TenantID, VerticalID: obj.VerticalID, PrincipalID: principal.ID, PrincipalRole: principal.Role,
		Kind: kernel.AuditActionOutcome, DecisionID: decision.DecisionID, ActionHash: decision.ActionHash,
		ConfigHash: hashes.ConfigHash, PolicyHash: hashes.PolicyHash, ExecutionContextHash: hashes.ExecutionContextHash,
		KernelVersion: e.deps.KernelVersion, ObjectiveID: obj.ObjectiveID, PlanHash: pv.PlanHash,
		RequestedBy: obj.RequestedBy, ApprovedBy: approvedBy, SkillVersion: skillMeta.ProviderVersion, WASMSHA256: skillMeta.WASMSHA256,
		NodeID: spec.NodeID,
		Summary: fmt.Sprintf("objective %s v%d node %s succeeded (%dms)", obj.ObjectiveID, pv.PlanVersion, spec.NodeID, res.Usage.Duration.Milliseconds()),
	})
}
