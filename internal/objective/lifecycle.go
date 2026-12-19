package objective

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/vraxter/core/pkg/kernel"
)

func (e *Engine) syncPausedNodes(ctx context.Context, _ kernel.Principal, obj *kernel.Objective) error {
	if obj.ActivePlanVersion <= 0 {
		return nil
	}
	pv, err := e.deps.Store.GetPlanVersion(ctx, obj.TenantID, obj.VerticalID, obj.ObjectiveID, obj.ActivePlanVersion)
	if err != nil {
		return err
	}
	nodes, err := e.deps.Store.ListWorkflowNodes(ctx, obj.TenantID, obj.VerticalID, obj.ObjectiveID, pv.PlanVersion)
	if err != nil {
		return err
	}
	now := e.deps.Clock().UTC()
	var approvedBy []string
	var approvalIDs []string
	for _, nr := range nodes {
		switch nr.Status {
		case kernel.NodeAwaitingApproval:
			if nr.ApprovalID == "" || e.deps.Approvals == nil {
				continue
			}
			tk, err := e.deps.Approvals.Get(ctx, obj.TenantID, obj.VerticalID, nr.ApprovalID)
			if err != nil {
				continue
			}
			state := tk.State
			if state == kernel.ApprovalStatePending && !tk.ExpiresAt.IsZero() && !now.Before(tk.ExpiresAt) {
				state = kernel.ApprovalStateExpired
			}
			switch state {
			case kernel.ApprovalStateApproved, kernel.ApprovalStateConsumed:
				nr.Status = kernel.NodeReady
				nr.UpdatedAt = now
				_ = e.deps.Store.UpsertWorkflowNode(ctx, nr)
				if !slices.Contains(approvalIDs, tk.ApprovalID) {
					approvalIDs = append(approvalIDs, tk.ApprovalID)
				}
				if tk.ResolvedBy != "" && !slices.Contains(approvedBy, tk.ResolvedBy) {
					approvedBy = append(approvedBy, tk.ResolvedBy)
				}
			case kernel.ApprovalStateRejected, kernel.ApprovalStateExpired:
				nr.Status = kernel.NodeFailed
				nr.Error = fmt.Sprintf("approval %s %s", tk.ApprovalID, state)
				nr.UpdatedAt = now
				_ = e.deps.Store.UpsertWorkflowNode(ctx, nr)
			}
		case kernel.NodeIndeterminate:
			if nr.OperationID == "" || e.deps.OpStore == nil {
				continue
			}
			op, err := e.deps.OpStore.Get(ctx, obj.TenantID, obj.VerticalID, nr.OperationID)
			if err != nil {
				continue
			}
			switch op.ReconciliationState {
			case kernel.ReconcileReconciled:
				if op.ExternalEffectState == kernel.ExternalEffectFailed {
					nr.Status = kernel.NodeReady
					nr.Error = ""
				} else {
					nr.Status = kernel.NodeReconciled
					nr.Error = ""
				}
				nr.UpdatedAt = now
				_ = e.deps.Store.UpsertWorkflowNode(ctx, nr)
			case kernel.ReconcileAborted:
				nr.Status = kernel.NodeCancelled
				nr.Error = "reconciled as aborted by " + op.ReconciledBy
				nr.UpdatedAt = now
				_ = e.deps.Store.UpsertWorkflowNode(ctx, nr)
			case kernel.ReconcileNotRequired:
				if op.ExecutionState == kernel.ExecStateCompleted {
					nr.Status = kernel.NodeReconciled
					nr.Error = ""
					nr.UpdatedAt = now
					_ = e.deps.Store.UpsertWorkflowNode(ctx, nr)
				}
			}
		}
	}
	if len(approvalIDs) > 0 || len(approvedBy) > 0 {
		_ = e.deps.Store.UpdatePlanStatus(ctx, obj.TenantID, obj.VerticalID, obj.ObjectiveID, pv.PlanVersion, pv.WorkflowStatus, approvalIDs, approvedBy, nil)
	}
	return nil
}

func (e *Engine) checkApprovedNodeTicket(ctx context.Context, _ kernel.Principal, obj kernel.Objective, _ kernel.PlanVersion, rec kernel.WorkflowNodeRecord, target string) *kernel.ApprovalTicket {
	if rec.ApprovalID == "" || e.deps.Approvals == nil {
		return nil
	}
	tk, err := e.deps.Approvals.Get(ctx, obj.TenantID, obj.VerticalID, rec.ApprovalID)
	if err != nil || (tk.State != kernel.ApprovalStateApproved && tk.State != kernel.ApprovalStateConsumed) {
		return nil
	}
	hashes := e.deps.Gate.ComputeContextHashes(obj.TenantID, obj.VerticalID, []string{target})
	if tk.PolicyHash != "" && tk.PolicyHash != hashes.PolicyHash {
		return nil
	}
	if tk.ExecutionContextHash != "" && tk.ExecutionContextHash != hashes.ExecutionContextHash {
		return nil
	}
	return &tk
}

func (e *Engine) makeRetryEligibility(_ kernel.Principal, obj kernel.Objective) RetryEligibilityFn {
	return func(_ kernel.WorkflowNodeSpec, _ kernel.WorkflowNodeRecord, op *kernel.OperationRecord) bool {
		if op == nil || !op.CanAutoRetry() {
			return false
		}
		return obj.NodeExecutions < obj.Budget.MaxNodeExecutions
	}
}

func (e *Engine) loadOperationsMap(ctx context.Context, states map[string]kernel.WorkflowNodeRecord) map[string]kernel.OperationRecord {
	out := make(map[string]kernel.OperationRecord)
	if e.deps.OpStore == nil {
		return out
	}
	for _, nr := range states {
		if nr.OperationID == "" {
			continue
		}
		if op, err := e.deps.OpStore.Get(ctx, nr.TenantID, nr.VerticalID, nr.OperationID); err == nil {
			out[nr.OperationID] = op
		}
	}
	return out
}

func (e *Engine) reconcileExpiredHITL(ctx context.Context, obj *kernel.Objective) {
	if obj == nil || obj.Status != kernel.ObjectivePausedHITL || obj.ActivePlanVersion <= 0 || e.deps.Approvals == nil {
		return
	}
	nodes, err := e.deps.Store.ListWorkflowNodes(ctx, obj.TenantID, obj.VerticalID, obj.ObjectiveID, obj.ActivePlanVersion)
	if err != nil {
		return
	}
	now := e.deps.Clock().UTC()
	var expiredErrs []string
	for _, nr := range nodes {
		if nr.Status != kernel.NodeAwaitingApproval || nr.ApprovalID == "" {
			continue
		}
		tk, gErr := e.deps.Approvals.Get(ctx, obj.TenantID, obj.VerticalID, nr.ApprovalID)
		if gErr != nil {
			continue
		}
		expired := tk.State == kernel.ApprovalStateExpired ||
			(tk.State == kernel.ApprovalStatePending && !tk.ExpiresAt.IsZero() && !now.Before(tk.ExpiresAt))
		if !expired {
			continue
		}
		nr.Status = kernel.NodeFailed
		nr.Error = fmt.Sprintf("approval %s expired", tk.ApprovalID)
		nr.UpdatedAt = now
		_ = e.deps.Store.UpsertWorkflowNode(ctx, nr)
		expiredErrs = append(expiredErrs, nr.Error)
	}
	if len(expiredErrs) == 0 {
		return
	}
	reason := strings.Join(expiredErrs, "; ")
	_ = e.deps.Store.UpdatePlanStatus(ctx, obj.TenantID, obj.VerticalID, obj.ObjectiveID, obj.ActivePlanVersion, kernel.WorkflowFailed, nil, nil, &now)
	sysPrincipal := kernel.Principal{ID: "system:hitl-expiry", TenantID: obj.TenantID, VerticalID: obj.VerticalID, Role: kernel.RoleSecurityAdmin}
	if res, fErr := e.finalizeObjective(ctx, sysPrincipal, *obj, kernel.ObjectiveFailed, reason, nil); fErr == nil {
		*obj = res.Objective
	}
}

func (e *Engine) finalizeObjective(
	ctx context.Context,
	principal kernel.Principal,
	obj kernel.Objective,
	finalStatus kernel.ObjectiveStatus,
	failReason string,
	criteria []kernel.EvidenceCriterionResult,
) (kernel.ObjectiveRunResult, error) {
	now := e.deps.Clock().UTC()
	obj.Status = finalStatus
	obj.FailureReason = failReason
	obj.UpdatedAt = now
	obj.CompletedAt = &now
	if err := e.deps.Store.UpdateObjective(ctx, obj); err != nil {
		return kernel.ObjectiveRunResult{}, err
	}
	kind := kernel.AuditObjectiveCompleted
	summary := "objective completed: " + obj.Title
	if finalStatus == kernel.ObjectiveFailed {
		kind = kernel.AuditObjectiveFailed
		summary = "objective failed: " + failReason
	}
	_ = e.appendObjectiveAudit(ctx, principal, obj, "", kind, summary, nil)
	return e.buildResult(ctx, principal, obj, criteria, true)
}

func (e *Engine) buildResult(ctx context.Context, principal kernel.Principal, obj kernel.Objective, criteria []kernel.EvidenceCriterionResult, includeEvidence bool) (kernel.ObjectiveRunResult, error) {
	plans, _ := e.deps.Store.ListPlanVersions(ctx, obj.TenantID, obj.VerticalID, obj.ObjectiveID)
	nodesByPlan := make(map[int][]kernel.WorkflowNodeRecord, len(plans))
	allOps := make(map[string]kernel.OperationRecord)
	var activeNodes []kernel.WorkflowNodeRecord
	var activePV *kernel.PlanVersion
	var targets []string
	for i := range plans {
		pv := plans[i]
		nl, _ := e.deps.Store.ListWorkflowNodes(ctx, obj.TenantID, obj.VerticalID, obj.ObjectiveID, pv.PlanVersion)
		nodesByPlan[pv.PlanVersion] = nl
		if pv.PlanVersion == obj.ActivePlanVersion {
			activeNodes = nl
			activePV = &plans[i]
		}
		for _, nr := range nl {
			if nr.OperationID != "" && e.deps.OpStore != nil {
				if op, err := e.deps.OpStore.Get(ctx, nr.TenantID, nr.VerticalID, nr.OperationID); err == nil {
					allOps[nr.OperationID] = op
				}
			}
		}
		for _, sp := range pv.DAG.Nodes {
			if sp.Target != "" && !slices.Contains(targets, sp.Target) {
				targets = append(targets, sp.Target)
			}
		}
	}
	if len(criteria) == 0 && len(obj.AcceptanceCriteria) > 0 && activePV != nil {
		nodeMap := make(map[string]kernel.WorkflowNodeRecord, len(activeNodes))
		for _, nr := range activeNodes {
			nodeMap[nr.NodeID] = nr
		}
		criteria = Evaluate(obj, *activePV, nodeMap, allOps, nil, false).CriteriaResults
	}
	res := kernel.ObjectiveRunResult{
		Objective:       obj,
		Plans:           plans,
		Nodes:           activeNodes,
		CriteriaResults: criteria,
	}
	if includeEvidence {
		hashes := e.deps.Gate.ComputeContextHashes(obj.TenantID, obj.VerticalID, targets)
		_, seqTo, headHash := e.deps.Ledger.HeadStatus()
		ev, err := BuildAndSignEvidenceBundle(EvidenceInput{
			Objective:            obj,
			Plans:                plans,
			NodesByPlan:          nodesByPlan,
			Operations:           allOps,
			CriteriaResults:      criteria,
			KernelVersion:        e.deps.KernelVersion,
			ConfigHash:           hashes.ConfigHash,
			PolicyHash:           hashes.PolicyHash,
			ExecutionContextHash: hashes.ExecutionContextHash,
			AuditSeqTo:           seqTo,
			AuditHeadHash:        headHash,
			SigningKey:           e.deps.AuditKey,
			Now:                  e.deps.Clock().UTC(),
		})
		if err != nil {
			return kernel.ObjectiveRunResult{}, err
		}
		res.Evidence = &ev
		_ = e.appendObjectiveAudit(ctx, principal, obj, "", kernel.AuditEvidenceEmitted, fmt.Sprintf("evidence bundle %s emitted (%s)", ev.BundleID, obj.Status), nil)
	}
	return res, nil
}

func (e *Engine) appendObjectiveAudit(ctx context.Context, principal kernel.Principal, obj kernel.Objective, planHash string, kind kernel.AuditEventKind, summary string, payload json.RawMessage) error {
	hashes := e.deps.Gate.ComputeContextHashes(obj.TenantID, obj.VerticalID, nil)
	_, err := e.deps.Ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:             obj.TenantID,
		VerticalID:           obj.VerticalID,
		PrincipalID:          principal.ID,
		PrincipalRole:        principal.Role,
		Kind:                 kind,
		ConfigHash:           hashes.ConfigHash,
		PolicyHash:           hashes.PolicyHash,
		ExecutionContextHash: hashes.ExecutionContextHash,
		KernelVersion:        e.deps.KernelVersion,
		ObjectiveID:          obj.ObjectiveID,
		PlanHash:             planHash,
		RequestedBy:          obj.RequestedBy,
		Summary:              summary,
		Payload:              payload,
	})
	return err
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}
