package objective

import (
	"context"
	"fmt"

	"github.com/vraxter/core/internal/workflow"
	"github.com/vraxter/core/pkg/kernel"
)

func (e *Engine) driveObjective(ctx context.Context, principal kernel.Principal, obj kernel.Objective) (kernel.ObjectiveRunResult, error) {
	var lastCriteria []kernel.EvidenceCriterionResult

	for {
		if obj.Deadline != nil && e.deps.Clock().UTC().After(*obj.Deadline) {
			return e.finalizeObjective(ctx, principal, obj, kernel.ObjectiveFailed, "objective deadline exceeded", lastCriteria)
		}
		pv, err := e.deps.Store.GetPlanVersion(ctx, obj.TenantID, obj.VerticalID, obj.ObjectiveID, obj.ActivePlanVersion)
		if err != nil {
			return kernel.ObjectiveRunResult{}, err
		}
		nodeList, err := e.deps.Store.ListWorkflowNodes(ctx, obj.TenantID, obj.VerticalID, obj.ObjectiveID, pv.PlanVersion)
		if err != nil {
			return kernel.ObjectiveRunResult{}, err
		}
		states := make(map[string]kernel.WorkflowNodeRecord, len(nodeList))
		for _, nr := range nodeList {
			states[nr.NodeID] = nr
		}

		if pv.WorkflowStatus == kernel.WorkflowPending {
			_ = e.deps.Store.UpdatePlanStatus(ctx, obj.TenantID, obj.VerticalID, obj.ObjectiveID, pv.PlanVersion, kernel.WorkflowRunning, nil, nil, nil)
		}
		if obj.Status != kernel.ObjectiveRunning {
			obj.Status = kernel.ObjectiveRunning
			obj.UpdatedAt = e.deps.Clock().UTC()
			_ = e.deps.Store.UpdateObjective(ctx, obj)
		}

		step := workflow.NextStep(pv.DAG, states, obj.TerminationPolicy)
		for _, skipID := range step.ToSkip {
			rec := states[skipID]
			rec.Status = kernel.NodeSkipped
			rec.UpdatedAt = e.deps.Clock().UTC()
			_ = e.deps.Store.UpsertWorkflowNode(ctx, rec)
			states[skipID] = rec
		}

		if len(step.Ready) > 0 {
			for _, spec := range step.Ready {
				if obj.NodeExecutions >= obj.Budget.MaxNodeExecutions {
					return e.finalizeObjective(ctx, principal, obj, kernel.ObjectiveFailed, kernel.ErrBudgetExceeded.Error(), lastCriteria)
				}
				e.executeReadyNode(ctx, principal, &obj, pv, spec, states)
			}
			continue
		}

		// Pause in paused_hitl only when no executable branches remain and active
		// nodes await human approval or explicit orphan reconciliation.
		if step.HasActiveWait {
			obj.Status = kernel.ObjectivePausedHITL
			obj.UpdatedAt = e.deps.Clock().UTC()
			_ = e.deps.Store.UpdateObjective(ctx, obj)
			return e.buildResult(ctx, principal, obj, lastCriteria, false)
		}

		// All nodes of this PlanVersion are terminal -> Workflow finished.
		// Strictly separate Workflow completion from Objective completion.
		now := e.deps.Clock().UTC()
		wfStatus := kernel.WorkflowCompleted
		if step.AnyFailed {
			wfStatus = kernel.WorkflowFailed
		}
		_ = e.deps.Store.UpdatePlanStatus(ctx, obj.TenantID, obj.VerticalID, obj.ObjectiveID, pv.PlanVersion, wfStatus, nil, nil, &now)

		obj.Status = kernel.ObjectiveEvaluating
		obj.UpdatedAt = now
		_ = e.deps.Store.UpdateObjective(ctx, obj)
		_ = e.appendObjectiveAudit(ctx, principal, obj, pv.PlanHash, kernel.AuditObjectiveEvaluating, fmt.Sprintf("evaluating plan v%d", pv.PlanVersion), nil)

		ops := e.loadOperationsMap(ctx, states)
		canReplan := obj.InitialDAG == nil && e.deps.CogPlanner != nil
		evalRes := Evaluate(obj, pv, states, ops, e.makeRetryEligibility(principal, obj), canReplan)
		lastCriteria = evalRes.CriteriaResults
		obj.EvaluationSummary = evalRes.Summary

		switch evalRes.Recommendation {
		case RecommendComplete:
			return e.finalizeObjective(ctx, principal, obj, kernel.ObjectiveCompleted, "", lastCriteria)
		case RecommendEscalateHITL:
			obj.Status = kernel.ObjectivePausedHITL
			obj.UpdatedAt = e.deps.Clock().UTC()
			_ = e.deps.Store.UpdateObjective(ctx, obj)
			return e.buildResult(ctx, principal, obj, lastCriteria, false)
		case RecommendRetryNode:
			rec := states[evalRes.RetryNodeID]
			rec.Status = kernel.NodeReady
			rec.Error = ""
			rec.UpdatedAt = e.deps.Clock().UTC()
			_ = e.deps.Store.UpsertWorkflowNode(ctx, rec)
			_ = e.deps.Store.UpdatePlanStatus(ctx, obj.TenantID, obj.VerticalID, obj.ObjectiveID, pv.PlanVersion, kernel.WorkflowRunning, nil, nil, nil)
			continue
		case RecommendReplan:
			_ = e.appendObjectiveAudit(ctx, principal, obj, pv.PlanHash, kernel.AuditObjectiveReplanning, evalRes.ReplanReason, nil)
			if err := e.createNextPlanVersion(ctx, principal, &obj, evalRes.ReplanReason, nodeList); err != nil {
				return e.finalizeObjective(ctx, principal, obj, kernel.ObjectiveFailed, "replanning failed: "+err.Error(), lastCriteria)
			}
			continue
		default:
			return e.finalizeObjective(ctx, principal, obj, kernel.ObjectiveFailed, evalRes.Summary, lastCriteria)
		}
	}
}
