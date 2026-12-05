// Package objective coordinates persistent operational Objectives, immutable
// PlanVersions (v1..vN), pure operational Evaluation, bounded replanning,
// unified single-route execution (including 1-node ExecuteSkill), and signed
// forensic Evidence Bundles.
package objective

import (
	"fmt"
	"strings"

	"github.com/vraxter/core/internal/workflow"
	"github.com/vraxter/core/pkg/kernel"
)

// Recommendation is the pure, side-effect-free decision returned by Evaluator.
// Evaluator NEVER executes actions or grants authorization; it only recommends
// the next state transition to the Objective Engine + Trust Kernel.
type Recommendation string

const (
	RecommendComplete     Recommendation = "complete"
	RecommendFail         Recommendation = "fail"
	RecommendRetryNode    Recommendation = "retry_node"
	RecommendEscalateHITL Recommendation = "escalate_hitl"
	RecommendReplan       Recommendation = "replan"
)

// EvaluationResult captures the pure outcome of evaluating a finished or paused
// Workflow against the Objective's operational acceptance criteria.
type EvaluationResult struct {
	Recommendation  Recommendation                   `json:"recommendation"`
	Summary         string                           `json:"summary"`
	CriteriaResults []kernel.EvidenceCriterionResult `json:"criteria_results,omitempty"`
	RetryNodeID     string                           `json:"retry_node_id,omitempty"`
	ReplanReason    string                           `json:"replan_reason,omitempty"`
}

// RetryEligibilityFn checks whether a failed node is strictly permitted for an
// automatic safe retry (execution_state eligible, external_effect_state !=
// unknown, effective retry_safe/idempotent after PolicyGate conservative
// override, and budget remaining).
type RetryEligibilityFn func(spec kernel.WorkflowNodeSpec, rec kernel.WorkflowNodeRecord, op *kernel.OperationRecord) bool

// Evaluate performs pure operational evaluation of a PlanVersion's outputs
// against obj.AcceptanceCriteria, strictly separating Workflow completion from
// Objective completion.
func Evaluate(
	obj kernel.Objective,
	pv kernel.PlanVersion,
	nodes map[string]kernel.WorkflowNodeRecord,
	ops map[string]kernel.OperationRecord,
	canRetry RetryEligibilityFn,
	canReplan bool,
) EvaluationResult {
	// 1. Indeterminate external effect ALWAYS escalates to HITL reconciliation;
	// never auto-retry and never mark completed.
	for _, spec := range pv.DAG.Nodes {
		rec := nodes[spec.NodeID]
		var opPtr *kernel.OperationRecord
		if rec.OperationID != "" {
			if op, ok := ops[rec.OperationID]; ok {
				opPtr = &op
			}
		}
		if rec.Status == kernel.NodeIndeterminate ||
			(opPtr != nil && (opPtr.ExternalEffectState == kernel.ExternalEffectUnknown || opPtr.ReconciliationState == kernel.ReconcilePending)) {
			return EvaluationResult{
				Recommendation: RecommendEscalateHITL,
				Summary:        fmt.Sprintf("node %q has indeterminate external effect; explicit operator reconciliation required", spec.NodeID),
			}
		}
	}

	// 2. Check for safely retryable failed nodes (strict 4-condition gate).
	for _, spec := range pv.DAG.Nodes {
		rec := nodes[spec.NodeID]
		if rec.Status != kernel.NodeFailed {
			continue
		}
		var opPtr *kernel.OperationRecord
		if rec.OperationID != "" {
			if op, ok := ops[rec.OperationID]; ok {
				opPtr = &op
			}
		}
		if spec.MaxRetries > 0 && rec.Attempts <= spec.MaxRetries && canRetry != nil && canRetry(spec, rec, opPtr) {
			return EvaluationResult{
				Recommendation: RecommendRetryNode,
				RetryNodeID:    spec.NodeID,
				Summary:        fmt.Sprintf("node %q failed safely (no indeterminate effect) and is eligible for bounded retry %d/%d", spec.NodeID, rec.Attempts, spec.MaxRetries),
			}
		}
	}

	// 3. Evaluate explicit operational AcceptanceCriteria (pure CEL, zero I/O).
	if len(obj.AcceptanceCriteria) > 0 {
		results := make([]kernel.EvidenceCriterionResult, 0, len(obj.AcceptanceCriteria))
		var failedRequired []string
		for _, c := range obj.AcceptanceCriteria {
			vars := workflow.BuildCELContext(obj, nodes, c.NodeID)
			passed, err := workflow.EvaluatePureCEL(c.Expression, vars)
			detail := "satisfied"
			if err != nil {
				passed = false
				detail = "evaluation error: " + err.Error()
			} else if !passed {
				detail = "criterion evaluated to false"
			}
			results = append(results, kernel.EvidenceCriterionResult{
				CriterionID: c.ID,
				Description: c.Description,
				NodeID:      c.NodeID,
				Passed:      passed,
				Detail:      detail,
			})
			if !passed && c.Required {
				failedRequired = append(failedRequired, fmt.Sprintf("%s (%s)", c.ID, detail))
			}
		}
		if len(failedRequired) == 0 {
			return EvaluationResult{
				Recommendation:  RecommendComplete,
				Summary:         fmt.Sprintf("all %d acceptance criteria satisfied on plan v%d", len(results), pv.PlanVersion),
				CriteriaResults: results,
			}
		}
		reason := "acceptance criteria not met: " + strings.Join(failedRequired, "; ")
		if canReplan && obj.ActivePlanVersion < obj.Budget.MaxRounds {
			return EvaluationResult{
				Recommendation:  RecommendReplan,
				Summary:         reason,
				ReplanReason:    reason,
				CriteriaResults: results,
			}
		}
		return EvaluationResult{
			Recommendation:  RecommendFail,
			Summary:         reason,
			CriteriaResults: results,
		}
	}

	// 4. Default evaluation when no explicit CEL criteria were provided:
	// every non-skipped node (including post-action verifiers) must succeed/reconcile.
	var failedNodes []string
	for _, spec := range pv.DAG.Nodes {
		rec := nodes[spec.NodeID]
		if rec.Status == kernel.NodeFailed || rec.Status == kernel.NodeCancelled {
			failedNodes = append(failedNodes, fmt.Sprintf("%s (%s)", spec.NodeID, rec.Error))
		}
	}
	if len(failedNodes) == 0 {
		return EvaluationResult{
			Recommendation: RecommendComplete,
			Summary:        fmt.Sprintf("workflow plan v%d completed with all executed nodes succeeded", pv.PlanVersion),
		}
	}
	reason := "workflow node failures: " + strings.Join(failedNodes, "; ")
	if canReplan && obj.ActivePlanVersion < obj.Budget.MaxRounds {
		return EvaluationResult{
			Recommendation: RecommendReplan,
			Summary:        reason,
			ReplanReason:   reason,
		}
	}
	return EvaluationResult{
		Recommendation: RecommendFail,
		Summary:        reason,
	}
}
