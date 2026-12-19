package objective

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/internal/audit"
	"github.com/vraxter/core/internal/capability"
	"github.com/vraxter/core/internal/planner"
	"github.com/vraxter/core/internal/policy"
	"github.com/vraxter/core/pkg/kernel"
)

// ApprovalReader looks up persisted HITL approval tickets by ID.
type ApprovalReader interface {
	Get(ctx context.Context, tenantID, verticalID, approvalID string) (kernel.ApprovalTicket, error)
}

// Dependencies wires the Objective Engine onto the single Trust Kernel stack
// (PolicyGate, AuditLedger, OperationStore, ActionExecutor, CapabilityRegistry, Planners).
type Dependencies struct {
	Store         kernel.ObjectiveStore
	OpStore       kernel.OperationStore
	Idempotency   IdempotencyStore
	Approvals     ApprovalReader
	Gate          *policy.Gate
	Ledger        *audit.Ledger
	Executor      kernel.ActionExecutor
	Capabilities  *capability.Registry
	DetPlanner    *planner.DeterministicPlanner
	CogPlanner    *planner.CognitivePlanner
	AuditKey      ed25519.PrivateKey
	KernelVersion string
	Clock         func() time.Time
}

// Engine executes persistent Objectives through immutable PlanVersions and the
// single Trust Kernel security pipeline.
type Engine struct {
	deps Dependencies
}

// NewEngine constructs an Objective Engine.
func NewEngine(deps Dependencies) *Engine {
	if deps.Clock == nil {
		deps.Clock = func() time.Time { return time.Now().UTC() }
	}
	return &Engine{deps: deps}
}

// ExecuteSkillDirect invokes a single WASM skill by instantiating a trivial
// 1-node Objective + Plan v1 that traverses the EXACT same security pipeline
// as any multi-step Objective (zero parallel security implementation).
func (e *Engine) ExecuteSkillDirect(ctx context.Context, req kernel.ExecuteSkillRequest) (kernel.ObjectiveRunResult, error) {
	req.Principal.Normalize()
	if err := req.Principal.Validate(); err != nil {
		return kernel.ObjectiveRunResult{}, err
	}
	skillName := strings.TrimSpace(req.SkillName)
	if skillName == "" {
		return kernel.ObjectiveRunResult{}, kernel.WrapError(kernel.ErrInvalidInput, "Engine.ExecuteSkillDirect", "skill_name is required")
	}
	in := req.Input
	if len(in) == 0 {
		in = json.RawMessage(`{}`)
	}
	if strings.TrimSpace(req.IdempotencyKey) != "" && e.deps.Idempotency != nil {
		return e.executeSkillWithIdempotency(ctx, req, skillName, in)
	}
	return e.createAndRunWithID(ctx, directSkillObjectiveReq(req, skillName, in), "")
}

// CreateAndRun persists a new Objective, creates Plan v1 via the selected
// Planner, and drives execution until completion, failure, abort, or HITL pause.
func (e *Engine) CreateAndRun(ctx context.Context, req kernel.CreateObjectiveRequest) (kernel.ObjectiveRunResult, error) {
	return e.createAndRunWithID(ctx, req, "")
}

func (e *Engine) createAndRunWithID(ctx context.Context, req kernel.CreateObjectiveRequest, preObjID string) (kernel.ObjectiveRunResult, error) {
	req.Principal.Normalize()
	if err := req.Principal.Validate(); err != nil {
		return kernel.ObjectiveRunResult{}, err
	}
	if !req.Principal.Role.CanResolveApprovals() {
		return kernel.ObjectiveRunResult{}, kernel.WrapError(kernel.ErrPermissionDenied, "Engine.CreateAndRun", "operator or security_admin role required")
	}
	if strings.TrimSpace(req.Goal) == "" && strings.TrimSpace(req.Title) == "" {
		return kernel.ObjectiveRunResult{}, kernel.WrapError(kernel.ErrInvalidInput, "Engine.CreateAndRun", "goal or title is required")
	}

	now := e.deps.Clock().UTC()
	_, headSeq, _ := e.deps.Ledger.HeadStatus()
	objID := strings.TrimSpace(preObjID)
	if objID == "" {
		objID = uuid.NewString()
	}
	obj := kernel.Objective{
		ObjectiveID:            objID,
		TenantID:               req.Principal.TenantID,
		VerticalID:             req.Principal.VerticalID,
		Title:                  req.Title,
		Goal:                   req.Goal,
		RequestedBy:            req.Principal.ID,
		Status:                 kernel.ObjectiveCreated,
		TerminationPolicy:      req.TerminationPolicy,
		Budget:                 req.Budget,
		Deadline:               req.Deadline,
		OperationalConstraints: req.OperationalConstraints,
		EscalationConditions:   req.EscalationConditions,
		AcceptanceCriteria:     req.AcceptanceCriteria,
		InitialDAG:             req.InitialDAG,
		AuditSeqFrom:           headSeq + 1,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	obj.Normalize()
	if obj.Title == "" {
		obj.Title = obj.Goal
	}
	if err := e.deps.Store.CreateObjective(ctx, obj); err != nil {
		return kernel.ObjectiveRunResult{}, err
	}
	if err := e.appendObjectiveAudit(ctx, req.Principal, obj, "", kernel.AuditObjectiveCreated, "objective created: "+obj.Title, nil); err != nil {
		return kernel.ObjectiveRunResult{}, err
	}

	if err := e.createNextPlanVersion(ctx, req.Principal, &obj, "", nil); err != nil {
		obj.Status = kernel.ObjectiveFailed
		obj.FailureReason = err.Error()
		obj.UpdatedAt = e.deps.Clock().UTC()
		doneAt := obj.UpdatedAt
		obj.CompletedAt = &doneAt
		_ = e.deps.Store.UpdateObjective(ctx, obj)
		_ = e.appendObjectiveAudit(ctx, req.Principal, obj, "", kernel.AuditObjectiveFailed, "planning failed: "+err.Error(), nil)
		return e.buildResult(ctx, req.Principal, obj, nil, true)
	}
	return e.driveObjective(ctx, req.Principal, obj)
}

// Resume continues a paused_hitl or crash-recovered Objective after human
// approval resolution or explicit orphan operation reconciliation.
func (e *Engine) Resume(ctx context.Context, principal kernel.Principal, objectiveID string) (kernel.ObjectiveRunResult, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.ObjectiveRunResult{}, err
	}
	if !principal.Role.CanResolveApprovals() {
		return kernel.ObjectiveRunResult{}, kernel.WrapError(kernel.ErrPermissionDenied, "Engine.Resume", "operator or security_admin role required")
	}
	obj, err := e.deps.Store.GetObjective(ctx, principal.TenantID, principal.VerticalID, objectiveID)
	if err != nil {
		return kernel.ObjectiveRunResult{}, err
	}
	if obj.Status.IsTerminal() {
		return e.buildResult(ctx, principal, obj, nil, true)
	}
	if err := e.syncPausedNodes(ctx, principal, &obj); err != nil {
		return kernel.ObjectiveRunResult{}, err
	}
	return e.driveObjective(ctx, principal, obj)
}

// Abort terminates a non-terminal Objective and emits a signed forensic
// EvidenceBundle recording all plans and nodes executed up to the abort point.
func (e *Engine) Abort(ctx context.Context, principal kernel.Principal, objectiveID, reason string) (kernel.ObjectiveRunResult, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.ObjectiveRunResult{}, err
	}
	if !principal.Role.CanResolveApprovals() {
		return kernel.ObjectiveRunResult{}, kernel.WrapError(kernel.ErrPermissionDenied, "Engine.Abort", "operator or security_admin role required")
	}
	obj, err := e.deps.Store.GetObjective(ctx, principal.TenantID, principal.VerticalID, objectiveID)
	if err != nil {
		return kernel.ObjectiveRunResult{}, err
	}
	now := e.deps.Clock().UTC()
	if obj.ActivePlanVersion > 0 {
		nodes, _ := e.deps.Store.ListWorkflowNodes(ctx, obj.TenantID, obj.VerticalID, obj.ObjectiveID, obj.ActivePlanVersion)
		for _, nr := range nodes {
			if !nr.Status.IsTerminal() {
				nr.Status = kernel.NodeCancelled
				nr.Error = "aborted: " + strings.TrimSpace(reason)
				nr.UpdatedAt = now
				_ = e.deps.Store.UpsertWorkflowNode(ctx, nr)
			}
		}
		_ = e.deps.Store.UpdatePlanStatus(ctx, obj.TenantID, obj.VerticalID, obj.ObjectiveID, obj.ActivePlanVersion, kernel.WorkflowAborted, nil, nil, &now)
	}
	obj.Status = kernel.ObjectiveAborted
	obj.FailureReason = strings.TrimSpace(reason)
	if obj.FailureReason == "" {
		obj.FailureReason = "aborted by operator " + principal.ID
	}
	obj.UpdatedAt = now
	obj.CompletedAt = &now
	if err := e.deps.Store.UpdateObjective(ctx, obj); err != nil {
		return kernel.ObjectiveRunResult{}, err
	}
	_ = e.appendObjectiveAudit(ctx, principal, obj, "", kernel.AuditObjectiveAborted, "objective aborted: "+obj.FailureReason, nil)
	return e.buildResult(ctx, principal, obj, nil, true)
}

// Get returns the current persisted snapshot of an Objective (and EvidenceBundle if terminal).
func (e *Engine) Get(ctx context.Context, principal kernel.Principal, objectiveID string) (kernel.ObjectiveRunResult, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.ObjectiveRunResult{}, err
	}
	obj, err := e.deps.Store.GetObjective(ctx, principal.TenantID, principal.VerticalID, objectiveID)
	if err != nil {
		return kernel.ObjectiveRunResult{}, err
	}
	e.reconcileExpiredHITL(ctx, &obj)
	return e.buildResult(ctx, principal, obj, nil, obj.Status.IsTerminal())
}

// List enumerates scoped Objectives.
func (e *Engine) List(ctx context.Context, principal kernel.Principal, status kernel.ObjectiveStatus, limit int) ([]kernel.Objective, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return nil, err
	}
	objs, err := e.deps.Store.ListObjectives(ctx, kernel.ObjectiveFilter{
		TenantID:   principal.TenantID,
		VerticalID: principal.VerticalID,
		Status:     status,
		Limit:      limit,
	})
	if err != nil {
		return nil, err
	}
	for i := range objs {
		e.reconcileExpiredHITL(ctx, &objs[i])
	}
	return objs, nil
}

// ExportEvidence builds and signs a forensic EvidenceBundle for ANY Objective
// state (completed, failed, aborted, or interrupted snapshot).
func (e *Engine) ExportEvidence(ctx context.Context, principal kernel.Principal, objectiveID string) (kernel.EvidenceBundle, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.EvidenceBundle{}, err
	}
	obj, err := e.deps.Store.GetObjective(ctx, principal.TenantID, principal.VerticalID, objectiveID)
	if err != nil {
		return kernel.EvidenceBundle{}, err
	}
	res, err := e.buildResult(ctx, principal, obj, nil, true)
	if err != nil {
		return kernel.EvidenceBundle{}, err
	}
	if res.Evidence == nil {
		return kernel.EvidenceBundle{}, kernel.WrapError(kernel.ErrEvidenceInvalid, "Engine.ExportEvidence", "failed to assemble evidence")
	}
	return *res.Evidence, nil
}

func (e *Engine) createNextPlanVersion(ctx context.Context, principal kernel.Principal, obj *kernel.Objective, feedback string, priorNodes []kernel.WorkflowNodeRecord) error {
	now := e.deps.Clock().UTC()
	nextVer := obj.ActivePlanVersion + 1
	var parentHash string
	if obj.ActivePlanVersion > 0 {
		if prev, err := e.deps.Store.GetPlanVersion(ctx, obj.TenantID, obj.VerticalID, obj.ObjectiveID, obj.ActivePlanVersion); err == nil {
			parentHash = prev.PlanHash
		}
	}
	obj.Status = kernel.ObjectivePlanning
	if nextVer > 1 {
		obj.Status = kernel.ObjectiveReplanning
	}
	obj.UpdatedAt = now
	_ = e.deps.Store.UpdateObjective(ctx, *obj)

	var pl planner.Planner = e.deps.DetPlanner
	if obj.InitialDAG == nil && e.deps.CogPlanner != nil && nextVer > 0 {
		// Try DeterministicPlanner first; fall back to CognitivePlanner when LLM is configured.
		if _, err := e.deps.DetPlanner.ProposePlan(ctx, planner.PlanRequest{Objective: *obj, PlanVersion: nextVer}); err != nil {
			pl = e.deps.CogPlanner
		}
	}
	proposed, err := pl.ProposePlan(ctx, planner.PlanRequest{
		Objective:        *obj,
		PreviousPlanHash: parentHash,
		PlanVersion:      nextVer,
		ReplanFeedback:   feedback,
		PriorNodes:       priorNodes,
	})
	if err != nil {
		return err
	}
	targets := make([]string, 0, len(proposed.DAG.Nodes))
	for _, n := range proposed.DAG.Nodes {
		if n.Target != "" && !slices.Contains(targets, n.Target) {
			targets = append(targets, n.Target)
		}
	}
	hashes := e.deps.Gate.ComputeContextHashes(obj.TenantID, obj.VerticalID, targets)
	pv := kernel.PlanVersion{
		ObjectiveID:          obj.ObjectiveID,
		PlanVersion:          nextVer,
		TenantID:             obj.TenantID,
		VerticalID:           obj.VerticalID,
		ParentPlanHash:       parentHash,
		PlanHash:             proposed.PlanHash,
		PlannerID:            proposed.PlannerID,
		PlannerVersion:       proposed.PlannerVersion,
		PolicyHash:           hashes.PolicyHash,
		ExecutionContextHash: hashes.ExecutionContextHash,
		ConfigHash:           hashes.ConfigHash,
		DAG:                  proposed.DAG,
		WorkflowStatus:       kernel.WorkflowPending,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	if err := e.deps.Store.CreatePlanVersion(ctx, pv); err != nil {
		return err
	}
	for _, n := range pv.DAG.Nodes {
		if err := e.deps.Store.UpsertWorkflowNode(ctx, kernel.WorkflowNodeRecord{
			ObjectiveID: obj.ObjectiveID,
			PlanVersion: pv.PlanVersion,
			NodeID:      n.NodeID,
			TenantID:    obj.TenantID,
			VerticalID:  obj.VerticalID,
			Status:      kernel.NodePending,
			UpdatedAt:   now,
		}); err != nil {
			return err
		}
	}
	obj.ActivePlanVersion = nextVer
	obj.UpdatedAt = now
	if err := e.deps.Store.UpdateObjective(ctx, *obj); err != nil {
		return err
	}
	return e.appendObjectiveAudit(ctx, principal, *obj, pv.PlanHash, kernel.AuditObjectivePlanVersion, fmt.Sprintf("plan v%d persisted (%s)", pv.PlanVersion, pv.PlannerID), nil)
}
