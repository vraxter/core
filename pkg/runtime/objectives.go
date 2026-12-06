package runtime

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"

	"github.com/vraxter/core/internal/capability"
	"github.com/vraxter/core/internal/objective"
	"github.com/vraxter/core/internal/observability"
	"github.com/vraxter/core/internal/planner"
	"github.com/vraxter/core/pkg/kernel"
)

func (k *Kernel) initObjectiveEngine(pers persistenceBundle, wasmExec kernel.ActionExecutor, decider kernel.StructuredDecider) {
	caps := capability.NewRegistry(k.wasmRuntime)
	detPlanner := planner.NewDeterministicPlanner(caps)
	var cogPlanner *planner.CognitivePlanner
	if decider != nil {
		cogPlanner = planner.NewCognitivePlanner(caps, decider)
	}
	k.objectiveStore = pers.objectiveStore
	k.revocationStore = pers.revocationStore
	k.configHistoryStore = pers.configHistoryStore
	k.metrics = observability.NewMetricsRegistry()
	_ = k.metrics.SetGauge("vraxter_up", nil, 1)
	k.capabilities = caps
	k.detPlanner = detPlanner
	k.auditSignKey = pers.auditSignKey
	k.recordInitialConfigVersion(pers)
	k.objectiveEngine = objective.NewEngine(objective.Dependencies{
		Store:         pers.objectiveStore,
		OpStore:       pers.operationStore,
		Idempotency:   pers.idempotencyStore,
		Approvals:     pers.approvalStore,
		Gate:          k.gate,
		Ledger:        k.ledger,
		Executor:      wasmExec,
		Capabilities:  caps,
		DetPlanner:    detPlanner,
		CogPlanner:    cogPlanner,
		AuditKey:      pers.auditSignKey,
		KernelVersion: k.kernelVersion,
		Clock:         k.clock,
	})
}

// ListCapabilities returns discoverable operational capabilities (separated
// from low-level SkillRegistry artifacts) with deterministic selection order.
func (k *Kernel) ListCapabilities(ctx context.Context, tenantID, verticalID string) ([]kernel.CapabilityMetadata, error) {
	return k.capabilities.ListCapabilities(ctx, tenantID, verticalID)
}

// RegisterCapabilityAlias maps a logical capability ID to a verified skill name.
func (k *Kernel) RegisterCapabilityAlias(capabilityID, skillName string) {
	k.capabilities.RegisterAlias(capabilityID, skillName)
}

// RegisterWorkflowTemplate registers a signed/deterministic DAG template on the
// DeterministicPlanner (zero LLM required).
func (k *Kernel) RegisterWorkflowTemplate(name string, dag kernel.WorkflowDAGSpec) error {
	return k.detPlanner.RegisterTemplate(name, dag)
}

// ExecuteSkill invokes a single skill deterministically (zero LLM) through the
// unified Objective + Plan v1 governance pipeline (never bypassing PolicyGate,
// HITL, Audit-Before-Act, OperationStore, or WASM Sandbox).
func (k *Kernel) ExecuteSkill(ctx context.Context, req kernel.ExecuteSkillRequest) (kernel.ObjectiveRunResult, error) {
	return k.objectiveEngine.ExecuteSkillDirect(ctx, req)
}

// CreateObjective persists and runs a multi-step Objective (with deterministic
// InitialDAG/template or optional CognitivePlanner).
func (k *Kernel) CreateObjective(ctx context.Context, req kernel.CreateObjectiveRequest) (kernel.ObjectiveRunResult, error) {
	return k.objectiveEngine.CreateAndRun(ctx, req)
}

// GetObjective returns the persisted Objective state, immutable PlanVersions,
// workflow node records, and signed EvidenceBundle (when terminal).
func (k *Kernel) GetObjective(ctx context.Context, principal kernel.Principal, objectiveID string) (kernel.ObjectiveRunResult, error) {
	return k.objectiveEngine.Get(ctx, principal, objectiveID)
}

// ListObjectives enumerates scoped Objectives.
func (k *Kernel) ListObjectives(ctx context.Context, principal kernel.Principal, status kernel.ObjectiveStatus, limit int) ([]kernel.Objective, error) {
	return k.objectiveEngine.List(ctx, principal, status, limit)
}

// ResumeObjective resumes a paused_hitl or crash-recovered Objective after
// human approval or explicit orphan reconciliation, without duplicating
// previously succeeded nodes.
func (k *Kernel) ResumeObjective(ctx context.Context, principal kernel.Principal, objectiveID string) (kernel.ObjectiveRunResult, error) {
	return k.objectiveEngine.Resume(ctx, principal, objectiveID)
}

// AbortObjective aborts a non-terminal Objective and emits a signed forensic
// EvidenceBundle recording all work performed prior to abort.
func (k *Kernel) AbortObjective(ctx context.Context, principal kernel.Principal, objectiveID, reason string) (kernel.ObjectiveRunResult, error) {
	return k.objectiveEngine.Abort(ctx, principal, objectiveID, reason)
}

// ExportEvidenceBundle builds and signs a forensic EvidenceBundle for any
// Objective state OR (fallback for A2-DIST-06) any OODA operation looked up by
// operation_id, parent_event_id, or correlation_id.
func (k *Kernel) ExportEvidenceBundle(ctx context.Context, principal kernel.Principal, objectiveID string) (kernel.EvidenceBundle, error) {
	ev, err := k.objectiveEngine.ExportEvidence(ctx, principal, objectiveID)
	if err == nil || !errors.Is(err, kernel.ErrObjectiveNotFound) {
		return ev, err
	}
	return k.exportOODAOperationEvidence(ctx, principal, objectiveID)
}

func (k *Kernel) exportOODAOperationEvidence(ctx context.Context, principal kernel.Principal, lookupID string) (kernel.EvidenceBundle, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.EvidenceBundle{}, err
	}
	id := strings.TrimSpace(lookupID)
	if id == "" || k.operationStore == nil {
		return kernel.EvidenceBundle{}, kernel.WrapError(kernel.ErrObjectiveNotFound, "Kernel.ExportEvidenceBundle", lookupID)
	}
	var matched []kernel.OperationRecord
	if op, err := k.operationStore.Get(ctx, principal.TenantID, principal.VerticalID, id); err == nil {
		matched = append(matched, op)
	} else {
		ops, listErr := k.operationStore.List(ctx, kernel.OperationFilter{
			TenantID:   principal.TenantID,
			VerticalID: principal.VerticalID,
			Limit:      500,
		})
		if listErr != nil {
			return kernel.EvidenceBundle{}, listErr
		}
		for _, op := range ops {
			if op.ParentEventID == id || op.CorrelationID == id || op.ProposalID == id {
				matched = append(matched, op)
			}
		}
	}
	if len(matched) == 0 {
		return kernel.EvidenceBundle{}, kernel.WrapError(kernel.ErrObjectiveNotFound, "Kernel.ExportEvidenceBundle", lookupID)
	}
	first := matched[0]
	status := kernel.ObjectiveCompleted
	nodes := make([]kernel.WorkflowNodeRecord, 0, len(matched))
	opMap := make(map[string]kernel.OperationRecord, len(matched))
	dagNodes := make([]kernel.WorkflowNodeSpec, 0, len(matched))
	for _, op := range matched {
		opMap[op.OperationID] = op
		nStatus := kernel.NodeSucceeded
		if op.ExecutionState == kernel.ExecStateFailed {
			nStatus = kernel.NodeFailed
			status = kernel.ObjectiveFailed
		} else if op.ReconciliationState == kernel.ReconcilePending {
			nStatus = kernel.NodeIndeterminate
			status = kernel.ObjectivePausedHITL
		}
		dagNodes = append(dagNodes, kernel.WorkflowNodeSpec{NodeID: op.OperationID, Target: op.Target, Capability: op.Target})
		nodes = append(nodes, kernel.WorkflowNodeRecord{
			ObjectiveID: id, PlanVersion: 1, NodeID: op.OperationID, TenantID: op.TenantID, VerticalID: op.VerticalID,
			Status: nStatus, OperationID: op.OperationID, SkillVersion: op.SkillVersion, WASMSHA256: op.WASMSHA256,
			Error: op.ErrorMessage, Attempts: 1, UpdatedAt: op.UpdatedAt,
		})
	}
	_, seqTo, headHash := k.ledger.HeadStatus()
	ev, err := objective.BuildAndSignEvidenceBundle(objective.EvidenceInput{
		Objective: kernel.Objective{
			ObjectiveID: id, TenantID: first.TenantID, VerticalID: first.VerticalID,
			Title: "OODA Operation Evidence: " + first.Target, Goal: "OODA action " + first.Target,
			RequestedBy: first.RequestedBy, Status: status, ActivePlanVersion: 1,
			CreatedAt: first.CreatedAt, UpdatedAt: first.UpdatedAt,
		},
		Plans: []kernel.PlanVersion{{
			ObjectiveID: id, PlanVersion: 1, TenantID: first.TenantID, VerticalID: first.VerticalID,
			PlanHash: first.ActionHash, PlannerID: "ooda_pipeline", PlannerVersion: k.kernelVersion,
			PolicyHash: first.PolicyHash, ExecutionContextHash: first.ExecutionContextHash, ConfigHash: first.ConfigHash,
			DAG: kernel.WorkflowDAGSpec{Nodes: dagNodes}, WorkflowStatus: kernel.WorkflowCompleted, CreatedAt: first.CreatedAt,
		}},
		NodesByPlan:          map[int][]kernel.WorkflowNodeRecord{1: nodes},
		Operations:           opMap,
		KernelVersion:        k.kernelVersion,
		ConfigHash:           first.ConfigHash,
		PolicyHash:           first.PolicyHash,
		ExecutionContextHash: first.ExecutionContextHash,
		AuditSeqTo:           seqTo,
		AuditHeadHash:        headHash,
		SigningKey:           k.auditSignKey,
		Now:                  k.clock().UTC(),
		ExecutionKind:        "ooda_operation",
		EventID:              first.ParentEventID,
	})
	return ev, err
}

// VerifyEvidenceBundle performs 100% offline Ed25519 + SHA-256 verification of
// an EvidenceBundle without requiring a running Vraxter daemon.
func VerifyEvidenceBundle(bundle kernel.EvidenceBundle, trustedPubKeys []ed25519.PublicKey) error {
	return objective.VerifyEvidenceBundle(bundle, trustedPubKeys)
}
