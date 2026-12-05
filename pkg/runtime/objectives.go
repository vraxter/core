package runtime

import (
	"context"
	"crypto/ed25519"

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
// Objective state (completed, failed, aborted, or interrupted snapshot).
func (k *Kernel) ExportEvidenceBundle(ctx context.Context, principal kernel.Principal, objectiveID string) (kernel.EvidenceBundle, error) {
	return k.objectiveEngine.ExportEvidence(ctx, principal, objectiveID)
}

// VerifyEvidenceBundle performs 100% offline Ed25519 + SHA-256 verification of
// an EvidenceBundle without requiring a running Vraxter daemon.
func VerifyEvidenceBundle(bundle kernel.EvidenceBundle, trustedPubKeys []ed25519.PublicKey) error {
	return objective.VerifyEvidenceBundle(bundle, trustedPubKeys)
}
