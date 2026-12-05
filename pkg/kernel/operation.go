package kernel

import (
	"context"
	"strings"
	"time"
)

// AuthorizationState tracks the authorization dimension of a persisted operation.
type AuthorizationState string

const (
	AuthStatePending  AuthorizationState = "pending"
	AuthStateApproved AuthorizationState = "approved"
	AuthStateDenied   AuthorizationState = "denied"
	AuthStateExpired  AuthorizationState = "expired"
)

// Valid reports whether s is a recognized AuthorizationState.
func (s AuthorizationState) Valid() bool {
	switch s {
	case AuthStatePending, AuthStateApproved, AuthStateDenied, AuthStateExpired:
		return true
	default:
		return false
	}
}

// ExecutionState tracks the local runtime execution dimension of an operation.
type ExecutionState string

const (
	ExecStateQueued       ExecutionState = "queued"
	ExecStateIntentLogged ExecutionState = "intent_logged"
	ExecStateRunning      ExecutionState = "running"
	ExecStateCompleted    ExecutionState = "completed"
	ExecStateFailed       ExecutionState = "failed"
	ExecStateCrashed      ExecutionState = "crashed"
)

// Valid reports whether s is a recognized ExecutionState.
func (s ExecutionState) Valid() bool {
	switch s {
	case ExecStateQueued, ExecStateIntentLogged, ExecStateRunning,
		ExecStateCompleted, ExecStateFailed, ExecStateCrashed:
		return true
	default:
		return false
	}
}

// ExternalEffectState tracks what is known about side effects on external systems.
// Unknown blocks automatic retries regardless of skill RetrySafe declarations.
type ExternalEffectState string

const (
	ExternalEffectNone      ExternalEffectState = "none"
	ExternalEffectUnknown   ExternalEffectState = "unknown"
	ExternalEffectConfirmed ExternalEffectState = "confirmed"
	ExternalEffectFailed    ExternalEffectState = "failed"
)

// Valid reports whether s is a recognized ExternalEffectState.
func (s ExternalEffectState) Valid() bool {
	switch s {
	case ExternalEffectNone, ExternalEffectUnknown, ExternalEffectConfirmed, ExternalEffectFailed:
		return true
	default:
		return false
	}
}

// ReconciliationState tracks whether an operation with an indeterminate outcome
// requires or has completed explicit administrative reconciliation.
type ReconciliationState string

const (
	ReconcileNotRequired ReconciliationState = "not_required"
	ReconcilePending     ReconciliationState = "pending"
	ReconcileReconciled  ReconciliationState = "reconciled"
	ReconcileAborted     ReconciliationState = "aborted"
)

// Valid reports whether s is a recognized ReconciliationState.
func (s ReconciliationState) Valid() bool {
	switch s {
	case ReconcileNotRequired, ReconcilePending, ReconcileReconciled, ReconcileAborted:
		return true
	default:
		return false
	}
}

// ReconciliationAction is an explicit audited resolution for an indeterminate operation.
type ReconciliationAction string

const (
	ReconcileActionMarkReconciled ReconciliationAction = "mark_reconciled"
	ReconcileActionAbort          ReconciliationAction = "abort"
	ReconcileActionRetryExplicit  ReconciliationAction = "retry_explicit"
)

// Valid reports whether a is a recognized ReconciliationAction.
func (a ReconciliationAction) Valid() bool {
	switch a {
	case ReconcileActionMarkReconciled, ReconcileActionAbort, ReconcileActionRetryExplicit:
		return true
	default:
		return false
	}
}

// IdempotencyContract captures the signed operational semantics declared by a skill.
// PolicyGate may always override these declarations conservatively (e.g. disabling
// RetrySafe for ephemeral skills or critical rules).
type IdempotencyContract struct {
	Mutating               bool `json:"mutating,omitempty" yaml:"mutating,omitempty"`
	Idempotent             bool `json:"idempotent,omitempty" yaml:"idempotent,omitempty"`
	RetrySafe              bool `json:"retry_safe,omitempty" yaml:"retry_safe,omitempty"`
	RequiresReconciliation bool `json:"requires_reconciliation,omitempty" yaml:"requires_reconciliation,omitempty"`
}

// OperationRecord persists the four orthogonal state dimensions and full provenance
// of a governed execution so crashes never cause silent re-execution or lost lineage.
type OperationRecord struct {
	OperationID          string              `json:"operation_id"`
	ProposalID           string              `json:"proposal_id"`
	DecisionID           string              `json:"decision_id,omitempty"`
	ApprovalID           string              `json:"approval_id,omitempty"`
	TenantID             string              `json:"tenant_id"`
	VerticalID           string              `json:"vertical_id"`
	ObjectiveID          string              `json:"objective_id,omitempty"`
	PlanHash             string              `json:"plan_hash,omitempty"`
	ActionKind           ActionKind          `json:"action_kind"`
	Target               string              `json:"target"`
	SkillVersion         string              `json:"skill_version,omitempty"`
	WASMSHA256           string              `json:"wasm_sha256,omitempty"`
	ActionHash           string              `json:"action_hash"`
	IdempotencyKey       string              `json:"idempotency_key,omitempty"`
	RequestedBy          string              `json:"requested_by,omitempty"`
	ApprovedBy           string              `json:"approved_by,omitempty"`
	ConfigHash           string              `json:"config_hash,omitempty"`
	PolicyHash           string              `json:"policy_hash,omitempty"`
	ExecutionContextHash string              `json:"execution_context_hash,omitempty"`
	KernelVersion        string              `json:"kernel_version,omitempty"`
	Contract             IdempotencyContract `json:"contract"`
	AuthorizationState   AuthorizationState  `json:"authorization_state"`
	ExecutionState       ExecutionState      `json:"execution_state"`
	ExternalEffectState  ExternalEffectState `json:"external_effect_state"`
	ReconciliationState  ReconciliationState `json:"reconciliation_state"`
	CorrelationID        string              `json:"correlation_id,omitempty"`
	ParentEventID        string              `json:"parent_event_id,omitempty"`
	ErrorMessage         string              `json:"error_message,omitempty"`
	ReconciledBy         string              `json:"reconciled_by,omitempty"`
	ReconciliationNote   string              `json:"reconciliation_note,omitempty"`
	CreatedAt            time.Time           `json:"created_at"`
	UpdatedAt            time.Time           `json:"updated_at"`
	CompletedAt          *time.Time          `json:"completed_at,omitempty"`
}

// Normalize canonicalizes TenantID and trims whitespace.
func (r *OperationRecord) Normalize() {
	r.OperationID = strings.TrimSpace(r.OperationID)
	r.ProposalID = strings.TrimSpace(r.ProposalID)
	r.TenantID = NormalizeTenantID(r.TenantID)
	r.VerticalID = strings.TrimSpace(r.VerticalID)
	r.Target = strings.TrimSpace(r.Target)
}

// CanAutoRetry reports whether an operation is strictly eligible for automatic retry.
// Any operation with ExternalEffectUnknown is unconditionally blocked from auto-retry.
func (r OperationRecord) CanAutoRetry() bool {
	if r.ExternalEffectState == ExternalEffectUnknown {
		return false
	}
	if r.ReconciliationState == ReconcilePending {
		return false
	}
	if !r.Contract.RetrySafe || (r.Contract.Mutating && !r.Contract.Idempotent) {
		return false
	}
	return r.ExecutionState == ExecStateFailed || r.ExecutionState == ExecStateCrashed
}

// OperationFilter scopes persisted operation queries.
type OperationFilter struct {
	TenantID            string
	VerticalID          string
	ExecutionState      ExecutionState
	ExternalEffectState ExternalEffectState
	ReconciliationState ReconciliationState
	OnlyOrphans         bool
	Limit               int
}

// RecoveryReport summarizes startup crash recovery across persisted operations and QuotaFS.
type RecoveryReport struct {
	OperationsMarkedUnknown  int      `json:"operations_marked_unknown"`
	OrphanSandboxDirsCleaned int      `json:"orphan_sandbox_dirs_cleaned"`
	AffectedOperationIDs     []string `json:"affected_operation_ids,omitempty"`
}

// OperationStore is the orthogonal persistence boundary for four-state operations.
type OperationStore interface {
	Create(ctx context.Context, rec OperationRecord) error
	Update(ctx context.Context, rec OperationRecord) error
	Get(ctx context.Context, tenantID, verticalID, operationID string) (OperationRecord, error)
	List(ctx context.Context, filter OperationFilter) ([]OperationRecord, error)
	MarkInterruptedOnBoot(ctx context.Context, tenantID, verticalID string, now time.Time) ([]OperationRecord, error)
}
