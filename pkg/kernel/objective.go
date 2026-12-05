package kernel

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// ObjectiveStatus tracks the lifecycle of a persistent operational Objective,
// strictly separated from WorkflowStatus and WorkflowNodeStatus.
type ObjectiveStatus string

const (
	ObjectiveCreated          ObjectiveStatus = "created"
	ObjectivePlanning         ObjectiveStatus = "planning"
	ObjectiveAwaitingApproval ObjectiveStatus = "awaiting_approval"
	ObjectiveRunning          ObjectiveStatus = "running"
	ObjectiveEvaluating       ObjectiveStatus = "evaluating"
	ObjectiveReplanning       ObjectiveStatus = "replanning"
	ObjectivePausedHITL       ObjectiveStatus = "paused_hitl"
	ObjectiveCompleted        ObjectiveStatus = "completed"
	ObjectiveFailed           ObjectiveStatus = "failed"
	ObjectiveAborted          ObjectiveStatus = "aborted"
)

// Valid reports whether s is a known ObjectiveStatus.
func (s ObjectiveStatus) Valid() bool {
	switch s {
	case ObjectiveCreated, ObjectivePlanning, ObjectiveAwaitingApproval,
		ObjectiveRunning, ObjectiveEvaluating, ObjectiveReplanning,
		ObjectivePausedHITL, ObjectiveCompleted, ObjectiveFailed, ObjectiveAborted:
		return true
	default:
		return false
	}
}

// IsTerminal reports whether the Objective has reached a final state.
func (s ObjectiveStatus) IsTerminal() bool {
	return s == ObjectiveCompleted || s == ObjectiveFailed || s == ObjectiveAborted
}

// WorkflowStatus tracks the execution state of a single immutable PlanVersion.
// Completing a Workflow transitions the Objective to evaluating, NOT completed.
type WorkflowStatus string

const (
	WorkflowPending   WorkflowStatus = "pending"
	WorkflowRunning   WorkflowStatus = "running"
	WorkflowCompleted WorkflowStatus = "completed"
	WorkflowFailed    WorkflowStatus = "failed"
	WorkflowAborted   WorkflowStatus = "aborted"
)

// WorkflowNodeStatus tracks the per-node execution state inside a PlanVersion.
type WorkflowNodeStatus string

const (
	NodePending          WorkflowNodeStatus = "pending"
	NodeReady            WorkflowNodeStatus = "ready"
	NodeAwaitingApproval WorkflowNodeStatus = "awaiting_approval"
	NodeRunning          WorkflowNodeStatus = "running"
	NodeSucceeded        WorkflowNodeStatus = "succeeded"
	NodeFailed           WorkflowNodeStatus = "failed"
	NodeIndeterminate    WorkflowNodeStatus = "indeterminate"
	NodeReconciled       WorkflowNodeStatus = "reconciled"
	NodeSkipped          WorkflowNodeStatus = "skipped"
	NodeCancelled        WorkflowNodeStatus = "cancelled"
)

// IsTerminal reports whether a node has finished execution.
func (s WorkflowNodeStatus) IsTerminal() bool {
	switch s {
	case NodeSucceeded, NodeFailed, NodeReconciled, NodeSkipped, NodeCancelled:
		return true
	default:
		return false
	}
}

// TerminationPolicy governs how sibling branches behave when one node fails.
type TerminationPolicy string

const (
	TerminationFailFast        TerminationPolicy = "fail_fast"
	TerminationContinueOnError TerminationPolicy = "continue_on_error"
)

// ObjectiveBudget bounds replanning rounds, node executions, and wall duration.
type ObjectiveBudget struct {
	MaxRounds          int   `json:"max_rounds,omitempty"`
	MaxNodeExecutions  int   `json:"max_node_executions,omitempty"`
	MaxDurationSeconds int64 `json:"max_duration_seconds,omitempty"`
}

// Normalize applies safe bounded defaults to an ObjectiveBudget.
func (b *ObjectiveBudget) Normalize() {
	if b.MaxRounds <= 0 {
		b.MaxRounds = 3
	}
	if b.MaxNodeExecutions <= 0 {
		b.MaxNodeExecutions = 32
	}
}

// AcceptanceCriterion defines a pure, deterministic condition evaluated against
// structured node outputs/artifacts to decide whether an Objective succeeded.
type AcceptanceCriterion struct {
	ID          string `json:"id"`
	Description string `json:"description,omitempty"`
	NodeID      string `json:"node_id,omitempty"`
	Expression  string `json:"expression"`
	Required    bool   `json:"required"`
}

// FieldMapping declares an explicit, typed data flow from an upstream node's
// structured JSON output into a downstream node's input field.
type FieldMapping struct {
	SourceNode  string `json:"source_node"`
	SourcePath  string `json:"source_path"`
	TargetField string `json:"target_field"`
	Required    bool   `json:"required,omitempty"`
}

// WorkflowNodeSpec is the immutable specification of a single DAG node.
type WorkflowNodeSpec struct {
	NodeID      string          `json:"node_id"`
	Name        string          `json:"name,omitempty"`
	Capability  string          `json:"capability,omitempty"`
	Target      string          `json:"target,omitempty"`
	ActionKind  ActionKind      `json:"action_kind,omitempty"`
	StaticInput json.RawMessage `json:"static_input,omitempty"`
	Mappings    []FieldMapping  `json:"mappings,omitempty"`
	DependsOn   []string        `json:"depends_on,omitempty"`
	WhenExpr    string          `json:"when,omitempty"`
	Verifier    bool            `json:"verifier,omitempty"`
	MaxRetries  int             `json:"max_retries,omitempty"`
	SecretRefs  []string        `json:"secret_refs,omitempty"`
}

// WorkflowDAGSpec is an immutable directed acyclic graph of WorkflowNodeSpec.
type WorkflowDAGSpec struct {
	Nodes []WorkflowNodeSpec `json:"nodes"`
}

// Objective represents a persistent operational goal coordinated by Vraxter.
type Objective struct {
	ObjectiveID            string                `json:"objective_id"`
	TenantID               string                `json:"tenant_id"`
	VerticalID             string                `json:"vertical_id"`
	Title                  string                `json:"title"`
	Goal                   string                `json:"goal"`
	RequestedBy            string                `json:"requested_by"`
	Status                 ObjectiveStatus       `json:"status"`
	ActivePlanVersion      int                   `json:"active_plan_version"`
	TerminationPolicy      TerminationPolicy     `json:"termination_policy"`
	Budget                 ObjectiveBudget       `json:"budget"`
	Deadline               *time.Time            `json:"deadline,omitempty"`
	OperationalConstraints []string              `json:"operational_constraints,omitempty"`
	EscalationConditions   []string              `json:"escalation_conditions,omitempty"`
	AcceptanceCriteria     []AcceptanceCriterion `json:"acceptance_criteria,omitempty"`
	InitialDAG             *WorkflowDAGSpec      `json:"initial_dag,omitempty"`
	EvaluationSummary      string                `json:"evaluation_summary,omitempty"`
	FailureReason          string                `json:"failure_reason,omitempty"`
	NodeExecutions         int                   `json:"node_executions"`
	AuditSeqFrom           uint64                `json:"audit_seq_from,omitempty"`
	CreatedAt              time.Time             `json:"created_at"`
	UpdatedAt              time.Time             `json:"updated_at"`
	CompletedAt            *time.Time            `json:"completed_at,omitempty"`
}

// Normalize canonicalizes scope identifiers and defaults on an Objective.
func (o *Objective) Normalize() {
	o.TenantID = NormalizeTenantID(o.TenantID)
	o.VerticalID = strings.TrimSpace(o.VerticalID)
	o.Title = strings.TrimSpace(o.Title)
	o.Goal = strings.TrimSpace(o.Goal)
	o.RequestedBy = strings.TrimSpace(o.RequestedBy)
	if o.TerminationPolicy == "" {
		o.TerminationPolicy = TerminationFailFast
	}
	o.Budget.Normalize()
}

// PlanVersion is an immutable, versioned workflow plan attached to an Objective.
// Replanning never mutates an existing PlanVersion; it creates version N+1.
type PlanVersion struct {
	ObjectiveID          string          `json:"objective_id"`
	PlanVersion          int             `json:"plan_version"`
	TenantID             string          `json:"tenant_id"`
	VerticalID           string          `json:"vertical_id"`
	ParentPlanHash       string          `json:"parent_plan_hash,omitempty"`
	PlanHash             string          `json:"plan_hash"`
	PlannerID            string          `json:"planner_id"`
	PlannerVersion       string          `json:"planner_version"`
	PolicyHash           string          `json:"policy_hash"`
	ExecutionContextHash string          `json:"execution_context_hash"`
	ConfigHash           string          `json:"config_hash"`
	DAG                  WorkflowDAGSpec `json:"dag"`
	WorkflowStatus       WorkflowStatus  `json:"workflow_status"`
	ApprovalIDs          []string        `json:"approval_ids,omitempty"`
	ApprovedBy           []string        `json:"approved_by,omitempty"`
	CreatedAt            time.Time       `json:"created_at"`
	UpdatedAt            time.Time       `json:"updated_at"`
	CompletedAt          *time.Time      `json:"completed_at,omitempty"`
}

// WorkflowNodeRecord persists runtime state for a single node in a PlanVersion,
// linked to its corresponding 4-state operation records in OperationStore.
type WorkflowNodeRecord struct {
	ObjectiveID   string             `json:"objective_id"`
	PlanVersion   int                `json:"plan_version"`
	NodeID        string             `json:"node_id"`
	TenantID      string             `json:"tenant_id"`
	VerticalID    string             `json:"vertical_id"`
	Status        WorkflowNodeStatus `json:"status"`
	OperationID   string             `json:"operation_id,omitempty"`
	OperationIDs  []string           `json:"operation_ids,omitempty"`
	ApprovalID    string             `json:"approval_id,omitempty"`
	Attempts      int                `json:"attempts"`
	ResolvedInput json.RawMessage    `json:"resolved_input,omitempty"`
	Output        json.RawMessage    `json:"output,omitempty"`
	Artifacts     []ArtifactOutput   `json:"artifacts,omitempty"`
	SkillVersion  string             `json:"skill_version,omitempty"`
	WASMSHA256    string             `json:"wasm_sha256,omitempty"`
	Error         string             `json:"error,omitempty"`
	StartedAt     *time.Time         `json:"started_at,omitempty"`
	CompletedAt   *time.Time         `json:"completed_at,omitempty"`
	UpdatedAt     time.Time          `json:"updated_at"`
}

// ObjectiveFilter narrows ObjectiveStore.ListObjectives queries.
type ObjectiveFilter struct {
	TenantID   string
	VerticalID string
	Status     ObjectiveStatus
	Limit      int
}

// ObjectiveStore persists Objectives, immutable PlanVersions, and WorkflowNodes.
type ObjectiveStore interface {
	CreateObjective(ctx context.Context, obj Objective) error
	UpdateObjective(ctx context.Context, obj Objective) error
	GetObjective(ctx context.Context, tenantID, verticalID, objectiveID string) (Objective, error)
	ListObjectives(ctx context.Context, filter ObjectiveFilter) ([]Objective, error)

	CreatePlanVersion(ctx context.Context, pv PlanVersion) error
	UpdatePlanStatus(ctx context.Context, tenantID, verticalID, objectiveID string, version int, status WorkflowStatus, approvalIDs, approvedBy []string, completedAt *time.Time) error
	GetPlanVersion(ctx context.Context, tenantID, verticalID, objectiveID string, version int) (PlanVersion, error)
	ListPlanVersions(ctx context.Context, tenantID, verticalID, objectiveID string) ([]PlanVersion, error)

	UpsertWorkflowNode(ctx context.Context, rec WorkflowNodeRecord) error
	GetWorkflowNode(ctx context.Context, tenantID, verticalID, objectiveID string, version int, nodeID string) (WorkflowNodeRecord, error)
	ListWorkflowNodes(ctx context.Context, tenantID, verticalID, objectiveID string, version int) ([]WorkflowNodeRecord, error)
	MarkInterruptedWorkflowNodesOnBoot(ctx context.Context, now time.Time) (int, error)
}
