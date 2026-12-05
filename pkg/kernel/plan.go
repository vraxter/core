package kernel

import (
	"context"
	"strings"
	"time"
)

// PlanMode controls whether ConverseStream executes planned steps immediately
// or pauses for explicit operator plan confirmation.
type PlanMode string

const (
	PlanModeAuto      PlanMode = "auto"
	PlanModePlanFirst PlanMode = "plan_first"
	PlanModeSmart     PlanMode = "smart"
)

// NormalizePlanMode maps empty strings to "auto" and lowercases the mode.
func NormalizePlanMode(m PlanMode) PlanMode {
	trimmed := strings.ToLower(strings.TrimSpace(string(m)))
	if trimmed == "" {
		return PlanModeAuto
	}
	return PlanMode(trimmed)
}

// Valid reports whether m is a supported PlanMode.
func (m PlanMode) Valid() bool {
	return m == PlanModeAuto || m == PlanModePlanFirst || m == PlanModeSmart
}

// PlanStatus tracks the persisted lifecycle of an ExecutionPlan.
type PlanStatus string

const (
	PlanStatusPendingConfirmation PlanStatus = "pending_confirmation"
	PlanStatusApproved            PlanStatus = "approved"
	PlanStatusRejected            PlanStatus = "rejected"
	PlanStatusExecuted            PlanStatus = "executed"
	PlanStatusInvalidated         PlanStatus = "invalidated"
)

// PlannedStep describes one discrete, policy-checked step inside an ExecutionPlan.
type PlannedStep struct {
	StepIndex    int            `json:"step_index"`
	Kind         ActionKind     `json:"kind"`
	Target       string         `json:"target"`
	SpecialistID string         `json:"specialist_id,omitempty"`
	RequiresHITL bool           `json:"requires_hitl"`
	Rationale    string         `json:"rationale,omitempty"`
	Proposal     ActionProposal `json:"proposal"`
}

// ExecutionPlan is an immutable, cryptographically hashed (JCS SHA-256) plan
// persisted under AES-256-GCM encryption before operator confirmation.
type ExecutionPlan struct {
	PlanID            string        `json:"plan_id"`
	TenantID          string        `json:"tenant_id"`
	VerticalID        string        `json:"vertical_id"`
	SessionID         string        `json:"session_id"`
	TurnSeq           uint64        `json:"turn_seq"`
	CorrelationID     string        `json:"correlation_id,omitempty"`
	PlanHash             string         `json:"plan_hash"`
	PolicyHash           string         `json:"policy_hash,omitempty"`
	ExecutionContextHash string         `json:"execution_context_hash,omitempty"`
	ConfigHash           string         `json:"config_hash,omitempty"`
	RequestedBy          string         `json:"requested_by,omitempty"`
	Summary              string         `json:"summary"`
	Steps                []PlannedStep  `json:"steps"`
	Artifacts            []ArtifactSpec `json:"artifacts,omitempty"`
	RequiresSynthesis    bool           `json:"requires_synthesis,omitempty"`
	AssistantMessage     string         `json:"assistant_message,omitempty"`
	Status               PlanStatus     `json:"status"`
	CreatedAt            time.Time      `json:"created_at"`
	ResolvedAt           *time.Time     `json:"resolved_at,omitempty"`
	ResolvedBy           string         `json:"resolved_by,omitempty"`
}

// ConverseStage enumerates the real-time live progress stages emitted by
// ConverseStream and ResolvePlan.
type ConverseStage string

const (
	StageResolvingIntent      ConverseStage = "resolving_intent"
	StagePlanReady            ConverseStage = "plan_ready"
	StageAwaitingPlanApproval ConverseStage = "awaiting_plan_approval"
	StageStepStarted          ConverseStage = "step_started"
	StageStepCompleted        ConverseStage = "step_completed"
	StageStepFailed           ConverseStage = "step_failed"
	StageAwaitingHITL         ConverseStage = "awaiting_hitl"
	StageSynthesizing         ConverseStage = "synthesizing"
	StageCompleted            ConverseStage = "completed"
)

// ConverseRequest submits a natural-language message inside a collaborative session.
type ConverseRequest struct {
	TenantID             string    `json:"tenant_id"`
	VerticalID           string    `json:"vertical_id"`
	SessionID            string    `json:"session_id,omitempty"`
	Principal            Principal `json:"principal"`
	Role                 Role      `json:"role"`
	Message              string    `json:"message"`
	ModelProfileOverride string    `json:"model_profile_override,omitempty"`
	PlanMode             PlanMode  `json:"plan_mode,omitempty"`
}

// ResolvePlanRequest approves or rejects a pending ExecutionPlan.
type ResolvePlanRequest struct {
	TenantID                     string    `json:"tenant_id"`
	VerticalID                   string    `json:"vertical_id"`
	SessionID                    string    `json:"session_id"`
	PlanID                       string    `json:"plan_id"`
	ExpectedPlanHash             string    `json:"expected_plan_hash,omitempty"`
	ExpectedPolicyHash           string    `json:"expected_policy_hash,omitempty"`
	ExpectedExecutionContextHash string    `json:"expected_execution_context_hash,omitempty"`
	Principal                    Principal `json:"principal"`
	Role                         Role      `json:"role"`
	Approved                     bool      `json:"approved"`
}

// ConverseResponse captures the final consolidated result of a conversational turn.
type ConverseResponse struct {
	SessionID        string           `json:"session_id"`
	TurnSeq          uint64           `json:"turn_seq"`
	CorrelationID    string           `json:"correlation_id,omitempty"`
	AssistantMessage string           `json:"assistant_message"`
	ExecutedActions  []ActionResult   `json:"executed_actions,omitempty"`
	PendingApprovals []ApprovalTicket `json:"pending_approvals,omitempty"`
	Artifacts        []ArtifactOutput `json:"artifacts,omitempty"`
	Plan             *ExecutionPlan   `json:"plan,omitempty"`
}

// ConverseProgressEvent is streamed live to UI/CLI/API consumers during ConverseStream
// and ResolvePlan without coupling core to any presentation framework.
type ConverseProgressEvent struct {
	SessionID     string            `json:"session_id"`
	TurnSeq       uint64            `json:"turn_seq"`
	CorrelationID string            `json:"correlation_id,omitempty"`
	Stage         ConverseStage     `json:"stage"`
	StepIndex     int               `json:"step_index,omitempty"`
	TotalSteps    int               `json:"total_steps,omitempty"`
	Target        string            `json:"target,omitempty"`
	Detail        string            `json:"detail,omitempty"`
	DurationMs    int64             `json:"duration_ms,omitempty"`
	Plan          *ExecutionPlan    `json:"plan,omitempty"`
	FinalResponse *ConverseResponse `json:"final_response,omitempty"`
}

// PlanStore is the orthogonal kernel persistence boundary for encrypted ExecutionPlans.
type PlanStore interface {
	SavePlan(ctx context.Context, actor Principal, plan ExecutionPlan) error
	GetPlan(ctx context.Context, actor Principal, sessionID, planID string) (ExecutionPlan, error)
	ResolvePlan(ctx context.Context, actor Principal, sessionID, planID string, approved bool) (ExecutionPlan, error)
	MarkExecuted(ctx context.Context, actor Principal, sessionID, planID string) error
}
