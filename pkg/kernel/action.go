package kernel

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// ProposalOrigin identifies whether an ActionProposal originated from the
// deterministic Fast-Path or the optional Cognitive Slow-Path.
type ProposalOrigin string

const (
	OriginFastPath  ProposalOrigin = "fast_path"
	OriginCognitive ProposalOrigin = "cognitive"
)

// ActionKind identifies the execution backend responsible for a proposal.
type ActionKind string

const (
	ActionKindWASMSkill      ActionKind = "wasm_skill"
	ActionKindNativeActuator ActionKind = "native_actuator"
)

// Valid reports whether k is a supported ActionKind.
func (k ActionKind) Valid() bool {
	return k == ActionKindWASMSkill || k == ActionKindNativeActuator
}

// ActionStatus captures the terminal or suspended state of an action execution.
type ActionStatus string

const (
	ActionStatusSucceeded       ActionStatus = "succeeded"
	ActionStatusFailed          ActionStatus = "failed"
	ActionStatusDenied          ActionStatus = "denied"
	ActionStatusPendingApproval ActionStatus = "pending_approval"
	ActionStatusAborted         ActionStatus = "aborted"
)

// ActionProposal is the typed unit of intent emitted by both the Fast-Path
// RuleEngine and the Cognitive StructuredDecider. Every proposal must pass
// through PolicyGate -> AuditLedger(INTENT) -> SecretBroker -> ActionExecutor.
type ActionProposal struct {
	ProposalID    string          `json:"proposal_id"`
	TenantID      string          `json:"tenant_id"`
	VerticalID    string          `json:"vertical_id"`
	EventID       string          `json:"event_id"`
	ParentEventID string          `json:"parent_event_id,omitempty"`
	CorrelationID string          `json:"correlation_id,omitempty"`
	Origin        ProposalOrigin  `json:"origin"`
	ActionKind    ActionKind      `json:"action_kind"`
	Target        string          `json:"target"`
	Parameters    json.RawMessage `json:"parameters"`
	SecretRefs    []string        `json:"secret_refs,omitempty"`
	Rationale     string          `json:"rationale,omitempty"`
}

// Normalize canonicalizes TenantID and trims whitespace from identifiers.
func (p *ActionProposal) Normalize() {
	p.ProposalID = strings.TrimSpace(p.ProposalID)
	p.TenantID = NormalizeTenantID(p.TenantID)
	p.VerticalID = strings.TrimSpace(p.VerticalID)
	p.EventID = strings.TrimSpace(p.EventID)
	p.ParentEventID = strings.TrimSpace(p.ParentEventID)
	p.CorrelationID = strings.TrimSpace(p.CorrelationID)
	p.Target = strings.TrimSpace(p.Target)
}

// Validate enforces structural invariants on an ActionProposal.
func (p ActionProposal) Validate() error {
	if p.ProposalID == "" {
		return WrapError(ErrInvalidInput, "ActionProposal.Validate", "proposal_id is required")
	}
	if err := ValidateTenantID(p.TenantID); err != nil {
		return err
	}
	if err := ValidateVerticalID(p.VerticalID); err != nil {
		return err
	}
	if p.Origin != OriginFastPath && p.Origin != OriginCognitive {
		return WrapError(ErrInvalidInput, "ActionProposal.Validate", "invalid proposal origin")
	}
	if !p.ActionKind.Valid() {
		return WrapError(ErrInvalidInput, "ActionProposal.Validate", "invalid action_kind")
	}
	if p.Target == "" {
		return WrapError(ErrInvalidInput, "ActionProposal.Validate", "target is required")
	}
	if len(p.Parameters) > 0 && !json.Valid(p.Parameters) {
		return WrapError(ErrInvalidInput, "ActionProposal.Validate", "parameters must be valid JSON")
	}
	for _, ref := range p.SecretRefs {
		if strings.TrimSpace(ref) == "" {
			return WrapError(ErrInvalidInput, "ActionProposal.Validate", "empty secret_ref is not allowed")
		}
	}
	return nil
}

// Clone produces a deep copy safe for concurrent consumers.
func (p ActionProposal) Clone() ActionProposal {
	out := p
	out.Parameters = slices.Clone(p.Parameters)
	out.SecretRefs = slices.Clone(p.SecretRefs)
	return out
}

// ResourceUsage records deterministic execution telemetry for a single action.
type ResourceUsage struct {
	FuelConsumed     uint64        `json:"fuel_consumed,omitempty"`
	PeakMemoryBytes  uint64        `json:"peak_memory_bytes,omitempty"`
	DiskBytesWritten uint64        `json:"disk_bytes_written,omitempty"`
	Duration         time.Duration `json:"duration"`
}

// ActionResult captures the sanitized outcome of an executed ActionProposal.
type ActionResult struct {
	ProposalID   string          `json:"proposal_id"`
	DecisionID   string          `json:"decision_id"`
	ApprovalID   string          `json:"approval_id,omitempty"`
	Status       ActionStatus    `json:"status"`
	Output       json.RawMessage `json:"output,omitempty"`
	ErrorCode    string          `json:"error_code,omitempty"`
	ErrorMessage string          `json:"error_message,omitempty"`
	Usage        ResourceUsage   `json:"usage"`
	CompletedAt  time.Time       `json:"completed_at"`
}

// ActionExecutor executes policy-authorized actions for a specific ActionKind.
// Implementations must verify decision.Allowed && decision.DecisionID != "".
type ActionExecutor interface {
	Kind() ActionKind
	Execute(ctx context.Context, decision PolicyDecision, proposal ActionProposal) (ActionResult, error)
}

// Actuator allows verticals to register native host actuators that remain
// strictly governed by PolicyGate, SecretBroker, and AuditLedger.
type Actuator interface {
	Name() string
	Execute(ctx context.Context, decision PolicyDecision, params json.RawMessage) (json.RawMessage, error)
}

// ActuatorSchemaProvider is an optional interface native actuators implement to
// declare an offline Draft-07 JSON Schema enforced fail-closed before Execute.
type ActuatorSchemaProvider interface {
	ParametersSchema() json.RawMessage
}

// ActuatorSemanticValidator is an optional interface native actuators implement
// to enforce semantic guards (operation allowlists, range/cardinality bounds,
// dangerous-pattern checks) fail-closed before Execute.
type ActuatorSemanticValidator interface {
	ValidateParameters(ctx context.Context, params json.RawMessage) error
}
