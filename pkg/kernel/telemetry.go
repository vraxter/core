package kernel

import (
	"context"
	"encoding/json"
	"time"
)

// TelemetryKind classifies structured runtime events emitted by the OODA loop.
type TelemetryKind string

const (
	TelemetryEventObserved   TelemetryKind = "event_observed"
	TelemetryFastPathMatched TelemetryKind = "fast_path_matched"
	TelemetrySlowPathInvoked TelemetryKind = "slow_path_invoked"
	TelemetryActionCompleted TelemetryKind = "action_completed"
	TelemetryApprovalPending TelemetryKind = "approval_pending"
	TelemetryScheduleSkipped TelemetryKind = "schedule_skipped"
	TelemetryError           TelemetryKind = "error"
)

// TelemetryEvent carries sanitized, structured OODA observability data.
// The core never formats UI strings or leaks secret values in telemetry.
type TelemetryEvent struct {
	ID         string          `json:"id"`
	TenantID   string          `json:"tenant_id"`
	VerticalID string          `json:"vertical_id"`
	Kind       TelemetryKind   `json:"kind"`
	Timestamp  time.Time       `json:"timestamp"`
	EventID    string          `json:"event_id,omitempty"`
	ProposalID string          `json:"proposal_id,omitempty"`
	DecisionID string          `json:"decision_id,omitempty"`
	Details    json.RawMessage `json:"details,omitempty"`
}

// TelemetrySink consumes real-time OODA telemetry (e.g., gRPC EventService streams).
type TelemetrySink interface {
	Publish(ctx context.Context, ev TelemetryEvent)
}
