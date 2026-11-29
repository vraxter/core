package kernel

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"
)

// Event is the canonical typed signal entering the OODA Observe stage.
type Event struct {
	ID         string            `json:"id"`
	TenantID   string            `json:"tenant_id"`
	VerticalID string            `json:"vertical_id"`
	SessionID  string            `json:"session_id,omitempty"`
	Source     string            `json:"source"`
	Kind       string            `json:"kind"`
	Timestamp  time.Time         `json:"timestamp"`
	Payload    json.RawMessage   `json:"payload"`
	Metadata   map[string]string `json:"metadata,omitempty"`
}

// Normalize applies canonical defaults (TenantID -> "default", UTC timestamp).
func (e *Event) Normalize() {
	e.ID = strings.TrimSpace(e.ID)
	e.TenantID = NormalizeTenantID(e.TenantID)
	e.VerticalID = strings.TrimSpace(e.VerticalID)
	e.SessionID = strings.TrimSpace(e.SessionID)
	e.Source = strings.TrimSpace(e.Source)
	e.Kind = strings.TrimSpace(e.Kind)
	if !e.Timestamp.IsZero() {
		e.Timestamp = e.Timestamp.UTC()
	}
}

// Validate checks all mandatory fields and ensures Payload is valid JSON.
func (e Event) Validate() error {
	if e.ID == "" {
		return WrapError(ErrInvalidInput, "Event.Validate", "event id is required")
	}
	if err := ValidateTenantID(e.TenantID); err != nil {
		return err
	}
	if err := ValidateVerticalID(e.VerticalID); err != nil {
		return err
	}
	if e.Source == "" {
		return WrapError(ErrInvalidInput, "Event.Validate", "event source is required")
	}
	if e.Kind == "" {
		return WrapError(ErrInvalidInput, "Event.Validate", "event kind is required")
	}
	if e.Timestamp.IsZero() {
		return WrapError(ErrInvalidInput, "Event.Validate", "event timestamp is required")
	}
	if len(e.Payload) > 0 && !json.Valid(e.Payload) {
		return WrapError(ErrInvalidInput, "Event.Validate", "event payload must be valid JSON")
	}
	return nil
}

// Clone returns a deep copy safe for concurrent Fast-Path and Slow-Path readers.
func (e Event) Clone() Event {
	out := e
	out.Payload = slices.Clone(e.Payload)
	out.Metadata = maps.Clone(e.Metadata)
	return out
}

// EventSource is implemented by external verticals to push typed events into
// the OODA engine without modifying core source code.
type EventSource interface {
	Name() string
	TenantID() string
	VerticalID() string
	Start(ctx context.Context, emit func(Event) error) error
}
