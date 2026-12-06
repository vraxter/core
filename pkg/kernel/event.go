package kernel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

const (
	// MaxEventIDBytes bounds Event.ID length against unbounded map/ring retention.
	MaxEventIDBytes = 128
	// MaxEventSourceBytes bounds Event.Source length.
	MaxEventSourceBytes = 128
	// MaxEventKindBytes bounds Event.Kind length.
	MaxEventKindBytes = 128
	// MaxEventPayloadBytes caps untrusted Event.Payload size at 256 KiB.
	MaxEventPayloadBytes = 256 << 10
	// MaxEventMetadataEntries caps Event.Metadata map entries.
	MaxEventMetadataEntries = 32
	// MaxEventMetadataKeyBytes caps each Event.Metadata key length.
	MaxEventMetadataKeyBytes = 64
	// MaxEventMetadataValueBytes caps each Event.Metadata value length.
	MaxEventMetadataValueBytes = 512
	// MaxEventFutureSkew rejects timestamps spoofed far in the future.
	MaxEventFutureSkew = 24 * time.Hour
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

// Validate checks all mandatory fields, size/shape bounds, and ensures Payload is a valid JSON object.
func (e Event) Validate() error {
	if e.ID == "" {
		return WrapError(ErrInvalidInput, "Event.Validate", "event id is required")
	}
	if len(e.ID) > MaxEventIDBytes {
		return WrapError(ErrInvalidInput, "Event.Validate", fmt.Sprintf("event id exceeds %d bytes", MaxEventIDBytes))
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
	if len(e.Source) > MaxEventSourceBytes {
		return WrapError(ErrInvalidInput, "Event.Validate", fmt.Sprintf("event source exceeds %d bytes", MaxEventSourceBytes))
	}
	if e.Kind == "" {
		return WrapError(ErrInvalidInput, "Event.Validate", "event kind is required")
	}
	if len(e.Kind) > MaxEventKindBytes {
		return WrapError(ErrInvalidInput, "Event.Validate", fmt.Sprintf("event kind exceeds %d bytes", MaxEventKindBytes))
	}
	if e.Timestamp.IsZero() {
		return WrapError(ErrInvalidInput, "Event.Validate", "event timestamp is required")
	}
	if e.Timestamp.After(time.Now().UTC().Add(MaxEventFutureSkew)) {
		return WrapError(ErrInvalidInput, "Event.Validate", "event timestamp exceeds allowed future clock skew")
	}
	if len(e.Payload) > MaxEventPayloadBytes {
		return WrapError(ErrInvalidInput, "Event.Validate", fmt.Sprintf("event payload exceeds %d bytes", MaxEventPayloadBytes))
	}
	if len(e.Payload) > 0 {
		trimmed := bytes.TrimSpace(e.Payload)
		if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
			return WrapError(ErrInvalidInput, "Event.Validate", "event payload must be a valid JSON object")
		}
	}
	if len(e.Metadata) > MaxEventMetadataEntries {
		return WrapError(ErrInvalidInput, "Event.Validate", fmt.Sprintf("event metadata exceeds %d entries", MaxEventMetadataEntries))
	}
	for k, v := range e.Metadata {
		if len(k) == 0 || len(k) > MaxEventMetadataKeyBytes {
			return WrapError(ErrInvalidInput, "Event.Validate", fmt.Sprintf("event metadata key length must be 1..%d bytes", MaxEventMetadataKeyBytes))
		}
		if len(v) > MaxEventMetadataValueBytes {
			return WrapError(ErrInvalidInput, "Event.Validate", fmt.Sprintf("event metadata value for %q exceeds %d bytes", k, MaxEventMetadataValueBytes))
		}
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
