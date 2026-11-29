package kernel

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"
)

// StateSnapshot is the bounded, deterministic state projection produced during
// the OODA Orient stage using zero LLM tokens.
type StateSnapshot struct {
	TenantID       string                     `json:"tenant_id"`
	VerticalID     string                     `json:"vertical_id"`
	Version        uint64                     `json:"version"`
	UpdatedAt      time.Time                  `json:"updated_at"`
	Entities       map[string]json.RawMessage `json:"entities,omitempty"`
	RecentEventIDs []string                   `json:"recent_event_ids,omitempty"`
	Counters       map[string]int64           `json:"counters,omitempty"`
}

// Normalize canonicalizes TenantID and timestamp fields.
func (s *StateSnapshot) Normalize() {
	s.TenantID = NormalizeTenantID(s.TenantID)
	s.VerticalID = strings.TrimSpace(s.VerticalID)
	if !s.UpdatedAt.IsZero() {
		s.UpdatedAt = s.UpdatedAt.UTC()
	}
}

// Clone produces a deep copy safe for concurrent Fast-Path and Slow-Path access.
func (s StateSnapshot) Clone() StateSnapshot {
	out := s
	out.RecentEventIDs = slices.Clone(s.RecentEventIDs)
	out.Counters = maps.Clone(s.Counters)
	if s.Entities != nil {
		out.Entities = make(map[string]json.RawMessage, len(s.Entities))
		for k, v := range s.Entities {
			out.Entities[k] = slices.Clone(v)
		}
	}
	return out
}

// StateProjector transforms raw events into a deterministic, bounded
// StateSnapshot with zero LLM involvement.
type StateProjector interface {
	Project(ctx context.Context, current StateSnapshot, ev Event) (StateSnapshot, error)
}
