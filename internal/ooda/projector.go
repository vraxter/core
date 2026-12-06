// Package ooda implements the dual-path Observe -> Orient -> Decide -> Act
// execution kernel with a deterministic <1ms Fast-Path (precompiled CEL +
// bounded StateProjector using 0 LLM tokens) and an optional Slow-Path.
package ooda

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

const maxCounterEntries = 256

type scopeFIFO struct {
	order []string
}

// BoundedProjector implements kernel.StateProjector with strictly bounded
// entity count, per-entity byte size, and recent-event ring buffer per
// (TenantID, VerticalID) using zero LLM tokens for constant-memory 24/7 daemons.
type BoundedProjector struct {
	limits config.StateLimitsConfig

	mu    sync.Mutex
	fifos map[string]*scopeFIFO
}

// NewBoundedProjector validates limits and constructs a deterministic StateProjector.
func NewBoundedProjector(limits config.StateLimitsConfig) (*BoundedProjector, error) {
	if limits.MaxEntities <= 0 || limits.MaxRecentEvents <= 0 || limits.MaxEntityBytes <= 0 {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewBoundedProjector", "state limits must be strictly positive")
	}
	return &BoundedProjector{
		limits: limits,
		fifos:  make(map[string]*scopeFIFO),
	}, nil
}

// Project deterministically folds ev into current without mutating current,
// enforcing FIFO eviction on Entities, MaxEntityBytes truncation, and ring-buffer
// bounding on RecentEventIDs (0 LLM tokens).
func (p *BoundedProjector) Project(ctx context.Context, current kernel.StateSnapshot, ev kernel.Event) (kernel.StateSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return kernel.StateSnapshot{}, err
	}
	ev.Normalize()
	if err := ev.Validate(); err != nil {
		return kernel.StateSnapshot{}, err
	}

	next := current.Clone()
	next.TenantID = ev.TenantID
	next.VerticalID = ev.VerticalID
	next.Version++
	next.UpdatedAt = ev.Timestamp.UTC()

	if next.Entities == nil {
		next.Entities = make(map[string]json.RawMessage)
	}
	if next.Counters == nil {
		next.Counters = make(map[string]int64)
	}

	// Ring-buffer FIFO eviction on RecentEventIDs.
	next.RecentEventIDs = append(next.RecentEventIDs, ev.ID)
	if len(next.RecentEventIDs) > p.limits.MaxRecentEvents {
		excess := len(next.RecentEventIDs) - p.limits.MaxRecentEvents
		trimmed := make([]string, p.limits.MaxRecentEvents)
		copy(trimmed, next.RecentEventIDs[excess:])
		next.RecentEventIDs = trimmed
	}

	// Deterministic bounded counters.
	next.Counters["total_events"]++
	kindKey := "kind:" + ev.Kind
	if _, exists := next.Counters[kindKey]; exists || len(next.Counters) < maxCounterEntries {
		next.Counters[kindKey]++
	}

	// Bounded entity projection with FIFO eviction per (TenantID, VerticalID).
	entityKey := deriveEntityKey(ev)
	entityVal := boundPayload(ev.Payload, ev.ID, p.limits.MaxEntityBytes)

	scopeKey := ev.TenantID + "|" + ev.VerticalID
	p.mu.Lock()
	fifo := p.fifos[scopeKey]
	if fifo == nil {
		fifo = &scopeFIFO{}
		p.fifos[scopeKey] = fifo
	}
	// Reconcile FIFO with incoming snapshot keys if restored externally.
	if len(fifo.order) == 0 && len(next.Entities) > 0 {
		for k := range next.Entities {
			fifo.order = append(fifo.order, k)
		}
	}
	_, alreadyPresent := next.Entities[entityKey]
	next.Entities[entityKey] = entityVal
	if !alreadyPresent {
		fifo.order = append(fifo.order, entityKey)
	}
	for len(next.Entities) > p.limits.MaxEntities && len(fifo.order) > 0 {
		oldest := fifo.order[0]
		fifo.order = fifo.order[1:]
		if oldest == entityKey {
			continue
		}
		delete(next.Entities, oldest)
	}
	// Safety cap if external snapshot injected untracked keys.
	for len(next.Entities) > p.limits.MaxEntities {
		for k := range next.Entities {
			if k != entityKey {
				delete(next.Entities, k)
				break
			}
		}
	}
	p.mu.Unlock()

	return next, nil
}

const maxEntityKeyBytes = 256

func deriveEntityKey(ev kernel.Event) string {
	var key string
	if ev.Metadata != nil {
		if id := strings.TrimSpace(ev.Metadata["entity_id"]); id != "" {
			key = id
		}
	}
	if key == "" {
		key = ev.Source + ":" + ev.Kind
	}
	if len(key) > maxEntityKeyBytes {
		key = key[:maxEntityKeyBytes]
	}
	return key
}

func boundPayload(raw json.RawMessage, eventID string, maxBytes int) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage(`{}`)
	}
	if len(raw) <= maxBytes {
		cp := make(json.RawMessage, len(raw))
		copy(cp, raw)
		return cp
	}
	stub := fmt.Sprintf(`{"truncated":true,"original_bytes":%d,"event_id":%q}`, len(raw), eventID)
	if len(stub) > maxBytes {
		return json.RawMessage(`{"truncated":true}`)
	}
	return json.RawMessage(stub)
}
