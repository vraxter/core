package transport

import (
	"context"
	"strings"
	"sync"

	"github.com/vraxter/core/pkg/kernel"
)

const subscriberBufferSize = 64

type telemetrySub struct {
	tenantID        string
	verticalID      string
	principalID     string
	origPrincipalID string
	ch              chan kernel.TelemetryEvent
}

// TelemetryHub implements kernel.TelemetrySink and fans out OODA telemetry
// events to concurrent SubscribeTelemetry streams using bounded non-blocking
// channels so a slow subscriber can never backpressure the Fast-Path.
type TelemetryHub struct {
	mu     sync.RWMutex
	subs   map[uint64]*telemetrySub
	next   uint64
	closed bool
}

// NewTelemetryHub constructs a standalone TelemetryHub.
func NewTelemetryHub() *TelemetryHub {
	return &TelemetryHub{
		subs: make(map[uint64]*telemetrySub),
	}
}

// Subscribe creates a bounded telemetry channel scoped to (tenantID, verticalID)
// and returns an idempotent unsubscribe callback.
func (h *TelemetryHub) Subscribe(tenantID, verticalID string) (<-chan kernel.TelemetryEvent, func()) {
	return h.SubscribePrincipal(tenantID, verticalID, "")
}

// SubscribePrincipal creates a bounded telemetry channel scoped to
// (tenantID, verticalID, principalID) so active streams can be immediately
// terminated upon principal revocation.
func (h *TelemetryHub) SubscribePrincipal(tenantID, verticalID, principalID string) (<-chan kernel.TelemetryEvent, func()) {
	sub := &telemetrySub{
		tenantID:    kernel.NormalizeTenantID(tenantID),
		verticalID:  strings.TrimSpace(verticalID),
		principalID: strings.TrimSpace(principalID),
		ch:          make(chan kernel.TelemetryEvent, subscriberBufferSize),
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		close(sub.ch)
		return sub.ch, func() {}
	}
	h.next++
	id := h.next
	h.subs[id] = sub
	h.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			h.mu.Lock()
			delete(h.subs, id)
			h.mu.Unlock()
		})
	}
	return sub.ch, cancel
}

// RevokePrincipal immediately closes and detaches all active telemetry streams
// owned by or delegated through principalID (case-insensitive).
func (h *TelemetryHub) RevokePrincipal(principalID string) int {
	target := strings.TrimSpace(principalID)
	if target == "" {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return 0
	}
	closedCount := 0
	for id, sub := range h.subs {
		if strings.EqualFold(sub.principalID, target) || (sub.origPrincipalID != "" && strings.EqualFold(sub.origPrincipalID, target)) {
			close(sub.ch)
			delete(h.subs, id)
			closedCount++
		}
	}
	return closedCount
}

// Close closes all active subscriber channels so streaming RPCs (e.g.
// SubscribeTelemetry) terminate cleanly without blocking GracefulStop.
func (h *TelemetryHub) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	for id, sub := range h.subs {
		close(sub.ch)
		delete(h.subs, id)
	}
	h.mu.Unlock()
}

// Publish delivers ev non-blockingly to matching tenant/vertical subscribers.
func (h *TelemetryHub) Publish(_ context.Context, ev kernel.TelemetryEvent) {
	evTenant := kernel.NormalizeTenantID(ev.TenantID)
	h.mu.RLock()
	if h.closed {
		h.mu.RUnlock()
		return
	}
	for _, sub := range h.subs {
		if sub.tenantID != evTenant {
			continue
		}
		if sub.verticalID != "" && sub.verticalID != ev.VerticalID {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			// Drop for slow stream client instead of stalling the OODA engine.
		}
	}
	h.mu.RUnlock()
}
