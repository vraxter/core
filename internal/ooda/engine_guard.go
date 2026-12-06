package ooda

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

const (
	defaultMaxSyncConcurrency = 4
	maxSyncWaitersMultiplier  = 6
	maxDedupCacheEntries      = 4096
)

type fastPathJob struct {
	ev           kernel.Event
	principal    kernel.Principal
	hasPrincipal bool
}

// EngineStats exposes low-cardinality atomic operational counters and live queue depths.
type EngineStats struct {
	EventsIngested     int64
	EventsRejected     int64
	EventsDeduplicated int64
	SyncRejected       int64
	SlowDropped        int64
	FastQueueDepth     int
	SlowQueueDepth     int
}

type engineMetrics struct {
	ingested     atomic.Int64
	rejected     atomic.Int64
	deduplicated atomic.Int64
	syncRejected atomic.Int64
	slowDropped  atomic.Int64
}

type ingressGuard struct {
	maxPerSourcePerSec int
	dedupWindow        time.Duration
	syncSem            chan struct{}
	syncWaitSem        chan struct{}

	mu         sync.Mutex
	sourceHits map[string][]time.Time
	seenIDs    map[string]time.Time
	seenOrder  []string
}

func newIngressGuard(maxSync, maxPerSource int, dedupWindow time.Duration) *ingressGuard {
	if maxSync <= 0 {
		maxSync = defaultMaxSyncConcurrency
	}
	return &ingressGuard{
		maxPerSourcePerSec: maxPerSource,
		dedupWindow:        dedupWindow,
		syncSem:            make(chan struct{}, maxSync),
		syncWaitSem:        make(chan struct{}, maxSync*maxSyncWaitersMultiplier),
		sourceHits:         make(map[string][]time.Time),
		seenIDs:            make(map[string]time.Time),
	}
}

// checkAndRecord enforces optional per-source rate limiting and bounded TTL
// Event.ID deduplication. Returns (deduplicated, err).
func (g *ingressGuard) checkAndRecord(ev kernel.Event) (bool, error) {
	if g == nil || (g.maxPerSourcePerSec <= 0 && g.dedupWindow <= 0) {
		return false, nil
	}
	now := time.Now().UTC()
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.dedupWindow > 0 {
		dedupKey := ev.TenantID + "|" + ev.VerticalID + "|" + ev.ID
		if exp, exists := g.seenIDs[dedupKey]; exists && now.Before(exp) {
			return true, nil
		}
		if len(g.seenOrder) >= maxDedupCacheEntries {
			evict := g.seenOrder[0]
			g.seenOrder = g.seenOrder[1:]
			delete(g.seenIDs, evict)
		}
		g.seenIDs[dedupKey] = now.Add(g.dedupWindow)
		g.seenOrder = append(g.seenOrder, dedupKey)
	}

	if g.maxPerSourcePerSec > 0 {
		srcKey := ev.TenantID + "|" + ev.VerticalID + "|" + ev.Source
		cutoff := now.Add(-time.Second)
		hits := g.sourceHits[srcKey]
		keep := hits[:0]
		for _, t := range hits {
			if t.After(cutoff) {
				keep = append(keep, t)
			}
		}
		if len(keep) >= g.maxPerSourcePerSec {
			g.sourceHits[srcKey] = keep
			return false, kernel.WrapError(kernel.ErrRateLimited, "ingressGuard", "per-source event rate limit exceeded for "+ev.Source)
		}
		g.sourceHits[srcKey] = append(keep, now)
	}
	return false, nil
}

func (g *ingressGuard) acquireSync(ctx context.Context) bool {
	if g == nil || g.syncSem == nil {
		return true
	}
	// Bounded admission gate: cap total simultaneous sync waiters so floods fail fast.
	select {
	case g.syncWaitSem <- struct{}{}:
	default:
		return false
	}
	defer func() { <-g.syncWaitSem }()

	select {
	case g.syncSem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (g *ingressGuard) releaseSync() {
	if g == nil || g.syncSem == nil {
		return
	}
	select {
	case <-g.syncSem:
	default:
	}
}
