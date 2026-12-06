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

// EventDedupStore persists event deduplication leases across daemon restarts
// with atomic Reserve -> Release semantics (A2-DIST-02).
type EventDedupStore interface {
	Reserve(ctx context.Context, dedupKey string, now, expiresAt time.Time) (duplicate bool, err error)
	Release(ctx context.Context, dedupKey string) error
}

type ingressGuard struct {
	maxPerSourcePerSec int
	dedupWindow        time.Duration
	dedupStore         EventDedupStore
	syncSem            chan struct{}
	syncWaitSem        chan struct{}

	mu         sync.Mutex
	sourceHits map[string][]time.Time
	seenIDs    map[string]time.Time
	seenOrder  []string
}

func newIngressGuard(maxSync, maxPerSource int, dedupWindow time.Duration, dedupStore EventDedupStore) *ingressGuard {
	if maxSync <= 0 {
		maxSync = defaultMaxSyncConcurrency
	}
	return &ingressGuard{
		maxPerSourcePerSec: maxPerSource,
		dedupWindow:        dedupWindow,
		dedupStore:         dedupStore,
		syncSem:            make(chan struct{}, maxSync),
		syncWaitSem:        make(chan struct{}, maxSync*maxSyncWaitersMultiplier),
		sourceHits:         make(map[string][]time.Time),
		seenIDs:            make(map[string]time.Time),
	}
}

// reserve enforces per-source rate limiting first (so rate-limited events never
// poison the dedup cache), then atomically reserves Event.ID for dedupWindow.
// Call release() if downstream queue/semaphore admission fails so retries are
// never silently dropped.
func (g *ingressGuard) reserve(ctx context.Context, ev kernel.Event) (bool, func(), error) {
	noop := func() {}
	if g == nil || (g.maxPerSourcePerSec <= 0 && g.dedupWindow <= 0) {
		return false, noop, nil
	}
	now := time.Now().UTC()

	// 1. Rate-limit check first so rejected events never enter dedup.
	if g.maxPerSourcePerSec > 0 {
		g.mu.Lock()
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
			g.mu.Unlock()
			return false, noop, kernel.WrapError(kernel.ErrRateLimited, "ingressGuard", "per-source event rate limit exceeded for "+ev.Source)
		}
		g.sourceHits[srcKey] = append(keep, now)
		g.mu.Unlock()
	}

	if g.dedupWindow <= 0 {
		return false, noop, nil
	}
	dedupKey := ev.TenantID + "|" + ev.VerticalID + "|" + ev.ID
	exp := now.Add(g.dedupWindow)

	if g.dedupStore != nil {
		dup, err := g.dedupStore.Reserve(ctx, dedupKey, now, exp)
		if err != nil {
			return false, noop, err
		}
		if dup {
			return true, noop, nil
		}
		var once sync.Once
		return false, func() {
			once.Do(func() { _ = g.dedupStore.Release(context.Background(), dedupKey) })
		}, nil
	}

	g.mu.Lock()
	if prevExp, exists := g.seenIDs[dedupKey]; exists && now.Before(prevExp) {
		g.mu.Unlock()
		return true, noop, nil
	}
	// Remove stale entry from order slice if refreshing an expired key so FIFO eviction stays accurate.
	if _, exists := g.seenIDs[dedupKey]; exists {
		g.removeSeenOrderLocked(dedupKey)
	}
	for len(g.seenOrder) >= maxDedupCacheEntries {
		evict := g.seenOrder[0]
		g.seenOrder = g.seenOrder[1:]
		delete(g.seenIDs, evict)
	}
	g.seenIDs[dedupKey] = exp
	g.seenOrder = append(g.seenOrder, dedupKey)
	g.mu.Unlock()

	var once sync.Once
	return false, func() {
		once.Do(func() {
			g.mu.Lock()
			if cur, ok := g.seenIDs[dedupKey]; ok && cur.Equal(exp) {
				delete(g.seenIDs, dedupKey)
				g.removeSeenOrderLocked(dedupKey)
			}
			g.mu.Unlock()
		})
	}, nil
}

func (g *ingressGuard) removeSeenOrderLocked(key string) {
	for i, k := range g.seenOrder {
		if k == key {
			g.seenOrder = append(g.seenOrder[:i], g.seenOrder[i+1:]...)
			return
		}
	}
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
