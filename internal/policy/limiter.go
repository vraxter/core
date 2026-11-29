package policy

import (
	"fmt"
	"sync"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// Limiter enforces per-(TenantID, VerticalID, ActionKind, Target) rate limits
// and in-flight concurrency caps without any global mutable state.
type Limiter struct {
	mu      sync.Mutex
	clock   func() time.Time
	windows map[string][]time.Time
	active  map[string]int
}

// NewLimiter creates a standalone Limiter instance. Passing nil clock uses time.Now.
func NewLimiter(clock func() time.Time) *Limiter {
	if clock == nil {
		clock = time.Now
	}
	return &Limiter{
		clock:   clock,
		windows: make(map[string][]time.Time),
		active:  make(map[string]int),
	}
}

// CheckRate evaluates and records a sliding-window rate limit hit for key.
// If limit.Requests <= 0, rate limiting is not restricted on that rule.
func (l *Limiter) CheckRate(tenantID, verticalID string, kind kernel.ActionKind, target string, limit config.RateLimitConfig) error {
	if limit.Requests <= 0 {
		return nil
	}
	if limit.Window <= 0 {
		return kernel.WrapError(kernel.ErrInvalidConfig, "Limiter.CheckRate", "rate limit window must be positive")
	}

	key := scopeKey(tenantID, verticalID, kind, target)
	now := l.clock().UTC()
	cutoff := now.Add(-limit.Window)

	l.mu.Lock()
	defer l.mu.Unlock()

	timestamps := l.windows[key]
	keep := timestamps[:0]
	for _, ts := range timestamps {
		if ts.After(cutoff) {
			keep = append(keep, ts)
		}
	}
	if len(keep) >= limit.Requests {
		l.windows[key] = keep
		return kernel.WrapError(
			kernel.ErrRateLimited,
			"Limiter.CheckRate",
			fmt.Sprintf("rate limit %d/%s exceeded for %s", limit.Requests, limit.Window, target),
		)
	}
	l.windows[key] = append(keep, now)
	return nil
}

// CheckConcurrency verifies that active in-flight executions for key are below
// maxConcurrency without acquiring a slot (used during non-mutating checks).
func (l *Limiter) CheckConcurrency(tenantID, verticalID string, kind kernel.ActionKind, target string, maxConcurrency int) error {
	if maxConcurrency <= 0 {
		return nil
	}
	key := scopeKey(tenantID, verticalID, kind, target)
	l.mu.Lock()
	cur := l.active[key]
	l.mu.Unlock()
	if cur >= maxConcurrency {
		return kernel.WrapError(
			kernel.ErrConcurrencyLimit,
			"Limiter.CheckConcurrency",
			fmt.Sprintf("concurrency limit %d reached for %s", maxConcurrency, target),
		)
	}
	return nil
}

// AcquireConcurrency atomically reserves an in-flight execution slot up to
// maxConcurrency and returns an idempotent release function.
func (l *Limiter) AcquireConcurrency(tenantID, verticalID string, kind kernel.ActionKind, target string, maxConcurrency int) (func(), error) {
	if maxConcurrency <= 0 {
		return func() {}, nil
	}
	key := scopeKey(tenantID, verticalID, kind, target)

	l.mu.Lock()
	if l.active[key] >= maxConcurrency {
		l.mu.Unlock()
		return nil, kernel.WrapError(
			kernel.ErrConcurrencyLimit,
			"Limiter.AcquireConcurrency",
			fmt.Sprintf("concurrency limit %d reached for %s", maxConcurrency, target),
		)
	}
	l.active[key]++
	l.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			if l.active[key] > 1 {
				l.active[key]--
			} else {
				delete(l.active, key)
			}
			l.mu.Unlock()
		})
	}, nil
}

func scopeKey(tenantID, verticalID string, kind kernel.ActionKind, target string) string {
	return tenantID + "|" + verticalID + "|" + string(kind) + "|" + target
}
