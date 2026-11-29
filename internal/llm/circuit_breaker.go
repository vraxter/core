// Package llm implements decoupled StructuredDecider adapters over pure-Go
// net/http backed by netshield, strict offline JSON Schema Draft-07 output
// validation, per-scope circuit breakers, and hard token budgets.
package llm

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// CircuitState represents the state machine of a per-scope CircuitBreaker.
type CircuitState string

const (
	CircuitClosed   CircuitState = "closed"
	CircuitOpen     CircuitState = "open"
	CircuitHalfOpen CircuitState = "half_open"
)

// RetryableError marks transient upstream failures (e.g. HTTP 429/5xx) that
// are eligible for bounded exponential backoff retries.
type RetryableError struct {
	Err error
}

func (e *RetryableError) Error() string { return e.Err.Error() }
func (e *RetryableError) Unwrap() error { return e.Err }

type breakerBucket struct {
	state             CircuitState
	generation        uint64
	consecutiveFails  int
	openedAt          time.Time
	halfOpenInFlight  int
	halfOpenSuccesses int
}

// CircuitBreaker isolates cognitive provider failures per (TenantID, VerticalID, Provider)
// without ever impacting deterministic Fast-Path execution.
type CircuitBreaker struct {
	cfg   config.CircuitBreakerConfig
	clock func() time.Time

	mu      sync.Mutex
	buckets map[string]*breakerBucket
}

// NewCircuitBreaker constructs a zero-global CircuitBreaker instance.
func NewCircuitBreaker(cfg config.CircuitBreakerConfig, clock func() time.Time) *CircuitBreaker {
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = 3
	}
	if cfg.ResetTimeout <= 0 {
		cfg.ResetTimeout = 30 * time.Second
	}
	if cfg.HalfOpenProbes <= 0 {
		cfg.HalfOpenProbes = 1
	}
	if cfg.BaseBackoff <= 0 {
		cfg.BaseBackoff = 100 * time.Millisecond
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 2 * time.Second
	}
	if clock == nil {
		clock = time.Now
	}
	return &CircuitBreaker{
		cfg:     cfg,
		clock:   clock,
		buckets: make(map[string]*breakerBucket),
	}
}

// State returns the current state for (tenantID, verticalID, provider).
func (cb *CircuitBreaker) State(tenantID, verticalID, provider string) CircuitState {
	key := breakerKey(tenantID, verticalID, provider)
	cb.mu.Lock()
	defer cb.mu.Unlock()
	b, ok := cb.buckets[key]
	if !ok {
		return CircuitClosed
	}
	if b.state == CircuitOpen && cb.clock().Sub(b.openedAt) >= cb.cfg.ResetTimeout {
		return CircuitHalfOpen
	}
	return b.state
}

// Execute runs fn guarded by the per-scope circuit breaker and bounded retries.
func (cb *CircuitBreaker) Execute(ctx context.Context, tenantID, verticalID, provider string, fn func(context.Context) error) error {
	key := breakerKey(tenantID, verticalID, provider)
	gen, wasHalfOpen, err := cb.allow(key)
	if err != nil {
		return err
	}

	completed := false
	defer func() {
		if !completed {
			cb.recordFailure(key, gen, wasHalfOpen)
		}
	}()

	var lastErr error
	attempts := cb.cfg.MaxRetries + 1
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			backoff := cb.computeBackoff(attempt - 1)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				completed = true
				cb.recordFailure(key, gen, wasHalfOpen)
				return ctx.Err()
			case <-timer.C:
			}
		}

		err := fn(ctx)
		if err == nil {
			completed = true
			cb.recordSuccess(key, gen, wasHalfOpen)
			return nil
		}
		lastErr = err
		var retryable *RetryableError
		if !errors.As(err, &retryable) {
			break
		}
	}

	completed = true
	cb.recordFailure(key, gen, wasHalfOpen)
	return lastErr
}

func (cb *CircuitBreaker) allow(key string) (uint64, bool, error) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	b := cb.buckets[key]
	if b == nil {
		b = &breakerBucket{state: CircuitClosed}
		cb.buckets[key] = b
	}

	switch b.state {
	case CircuitClosed:
		return b.generation, false, nil
	case CircuitOpen:
		if cb.clock().Sub(b.openedAt) >= cb.cfg.ResetTimeout {
			b.generation++
			b.state = CircuitHalfOpen
			b.halfOpenInFlight = 1
			b.halfOpenSuccesses = 0
			return b.generation, true, nil
		}
		return 0, false, kernel.WrapError(kernel.ErrCircuitOpen, "CircuitBreaker.allow", "circuit breaker is open for "+key)
	case CircuitHalfOpen:
		if b.halfOpenInFlight >= cb.cfg.HalfOpenProbes {
			return 0, false, kernel.WrapError(kernel.ErrCircuitOpen, "CircuitBreaker.allow", "half-open probe capacity reached for "+key)
		}
		b.halfOpenInFlight++
		return b.generation, true, nil
	default:
		return 0, false, kernel.WrapError(kernel.ErrCircuitOpen, "CircuitBreaker.allow", "invalid circuit breaker state")
	}
}

func (cb *CircuitBreaker) recordSuccess(key string, gen uint64, wasHalfOpen bool) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	b := cb.buckets[key]
	if b == nil || b.generation != gen {
		return
	}
	if wasHalfOpen && b.state == CircuitHalfOpen {
		if b.halfOpenInFlight > 0 {
			b.halfOpenInFlight--
		}
		b.halfOpenSuccesses++
		if b.halfOpenSuccesses >= cb.cfg.HalfOpenProbes {
			b.generation++
			b.state = CircuitClosed
			b.consecutiveFails = 0
			b.halfOpenSuccesses = 0
		}
		return
	}
	if b.state == CircuitClosed {
		b.consecutiveFails = 0
	}
}

func (cb *CircuitBreaker) recordFailure(key string, gen uint64, wasHalfOpen bool) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	b := cb.buckets[key]
	if b == nil || b.generation != gen {
		return
	}
	if wasHalfOpen && b.state == CircuitHalfOpen {
		if b.halfOpenInFlight > 0 {
			b.halfOpenInFlight--
		}
		b.generation++
		b.state = CircuitOpen
		b.openedAt = cb.clock()
		b.halfOpenSuccesses = 0
		return
	}
	if b.state != CircuitClosed {
		return
	}
	b.consecutiveFails++
	if b.consecutiveFails >= cb.cfg.FailureThreshold {
		b.generation++
		b.state = CircuitOpen
		b.openedAt = cb.clock()
	}
}

func (cb *CircuitBreaker) computeBackoff(retryIdx int) time.Duration {
	delay := cb.cfg.BaseBackoff << min(retryIdx, 10)
	if delay > cb.cfg.MaxBackoff || delay <= 0 {
		return cb.cfg.MaxBackoff
	}
	return delay
}

func breakerKey(tenantID, verticalID, provider string) string {
	return kernel.NormalizeTenantID(tenantID) + "|" + verticalID + "|" + provider
}
