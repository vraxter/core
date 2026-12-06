package llm

import (
	"fmt"
	"sync"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

// BudgetConfig defines hard caps on cognitive token usage and call frequency.
type BudgetConfig struct {
	MaxTokensPerCycle int
	WindowTokenBudget int
	WindowDuration    time.Duration
	MaxCallsPerWindow int
}

type usageSample struct {
	id     uint64
	at     time.Time
	tokens int
}

// TokenBudget enforces hard per-cycle and sliding-window token and call limits
// per (TenantID, VerticalID) without impacting Fast-Path determinism.
type TokenBudget struct {
	cfg   BudgetConfig
	clock func() time.Time

	mu      sync.Mutex
	nextID  uint64
	history map[string][]usageSample
}

// NewTokenBudget constructs a fail-closed TokenBudget tracker.
func NewTokenBudget(cfg BudgetConfig, clock func() time.Time) (*TokenBudget, error) {
	if cfg.MaxTokensPerCycle <= 0 || cfg.WindowTokenBudget < cfg.MaxTokensPerCycle || cfg.WindowDuration <= 0 {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewTokenBudget", "invalid token budget thresholds")
	}
	if clock == nil {
		clock = time.Now
	}
	return &TokenBudget{
		cfg:     cfg,
		clock:   clock,
		history: make(map[string][]usageSample),
	}, nil
}

// CheckBeforeCall verifies that requestedMaxTokens does not exceed per-cycle or
// remaining sliding-window token and call budgets.
func (b *TokenBudget) CheckBeforeCall(tenantID, verticalID string, requestedMaxTokens int) (int, error) {
	effectiveMax := requestedMaxTokens
	if effectiveMax <= 0 || effectiveMax > b.cfg.MaxTokensPerCycle {
		effectiveMax = b.cfg.MaxTokensPerCycle
	}

	key := budgetKey(tenantID, verticalID)
	now := b.clock().UTC()
	cutoff := now.Add(-b.cfg.WindowDuration)

	b.mu.Lock()
	defer b.mu.Unlock()

	usedTokens, callCount := b.pruneAndSumLocked(key, cutoff)
	if b.cfg.MaxCallsPerWindow > 0 && callCount >= b.cfg.MaxCallsPerWindow {
		return 0, kernel.WrapError(
			kernel.ErrTokenBudgetExceeded,
			"TokenBudget.CheckBeforeCall",
			fmt.Sprintf("max cognitive calls (%d/%s) exceeded", b.cfg.MaxCallsPerWindow, b.cfg.WindowDuration),
		)
	}
	remaining := b.cfg.WindowTokenBudget - usedTokens
	if remaining <= 0 {
		return 0, kernel.WrapError(
			kernel.ErrTokenBudgetExceeded,
			"TokenBudget.CheckBeforeCall",
			fmt.Sprintf("window token budget (%d/%s) exhausted", b.cfg.WindowTokenBudget, b.cfg.WindowDuration),
		)
	}
	if effectiveMax > remaining {
		effectiveMax = remaining
	}
	return effectiveMax, nil
}

// ReserveBeforeCall atomically reserves effectiveMax tokens under the mutex,
// eliminating multi-worker TOCTOU overshoot. Call CommitReservation on completion.
func (b *TokenBudget) ReserveBeforeCall(tenantID, verticalID string, requestedMaxTokens int) (int, uint64, error) {
	effectiveMax := requestedMaxTokens
	if effectiveMax <= 0 || effectiveMax > b.cfg.MaxTokensPerCycle {
		effectiveMax = b.cfg.MaxTokensPerCycle
	}
	key := budgetKey(tenantID, verticalID)
	now := b.clock().UTC()
	cutoff := now.Add(-b.cfg.WindowDuration)

	b.mu.Lock()
	defer b.mu.Unlock()

	usedTokens, callCount := b.pruneAndSumLocked(key, cutoff)
	if b.cfg.MaxCallsPerWindow > 0 && callCount >= b.cfg.MaxCallsPerWindow {
		return 0, 0, kernel.WrapError(
			kernel.ErrTokenBudgetExceeded,
			"TokenBudget.ReserveBeforeCall",
			fmt.Sprintf("max cognitive calls (%d/%s) exceeded", b.cfg.MaxCallsPerWindow, b.cfg.WindowDuration),
		)
	}
	remaining := b.cfg.WindowTokenBudget - usedTokens
	if remaining <= 0 {
		return 0, 0, kernel.WrapError(
			kernel.ErrTokenBudgetExceeded,
			"TokenBudget.ReserveBeforeCall",
			fmt.Sprintf("window token budget (%d/%s) exhausted", b.cfg.WindowTokenBudget, b.cfg.WindowDuration),
		)
	}
	if effectiveMax > remaining {
		effectiveMax = remaining
	}
	b.nextID++
	resID := b.nextID
	b.history[key] = append(b.history[key], usageSample{id: resID, at: now, tokens: effectiveMax})
	return effectiveMax, resID, nil
}

// CommitReservation reconciles a prior reservation with actual usage (or releases it when succeeded=false).
func (b *TokenBudget) CommitReservation(tenantID, verticalID string, resID uint64, usage kernel.TokenUsage, succeeded bool) {
	if resID == 0 {
		return
	}
	key := budgetKey(tenantID, verticalID)
	actual := usage.TotalTokens
	if actual <= 0 {
		actual = usage.PromptTokens + usage.CompletionTokens
	}
	if actual <= 0 {
		actual = 1
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	samples := b.history[key]
	for i := range samples {
		if samples[i].id == resID {
			if !succeeded {
				b.history[key] = append(samples[:i], samples[i+1:]...)
			} else {
				samples[i].tokens = actual
			}
			return
		}
	}
	if succeeded {
		b.history[key] = append(samples, usageSample{id: resID, at: b.clock().UTC(), tokens: actual})
	}
}

// RecordUsage records actual consumed input + output tokens for the scope.
func (b *TokenBudget) RecordUsage(tenantID, verticalID string, usage kernel.TokenUsage) {
	total := usage.TotalTokens
	if total <= 0 {
		total = usage.PromptTokens + usage.CompletionTokens
	}
	if total <= 0 {
		total = 1 // count at least 1 token/call even if provider omitted usage metrics
	}
	key := budgetKey(tenantID, verticalID)
	now := b.clock().UTC()
	cutoff := now.Add(-b.cfg.WindowDuration)

	b.mu.Lock()
	b.pruneAndSumLocked(key, cutoff)
	b.history[key] = append(b.history[key], usageSample{at: now, tokens: total})
	b.mu.Unlock()
}

// UsedInWindow returns current token and call counts within the active sliding window.
func (b *TokenBudget) UsedInWindow(tenantID, verticalID string) (tokens int, calls int) {
	key := budgetKey(tenantID, verticalID)
	cutoff := b.clock().UTC().Add(-b.cfg.WindowDuration)
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pruneAndSumLocked(key, cutoff)
}

func (b *TokenBudget) pruneAndSumLocked(key string, cutoff time.Time) (int, int) {
	samples := b.history[key]
	keep := samples[:0]
	total := 0
	for _, s := range samples {
		if s.at.After(cutoff) {
			keep = append(keep, s)
			total += s.tokens
		}
	}
	b.history[key] = keep
	return total, len(keep)
}

func budgetKey(tenantID, verticalID string) string {
	return kernel.NormalizeTenantID(tenantID) + "|" + verticalID
}
