package llm

import (
	"context"
	"time"

	"github.com/vraxter/core/internal/netshield"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// GuardedDecider decorates any kernel.StructuredDecider with hard TokenBudget
// and per-scope CircuitBreaker isolation.
type GuardedDecider struct {
	provider string
	inner    kernel.StructuredDecider
	budget   *TokenBudget
	breaker  *CircuitBreaker
}

// NewGuardedDecider wraps inner with budget and circuit breaker protections.
func NewGuardedDecider(provider string, inner kernel.StructuredDecider, budget *TokenBudget, breaker *CircuitBreaker) (*GuardedDecider, error) {
	if inner == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewGuardedDecider", "inner StructuredDecider is required")
	}
	return &GuardedDecider{
		provider: provider,
		inner:    inner,
		budget:   budget,
		breaker:  breaker,
	}, nil
}

// Decide enforces TokenBudget before calling inner through CircuitBreaker and
// records actual token usage on completion.
func (g *GuardedDecider) Decide(ctx context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	tenantID := kernel.NormalizeTenantID(req.TenantID)
	req.TenantID = tenantID

	var resID uint64
	if g.budget != nil {
		cappedMax, id, err := g.budget.ReserveBeforeCall(tenantID, req.VerticalID, req.MaxTokens)
		if err != nil {
			return kernel.CognitiveResponse{}, err
		}
		req.MaxTokens = cappedMax
		resID = id
	}

	var resp kernel.CognitiveResponse
	callFn := func(callCtx context.Context) error {
		out, err := g.inner.Decide(callCtx, req)
		if err != nil {
			return err
		}
		resp = out
		return nil
	}

	var err error
	if g.breaker != nil {
		err = g.breaker.Execute(ctx, tenantID, req.VerticalID, g.provider, callFn)
	} else {
		err = callFn(ctx)
	}
	if err != nil {
		if g.budget != nil {
			g.budget.CommitReservation(tenantID, req.VerticalID, resID, kernel.TokenUsage{}, false)
		}
		return kernel.CognitiveResponse{}, err
	}

	if g.budget != nil {
		g.budget.CommitReservation(tenantID, req.VerticalID, resID, resp.Usage, true)
	}
	return resp, nil
}

// Breaker exposes the underlying CircuitBreaker for health/diagnostics inspection.
func (g *GuardedDecider) Breaker() *CircuitBreaker { return g.breaker }

// Budget exposes the underlying TokenBudget for telemetry/testing inspection.
func (g *GuardedDecider) Budget() *TokenBudget { return g.budget }

// NewDeciderFromConfig instantiates the configured provider adapter wrapped in
// TokenBudget and CircuitBreaker. Returns (nil, nil) when Cognitive.Enabled is false.
func NewDeciderFromConfig(
	cfg config.CognitiveConfig,
	airgapMode bool,
	secrets SecretResolver,
	clock func() time.Time,
	dialerOpts ...netshield.DialerOption,
) (*GuardedDecider, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	var (
		adapter kernel.StructuredDecider
		err     error
	)
	switch cfg.Provider {
	case config.LLMProviderVLLM:
		adapter, err = NewVLLMAdapter(cfg, airgapMode, secrets, dialerOpts...)
	case config.LLMProviderOpenAI:
		adapter, err = NewOpenAIAdapter(cfg, airgapMode, secrets, dialerOpts...)
	case config.LLMProviderOllama:
		adapter, err = NewOllamaAdapter(cfg, airgapMode, secrets, dialerOpts...)
	case config.LLMProviderAnthropic:
		adapter, err = NewAnthropicAdapter(cfg, airgapMode, secrets, dialerOpts...)
	case config.LLMProviderGemini:
		adapter, err = NewGeminiAdapter(cfg, airgapMode, secrets, dialerOpts...)
	default:
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewDeciderFromConfig", "unsupported LLM provider: "+string(cfg.Provider))
	}
	if err != nil {
		return nil, err
	}

	maxCalls := 64
	if cfg.MaxTokensPerCycle > 0 && cfg.TokenWindowBudget > 0 {
		if derived := (cfg.TokenWindowBudget / cfg.MaxTokensPerCycle) * 4; derived > maxCalls {
			maxCalls = derived
		}
	}
	budget, err := NewTokenBudget(BudgetConfig{
		MaxTokensPerCycle: cfg.MaxTokensPerCycle,
		WindowTokenBudget: cfg.TokenWindowBudget,
		WindowDuration:    cfg.TokenWindowDuration,
		MaxCallsPerWindow: maxCalls,
	}, clock)
	if err != nil {
		return nil, err
	}
	breaker := NewCircuitBreaker(cfg.CircuitBreaker, clock)
	return NewGuardedDecider(string(cfg.Provider), adapter, budget, breaker)
}
