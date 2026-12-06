package ooda

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

const (
	defaultFastQueueSize = 256
	defaultSlowQueueSize = 64
	defaultFastWorkers   = 2
	defaultSlowWorkers   = 2
)

// EngineConfig controls worker pool concurrency and bounded backpressure queues.
type EngineConfig struct {
	FastQueueSize            int
	SlowQueueSize            int
	FastWorkers              int
	SlowWorkers              int
	MaxSyncConcurrency       int
	MaxEventsPerSourcePerSec int
	DedupWindow              time.Duration
	DedupStore               EventDedupStore
}

// Engine runs the continuous OODA loop over bounded queues and separate Fast-Path
// and Slow-Path worker pools with explicit backpressure and graceful shutdown.
type Engine struct {
	cfg     EngineConfig
	router  *DualPathRouter
	guard   *ingressGuard
	metrics engineMetrics

	mu        sync.Mutex
	intakeMu  sync.RWMutex
	slowMu    sync.RWMutex
	sources   []kernel.EventSource
	fastQueue chan fastPathJob
	slowQueue chan slowPathJob
	cancel    context.CancelFunc
	stopOnce  *sync.Once
	stopDone  chan struct{}
	sourceWG  sync.WaitGroup
	fastWG    sync.WaitGroup
	slowWG    sync.WaitGroup
	running   atomic.Bool
	stopping  atomic.Bool
}

// NewEngine constructs an OODA Engine with explicit bounded worker pools.
func NewEngine(router *DualPathRouter, cfg EngineConfig) (*Engine, error) {
	if router == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewEngine", "DualPathRouter is required")
	}
	if cfg.FastQueueSize <= 0 { cfg.FastQueueSize = defaultFastQueueSize }
	if cfg.SlowQueueSize <= 0 { cfg.SlowQueueSize = defaultSlowQueueSize }
	if cfg.FastWorkers <= 0 { cfg.FastWorkers = defaultFastWorkers }
	if cfg.SlowWorkers <= 0 { cfg.SlowWorkers = defaultSlowWorkers }
	return &Engine{cfg: cfg, router: router, guard: newIngressGuard(cfg.MaxSyncConcurrency, cfg.MaxEventsPerSourcePerSec, cfg.DedupWindow, cfg.DedupStore)}, nil
}

// RegisterEventSource registers an external vertical's EventSource before Start.
func (e *Engine) RegisterEventSource(src kernel.EventSource) error {
	if src == nil {
		return kernel.WrapError(kernel.ErrInvalidInput, "Engine.RegisterEventSource", "EventSource cannot be nil")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running.Load() {
		return kernel.WrapError(kernel.ErrAlreadyRunning, "Engine.RegisterEventSource", "cannot register sources while running")
	}
	e.sources = append(e.sources, src)
	return nil
}

// Start launches the Fast-Path workers, isolated Slow-Path workers, and all
// registered EventSources.
func (e *Engine) Start(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running.Load() {
		return kernel.WrapError(kernel.ErrAlreadyRunning, "Engine.Start", "OODA engine is already running")
	}

	runCtx, cancel := context.WithCancel(ctx)
	fastQ := make(chan fastPathJob, e.cfg.FastQueueSize)
	slowQ := make(chan slowPathJob, e.cfg.SlowQueueSize)
	e.cancel = cancel
	e.intakeMu.Lock()
	e.fastQueue = fastQ
	e.intakeMu.Unlock()
	e.slowMu.Lock()
	e.slowQueue = slowQ
	e.slowMu.Unlock()
	e.stopOnce = &sync.Once{}
	e.stopDone = make(chan struct{})
	e.stopping.Store(false)
	e.running.Store(true)

	for i := 0; i < e.cfg.SlowWorkers; i++ {
		e.slowWG.Add(1)
		go e.runSlowWorker(runCtx, slowQ)
	}
	for i := 0; i < e.cfg.FastWorkers; i++ {
		e.fastWG.Add(1)
		go e.runFastWorker(runCtx, fastQ)
	}
	for _, src := range e.sources {
		source := src
		e.sourceWG.Add(1)
		go func() {
			defer e.sourceWG.Done()
			if err := source.Start(runCtx, func(ev kernel.Event) error {
				return e.SubmitEvent(runCtx, ev)
			}); err != nil && runCtx.Err() == nil {
				e.router.pipeline.publishTelemetry(runCtx, kernel.TelemetryEvent{
					TenantID:   kernel.NormalizeTenantID(source.TenantID()),
					VerticalID: source.VerticalID(),
					Kind:       kernel.TelemetryError,
					Details:    mustMarshalJSON(map[string]any{"source": source.Name(), "error": err.Error()}),
				})
			}
		}()
	}
	return nil
}

// SubmitEvent enqueues an event into the bounded Fast-Path queue with explicit
// backpressure, per-source rate limiting, TTL deduplication, and caller provenance.
func (e *Engine) SubmitEvent(ctx context.Context, ev kernel.Event) error {
	ev.Normalize()
	if err := ev.Validate(); err != nil {
		e.metrics.rejected.Add(1)
		return err
	}
	dedup, releaseDedup, gErr := e.guard.reserve(ctx, ev)
	if gErr != nil {
		e.metrics.rejected.Add(1)
		return gErr
	}
	if dedup {
		e.metrics.deduplicated.Add(1)
		return nil
	}

	e.intakeMu.RLock()
	defer e.intakeMu.RUnlock()

	if !e.running.Load() {
		releaseDedup()
		e.metrics.rejected.Add(1)
		return kernel.WrapError(kernel.ErrNotRunning, "Engine.SubmitEvent", "OODA engine is not running")
	}
	if e.stopping.Load() || e.fastQueue == nil {
		releaseDedup()
		e.metrics.rejected.Add(1)
		return kernel.WrapError(kernel.ErrShuttingDown, "Engine.SubmitEvent", "OODA engine is shutting down")
	}

	job := fastPathJob{ev: ev.Clone()}
	if caller, ok := CallerPrincipalFromContext(ctx); ok {
		job.principal = caller
		job.hasPrincipal = true
	}

	select {
	case e.fastQueue <- job:
		e.metrics.ingested.Add(1)
		return nil
	case <-ctx.Done():
		releaseDedup()
		e.metrics.rejected.Add(1)
		return ctx.Err()
	default:
		releaseDedup()
		e.metrics.rejected.Add(1)
		return kernel.WrapError(kernel.ErrRateLimited, "Engine.SubmitEvent", "OODA fast-path event queue full (backpressure)")
	}
}

// ProcessEventSync executes the Fast-Path synchronously under a bounded concurrency
// semaphore and optionally waits for Slow-Path cognitive escalation to complete.
func (e *Engine) ProcessEventSync(ctx context.Context, ev kernel.Event, waitCognitive bool) (FastPathOutcome, []kernel.ActionResult, error) {
	ev.Normalize()
	if err := ev.Validate(); err != nil {
		e.metrics.rejected.Add(1)
		return FastPathOutcome{}, nil, err
	}
	dedup, releaseDedup, gErr := e.guard.reserve(ctx, ev)
	if gErr != nil {
		e.metrics.rejected.Add(1)
		return FastPathOutcome{}, nil, gErr
	}
	if dedup {
		e.metrics.deduplicated.Add(1)
		return FastPathOutcome{}, nil, nil
	}
	if !e.guard.acquireSync(ctx) {
		releaseDedup()
		e.metrics.rejected.Add(1)
		e.metrics.syncRejected.Add(1)
		return FastPathOutcome{}, nil, kernel.WrapError(kernel.ErrRateLimited, "Engine.ProcessEventSync", "sync event concurrency limit reached (backpressure)")
	}
	defer e.guard.releaseSync()
	e.metrics.ingested.Add(1)

	outcome, job, err := e.router.HandleFastPath(ctx, ev)
	if err != nil {
		return outcome, nil, err
	}
	if job == nil {
		return outcome, nil, nil
	}
	if waitCognitive {
		cogRes, cogErr := e.router.HandleSlowPath(ctx, *job)
		return outcome, cogRes, cogErr
	}
	e.enqueueSlowNonBlocking(ctx, *job)
	return outcome, nil, nil
}

// Running reports whether the OODA engine is currently active.
func (e *Engine) Running() bool { return e.running.Load() }

// Stop stops all EventSources, drains queued Fast-Path and Slow-Path work, and
// waits cleanly up to ctx's deadline. Concurrent calls are idempotent.
func (e *Engine) Stop(ctx context.Context) error {
	e.mu.Lock()
	if !e.running.Load() || e.stopOnce == nil {
		e.mu.Unlock()
		return nil
	}
	e.stopping.Store(true)
	once := e.stopOnce
	done := e.stopDone
	cancel := e.cancel
	fastQ := e.fastQueue
	slowQ := e.slowQueue
	e.mu.Unlock()

	once.Do(func() {
		// 1. Signal EventSources to stop producing.
		if cancel != nil {
			cancel()
		}
		go func() {
			e.sourceWG.Wait()
			e.intakeMu.Lock()
			close(fastQ)
			e.intakeMu.Unlock()
			e.fastWG.Wait()

			e.slowMu.Lock()
			close(slowQ)
			e.slowMu.Unlock()
			e.slowWG.Wait()

			e.running.Store(false)
			close(done)
		}()
	})

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Stats returns current atomic operational counters and live queue depths.
func (e *Engine) Stats() EngineStats {
	e.intakeMu.RLock()
	fLen := len(e.fastQueue)
	e.intakeMu.RUnlock()
	e.slowMu.RLock()
	sLen := len(e.slowQueue)
	e.slowMu.RUnlock()
	return EngineStats{
		EventsIngested:     e.metrics.ingested.Load(),
		EventsRejected:     e.metrics.rejected.Load(),
		EventsDeduplicated: e.metrics.deduplicated.Load(),
		SyncRejected:       e.metrics.syncRejected.Load(),
		SlowDropped:        e.metrics.slowDropped.Load(),
		FastQueueDepth:     fLen,
		SlowQueueDepth:     sLen,
	}
}

func (e *Engine) runFastWorker(ctx context.Context, fastQ <-chan fastPathJob) {
	defer e.fastWG.Done()
	for fj := range fastQ {
		ev := fj.ev
		callCtx := ctx
		if fj.hasPrincipal {
			callCtx = WithCallerPrincipal(ctx, fj.principal)
		}
		_, job, err := e.router.HandleFastPath(callCtx, ev)
		if err != nil {
			e.router.pipeline.publishTelemetry(ctx, kernel.TelemetryEvent{
				TenantID:   ev.TenantID,
				VerticalID: ev.VerticalID,
				Kind:       kernel.TelemetryError,
				EventID:    ev.ID,
				Details:    mustMarshalJSON(map[string]any{"stage": "fast_path", "error": err.Error()}),
			})
			continue
		}
		if job != nil {
			e.enqueueSlowNonBlocking(ctx, *job)
		}
	}
}

func (e *Engine) runSlowWorker(ctx context.Context, slowQ <-chan slowPathJob) {
	defer e.slowWG.Done()
	for job := range slowQ {
		_, _ = e.router.HandleSlowPath(ctx, job)
	}
}

func (e *Engine) enqueueSlowNonBlocking(ctx context.Context, job slowPathJob) {
	e.slowMu.RLock()
	defer e.slowMu.RUnlock()

	if e.stopping.Load() || e.slowQueue == nil {
		return
	}
	select {
	case e.slowQueue <- job:
	default:
		e.metrics.slowDropped.Add(1)
		e.router.pipeline.publishTelemetry(ctx, kernel.TelemetryEvent{
			TenantID:   job.event.TenantID,
			VerticalID: job.event.VerticalID,
			Kind:       kernel.TelemetryError,
			EventID:    job.event.ID,
			Details:    mustMarshalJSON(map[string]any{"stage": "cognitive", "error": "slow-path queue full (dropped cleanly without blocking fast-path)"}),
		})
	}
}
