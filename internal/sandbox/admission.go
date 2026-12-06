package sandbox

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/vraxter/core/pkg/kernel"
)

const (
	wasmPageBytes             uint64 = 65536
	defaultMaxWASMQueueWait          = 64
	defaultMaxWASMMemoryBytes uint64 = 256 << 20 // 256 MiB total WASM linear memory budget
)

type execPrincipalCtxKey struct{}

type execPrincipalMeta struct {
	principalID     string
	origPrincipalID string
}

// WithExecutionPrincipal tags ctx with the effective and originating principal
// IDs so cooperative in-flight WASM cancellation can terminate active runs
// immediately upon principal revocation.
func WithExecutionPrincipal(ctx context.Context, principalID, origPrincipalID string) context.Context {
	return context.WithValue(ctx, execPrincipalCtxKey{}, execPrincipalMeta{
		principalID:     strings.TrimSpace(principalID),
		origPrincipalID: strings.TrimSpace(origPrincipalID),
	})
}

func executionPrincipalFromCtx(ctx context.Context) execPrincipalMeta {
	if ctx == nil {
		return execPrincipalMeta{}
	}
	if m, ok := ctx.Value(execPrincipalCtxKey{}).(execPrincipalMeta); ok {
		return m
	}
	return execPrincipalMeta{}
}

// AdmissionConfig bounds concurrent WASM execution using a real linear memory
// budget plus explicit global/per-tenant concurrency and bounded wait queue.
type AdmissionConfig struct {
	MaxMemoryBytes        uint64
	MaxConcurrentGlobal   int
	MaxConcurrentPerTenant int
	MaxQueueWaiters       int
}

type activeInvocation struct {
	principalID     string
	origPrincipalID string
	cancel          context.CancelFunc
}

type admissionWaiter struct {
	tenantID string
	memBytes uint64
	notify   chan struct{}
}

type runtimeAdmitter struct {
	mu                     sync.Mutex
	maxMemBytes            uint64
	maxConcurrentGlobal    int
	maxConcurrentPerTenant int
	maxWaiters             int

	usedMemBytes uint64
	activeGlobal int
	activeTenant map[string]int
	waiters      []*admissionWaiter

	nextExecID uint64
	active     map[uint64]activeInvocation
}

func newRuntimeAdmitter(cfg AdmissionConfig) *runtimeAdmitter {
	if cfg.MaxMemoryBytes == 0 {
		cfg.MaxMemoryBytes = defaultMaxWASMMemoryBytes
	}
	if cfg.MaxQueueWaiters <= 0 {
		cfg.MaxQueueWaiters = defaultMaxWASMQueueWait
	}
	return &runtimeAdmitter{
		maxMemBytes:            cfg.MaxMemoryBytes,
		maxConcurrentGlobal:    cfg.MaxConcurrentGlobal,
		maxConcurrentPerTenant: cfg.MaxConcurrentPerTenant,
		maxWaiters:             cfg.MaxQueueWaiters,
		activeTenant:           make(map[string]int),
		active:                 make(map[uint64]activeInvocation),
	}
}

func (a *runtimeAdmitter) canAdmitLocked(tenantID string, memBytes uint64) bool {
	if a.maxConcurrentGlobal > 0 && a.activeGlobal >= a.maxConcurrentGlobal {
		return false
	}
	if a.maxConcurrentPerTenant > 0 && a.activeTenant[tenantID] >= a.maxConcurrentPerTenant {
		return false
	}
	if a.maxMemBytes > 0 && a.usedMemBytes+memBytes > a.maxMemBytes {
		return false
	}
	return true
}

func (a *runtimeAdmitter) acquire(ctx context.Context, tenantID string, pages uint32) (func(), error) {
	memBytes := uint64(pages) * wasmPageBytes
	if memBytes == 0 {
		memBytes = wasmPageBytes
	}
	a.mu.Lock()
	if a.maxMemBytes > 0 && memBytes > a.maxMemBytes {
		a.mu.Unlock()
		return nil, kernel.WrapError(kernel.ErrQuotaExceeded, "sandbox.admit", fmt.Sprintf("invocation memory %d exceeds total WASM memory budget %d", memBytes, a.maxMemBytes))
	}
	if len(a.waiters) == 0 && a.canAdmitLocked(tenantID, memBytes) {
		a.activeGlobal++
		a.activeTenant[tenantID]++
		a.usedMemBytes += memBytes
		a.mu.Unlock()
		return a.releaseFunc(tenantID, memBytes), nil
	}
	if len(a.waiters) >= a.maxWaiters {
		a.mu.Unlock()
		return nil, kernel.WrapError(kernel.ErrConcurrencyLimit, "sandbox.admit", "WASM admission queue saturated")
	}
	w := &admissionWaiter{tenantID: tenantID, memBytes: memBytes, notify: make(chan struct{}, 1)}
	a.waiters = append(a.waiters, w)
	a.mu.Unlock()

	for {
		select {
		case <-ctx.Done():
			a.removeWaiter(w)
			return nil, kernel.WrapError(kernel.ErrExecutionTimeout, "sandbox.admit", "WASM admission cancelled: "+ctx.Err().Error())
		case <-w.notify:
			a.mu.Lock()
			if a.canAdmitLocked(tenantID, memBytes) {
				a.removeWaiterLocked(w)
				a.activeGlobal++
				a.activeTenant[tenantID]++
				a.usedMemBytes += memBytes
				a.mu.Unlock()
				return a.releaseFunc(tenantID, memBytes), nil
			}
			a.mu.Unlock()
		}
	}
}

func (a *runtimeAdmitter) releaseFunc(tenantID string, memBytes uint64) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			a.activeGlobal--
			if a.activeTenant[tenantID] > 1 {
				a.activeTenant[tenantID]--
			} else {
				delete(a.activeTenant, tenantID)
			}
			if a.usedMemBytes >= memBytes {
				a.usedMemBytes -= memBytes
			} else {
				a.usedMemBytes = 0
			}
			// Wake eligible waiters in FIFO order.
			for _, w := range a.waiters {
				if a.canAdmitLocked(w.tenantID, w.memBytes) {
					select {
					case w.notify <- struct{}{}:
					default:
					}
				}
			}
			a.mu.Unlock()
		})
	}
}

func (a *runtimeAdmitter) removeWaiter(target *admissionWaiter) {
	a.mu.Lock()
	a.removeWaiterLocked(target)
	a.mu.Unlock()
}

func (a *runtimeAdmitter) removeWaiterLocked(target *admissionWaiter) {
	for i, w := range a.waiters {
		if w == target {
			a.waiters = append(a.waiters[:i], a.waiters[i+1:]...)
			return
		}
	}
}

func (a *runtimeAdmitter) registerActive(meta execPrincipalMeta, cancel context.CancelFunc) func() {
	a.mu.Lock()
	a.nextExecID++
	id := a.nextExecID
	a.active[id] = activeInvocation{
		principalID:     meta.principalID,
		origPrincipalID: meta.origPrincipalID,
		cancel:          cancel,
	}
	a.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			delete(a.active, id)
			a.mu.Unlock()
		})
	}
}

func (a *runtimeAdmitter) cancelPrincipal(subject string) int {
	target := strings.TrimSpace(subject)
	if target == "" {
		return 0
	}
	a.mu.Lock()
	var cancels []context.CancelFunc
	for _, inv := range a.active {
		if strings.EqualFold(inv.principalID, target) || (inv.origPrincipalID != "" && strings.EqualFold(inv.origPrincipalID, target)) {
			cancels = append(cancels, inv.cancel)
		}
	}
	a.mu.Unlock()
	for _, fn := range cancels {
		fn()
	}
	return len(cancels)
}
