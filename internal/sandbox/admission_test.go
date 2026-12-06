package sandbox

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

func TestRuntimeAdmitter_MemoryGlobalTenantQueueAndCancel(t *testing.T) {
	// 1 MiB total WASM memory budget = 16 pages of 64 KiB.
	ad := newRuntimeAdmitter(AdmissionConfig{
		MaxMemoryBytes:         16 * wasmPageBytes,
		MaxConcurrentGlobal:    3,
		MaxConcurrentPerTenant: 2,
		MaxQueueWaiters:        2,
	})
	ctx := context.Background()

	// Single invocation exceeding total memory budget must fail closed immediately.
	if _, err := ad.acquire(ctx, "tenant-a", 17); !errors.Is(err, kernel.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded for oversized invocation, got %v", err)
	}

	// Acquire 2 slots for tenant-a (6 pages each = 12 pages total).
	rel1, err := ad.acquire(ctx, "tenant-a", 6)
	if err != nil {
		t.Fatalf("acquire 1: %v", err)
	}
	rel2, err := ad.acquire(ctx, "tenant-a", 6)
	if err != nil {
		t.Fatalf("acquire 2: %v", err)
	}

	// 3rd concurrent slot for tenant-a must queue (per-tenant cap = 2) and unblock on ctx cancel.
	cancelCtx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
	defer cancel()
	if _, err := ad.acquire(cancelCtx, "tenant-a", 2); !errors.Is(err, kernel.ErrExecutionTimeout) {
		t.Fatalf("expected ErrExecutionTimeout for queued tenant-a waiter, got %v", err)
	}

	// tenant-b requesting 4 pages fits (global=3, usedMem=16 pages).
	rel3, err := ad.acquire(ctx, "tenant-b", 4)
	if err != nil {
		t.Fatalf("acquire tenant-b 4 pages: %v", err)
	}

	// Fill both waiter slots, then confirm 3rd waiter hits queue saturation immediately.
	w1Ctx, w1Cancel := context.WithCancel(ctx)
	w2Ctx, w2Cancel := context.WithCancel(ctx)
	defer w1Cancel()
	defer w2Cancel()
	w1Done := make(chan error, 1)
	w2Done := make(chan error, 1)
	go func() {
		rel, err := ad.acquire(w1Ctx, "tenant-c", 4)
		if rel != nil {
			rel()
		}
		w1Done <- err
	}()
	go func() {
		rel, err := ad.acquire(w2Ctx, "tenant-d", 4)
		if rel != nil {
			rel()
		}
		w2Done <- err
	}()

	// Wait until both waiters are queued.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		ad.mu.Lock()
		n := len(ad.waiters)
		ad.mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	if _, err := ad.acquire(ctx, "tenant-e", 2); !errors.Is(err, kernel.ErrConcurrencyLimit) {
		t.Fatalf("expected ErrConcurrencyLimit when wait queue is saturated, got %v", err)
	}

	// Releasing slots must admit queued waiters cleanly.
	rel3()
	rel2()
	rel1()

	select {
	case err := <-w1Done:
		if err != nil {
			t.Fatalf("waiter 1 should succeed after release, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("waiter 1 timed out")
	}
	select {
	case err := <-w2Done:
		if err != nil {
			t.Fatalf("waiter 2 should succeed after release, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("waiter 2 timed out")
	}

	ad.mu.Lock()
	if ad.activeGlobal != 0 || ad.usedMemBytes != 0 || len(ad.activeTenant) != 0 || len(ad.waiters) != 0 {
		t.Fatalf("admitter leaked state: activeGlobal=%d usedMem=%d tenants=%v waiters=%d",
			ad.activeGlobal, ad.usedMemBytes, ad.activeTenant, len(ad.waiters))
	}
	ad.mu.Unlock()
}

func TestRuntimeAdmitter_CancelPrincipal_CaseInsensitiveAndOriginating(t *testing.T) {
	ad := newRuntimeAdmitter(AdmissionConfig{})

	ctx1, cancel1 := context.WithCancel(context.Background())
	unreg1 := ad.registerActive(execPrincipalMeta{principalID: "Alice@Corp", origPrincipalID: "local-admin"}, cancel1)
	defer unreg1()

	ctx2, cancel2 := context.WithCancel(context.Background())
	unreg2 := ad.registerActive(execPrincipalMeta{principalID: "bob"}, cancel2)
	defer unreg2()

	if n := ad.cancelPrincipal("alice@corp"); n != 1 {
		t.Fatalf("expected 1 cancelled invocation for case-insensitive principal, got %d", n)
	}
	if ctx1.Err() == nil {
		t.Fatal("expected ctx1 to be cancelled")
	}
	if ctx2.Err() != nil {
		t.Fatal("expected unrelated principal ctx2 to remain active")
	}

	// Register delegated invocation and revoke by originating delegator principal.
	ctx3, cancel3 := context.WithCancel(context.Background())
	unreg3 := ad.registerActive(execPrincipalMeta{principalID: "viewer-1", origPrincipalID: "Delegator-Admin"}, cancel3)
	defer unreg3()

	if n := ad.cancelPrincipal("delegator-admin"); n != 1 {
		t.Fatalf("expected 1 cancelled invocation by originating principal, got %d", n)
	}
	if ctx3.Err() == nil {
		t.Fatal("expected delegated ctx3 to be cancelled when origPrincipalID is revoked")
	}
}
