package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/kernel"
)

func newTestLedger(t *testing.T, maxFileBytes int64) (*Ledger, *storage.DB, *JSONLSink, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "audit.db")
	jsonlPath := filepath.Join(dir, "audit.jsonl")
	db, err := storage.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	sink, err := OpenJSONLSink(jsonlPath, maxFileBytes, 5)
	if err != nil {
		t.Fatalf("OpenJSONLSink: %v", err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	ledger, err := NewLedger(context.Background(), db, sink, priv, NewRedactor())
	if err != nil {
		t.Fatalf("NewLedger: %v", err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	return ledger, db, sink, jsonlPath
}

func testAuditInput(i int) kernel.AuditEntryInput {
	return kernel.AuditEntryInput{
		TenantID:      "default",
		VerticalID:    "default",
		PrincipalID:   "operator-1",
		PrincipalRole: kernel.RoleOperator,
		Kind:          kernel.AuditActionOutcome,
		Summary:       fmt.Sprintf("snapshot-test-entry-%04d", i),
	}
}

func TestLedger_VerifySnapshot_ConcurrentWritesAndRotation(t *testing.T) {
	// Small maxFileBytes forces multiple JSONL rotations during concurrent Verify calls.
	ledger, _, _, _ := newTestLedger(t, 4096)
	ctx := context.Background()

	// Seed initial entries.
	for i := 0; i < 15; i++ {
		if _, err := ledger.Append(ctx, testAuditInput(i)); err != nil {
			t.Fatalf("seed Append(%d): %v", i, err)
		}
	}

	const totalWrites = 60
	var writeDone atomic.Bool
	var wg sync.WaitGroup
	errCh := make(chan error, 64)

	// Continuous writer goroutine.
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer writeDone.Store(true)
		for i := 15; i < 15+totalWrites; i++ {
			if _, err := ledger.Append(ctx, testAuditInput(i)); err != nil {
				errCh <- fmt.Errorf("concurrent Append(%d): %w", i, err)
				return
			}
		}
	}()

	// 8 concurrent verifiers running continuously while writes + rotations occur.
	var verifiedCount atomic.Int64
	for r := 0; r < 8; r++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			var prevSeq uint64
			for !writeDone.Load() || verifiedCount.Load() < 20 {
				rep, err := ledger.Verify(ctx)
				if err != nil {
					errCh <- fmt.Errorf("worker %d Verify err: %w", worker, err)
					return
				}
				if !rep.Valid || !rep.DualSinkConsistent {
					errCh <- fmt.Errorf("worker %d Verify invalid: %+v", worker, rep)
					return
				}
				if rep.LastSeq < prevSeq {
					errCh <- fmt.Errorf("worker %d non-monotonic LastSeq: %d < %d", worker, rep.LastSeq, prevSeq)
					return
				}
				if uint64(rep.EntriesChecked) != rep.LastSeq {
					errCh <- fmt.Errorf("worker %d omitted/duplicated entries: checked=%d lastSeq=%d", worker, rep.EntriesChecked, rep.LastSeq)
					return
				}
				prevSeq = rep.LastSeq
				verifiedCount.Add(1)
				if writeDone.Load() {
					break
				}
			}
		}(r)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Subsequent Verify must validate every concurrent write end-to-end.
	finalRep, err := ledger.Verify(ctx)
	if err != nil {
		t.Fatalf("final Verify: %v", err)
	}
	wantSeq := uint64(15 + totalWrites)
	if !finalRep.Valid || !finalRep.DualSinkConsistent || finalRep.LastSeq != wantSeq || uint64(finalRep.EntriesChecked) != wantSeq {
		t.Fatalf("final Verify mismatch: got %+v, want valid with LastSeq=%d", finalRep, wantSeq)
	}
}

func TestLedger_VerifySnapshot_PendingJSONLFailsClosed(t *testing.T) {
	ledger, _, sink, _ := newTestLedger(t, 1<<20)
	ctx := context.Background()

	if _, err := ledger.Append(ctx, testAuditInput(1)); err != nil {
		t.Fatalf("Append 1: %v", err)
	}

	// Inject JSONL fsync failure so SQLite commits seq 2 while JSONL does not.
	sink.SetSyncFunc(func(*os.File) error { return errors.New("injected disk full") })
	if _, err := ledger.Append(ctx, testAuditInput(2)); err == nil {
		t.Fatal("expected Append 2 to fail closed on JSONL fsync error")
	}

	// Verify MUST fail closed and NEVER declare partially written ledger valid.
	rep, err := ledger.Verify(ctx)
	if err != nil {
		t.Fatalf("Verify returned transport err instead of report: %v", err)
	}
	if rep.Valid || rep.DualSinkConsistent {
		t.Fatalf("Verify must fail closed when pendingJSONL != nil, got %+v", rep)
	}

	// Clear fault, flush via next Append, and confirm subsequent Verify passes.
	sink.SetSyncFunc(nil)
	if _, err := ledger.Append(ctx, testAuditInput(3)); err != nil {
		t.Fatalf("Append 3 after recovery: %v", err)
	}
	rep, err = ledger.Verify(ctx)
	if err != nil {
		t.Fatalf("Verify after recovery: %v", err)
	}
	if !rep.Valid || !rep.DualSinkConsistent || rep.LastSeq != 3 {
		t.Fatalf("expected valid ledger at seq 3 after recovery, got %+v", rep)
	}
}

func TestLedger_VerifySnapshot_DetectsSQLiteJSONLDivergenceAndNoStaleCache(t *testing.T) {
	ctx := context.Background()

	t.Run("sqlite_tamper_detected_immediately_after_valid_verify", func(t *testing.T) {
		ledger, db, _, _ := newTestLedger(t, 1<<20)
		for i := 1; i <= 5; i++ {
			if _, err := ledger.Append(ctx, testAuditInput(i)); err != nil {
				t.Fatalf("Append %d: %v", i, err)
			}
		}
		rep1, err := ledger.Verify(ctx)
		if err != nil || !rep1.Valid {
			t.Fatalf("baseline Verify failed: rep=%+v err=%v", rep1, err)
		}

		// Tamper SQLite row directly without advancing Ledger.lastSeq.
		if _, err := db.SQL().ExecContext(ctx, `UPDATE audit_entries SET summary = 'TAMPERED' WHERE seq = 3`); err != nil {
			t.Fatalf("tamper SQLite: %v", err)
		}
		rep2, err := ledger.Verify(ctx)
		if err != nil {
			t.Fatalf("post-tamper Verify err: %v", err)
		}
		if rep2.Valid || rep2.DualSinkConsistent {
			t.Fatalf("Verify must detect SQLite tamper immediately (zero stale cache), got %+v", rep2)
		}
	})

	t.Run("jsonl_truncated_and_rogue_trailing_bytes_detected", func(t *testing.T) {
		ledger, _, _, jsonlPath := newTestLedger(t, 1<<20)
		for i := 1; i <= 4; i++ {
			if _, err := ledger.Append(ctx, testAuditInput(i)); err != nil {
				t.Fatalf("Append %d: %v", i, err)
			}
		}
		if rep, err := ledger.Verify(ctx); err != nil || !rep.Valid {
			t.Fatalf("baseline Verify failed: rep=%+v err=%v", rep, err)
		}

		// Append rogue trailing bytes externally (simulating partial write / tamper).
		origBytes, err := os.ReadFile(jsonlPath)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		if err := os.WriteFile(jsonlPath, append(append([]byte(nil), origBytes...), []byte(`{"seq":5,"partial":`)...), 0o600); err != nil {
			t.Fatalf("WriteFile rogue tail: %v", err)
		}
		repRogue, err := ledger.Verify(ctx)
		if err != nil {
			t.Fatalf("Verify rogue tail err: %v", err)
		}
		if repRogue.Valid || repRogue.DualSinkConsistent {
			t.Fatalf("Verify must reject rogue trailing bytes when no writer advanced seq, got %+v", repRogue)
		}

		// Truncate below committed snapshot size.
		if err := os.WriteFile(jsonlPath, origBytes[:len(origBytes)-20], 0o600); err != nil {
			t.Fatalf("WriteFile truncated: %v", err)
		}
		repTrunc, err := ledger.Verify(ctx)
		if err != nil {
			t.Fatalf("Verify truncated err: %v", err)
		}
		if repTrunc.Valid || repTrunc.DualSinkConsistent {
			t.Fatalf("Verify must reject truncated JSONL below snapshot offset, got %+v", repTrunc)
		}
	})
}

func TestLedger_VerifySnapshot_ConcurrentSQLiteWALMaxOpenConnsBenchmark(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping WAL concurrency comparison in -short mode")
	}
	ctx := context.Background()
	for _, maxConns := range []int{4, 6, 8} {
		ledger, db, _, _ := newTestLedger(t, 1<<20)
		db.SQL().SetMaxOpenConns(maxConns)
		db.SQL().SetMaxIdleConns(maxConns / 2)

		for i := 0; i < 100; i++ {
			if _, err := ledger.Append(ctx, testAuditInput(i)); err != nil {
				t.Fatalf("seed: %v", err)
			}
		}

		start := time.Now()
		var wg sync.WaitGroup
		var writeCount, readCount, verifyCount atomic.Int64
		var writeTotalNS, readTotalNS atomic.Int64
		done := make(chan struct{})

		// 1 continuous writer + 8 Query readers + 8 Verify callers for 400ms.
		wg.Add(1)
		go func() {
			defer wg.Done()
			i := 100
			for {
				select {
				case <-done:
					return
				default:
					t0 := time.Now()
					if _, err := ledger.Append(ctx, testAuditInput(i)); err == nil {
						writeTotalNS.Add(time.Since(t0).Nanoseconds())
						writeCount.Add(1)
					}
					i++
				}
			}
		}()
		for r := 0; r < 8; r++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-done:
						return
					default:
						t0 := time.Now()
						if _, err := ledger.Query(ctx, kernel.AuditFilter{Limit: 25}); err == nil {
							readTotalNS.Add(time.Since(t0).Nanoseconds())
							readCount.Add(1)
						}
					}
				}
			}()
		}
		for v := 0; v < 8; v++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-done:
						return
					default:
						if rep, err := ledger.Verify(ctx); err == nil && rep.Valid {
							verifyCount.Add(1)
						}
					}
				}
			}()
		}
		time.Sleep(400 * time.Millisecond)
		close(done)
		wg.Wait()

		elapsed := time.Since(start).Seconds()
		avgWriteMS := float64(writeTotalNS.Load()) / float64(max(writeCount.Load(), 1)) / 1e6
		avgReadMS := float64(readTotalNS.Load()) / float64(max(readCount.Load(), 1)) / 1e6
		t.Logf("MaxOpenConns=%d elapsed=%.2fs writes=%d (avg=%.2fms) reads=%d (%.0f/s, avg=%.2fms) verifies=%d (%.0f/s)",
			maxConns, elapsed, writeCount.Load(), avgWriteMS, readCount.Load(), float64(readCount.Load())/elapsed, avgReadMS, verifyCount.Load(), float64(verifyCount.Load())/elapsed)
	}
}
