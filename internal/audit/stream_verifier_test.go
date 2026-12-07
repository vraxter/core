package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/kernel"
)

func TestStreamVerify_RotatedSuffixParallelBatchAndTamperParity(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	jsonlPath := filepath.Join(dir, "audit.jsonl")

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Small maxFileBytes (6 KiB) + maxBackups=2 forces multiple JSONL rotations so JSONL holds a strict suffix of SQLite.
	sink, err := OpenJSONLSink(jsonlPath, 6*1024, 2)
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewLedger(ctx, db, sink, priv, nil)
	if err != nil {
		t.Fatalf("NewLedger: %v", err)
	}
	const totalEntries = 140 // > 2 parallel Ed25519 batches of 64
	for i := 0; i < totalEntries; i++ {
		if _, err := l.Append(ctx, kernel.AuditEntryInput{
			TenantID: "default", VerticalID: "sec", PrincipalID: "alice", PrincipalRole: kernel.RoleOperator,
			Kind: kernel.AuditActionIntent, Summary: "rotated-stream-test", Payload: json.RawMessage(`{"idx":1}`),
		}); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}

	// 1. Live non-blocking streaming Verify passes across rotated JSONL suffix + parallel Ed25519 batches.
	rep, err := l.Verify(ctx)
	if err != nil || !rep.Valid || !rep.DualSinkConsistent || rep.EntriesChecked != totalEntries {
		t.Fatalf("live Verify failed: rep=%+v err=%v", rep, err)
	}
	// Confirm JSONL actually rotated (holds strictly fewer entries than SQLite).
	jsonlCount, jsonlLast, err := scanJSONLTailMeta(jsonlPath, 2)
	if err != nil || jsonlCount == 0 || jsonlCount >= totalEntries || jsonlLast != totalEntries {
		t.Fatalf("expected rotated JSONL suffix (<%d, last=%d), got count=%d last=%d err=%v", totalEntries, totalEntries, jsonlCount, jsonlLast, err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	// 2. VerifyOffline (streaming O(1) RAM) passes on rotated suffix.
	offRep, err := VerifyOffline(ctx, dbPath, jsonlPath, 2, pub)
	if err != nil || !offRep.Valid || !offRep.DualSinkConsistent || offRep.EntriesChecked != totalEntries {
		t.Fatalf("VerifyOffline rotated suffix failed: rep=%+v err=%v", offRep, err)
	}

	// 3. Reopen via NewLedger (streaming O(1) RAM) passes.
	sink2, err := OpenJSONLSink(jsonlPath, 6*1024, 2)
	if err != nil {
		t.Fatal(err)
	}
	l2, err := NewLedger(ctx, db, sink2, priv, nil)
	if err != nil {
		t.Fatalf("reopen NewLedger rotated suffix: %v", err)
	}
	if err := l2.Close(); err != nil {
		t.Fatal(err)
	}

	// 4. Context cancellation aborts streaming verification cleanly.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := VerifyOffline(cancelCtx, dbPath, jsonlPath, 2, pub); err == nil {
		t.Fatal("expected canceled context error from VerifyOffline")
	}

	// 5. Tamper Ed25519 signature at seq 70 (inside 2nd parallel batch of 64) -> deterministic BrokenAtSeq=70!
	if _, err := db.SQL().Exec(`UPDATE audit_entries SET signature = ? WHERE seq = 70`, strings.Repeat("00", 64)); err != nil {
		t.Fatal(err)
	}
	tamperRep, err := VerifyOffline(ctx, dbPath, jsonlPath, 2, pub)
	if err != nil {
		t.Fatalf("VerifyOffline tampered err: %v", err)
	}
	if tamperRep.Valid || tamperRep.BrokenAtSeq != 70 || !strings.Contains(tamperRep.FailureReason, "invalid Ed25519 signature") {
		t.Fatalf("expected deterministic BrokenAtSeq=70 Ed25519 failure, got %+v", tamperRep)
	}
}

func TestStreamVerify_BoundedHeapMemoryAtScale(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "scale.db")
	jsonlPath := filepath.Join(dir, "scale.jsonl")

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	sink, err := OpenJSONLSink(jsonlPath, 2<<20, 5)
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewLedger(ctx, db, sink, priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	const n = 2500
	bigPad := strings.Repeat("A", 512)
	payload := json.RawMessage(`{"pad":"` + bigPad + `"}`)
	for i := 0; i < n; i++ {
		if _, err := l.Append(ctx, kernel.AuditEntryInput{
			TenantID: "default", VerticalID: "scale", PrincipalID: "bench", PrincipalRole: kernel.RoleOperator,
			Kind: kernel.AuditActionIntent, Summary: "scale-entry", Payload: payload,
		}); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	t0 := time.Now()
	rep, err := l.Verify(ctx)
	dur := time.Since(t0)
	if err != nil || !rep.Valid || !rep.DualSinkConsistent || rep.EntriesChecked != n {
		t.Fatalf("Verify(%d): rep=%+v err=%v", n, rep, err)
	}

	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	var retainedMB float64
	if after.HeapAlloc > before.HeapAlloc {
		retainedMB = float64(after.HeapAlloc-before.HeapAlloc) / (1024 * 1024)
	}
	t.Logf("StreamVerify %d entries in %v, retained heap delta=%.2f MB", n, dur.Round(time.Millisecond), retainedMB)
	if retainedMB > 16.0 {
		t.Fatalf("expected O(1) retained heap during streaming Verify, got +%.2f MB", retainedMB)
	}

	// Verify 1-entry SQLite-ahead crash reconciliation via streaming NewLedger.
	_ = l.Close()
	raw, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if err := os.WriteFile(jsonlPath, []byte(strings.Join(lines[:len(lines)-1], "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sinkReopen, err := OpenJSONLSink(jsonlPath, 2<<20, 5)
	if err != nil {
		t.Fatal(err)
	}
	lReopen, err := NewLedger(ctx, db, sinkReopen, priv, nil)
	if err != nil {
		t.Fatalf("NewLedger 1-entry stream reconcile failed: %v", err)
	}
	defer lReopen.Close()
	offRep, err := VerifyOffline(ctx, dbPath, jsonlPath, 5, pub)
	if err != nil || !offRep.Valid || !offRep.DualSinkConsistent || offRep.EntriesChecked != n {
		t.Fatalf("post-reconcile VerifyOffline failed: rep=%+v err=%v", offRep, err)
	}
}

func TestVerifyOffline_DetectsCorruptedNonAuditSQLitePage(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	jsonlPath := filepath.Join(dir, "audit.jsonl")

	db, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sink, err := OpenJSONLSink(jsonlPath, 1<<20, 3)
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewLedger(ctx, db, sink, priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := l.Append(ctx, kernel.AuditEntryInput{
			TenantID: "default", VerticalID: "sec", PrincipalID: "op",
			PrincipalRole: kernel.RoleOperator, Kind: kernel.AuditActionIntent,
			Summary: fmt.Sprintf("entry-%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	_ = l.Close()
	_, _ = db.SQL().ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	_ = db.Close()

	// Baseline offline verification must pass.
	okRep, err := VerifyOffline(ctx, dbPath, jsonlPath, 3, pub)
	if err != nil || !okRep.Valid {
		t.Fatalf("baseline VerifyOffline failed: rep=%+v err=%v", okRep, err)
	}

	// Corrupt page 2 (non-audit page such as schema_migrations) via controlled bit-flips.
	raw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 4200 {
		t.Fatalf("expected SQLite file >= 4200 bytes, got %d", len(raw))
	}
	for i := 4096; i < 4200; i++ {
		raw[i] ^= 0xAA
	}
	if err := os.WriteFile(dbPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// DEF-P5-02 regression: VerifyOffline MUST fail closed via PRAGMA quick_check(1).
	badRep, err := VerifyOffline(ctx, dbPath, jsonlPath, 3, pub)
	if err == nil && badRep.Valid {
		t.Fatalf("VerifyOffline MUST reject corrupted SQLite database (non-audit page bit-flip), got valid=true rep=%+v", badRep)
	}
}
