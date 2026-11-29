package audit_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vraxter/core/internal/audit"
	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/kernel"
)

type testLedgerEnv struct {
	dir        string
	dbPath     string
	jsonlPath  string
	maxBytes   int64
	maxBackups int
	masterKey  []byte
	db         *storage.DB
	kr         *crypto.KeyRing
	redactor   *audit.Redactor
	jsonl      *audit.JSONLSink
	ledger     *audit.Ledger
}

func newTestLedgerEnv(t *testing.T, maxBytes int64, maxBackups int) *testLedgerEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	masterKey, err := crypto.GenerateRandomBytes(crypto.MasterKeySize)
	if err != nil {
		t.Fatal(err)
	}
	env := &testLedgerEnv{
		dir:        dir,
		dbPath:     filepath.Join(dir, "audit.db"),
		jsonlPath:  filepath.Join(dir, "audit.jsonl"),
		maxBytes:   maxBytes,
		maxBackups: maxBackups,
		masterKey:  masterKey,
		redactor:   audit.NewRedactor(),
	}
	env.open(t, ctx)
	t.Cleanup(func() { env.close(t) })
	return env
}

func (e *testLedgerEnv) open(t *testing.T, ctx context.Context) {
	t.Helper()
	db, err := storage.Open(ctx, e.dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	salt, err := db.LoadOrInitSalt(ctx)
	if err != nil {
		_ = db.Close()
		t.Fatalf("LoadOrInitSalt: %v", err)
	}
	kr, err := crypto.NewKeyRing(e.masterKey, salt)
	if err != nil {
		_ = db.Close()
		t.Fatalf("NewKeyRing: %v", err)
	}
	jsonl, err := audit.OpenJSONLSink(e.jsonlPath, e.maxBytes, e.maxBackups)
	if err != nil {
		kr.Close()
		_ = db.Close()
		t.Fatalf("OpenJSONLSink: %v", err)
	}
	ledger, err := audit.NewLedger(ctx, db, jsonl, kr.AuditSigningKey(), e.redactor)
	if err != nil {
		_ = jsonl.Close()
		kr.Close()
		_ = db.Close()
		t.Fatalf("NewLedger: %v", err)
	}
	e.db = db
	e.kr = kr
	e.jsonl = jsonl
	e.ledger = ledger
}

func (e *testLedgerEnv) close(t *testing.T) {
	t.Helper()
	if e.ledger != nil {
		if err := e.ledger.Close(); err != nil {
			t.Errorf("ledger.Close: %v", err)
		}
		e.ledger = nil
	}
	if e.kr != nil {
		e.kr.Close()
		e.kr = nil
	}
	if e.db != nil {
		if err := e.db.Close(); err != nil {
			t.Errorf("db.Close: %v", err)
		}
		e.db = nil
	}
}

func TestLedgerAppendRestartQueryAndOfflineVerify(t *testing.T) {
	ctx := context.Background()
	env := newTestLedgerEnv(t, 1<<20, 5)

	for i := 1; i <= 5; i++ {
		tenant := "acme"
		if i%2 == 0 {
			tenant = "" // normalizes to "default"
		}
		entry, err := env.ledger.Append(ctx, kernel.AuditEntryInput{
			TenantID:      tenant,
			VerticalID:    "sentinel",
			PrincipalID:   "ops-1",
			PrincipalRole: kernel.RoleOperator,
			Kind:          kernel.AuditActionIntent,
			DecisionID:    fmt.Sprintf("dec-%d", i),
			ActionHash:    fmt.Sprintf("hash-%d", i),
			Summary:       fmt.Sprintf("authorized skill execution #%d", i),
			Payload:       json.RawMessage(fmt.Sprintf(`{"step":%d}`, i)),
		})
		if err != nil {
			t.Fatalf("Append #%d: %v", i, err)
		}
		if entry.Seq != uint64(i) {
			t.Fatalf("expected seq %d, got %d", i, entry.Seq)
		}
	}

	pubKey := env.ledger.PublicKey()

	// Restart ledger to prove continuity across process restarts.
	env.close(t)
	env.open(t, ctx)

	entry6, err := env.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      "acme",
		VerticalID:    "sentinel",
		PrincipalID:   "admin-1",
		PrincipalRole: kernel.RoleSecurityAdmin,
		Kind:          kernel.AuditActionOutcome,
		Summary:       "post-restart outcome",
	})
	if err != nil || entry6.Seq != 6 {
		t.Fatalf("post-restart Append failed: seq=%d err=%v", entry6.Seq, err)
	}

	// Tenant-scoped query isolation.
	acmeEntries, err := env.ledger.Query(ctx, kernel.AuditFilter{TenantID: "acme", VerticalID: "sentinel"})
	if err != nil || len(acmeEntries) != 4 {
		t.Fatalf("expected 4 acme entries, got %d (err=%v)", len(acmeEntries), err)
	}
	defaultEntries, err := env.ledger.Query(ctx, kernel.AuditFilter{TenantID: "default", VerticalID: "sentinel"})
	if err != nil || len(defaultEntries) != 2 {
		t.Fatalf("expected 2 default entries, got %d (err=%v)", len(defaultEntries), err)
	}

	report, err := env.ledger.Verify(ctx)
	if err != nil || !report.Valid || !report.DualSinkConsistent || report.EntriesChecked != 6 {
		t.Fatalf("Verify failed: report=%+v err=%v", report, err)
	}

	// Standalone offline verification using ONLY the Ed25519 public key.
	env.close(t)
	offlineReport, err := audit.VerifyOffline(ctx, env.dbPath, env.jsonlPath, env.maxBackups, pubKey)
	if err != nil || !offlineReport.Valid || !offlineReport.DualSinkConsistent || offlineReport.EntriesChecked != 6 {
		t.Fatalf("VerifyOffline failed: report=%+v err=%v", offlineReport, err)
	}
}

func TestAdversarialAuditRedactionZeroLeaks(t *testing.T) {
	ctx := context.Background()
	env := newTestLedgerEnv(t, 1<<20, 5)

	const opaqueSecret = "xq9#Lp2!vZ8mN4kR7wT1"
	const bearerSecret = "mySuperSecretBearerToken99999"
	const openaiSecret = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456"
	const awsKey = "AKIAIOSFODNN7EXAMPLE"
	const urlPass = "hunter2SecretPass"
	const jsonPass = "dbPasswordPlaintext42"
	const hitlNonce = "singleUseNonceValue998877"

	env.redactor.RegisterSecret(opaqueSecret)
	defer env.redactor.UnregisterSecret(opaqueSecret)

	opaqueB64 := base64.StdEncoding.EncodeToString([]byte(opaqueSecret))

	entry, err := env.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:   "default",
		VerticalID: "sentinel",
		Kind:       kernel.AuditActionIntent,
		Summary: fmt.Sprintf(
			"called https://admin:%s@vllm.local:8000 with Bearer %s key=%s opaque=%s b64=%s aws=%s",
			urlPass, bearerSecret, openaiSecret, opaqueSecret, opaqueB64, awsKey,
		),
		Payload: json.RawMessage(fmt.Sprintf(
			`{"password":%q,"api_key":%q,"nonce":%q,"note":"leaked %s and Bearer %s","pem":"-----BEGIN PRIVATE KEY-----\nMIIE_SECRET\n-----END PRIVATE KEY-----"}`,
			jsonPass, openaiSecret, hitlNonce, opaqueSecret, bearerSecret,
		)),
	})
	if err != nil {
		t.Fatalf("Append: %v", err)
	}

	forbidden := []string{
		opaqueSecret, opaqueB64, bearerSecret, openaiSecret, awsKey, urlPass, jsonPass, hitlNonce, "MIIE_SECRET",
	}

	// 1. Check in-memory returned entry.
	entryBytes, _ := json.Marshal(entry)
	for _, needle := range forbidden {
		if strings.Contains(string(entryBytes), needle) {
			t.Fatalf("secret %q leaked into returned AuditEntry: %s", needle, string(entryBytes))
		}
	}

	// 2. Check persisted SQLite + WAL + JSONL files on disk.
	env.close(t)
	for _, path := range []string{env.dbPath, env.dbPath + "-wal", env.jsonlPath} {
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			continue
		}
		for _, needle := range forbidden {
			if bytes.Contains(data, []byte(needle)) {
				t.Fatalf("secret %q leaked onto disk in %s", needle, filepath.Base(path))
			}
		}
	}
}

func TestAdversarialAuditFailClosedOnDiskFailure(t *testing.T) {
	ctx := context.Background()
	env := newTestLedgerEnv(t, 1<<20, 5)

	if _, err := env.ledger.Append(ctx, kernel.AuditEntryInput{
		VerticalID: "sentinel",
		Kind:       kernel.AuditActionIntent,
		Summary:    "entry 1 ok",
	}); err != nil {
		t.Fatalf("initial Append: %v", err)
	}

	// Simulate fsync I/O failure on JSONL sink.
	env.jsonl.SetSyncFunc(func(*os.File) error {
		return errors.New("simulated EIO: disk full")
	})

	if _, err := env.ledger.Append(ctx, kernel.AuditEntryInput{
		VerticalID: "sentinel",
		Kind:       kernel.AuditActionIntent,
		Summary:    "entry 2 must fail closed",
	}); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("Append under fsync failure must return ErrAuditFailure, got %v", err)
	}

	// SQLite committed seq 2 durably before JSONL fsync failed; Append failed closed with ErrAuditFailure.
	entries, err := env.ledger.Query(ctx, kernel.AuditFilter{VerticalID: "sentinel"})
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected SQLite WAL commit of seq 2 prior to JSONL failure; got %d (err=%v)", len(entries), err)
	}

	// Restore disk health and reopen Ledger: NewLedger must automatically reconcile
	// the single cryptographically validated trailing SQLite entry into JSONL!
	auditKey := env.kr.AuditSigningKey()
	env.jsonl.SetSyncFunc(nil)
	env.close(t)

	db2, err := storage.Open(ctx, env.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	jsonl2, err := audit.OpenJSONLSink(env.jsonlPath, 1<<20, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer jsonl2.Close()
	reconciled, err := audit.NewLedger(ctx, db2, jsonl2, auditKey, audit.NewRedactor())
	if err != nil {
		t.Fatalf("NewLedger startup reconciliation failed: %v", err)
	}
	defer reconciled.Close()
	rep, err := reconciled.Verify(ctx)
	if err != nil || !rep.Valid || !rep.DualSinkConsistent || rep.EntriesChecked != 2 {
		t.Fatalf("reconciled dual-sink verification failed: rep=%+v err=%v", rep, err)
	}
}

func TestHardeningNanosecondTimestampTamperAndRotateFileProtection(t *testing.T) {
	ctx := context.Background()
	env := newTestLedgerEnv(t, 1<<20, 3)

	if _, err := env.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID: "acme", VerticalID: "sentinel", Kind: kernel.AuditActionIntent, Summary: "precise timestamp check",
	}); err != nil {
		t.Fatal(err)
	}
	// Altering timestamp_ns by just +1 nanosecond MUST break SHA-256 entry_hash verification!
	if _, err := env.db.SQL().ExecContext(ctx, `UPDATE audit_entries SET timestamp_ns = timestamp_ns + 1 WHERE seq = 1`); err != nil {
		t.Fatal(err)
	}
	rep, err := env.ledger.Verify(ctx)
	if err != nil {
		t.Fatalf("Verify error: %v", err)
	}
	if rep.Valid || rep.BrokenAtSeq != 1 {
		t.Fatalf("expected +1ns timestamp_ns tamper to break verification at seq 1, got %+v", rep)
	}

	// Verify rotate() failure reopens active JSONL file instead of leaving sink bricked.
	dir := t.TempDir()
	sinkPath := filepath.Join(dir, "rot.jsonl")
	sink, err := audit.OpenJSONLSink(sinkPath, 100, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	// Seed entry 1 (below 100B? No, entry is >100B so first write succeeds, second triggers rotate).
	e1 := kernel.AuditEntry{Seq: 1, ID: "1", TenantID: "acme", VerticalID: "v", Kind: kernel.AuditActionIntent, Summary: "initial"}
	if err := sink.Append(e1); err != nil {
		t.Fatal(err)
	}
	e2 := e1
	e2.Seq = 2
	e2.ID = "2"
	// Block oldest backup removal by making .1 a non-empty directory.
	blockerDir := sinkPath + ".1"
	if err := os.MkdirAll(filepath.Join(blockerDir, "keep"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := sink.Append(e2); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("expected rotate failure ErrAuditFailure, got %v", err)
	}
	// Remove blocker; sink must still have an active reopened handle and succeed on retry of seq 2.
	if err := os.RemoveAll(blockerDir); err != nil {
		t.Fatal(err)
	}
	if err := sink.Append(e2); err != nil {
		t.Fatalf("sink remained bricked after failed rotation: %v", err)
	}
}

func TestAdversarialAuditTamperingDetection(t *testing.T) {
	ctx := context.Background()

	seedEntries := func(t *testing.T, maxBytes int64, count int) (*testLedgerEnv, []byte) {
		t.Helper()
		env := newTestLedgerEnv(t, maxBytes, 10)
		for i := 1; i <= count; i++ {
			if _, err := env.ledger.Append(ctx, kernel.AuditEntryInput{
				TenantID:   "acme",
				VerticalID: "sentinel",
				Kind:       kernel.AuditActionIntent,
				Summary:    fmt.Sprintf("forensic event number %02d with padding for rotation checks", i),
				Payload:    json.RawMessage(fmt.Sprintf(`{"index":%d,"status":"authorized"}`, i)),
			}); err != nil {
				t.Fatalf("seed Append #%d: %v", i, err)
			}
		}
		pub := env.ledger.PublicKey()
		return env, pub
	}

	t.Run("sqlite_1byte_tamper_detected_and_blocks_restart", func(t *testing.T) {
		env, pub := seedEntries(t, 1<<20, 4)
		// Directly mutate 1 character in summary at seq 3 in SQLite.
		if _, err := env.db.SQL().ExecContext(ctx, `UPDATE audit_entries SET summary = replace(summary, '03', '93') WHERE seq = 3`); err != nil {
			t.Fatal(err)
		}
		report, err := env.ledger.Verify(ctx)
		if err != nil {
			t.Fatalf("Verify returned error: %v", err)
		}
		if report.Valid || report.BrokenAtSeq != 3 {
			t.Fatalf("expected tampering detected at seq 3, got %+v", report)
		}

		// Reopening a ledger over a tampered DB must fail closed with ErrAuditTampered.
		env.close(t)
		db2, err := storage.Open(ctx, env.dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer db2.Close()
		salt, _ := db2.LoadOrInitSalt(ctx)
		kr2, _ := crypto.NewKeyRing(env.masterKey, salt)
		defer kr2.Close()
		jsonl2, _ := audit.OpenJSONLSink(env.jsonlPath, env.maxBytes, env.maxBackups)
		defer jsonl2.Close()

		if _, err := audit.NewLedger(ctx, db2, jsonl2, kr2.AuditSigningKey(), nil); !errors.Is(err, kernel.ErrAuditTampered) {
			t.Fatalf("NewLedger on tampered SQLite must fail closed with ErrAuditTampered, got %v", err)
		}
		_ = pub
	})

	t.Run("sqlite_deleted_row_detected", func(t *testing.T) {
		env, pub := seedEntries(t, 1<<20, 4)
		if _, err := env.db.SQL().ExecContext(ctx, `DELETE FROM audit_entries WHERE seq = 2`); err != nil {
			t.Fatal(err)
		}
		env.close(t)
		report, err := audit.VerifyOffline(ctx, env.dbPath, env.jsonlPath, env.maxBackups, pub)
		if err != nil {
			t.Fatalf("VerifyOffline error: %v", err)
		}
		if report.Valid || report.BrokenAtSeq != 2 {
			t.Fatalf("expected deleted row detected at seq 2, got %+v", report)
		}
	})

	t.Run("sqlite_forged_rehashed_chain_without_ed25519_key_detected", func(t *testing.T) {
		env, pub := seedEntries(t, 1<<20, 3)
		entries, err := env.ledger.Query(ctx, kernel.AuditFilter{})
		if err != nil {
			t.Fatal(err)
		}
		// Attacker modifies entry 2 AND recomputes a valid SHA-256 entry_hash, but cannot forge Ed25519 signature.
		forged := entries[1]
		forged.Summary = "forged summary"
		newHash, err := audit.ComputeEntryHash(forged)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := env.db.SQL().ExecContext(ctx, `UPDATE audit_entries SET summary = ?, entry_hash = ? WHERE seq = 2`, forged.Summary, newHash); err != nil {
			t.Fatal(err)
		}
		env.close(t)
		report, err := audit.VerifyOffline(ctx, env.dbPath, env.jsonlPath, env.maxBackups, pub)
		if err != nil {
			t.Fatalf("VerifyOffline error: %v", err)
		}
		if report.Valid || report.BrokenAtSeq != 2 || !strings.Contains(report.FailureReason, "Ed25519") {
			t.Fatalf("expected forged Ed25519 signature rejection at seq 2, got %+v", report)
		}
	})

	t.Run("jsonl_1byte_tamper_detected", func(t *testing.T) {
		env, pub := seedEntries(t, 1<<20, 4)
		env.close(t)
		raw, err := os.ReadFile(env.jsonlPath)
		if err != nil {
			t.Fatal(err)
		}
		tampered := bytes.Replace(raw, []byte("number 02"), []byte("number 92"), 1)
		if err := os.WriteFile(env.jsonlPath, tampered, 0o600); err != nil {
			t.Fatal(err)
		}
		report, err := audit.VerifyOffline(ctx, env.dbPath, env.jsonlPath, env.maxBackups, pub)
		if err != nil {
			t.Fatalf("VerifyOffline error: %v", err)
		}
		if report.Valid || report.DualSinkConsistent || report.BrokenAtSeq != 2 {
			t.Fatalf("expected JSONL tamper detected at seq 2, got %+v", report)
		}
	})

	t.Run("jsonl_line_deleted_detected", func(t *testing.T) {
		env, pub := seedEntries(t, 1<<20, 4)
		env.close(t)
		raw, err := os.ReadFile(env.jsonlPath)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		// Drop line 2 (index 1).
		dropped := strings.Join(append(lines[:1], lines[2:]...), "\n") + "\n"
		if err := os.WriteFile(env.jsonlPath, []byte(dropped), 0o600); err != nil {
			t.Fatal(err)
		}
		report, err := audit.VerifyOffline(ctx, env.dbPath, env.jsonlPath, env.maxBackups, pub)
		if err != nil {
			t.Fatalf("VerifyOffline error: %v", err)
		}
		if report.Valid || report.DualSinkConsistent {
			t.Fatalf("expected deleted JSONL line detected, got %+v", report)
		}
	})

	t.Run("jsonl_rotation_verified_and_rotated_archive_tamper_detected", func(t *testing.T) {
		// Small maxFileBytes (600 bytes) forces multiple rotations across 8 entries.
		env, pub := seedEntries(t, 600, 8)
		env.close(t)

		// Verify backup files actually rotated.
		if _, err := os.Stat(env.jsonlPath + ".2"); err != nil {
			t.Fatalf("expected rotated backup audit.jsonl.2 to exist: %v", err)
		}

		// Clean rotated verification must pass 100%.
		report, err := audit.VerifyOffline(ctx, env.dbPath, env.jsonlPath, env.maxBackups, pub)
		if err != nil || !report.Valid || !report.DualSinkConsistent || report.EntriesChecked != 8 {
			t.Fatalf("clean rotated VerifyOffline failed: report=%+v err=%v", report, err)
		}

		// Alter 1 byte inside rotated archive .2 -> VerifyOffline must catch it immediately.
		archPath := env.jsonlPath + ".2"
		raw, err := os.ReadFile(archPath)
		if err != nil {
			t.Fatal(err)
		}
		tampered := bytes.Replace(raw, []byte("authorized"), []byte("hackedized"), 1)
		if err := os.WriteFile(archPath, tampered, 0o600); err != nil {
			t.Fatal(err)
		}
		report2, err := audit.VerifyOffline(ctx, env.dbPath, env.jsonlPath, env.maxBackups, pub)
		if err != nil {
			t.Fatalf("VerifyOffline error: %v", err)
		}
		if report2.Valid || report2.DualSinkConsistent {
			t.Fatalf("expected tampered rotated archive .2 detected, got %+v", report2)
		}
	})
}

func TestHardeningPendingJSONLFlushAndPostRotationReconciliation(t *testing.T) {
	ctx := context.Background()

	t.Run("live_pending_jsonl_flush_prevents_chain_gap", func(t *testing.T) {
		env := newTestLedgerEnv(t, 1<<20, 5)
		defer env.close(t)

		if _, err := env.ledger.Append(ctx, kernel.AuditEntryInput{
			TenantID: "acme", VerticalID: "sentinel", Kind: kernel.AuditActionIntent, Summary: "entry 1",
		}); err != nil {
			t.Fatalf("entry 1: %v", err)
		}

		// Simulate transient JSONL fsync failure: seq 2 commits to SQLite, fails JSONL, parks in pendingJSONL.
		env.jsonl.SetSyncFunc(func(*os.File) error {
			return errors.New("simulated EIO: disk temporarily full")
		})
		if _, err := env.ledger.Append(ctx, kernel.AuditEntryInput{
			TenantID: "acme", VerticalID: "sentinel", Kind: kernel.AuditActionIntent, Summary: "entry 2",
		}); !errors.Is(err, kernel.ErrAuditFailure) {
			t.Fatalf("expected ErrAuditFailure on seq 2, got %v", err)
		}

		// Subsequent Append while JSONL is still failing MUST fail closed BEFORE advancing SQLite past seq 2!
		if _, err := env.ledger.Append(ctx, kernel.AuditEntryInput{
			TenantID: "acme", VerticalID: "sentinel", Kind: kernel.AuditActionIntent, Summary: "entry 3 blocked",
		}); !errors.Is(err, kernel.ErrAuditFailure) {
			t.Fatalf("expected ErrAuditFailure while pendingJSONL blocked, got %v", err)
		}
		entries, err := env.ledger.Query(ctx, kernel.AuditFilter{VerticalID: "sentinel"})
		if err != nil || len(entries) != 2 {
			t.Fatalf("SQLite must remain at 2 entries while pendingJSONL flush fails, got %d err=%v", len(entries), err)
		}

		// Disk recovers: next Append flushes pending seq 2 first, then writes seq 3 cleanly.
		env.jsonl.SetSyncFunc(nil)
		e3, err := env.ledger.Append(ctx, kernel.AuditEntryInput{
			TenantID: "acme", VerticalID: "sentinel", Kind: kernel.AuditActionIntent, Summary: "entry 3 recovered",
		})
		if err != nil || e3.Seq != 3 {
			t.Fatalf("recovery Append expected seq 3, got seq=%d err=%v", e3.Seq, err)
		}
		rep, err := env.ledger.Verify(ctx)
		if err != nil || !rep.Valid || !rep.DualSinkConsistent || rep.EntriesChecked != 3 {
			t.Fatalf("dual-sink verification after live pendingJSONL flush failed: rep=%+v err=%v", rep, err)
		}
	})

	t.Run("startup_reconciliation_after_rotation_prunes_oldest_jsonl", func(t *testing.T) {
		// Small maxFileBytes (500B) and maxBackups=1 so rotated oldest entries are pruned from JSONL
		// while SQLite retains full history (len(jsonlEntries) < len(sqliteEntries)).
		env := newTestLedgerEnv(t, 500, 1)
		for i := 1; i <= 6; i++ {
			if _, err := env.ledger.Append(ctx, kernel.AuditEntryInput{
				TenantID: "acme", VerticalID: "sentinel", Kind: kernel.AuditActionIntent,
				Summary: fmt.Sprintf("rotated entry %02d with sufficient bytes to force jsonl pruning", i),
			}); err != nil {
				t.Fatalf("seed entry %d: %v", i, err)
			}
		}

		// Simulate crash right after SQLite commits seq 7 before JSONL fsync completes.
		env.jsonl.SetSyncFunc(func(*os.File) error {
			return errors.New("simulated power loss during fsync")
		})
		if _, err := env.ledger.Append(ctx, kernel.AuditEntryInput{
			TenantID: "acme", VerticalID: "sentinel", Kind: kernel.AuditActionIntent,
			Summary: "entry 07 committed to sqlite only before crash",
		}); !errors.Is(err, kernel.ErrAuditFailure) {
			t.Fatalf("expected ErrAuditFailure on seq 7, got %v", err)
		}

		auditKey := env.kr.AuditSigningKey()
		env.jsonl.SetSyncFunc(nil)
		env.close(t)

		db2, err := storage.Open(ctx, env.dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer db2.Close()
		jsonl2, err := audit.OpenJSONLSink(env.jsonlPath, 500, 1)
		if err != nil {
			t.Fatal(err)
		}
		defer jsonl2.Close()

		reconciled, err := audit.NewLedger(ctx, db2, jsonl2, auditKey, audit.NewRedactor())
		if err != nil {
			t.Fatalf("NewLedger post-rotation startup reconciliation failed: %v", err)
		}
		defer reconciled.Close()

		rep, err := reconciled.Verify(ctx)
		if err != nil || !rep.Valid || !rep.DualSinkConsistent || rep.EntriesChecked != 7 {
			t.Fatalf("post-rotation reconciled Verify failed: rep=%+v err=%v", rep, err)
		}
	})

	t.Run("oversized_4MiB_entry_rejected_before_sqlite_commit_and_idempotent_retry", func(t *testing.T) {
		env := newTestLedgerEnv(t, 1<<20, 3)
		defer env.close(t)

		e1, err := env.ledger.Append(ctx, kernel.AuditEntryInput{
			TenantID: "acme", VerticalID: "sentinel", Kind: kernel.AuditActionIntent, Summary: "normal entry",
		})
		if err != nil {
			t.Fatal(err)
		}
		// Entry > 4 MiB MUST fail BEFORE SQLite commit so Verify/NewLedger never brick!
		hugeSummary := strings.Repeat("Z", (4<<20)+1024)
		if _, err := env.ledger.Append(ctx, kernel.AuditEntryInput{
			TenantID: "acme", VerticalID: "sentinel", Kind: kernel.AuditActionIntent, Summary: hugeSummary,
		}); !errors.Is(err, kernel.ErrAuditFailure) {
			t.Fatalf("oversized >4MiB audit entry expected ErrAuditFailure, got %v", err)
		}
		entries, err := env.ledger.Query(ctx, kernel.AuditFilter{VerticalID: "sentinel"})
		if err != nil || len(entries) != 1 {
			t.Fatalf("oversized entry must not commit to SQLite; got %d entries err=%v", len(entries), err)
		}
		// Idempotent retry of already-persisted seq 1 in JSONLSink must not duplicate the line.
		if err := env.jsonl.Append(e1); err != nil {
			t.Fatalf("idempotent JSONLSink.Append(seq=1) failed: %v", err)
		}
		rep, err := env.ledger.Verify(ctx)
		if err != nil || !rep.Valid || !rep.DualSinkConsistent || rep.EntriesChecked != 1 {
			t.Fatalf("ledger verification after oversized reject + idempotent retry failed: rep=%+v err=%v", rep, err)
		}
	})
}
