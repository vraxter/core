package audit

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/kernel"
)

func openTestStorageAndKeyRing(t *testing.T) (*storage.DB, *crypto.KeyRing, string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "audit.db")
	db, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	masterKey, err := crypto.GenerateRandomBytes(crypto.MasterKeySize)
	if err != nil {
		t.Fatal(err)
	}
	salt, err := db.LoadOrInitSalt(ctx)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := crypto.NewKeyRing(masterKey, salt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { kr.Close() })
	return db, kr, dir
}

func makeSignedEntry(t *testing.T, priv ed25519.PrivateKey, seq uint64, prevHash, summary string, payload json.RawMessage) kernel.AuditEntry {
	t.Helper()
	e := kernel.AuditEntry{
		Seq:           seq,
		ID:            fmt.Sprintf("evt-%d", seq),
		Timestamp:     time.Unix(1700000000+int64(seq), 0).UTC(),
		PrevHash:      prevHash,
		TenantID:      "acme",
		VerticalID:    "sentinel",
		PrincipalID:   "ops-1",
		PrincipalRole: kernel.RoleOperator,
		Kind:          kernel.AuditActionIntent,
		Summary:       summary,
		Payload:       payload,
	}
	h, err := ComputeEntryHash(e)
	if err != nil {
		t.Fatalf("ComputeEntryHash: %v", err)
	}
	e.EntryHash = h
	sig, err := crypto.SignEd25519Hex(priv, []byte(h))
	if err != nil {
		t.Fatalf("SignEd25519Hex: %v", err)
	}
	e.Signature = sig
	return e
}

func TestRedactorAdversarialAndEdgeCases(t *testing.T) {
	// Nil redactor must fail safely without panicking.
	var nilR *Redactor
	nilR.RegisterSecret("super-secret-value")
	nilR.UnregisterSecret("super-secret-value")
	if got := nilR.RedactString("hello"); got != "hello" {
		t.Fatalf("nil Redactor.RedactString = %q, want %q", got, "hello")
	}
	if got := nilR.RedactJSON(json.RawMessage(`{"password":"abc"}`)); got != nil {
		t.Fatalf("nil Redactor.RedactJSON = %s, want nil", got)
	}

	r := NewRedactor()
	if r.RedactString("") != "" {
		t.Fatal("empty string should stay empty")
	}
	if r.RedactJSON(nil) != nil || r.RedactJSON(json.RawMessage{}) != nil {
		t.Fatal("empty RedactJSON input should return nil")
	}

	// Short secrets (<4 chars) are ignored safely.
	r.RegisterSecret("")
	r.RegisterSecret("abc")
	r.UnregisterSecret("abc")
	if got := r.RedactString("abc"); got != "abc" {
		t.Fatalf("short string should not be registered as secret, got %q", got)
	}

	// Reference-counted RegisterSecret / UnregisterSecret + overlapping & equal-length secrets.
	shortSec := "dynSecret1"
	longSec := "dynSecret1_extended_suffix"
	eqA := "equalSecretA"
	eqB := "equalSecretB"
	r.RegisterSecret(shortSec)
	r.RegisterSecret(shortSec) // refcount = 2
	r.RegisterSecret(longSec)
	r.RegisterSecret(eqB)
	r.RegisterSecret(eqA)

	out := r.RedactString(fmt.Sprintf("a=%s b=%s c=%s d=%s b64=%s",
		longSec, shortSec, eqA, eqB, base64.StdEncoding.EncodeToString([]byte(shortSec))))
	for _, leak := range []string{shortSec, longSec, eqA, eqB, base64.StdEncoding.EncodeToString([]byte(shortSec))} {
		if strings.Contains(out, leak) {
			t.Fatalf("registered secret %q leaked in %q", leak, out)
		}
	}
	// First unregister decrements count from 2 -> 1; secret must STILL be redacted.
	r.UnregisterSecret(shortSec)
	if strings.Contains(r.RedactString("still "+shortSec), shortSec) {
		t.Fatal("secret with refcount 1 must still be redacted")
	}
	// Second unregister removes it; third unregister is a safe no-op.
	r.UnregisterSecret(shortSec)
	r.UnregisterSecret(shortSec)
	r.UnregisterSecret(longSec)
	if !strings.Contains(r.RedactString("gone "+shortSec), shortSec) {
		t.Fatal("unregistered secret should no longer be redacted")
	}

	// All built-in patterns: PEM, Bearer, Basic, Anthropic, OpenAI, Google, GitHub, AWS, Slack, JWT, connection string.
	samples := []struct {
		name     string
		input    string
		forbidden string
		mustKeep string
	}{
		{"pem", "key=-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----", "MIIEpAIBAAKCAQEA", "[REDACTED]"},
		{"bearer", "Authorization: Bearer tok_ABC123.def-456", "tok_ABC123", "Bearer [REDACTED]"},
		{"basic", "Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA==", "Basic [REDACTED]"},
		{"basic_proxy", "Proxy-Authorization: Basic YWRtaW46c2VjcmV0", "YWRtaW46c2VjcmV0", "Proxy-Authorization: Basic [REDACTED]"},
		{"basic_standalone_b64", "creds Basic dXNlcjpwYXNzd29yZA== sent", "dXNlcjpwYXNzd29yZA==", "Basic [REDACTED]"},
		{"anthropic", "k=sk-ant-api03-abcdefgh1234567890", "sk-ant-api03", "[REDACTED]"},
		{"openai", "k=sk-proj-1234567890abcdef1234", "sk-proj-1234567890", "[REDACTED]"},
		{"google", "k=AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeCro", "AIzaSyDaGmWKa4JsXZ", "[REDACTED]"},
		{"github_classic", "k=ghp_1234567890abcdefghij1234567890", "ghp_1234567890", "[REDACTED]"},
		{"github_pat", "k=github_pat_11ABCDEFG_1234567890abcdef", "github_pat_11", "[REDACTED]"},
		{"aws", "k=AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE", "[REDACTED]"},
		{"slack", "k=xoxb-1234567890-abcdef1234", "xoxb-1234567890", "[REDACTED]"},
		{"jwt", "tok=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV", "eyJhbGciOiJIUzI1NiJ9", "[REDACTED]"},
		{"conn_string", "dsn=postgres://dbadmin:Sup3rS3cret!@db.local:5432/vraxter", "Sup3rS3cret!", "postgres://[REDACTED]@db.local:5432/vraxter"},
	}
	for _, tc := range samples {
		t.Run("pattern_"+tc.name, func(t *testing.T) {
			redacted := r.RedactString(tc.input)
			if strings.Contains(redacted, tc.forbidden) {
				t.Fatalf("secret %q leaked in %q", tc.forbidden, redacted)
			}
			if !strings.Contains(redacted, tc.mustKeep) {
				t.Fatalf("expected %q in redacted output %q", tc.mustKeep, redacted)
			}
		})
	}

	// Non-credential prose containing the word "Basic" must NOT be over-redacted
	// (e.g., DICOM PS3.15 "Basic Application Level Confidentiality Profile").
	for _, prose := range []string{
		"DICOM PS3.15 Basic Application Level Confidentiality Profile",
		"Enable basic authentication on internal proxy",
		"Basic profile checks passed with zero findings",
	} {
		if got := r.RedactString(prose); got != prose {
			t.Fatalf("ordinary prose was over-redacted:\n got: %q\nwant: %q", got, prose)
		}
	}

	// RedactJSON invalid JSON fallback scrubs secrets and emits a valid JSON string.
	badJSON := json.RawMessage(`{unclosed Bearer topSecretToken987654`)
	fallback := r.RedactJSON(badJSON)
	if !json.Valid(fallback) {
		t.Fatalf("invalid JSON fallback must produce valid JSON, got %s", fallback)
	}
	if strings.Contains(string(fallback), "topSecretToken987654") {
		t.Fatalf("secret leaked in RedactJSON fallback: %s", fallback)
	}

	// RedactJSON deep nested maps, slices, sensitive keys, and non-string primitives.
	deep := json.RawMessage(`{
		"count": 42,
		"active": true,
		"nothing": null,
		"token": "raw-tok-val",
		"cookie": "session=xyz",
		"  X-API-Key ": "key-abc",
		"nested": {
			"Credential": "cred-val",
			"items": [
				123,
				{"refresh_token": "ref-999", "note": "Bearer nestedSecret77777"},
				["safe", "https://u:p12345@internal.host/api"]
			]
		}
	}`)
	cleaned := r.RedactJSON(deep)
	for _, leak := range []string{"raw-tok-val", "session=xyz", "key-abc", "cred-val", "ref-999", "nestedSecret77777", "p12345"} {
		if strings.Contains(string(cleaned), leak) {
			t.Fatalf("deep nested secret %q leaked in %s", leak, cleaned)
		}
	}
	var parsed map[string]any
	if err := json.Unmarshal(cleaned, &parsed); err != nil {
		t.Fatalf("cleaned JSON invalid: %v", err)
	}
	if parsed["count"] != float64(42) || parsed["active"] != true || parsed["nothing"] != nil {
		t.Fatalf("non-sensitive primitive fields altered: %+v", parsed)
	}
}

func TestJSONLSinkNegativeRotationAndRollback(t *testing.T) {
	dir := t.TempDir()

	// Invalid OpenJSONLSink configurations.
	if _, err := OpenJSONLSink("   ", 1024, 3); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("empty path: expected ErrInvalidConfig, got %v", err)
	}
	if _, err := OpenJSONLSink(filepath.Join(dir, "a.jsonl"), 0, 3); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("zero maxFileBytes: expected ErrInvalidConfig, got %v", err)
	}
	if _, err := OpenJSONLSink(filepath.Join(dir, "a.jsonl"), 1024, 0); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("zero maxBackups: expected ErrInvalidConfig, got %v", err)
	}

	// MkdirAll failure: parent path component is a regular file.
	blockerFile := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blockerFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenJSONLSink(filepath.Join(blockerFile, "sub", "audit.jsonl"), 1024, 2); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("MkdirAll failure: expected ErrAuditFailure, got %v", err)
	}

	// openAppendFile failure: target path is an existing directory.
	existingDir := filepath.Join(dir, "adir")
	if err := os.MkdirAll(existingDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenJSONLSink(existingDir, 1024, 2); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("directory as JSONL file: expected ErrAuditFailure, got %v", err)
	}

	// Nil sink safety.
	var nilSink *JSONLSink
	if err := nilSink.Append(kernel.AuditEntry{}); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("nil sink Append: expected ErrAuditFailure, got %v", err)
	}
	if err := nilSink.Close(); err != nil {
		t.Fatalf("nil sink Close: expected nil, got %v", err)
	}
	(&JSONLSink{}).rollback(0) // nil file safe no-op

	// Normal open + getters.
	jsonlPath := filepath.Join(dir, "sink.jsonl")
	sink, err := OpenJSONLSink(jsonlPath, 350, 2)
	if err != nil {
		t.Fatalf("OpenJSONLSink: %v", err)
	}
	if sink.BasePath() == "" || sink.MaxBackups() != 2 {
		t.Fatalf("unexpected BasePath=%q MaxBackups=%d", sink.BasePath(), sink.MaxBackups())
	}

	// Invalid JSON inside entry.Payload fails json.Marshal -> ErrAuditFailure.
	badEntry := kernel.AuditEntry{Seq: 1, Summary: "bad", Payload: json.RawMessage(`{broken`)}
	if err := sink.Append(badEntry); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("marshal error in Append: expected ErrAuditFailure, got %v", err)
	}

	// Append one valid entry, then trigger fsync failure and verify rollback preserved exact file size.
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	e1 := makeSignedEntry(t, priv, 1, GenesisHash, "entry 1 for rollback test", nil)
	if err := sink.Append(e1); err != nil {
		t.Fatalf("Append e1: %v", err)
	}
	sizeAfter1 := sink.size

	sink.SetSyncFunc(func(*os.File) error { return errors.New("injected fsync EIO") })
	e2 := makeSignedEntry(t, priv, 2, e1.EntryHash, "entry 2 fails fsync", nil)
	if err := sink.Append(e2); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("fsync fail: expected ErrAuditFailure, got %v", err)
	}
	if sink.size != sizeAfter1 {
		t.Fatalf("rollback failed: size=%d want=%d", sink.size, sizeAfter1)
	}

	// Trigger rotation while syncFn is failing -> pre-rotate sync fails -> ErrAuditFailure.
	bigSummary := strings.Repeat("X", 400)
	e2Big := makeSignedEntry(t, priv, 2, e1.EntryHash, bigSummary, nil)
	if err := sink.Append(e2Big); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("pre-rotate sync failure: expected ErrAuditFailure, got %v", err)
	}

	// Restore default sync and force > maxBackups rotations (removes oldest backup .2).
	sink.SetSyncFunc(nil)
	prevHash := e1.EntryHash
	for seq := uint64(2); seq <= 6; seq++ {
		e := makeSignedEntry(t, priv, seq, prevHash, fmt.Sprintf("rot-%d-%s", seq, strings.Repeat("p", 180)), nil)
		if err := sink.Append(e); err != nil {
			t.Fatalf("Append seq %d: %v", seq, err)
		}
		prevHash = e.EntryHash
	}
	if _, err := os.Stat(backupPath(sink.BasePath(), 2)); err != nil {
		t.Fatalf("expected backup .2 to exist after rotations: %v", err)
	}
	if _, err := os.Stat(backupPath(sink.BasePath(), 3)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup .3 must not exist with maxBackups=2, err=%v", err)
	}

	// Rotation failure when oldest backup path cannot be removed (non-empty directory at .2).
	oldest := backupPath(sink.BasePath(), 2)
	if err := os.Remove(oldest); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(oldest, "keep"), 0o700); err != nil {
		t.Fatal(err)
	}
	eFailRot := makeSignedEntry(t, priv, 7, prevHash, strings.Repeat("Z", 400), nil)
	if err := sink.Append(eFailRot); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("rotation remove-oldest failure: expected ErrAuditFailure, got %v", err)
	}
	_ = os.RemoveAll(oldest)

	// Re-open sink to test write error (underlying fd closed) and Close error propagation.
	sink2, err := OpenJSONLSink(filepath.Join(dir, "write_err.jsonl"), 1024, 2)
	if err != nil {
		t.Fatal(err)
	}
	_ = sink2.file.Close() // close fd while leaving sink2.file non-nil
	if err := sink2.Append(e1); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("write to closed fd: expected ErrAuditFailure, got %v", err)
	}
	sink2.SetSyncFunc(func(*os.File) error { return errors.New("close sync error") })
	if err := sink2.Close(); err == nil {
		t.Fatal("Close with failing syncFn and closed fd must return error")
	}
	// Double Close and Append on closed sink.
	if err := sink2.Close(); err != nil {
		t.Fatalf("second Close must return nil, got %v", err)
	}
	if err := sink2.Append(e1); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("Append on closed sink: expected ErrAuditFailure, got %v", err)
	}

	// ReadAllJSONL & readSingleJSONLFile negative/edge cases.
	missingEntries, err := ReadAllJSONL(filepath.Join(dir, "does_not_exist.jsonl"), 3)
	if err != nil || len(missingEntries) != 0 {
		t.Fatalf("ReadAllJSONL on nonexistent path: entries=%d err=%v", len(missingEntries), err)
	}

	// Blank lines inside JSONL file are skipped cleanly.
	blankPath := filepath.Join(dir, "blank.jsonl")
	raw1, _ := json.Marshal(e1)
	if err := os.WriteFile(blankPath, []byte("\n  \n"+string(raw1)+"\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	parsed, err := ReadAllJSONL(blankPath, 1)
	if err != nil || len(parsed) != 1 || parsed[0].Seq != 1 {
		t.Fatalf("ReadAllJSONL with blank lines failed: len=%d err=%v", len(parsed), err)
	}

	// Corrupted/truncated JSON line -> ErrAuditTampered.
	corruptPath := filepath.Join(dir, "corrupt.jsonl")
	if err := os.WriteFile(corruptPath, []byte(string(raw1)+"\n{\"seq\":2,\"summary\":\"trunc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAllJSONL(corruptPath, 1); !errors.Is(err, kernel.ErrAuditTampered) {
		t.Fatalf("corrupted JSONL line: expected ErrAuditTampered, got %v", err)
	}

	// Oversized JSONL line (> 4 MiB) -> scanner.Err() (bufio.ErrTooLong).
	hugePath := filepath.Join(dir, "huge.jsonl")
	if err := os.WriteFile(hugePath, []byte(strings.Repeat("A", maxJSONLLineBytes+1024)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSingleJSONLFile(hugePath); !errors.Is(err, bufio.ErrTooLong) {
		t.Fatalf("oversized JSONL line: expected bufio.ErrTooLong, got %v", err)
	}

	// Nonexistent path passed directly to readSingleJSONLFile.
	if _, err := readSingleJSONLFile(filepath.Join(dir, "missing.jsonl")); err == nil {
		t.Fatal("readSingleJSONLFile on missing file must return error")
	}
}

func TestSQLiteSinkFiltersAndErrors(t *testing.T) {
	ctx := context.Background()

	if _, err := NewSQLiteSink(nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewSQLiteSink(nil): expected ErrInvalidConfig, got %v", err)
	}

	db, kr, dir := openTestStorageAndKeyRing(t)
	jsonl, err := OpenJSONLSink(filepath.Join(dir, "filters.jsonl"), 1<<20, 3)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := NewLedger(ctx, db, jsonl, kr.AuditSigningKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ledger.Close() }()

	e1, err := ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      "acme",
		VerticalID:    "sentinel",
		Kind:          kernel.AuditActionIntent,
		CorrelationID: "corr-alpha",
		Summary:       "event 1",
		Payload:       json.RawMessage(`{"n":1}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	midTime := time.Now().UTC()
	time.Sleep(5 * time.Millisecond)

	e2, err := ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      "acme",
		VerticalID:    "sentinel",
		Kind:          kernel.AuditActionOutcome,
		CorrelationID: "corr-beta",
		Summary:       "event 2",
	})
	if err != nil {
		t.Fatal(err)
	}
	e3, err := ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      "acme",
		VerticalID:    "sentinel",
		Kind:          kernel.AuditActionOutcome,
		CorrelationID: "corr-beta",
		Summary:       "event 3",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Exercise Kind, CorrelationID (with spaces), Since, Until, AfterSeq, and Limit clauses.
	untilBeforeMid := midTime
	res, err := ledger.Query(ctx, kernel.AuditFilter{
		TenantID:      "acme",
		VerticalID:    "sentinel",
		Kind:          kernel.AuditActionIntent,
		CorrelationID: "  corr-alpha  ",
		Until:         &untilBeforeMid,
	})
	if err != nil || len(res) != 1 || res[0].Seq != e1.Seq {
		t.Fatalf("filtered query 1 mismatch: len=%d err=%v", len(res), err)
	}

	sinceMid := midTime
	res2, err := ledger.Query(ctx, kernel.AuditFilter{
		TenantID:      "acme",
		VerticalID:    "sentinel",
		Kind:          kernel.AuditActionOutcome,
		CorrelationID: "corr-beta",
		Since:         &sinceMid,
		AfterSeq:      e1.Seq,
		Limit:         1,
	})
	if err != nil || len(res2) != 1 || res2[0].Seq != e2.Seq {
		t.Fatalf("filtered query 2 mismatch: res=%+v err=%v", res2, err)
	}

	resAfter2, err := ledger.Query(ctx, kernel.AuditFilter{AfterSeq: e2.Seq})
	if err != nil || len(resAfter2) != 1 || resAfter2[0].Seq != e3.Seq {
		t.Fatalf("AfterSeq query mismatch: res=%+v err=%v", resAfter2, err)
	}

	// InsertTx error path: duplicate primary key seq.
	sink, err := NewSQLiteSink(db)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.SQL().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.InsertTx(ctx, tx, e1); err == nil {
		t.Fatal("duplicate seq InsertTx must fail")
	}
	_ = tx.Rollback()

	// Query with canceled context triggers queryEntriesFromSQL error path.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := sink.Query(canceledCtx, kernel.AuditFilter{}); err == nil {
		t.Fatal("Query with canceled context must fail")
	}
}

func TestVerifierAdversarialChainsAndDualSink(t *testing.T) {
	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	// Invalid public key length.
	if rep := VerifyChain(nil, ed25519.PublicKey("short"), 1, GenesisHash); rep.Valid {
		t.Fatalf("invalid pubkey must fail VerifyChain: %+v", rep)
	}

	// Empty chain & empty dual-sink both valid.
	if rep := VerifyChain(nil, pub, 1, GenesisHash); !rep.Valid || rep.LastHash != GenesisHash {
		t.Fatalf("empty VerifyChain failed: %+v", rep)
	}
	if rep := VerifyDualSink(nil, nil, pub); !rep.Valid || !rep.DualSinkConsistent {
		t.Fatalf("empty VerifyDualSink failed: %+v", rep)
	}

	e1 := makeSignedEntry(t, priv, 1, GenesisHash, "e1", json.RawMessage(`{"a":1}`))
	e2 := makeSignedEntry(t, priv, 2, e1.EntryHash, "e2", json.RawMessage(`{"a":2}`))
	e3 := makeSignedEntry(t, priv, 3, e2.EntryHash, "e3", json.RawMessage(`{"a":3}`))

	// Broken PrevHash link.
	badPrev := e2
	badPrev.PrevHash = strings.Repeat("f", 64)
	if rep := VerifyChain([]kernel.AuditEntry{e1, badPrev}, pub, 1, GenesisHash); rep.Valid || rep.BrokenAtSeq != 2 {
		t.Fatalf("broken prev_hash not detected: %+v", rep)
	}

	// Sequence gap / reorder.
	if rep := VerifyChain([]kernel.AuditEntry{e1, e3}, pub, 1, GenesisHash); rep.Valid || rep.BrokenAtSeq != 2 {
		t.Fatalf("seq gap not detected: %+v", rep)
	}

	// Invalid JSON payload causes ComputeEntryHash failure inside VerifyChain.
	badPayload := e1
	badPayload.Payload = json.RawMessage(`{invalid-json`)
	if rep := VerifyChain([]kernel.AuditEntry{badPayload}, pub, 1, GenesisHash); rep.Valid || rep.BrokenAtSeq != 1 {
		t.Fatalf("canonical hash failure not detected: %+v", rep)
	}

	// Tampered payload with unchanged EntryHash.
	tamperedPayload := e2
	tamperedPayload.Payload = json.RawMessage(`{"a":999}`)
	if rep := VerifyChain([]kernel.AuditEntry{e1, tamperedPayload}, pub, 1, GenesisHash); rep.Valid || rep.BrokenAtSeq != 2 {
		t.Fatalf("tampered payload not detected: %+v", rep)
	}

	// Tampered Ed25519 signature (signed by wrong key).
	wrongSig := makeSignedEntry(t, otherPriv, 2, e1.EntryHash, "e2", json.RawMessage(`{"a":2}`))
	if rep := VerifyChain([]kernel.AuditEntry{e1, wrongSig}, pub, 1, GenesisHash); rep.Valid || rep.BrokenAtSeq != 2 {
		t.Fatalf("wrong Ed25519 signature not detected: %+v", rep)
	}

	// Dual-sink asymmetric emptiness.
	if rep := VerifyDualSink([]kernel.AuditEntry{e1}, nil, pub); rep.Valid || rep.DualSinkConsistent || rep.BrokenAtSeq != 1 {
		t.Fatalf("sqlite non-empty + jsonl empty must fail: %+v", rep)
	}
	if rep := VerifyDualSink(nil, []kernel.AuditEntry{e1}, pub); rep.Valid || rep.DualSinkConsistent || rep.BrokenAtSeq != 1 {
		t.Fatalf("sqlite empty + jsonl non-empty must fail: %+v", rep)
	}

	// Dual-sink JSONL has more entries than SQLite.
	if rep := VerifyDualSink([]kernel.AuditEntry{e1}, []kernel.AuditEntry{e1, e2}, pub); rep.Valid || rep.DualSinkConsistent || rep.BrokenAtSeq != 2 {
		t.Fatalf("jsonl longer than sqlite must fail: %+v", rep)
	}

	// Dual-sink valid rotated suffix (JSONL holds [e2, e3], anchored to e1.EntryHash).
	if rep := VerifyDualSink([]kernel.AuditEntry{e1, e2, e3}, []kernel.AuditEntry{e2, e3}, pub); !rep.Valid || !rep.DualSinkConsistent || rep.EntriesChecked != 3 {
		t.Fatalf("valid rotated suffix dual-sink check failed: %+v", rep)
	}

	// Adversarial equivocation: SQLite and JSONL each contain a validly signed chain for seq 1,
	// signed by the SAME key, but with divergent content/hash/signature.
	e1Fork := makeSignedEntry(t, priv, 1, GenesisHash, "divergent-summary", json.RawMessage(`{"a":999}`))
	if rep := VerifyDualSink([]kernel.AuditEntry{e1}, []kernel.AuditEntry{e1Fork}, pub); rep.Valid || rep.DualSinkConsistent || rep.BrokenAtSeq != 1 || !strings.Contains(rep.FailureReason, "divergence") {
		t.Fatalf("dual-sink equivocation divergence not detected: %+v", rep)
	}

	// VerifyOffline negative paths: missing DB, schema-less DB, and corrupted JSONL.
	dir := t.TempDir()
	if _, err := VerifyOffline(ctx, filepath.Join(dir, "missing.db"), filepath.Join(dir, "missing.jsonl"), 2, pub); err == nil {
		t.Fatal("VerifyOffline on missing sqlite DB must error")
	}

	// Empty file as sqlite DB has no audit_entries table -> ReadAllFromSQL fails.
	emptyDB := filepath.Join(dir, "empty.db")
	if err := os.WriteFile(emptyDB, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyOffline(ctx, emptyDB, filepath.Join(dir, "missing.jsonl"), 2, pub); err == nil {
		t.Fatal("VerifyOffline on table-less DB must error")
	}

	// Valid SQLite DB + corrupted JSONL -> VerifyOffline returns invalid report (nil error).
	db, kr, d2 := openTestStorageAndKeyRing(t)
	jsonlPath := filepath.Join(d2, "bad.jsonl")
	if err := os.WriteFile(jsonlPath, []byte("{corrupt-line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	rep, err := VerifyOffline(ctx, filepath.Join(d2, "audit.db"), jsonlPath, 2, kr.AuditPublicKey())
	if err != nil {
		t.Fatalf("VerifyOffline with corrupt JSONL returned unexpected err: %v", err)
	}
	if rep.Valid || rep.DualSinkConsistent {
		t.Fatalf("VerifyOffline must flag corrupted JSONL as invalid: %+v", rep)
	}
}

func TestLedgerNegativeConstructorAppendVerifyClose(t *testing.T) {
	ctx := context.Background()
	db, kr, dir := openTestStorageAndKeyRing(t)
	jsonlPath := filepath.Join(dir, "ledger.jsonl")
	jsonl, err := OpenJSONLSink(jsonlPath, 1<<20, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = jsonl.Close() }()

	// Nil dependencies and bad signing key.
	if _, err := NewLedger(ctx, nil, jsonl, kr.AuditSigningKey(), nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewLedger(nil db): expected ErrInvalidConfig, got %v", err)
	}
	if _, err := NewLedger(ctx, db, nil, kr.AuditSigningKey(), nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewLedger(nil jsonl): expected ErrInvalidConfig, got %v", err)
	}
	if _, err := NewLedger(ctx, db, jsonl, ed25519.PrivateKey("too-short"), nil); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("NewLedger(short key): expected ErrCryptoFailure, got %v", err)
	}

	// Startup with canceled context fails SQLite ReadAll -> ErrAuditFailure.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := NewLedger(canceledCtx, db, jsonl, kr.AuditSigningKey(), nil); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("NewLedger(canceled ctx): expected ErrAuditFailure, got %v", err)
	}

	// Startup with corrupted JSONL fails closed -> ErrAuditTampered.
	corruptJSONLPath := filepath.Join(dir, "corrupt_startup.jsonl")
	if err := os.WriteFile(corruptJSONLPath, []byte("not-valid-json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	corruptSink, err := OpenJSONLSink(corruptJSONLPath, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = corruptSink.Close() }()
	if _, err := NewLedger(ctx, db, corruptSink, kr.AuditSigningKey(), nil); !errors.Is(err, kernel.ErrAuditTampered) {
		t.Fatalf("NewLedger(corrupt JSONL): expected ErrAuditTampered, got %v", err)
	}

	// Valid Ledger with nil redactor (uses default).
	ledger, err := NewLedger(ctx, db, jsonl, kr.AuditSigningKey(), nil)
	if err != nil {
		t.Fatalf("NewLedger: %v", err)
	}

	// Input validation negative cases.
	if _, err := ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:   "BAD|TENANT",
		VerticalID: "sentinel",
		Kind:       kernel.AuditActionIntent,
		Summary:    "ok",
	}); !errors.Is(err, kernel.ErrInvalidTenant) {
		t.Fatalf("invalid TenantID: expected ErrInvalidTenant, got %v", err)
	}
	if _, err := ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:   "acme",
		VerticalID: "../escape",
		Kind:       kernel.AuditActionIntent,
		Summary:    "ok",
	}); !errors.Is(err, kernel.ErrInvalidVertical) {
		t.Fatalf("invalid VerticalID: expected ErrInvalidVertical, got %v", err)
	}
	if _, err := ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:   "acme",
		VerticalID: "sentinel",
		Kind:       "",
		Summary:    "ok",
	}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("empty Kind: expected ErrInvalidInput, got %v", err)
	}
	if _, err := ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:   "acme",
		VerticalID: "sentinel",
		Kind:       kernel.AuditActionIntent,
		Summary:    "   ",
	}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("empty Summary: expected ErrInvalidInput, got %v", err)
	}

	// Append with invalid raw JSON payload gets safely redacted & wrapped as JSON string.
	entry, err := ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:   "acme",
		VerticalID: "sentinel",
		Kind:       kernel.AuditActionIntent,
		Summary:    "invalid json payload test",
		Payload:    json.RawMessage(`raw Bearer verySecretToken12345`),
	})
	if err != nil {
		t.Fatalf("Append with non-JSON payload failed: %v", err)
	}
	if strings.Contains(string(entry.Payload), "verySecretToken12345") {
		t.Fatalf("secret leaked in redacted payload: %s", entry.Payload)
	}

	// Ledger.Verify error on canceled context.
	if _, err := ledger.Verify(canceledCtx); err == nil {
		t.Fatal("Verify with canceled ctx must fail")
	}

	// Ledger.Verify catches JSONL corruption at runtime.
	if err := os.WriteFile(jsonlPath, []byte("{corrupt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := ledger.Verify(ctx)
	if err != nil {
		t.Fatalf("Verify with corrupt JSONL returned unexpected error: %v", err)
	}
	if rep.Valid || rep.DualSinkConsistent {
		t.Fatalf("Verify must fail on corrupt JSONL: %+v", rep)
	}

	// Close, double Close, and closed-ledger Append rejection.
	if err := ledger.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := ledger.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:   "acme",
		VerticalID: "sentinel",
		Kind:       kernel.AuditActionIntent,
		Summary:    "after close",
	}); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("Append on closed ledger: expected ErrAuditFailure, got %v", err)
	}
}
