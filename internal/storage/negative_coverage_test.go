package storage

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

func newWhiteboxTestStorage(t *testing.T) (*DB, *FieldCipher, *crypto.KeyRing) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "wb_vraxter.db")
	db, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
	})
	salt, err := db.LoadOrInitSalt(ctx)
	if err != nil {
		t.Fatalf("LoadOrInitSalt: %v", err)
	}
	masterKey, err := crypto.GenerateRandomBytes(crypto.MasterKeySize)
	if err != nil {
		t.Fatalf("GenerateRandomBytes: %v", err)
	}
	kr, err := crypto.NewKeyRing(masterKey, salt)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	t.Cleanup(kr.Close)

	aead, err := kr.DBFieldAEAD()
	if err != nil {
		t.Fatalf("DBFieldAEAD: %v", err)
	}
	fc, err := NewFieldCipher(aead, 1)
	if err != nil {
		t.Fatalf("NewFieldCipher: %v", err)
	}
	return db, fc, kr
}

func makeValidProposal(tenantID, verticalID string) kernel.ActionProposal {
	return kernel.ActionProposal{
		ProposalID: "prop-001",
		TenantID:   tenantID,
		VerticalID: verticalID,
		EventID:    "evt-001",
		Origin:     kernel.OriginFastPath,
		ActionKind: kernel.ActionKindWASMSkill,
		Target:     "isolate-host",
		Parameters: json.RawMessage(`{"host":"node-1"}`),
	}
}

func makeValidTicket(id, tenantID, verticalID string, now time.Time) kernel.ApprovalTicket {
	return kernel.ApprovalTicket{
		ApprovalID:  id,
		TenantID:    tenantID,
		VerticalID:  verticalID,
		DecisionID:  "dec-001",
		ActionHash:  "1111111111111111111111111111111111111111111111111111111111111111",
		Nonce:       "nonce-secret-0123456789abcdef",
		State:       kernel.ApprovalStatePending,
		Proposal:    makeValidProposal(tenantID, verticalID),
		RequestedBy: "fast-path",
		CreatedAt:   now,
		ExpiresAt:   now.Add(5 * time.Minute),
	}
}

func TestNegativeDBOpenReadOnlyLockCloseSaltAndWriteTx(t *testing.T) {
	ctx := context.Background()

	t.Run("open_invalid_paths_and_cancelled_ctx", func(t *testing.T) {
		for _, badPath := range []string{"", "   ", ":memory:"} {
			if _, err := Open(ctx, badPath); !errors.Is(err, kernel.ErrInvalidConfig) {
				t.Fatalf("Open(%q) expected ErrInvalidConfig, got %v", badPath, err)
			}
		}

		// Parent path is an existing regular file -> os.MkdirAll fails.
		blocker := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, filepath.Join(blocker, "child.db")); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("Open under file parent expected ErrInvalidConfig, got %v", err)
		}

		// Cancelled context fails during PingContext and cleans up lock cleanly.
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		cancelledPath := filepath.Join(t.TempDir(), "cancelled.db")
		if _, err := Open(cctx, cancelledPath); err == nil {
			t.Fatal("Open with cancelled ctx expected error")
		}
		// Lock must have been released on Open error so subsequent Open succeeds.
		dbOK, err := Open(ctx, cancelledPath)
		if err != nil {
			t.Fatalf("Open after failed cancelled Open should succeed, got %v", err)
		}
		_ = dbOK.Close()

		// Opening a directory path as DB fails during ping.
		dirAsDB := filepath.Join(t.TempDir(), "dir_db")
		if err := os.MkdirAll(dirAsDB, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, dirAsDB); err == nil {
			t.Fatal("Open on existing directory expected error")
		}
	})

	t.Run("acquireFileLock_errors_and_nil_double_close", func(t *testing.T) {
		var nilLock *fileLock
		if err := nilLock.Close(); err != nil {
			t.Fatalf("nil fileLock Close expected nil, got %v", err)
		}

		missingParentLock := filepath.Join(t.TempDir(), "missing_dir", "state.db.lock")
		if _, err := acquireFileLock(missingParentLock); !errors.Is(err, kernel.ErrStorageLocked) {
			t.Fatalf("acquireFileLock on missing dir expected ErrStorageLocked, got %v", err)
		}

		var nilDB *DB
		if err := nilDB.Close(); err != nil {
			t.Fatalf("nil DB Close expected nil, got %v", err)
		}

		dbPath := filepath.Join(t.TempDir(), "double_close.db")
		db, err := Open(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		// Concurrent lock conflict returns ErrStorageLocked.
		if _, err := Open(ctx, dbPath); !errors.Is(err, kernel.ErrStorageLocked) {
			t.Fatalf("concurrent Open expected ErrStorageLocked, got %v", err)
		}
		// Double Close must not panic and must release lock cleanly.
		if err := db.Close(); err != nil {
			t.Fatalf("first Close failed: %v", err)
		}
		if err := db.Close(); err != nil {
			t.Fatalf("second Close failed: %v", err)
		}
	})

	t.Run("open_read_only_and_durability_pragma_failures", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "ro_test.db")
		db, err := Open(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		salt, err := db.LoadOrInitSalt(ctx)
		if err != nil || len(salt) != crypto.SaltSize {
			t.Fatalf("LoadOrInitSalt failed: len=%d err=%v", len(salt), err)
		}
		// Idempotent second call returns identical salt.
		salt2, err := db.LoadOrInitSalt(ctx)
		if err != nil || !bytes.Equal(salt, salt2) {
			t.Fatalf("LoadOrInitSalt not idempotent: err=%v", err)
		}

		roDB, err := OpenReadOnly(ctx, dbPath)
		if err != nil {
			t.Fatalf("OpenReadOnly failed: %v", err)
		}
		defer roDB.Close()

		var storedSalt []byte
		if err := roDB.QueryRowContext(ctx, `SELECT value FROM kernel_meta WHERE key = ?`, hkdfSaltMetaKey).Scan(&storedSalt); err != nil {
			t.Fatalf("OpenReadOnly SELECT failed: %v", err)
		}
		if !bytes.Equal(salt, storedSalt) {
			t.Fatal("OpenReadOnly salt mismatch")
		}
		if _, err := roDB.ExecContext(ctx, `INSERT INTO kernel_meta (key, value) VALUES ('ro_write', X'01')`); err == nil {
			t.Fatal("OpenReadOnly write must be rejected")
		}

		// OpenReadOnly on missing file or cancelled ctx must fail.
		if _, err := OpenReadOnly(ctx, filepath.Join(t.TempDir(), "does_not_exist.db")); err == nil {
			t.Fatal("OpenReadOnly on nonexistent file expected error")
		}
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := OpenReadOnly(cctx, dbPath); err == nil {
			t.Fatal("OpenReadOnly with cancelled ctx expected error")
		}
		_ = db.Close()

		// verifyDurabilityPragmas negative checks:
		memDB, err := sql.Open("sqlite", ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer memDB.Close()
		if err := verifyDurabilityPragmas(ctx, memDB); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("in-memory sqlite (non-WAL) expected ErrInvalidConfig, got %v", err)
		}

		pragmaPath := filepath.Join(t.TempDir(), "pragma_bad.db")
		rawDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(pragmaPath))
		if err != nil {
			t.Fatal(err)
		}
		defer rawDB.Close()
		if _, err := rawDB.ExecContext(ctx, `PRAGMA journal_mode=WAL; PRAGMA synchronous=OFF;`); err != nil {
			t.Fatal(err)
		}
		if err := verifyDurabilityPragmas(ctx, rawDB); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("synchronous=OFF expected ErrInvalidConfig, got %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `PRAGMA synchronous=FULL; PRAGMA foreign_keys=OFF;`); err != nil {
			t.Fatal(err)
		}
		if err := verifyDurabilityPragmas(ctx, rawDB); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("foreign_keys=OFF expected ErrInvalidConfig, got %v", err)
		}
	})

	t.Run("write_tx_rollback_and_corrupted_salt_and_closed_db", func(t *testing.T) {
		db, _, _ := newWhiteboxTestStorage(t)

		sentinel := errors.New("forced tx abort")
		err := db.WriteTx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `INSERT INTO kernel_meta (key, value) VALUES ('rollback_key', X'0102')`); err != nil {
				return err
			}
			return sentinel
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("WriteTx expected sentinel error, got %v", err)
		}
		var count int
		if err := db.SQL().QueryRowContext(ctx, `SELECT COUNT(1) FROM kernel_meta WHERE key = 'rollback_key'`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("expected WriteTx rollback to leave 0 rows, got %d", count)
		}

		// Callback explicitly rolling back tx before returning error exercises ErrTxDone guard.
		err = db.WriteTx(ctx, func(tx *sql.Tx) error {
			_ = tx.Rollback()
			return sentinel
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("WriteTx with manual rollback expected sentinel, got %v", err)
		}

		// Corrupted salt length in kernel_meta fails with ErrCryptoFailure.
		if _, err := db.SQL().ExecContext(ctx, `UPDATE kernel_meta SET value = X'010203' WHERE key = ?`, hkdfSaltMetaKey); err != nil {
			t.Fatal(err)
		}
		if _, err := db.LoadOrInitSalt(ctx); !errors.Is(err, kernel.ErrCryptoFailure) {
			t.Fatalf("corrupted HKDF salt length expected ErrCryptoFailure, got %v", err)
		}

		// Closed DB fails WriteTx and LoadOrInitSalt.
		_ = db.Close()
		if err := db.WriteTx(ctx, func(tx *sql.Tx) error { return nil }); err == nil {
			t.Fatal("WriteTx on closed DB expected error")
		}
		if _, err := db.LoadOrInitSalt(ctx); err == nil {
			t.Fatal("LoadOrInitSalt on closed DB expected error")
		}
	})
}

func TestNegativeFieldCipherAndAADBinding(t *testing.T) {
	_, fc, kr := newWhiteboxTestStorage(t)
	aead, err := kr.DBFieldAEAD()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := NewFieldCipher(nil, 1); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("NewFieldCipher(nil, 1) expected ErrCryptoFailure, got %v", err)
	}
	if _, err := NewFieldCipher(aead, 0); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("NewFieldCipher(aead, 0) expected ErrCryptoFailure, got %v", err)
	}

	// Encrypt validation errors (empty segment or '|' delimiter).
	for _, tc := range [][3]string{
		{"", "col", "row"},
		{"tbl", "", "row"},
		{"tbl", "col", ""},
		{"t|bl", "col", "row"},
		{"tbl", "c|ol", "row"},
		{"tbl", "col", "r|ow"},
	} {
		if _, _, err := fc.Encrypt(tc[0], tc[1], tc[2], []byte("hello")); !errors.Is(err, kernel.ErrCryptoFailure) {
			t.Fatalf("Encrypt(%v) expected ErrCryptoFailure, got %v", tc, err)
		}
	}

	ct, ver, err := fc.Encrypt("secrets", "ciphertext", "row-1", []byte("top-secret"))
	if err != nil || ver != 1 {
		t.Fatalf("Encrypt valid failed: ver=%d err=%v", ver, err)
	}

	// Key version mismatch (0 -> invalid AAD, 2 -> auth tag failure).
	if _, err := fc.Decrypt("secrets", "ciphertext", "row-1", 0, ct); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("Decrypt keyVersion=0 expected ErrCryptoFailure, got %v", err)
	}
	if _, err := fc.Decrypt("secrets", "ciphertext", "row-1", 2, ct); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("Decrypt mismatched keyVersion expected ErrCryptoFailure, got %v", err)
	}
	// Wrong table / column / rowID AAD.
	if _, err := fc.Decrypt("other", "ciphertext", "row-1", ver, ct); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("Decrypt wrong table expected ErrCryptoFailure, got %v", err)
	}
	// Tampered ciphertext bit flip.
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, err := fc.Decrypt("secrets", "ciphertext", "row-1", ver, tampered); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("Decrypt tampered ciphertext expected ErrCryptoFailure, got %v", err)
	}

	// EncryptWithAAD / DecryptWithAAD negative paths.
	if _, _, err := fc.EncryptWithAAD(nil, []byte("x")); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("EncryptWithAAD empty AAD expected ErrCryptoFailure, got %v", err)
	}
	ctAAD, verAAD, err := fc.EncryptWithAAD([]byte("t|v|s|1"), []byte("payload"))
	if err != nil || verAAD != 1 {
		t.Fatalf("EncryptWithAAD valid failed: %v", err)
	}
	if _, err := fc.DecryptWithAAD(nil, 1, ctAAD); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("DecryptWithAAD empty AAD expected ErrCryptoFailure, got %v", err)
	}
	if _, err := fc.DecryptWithAAD([]byte("t|v|s|1"), 0, ctAAD); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("DecryptWithAAD keyVersion=0 expected ErrCryptoFailure, got %v", err)
	}
	if _, err := fc.DecryptWithAAD([]byte("t|v|s|2"), 1, ctAAD); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("DecryptWithAAD wrong AAD expected ErrCryptoFailure, got %v", err)
	}
	tamperedAAD := append([]byte(nil), ctAAD...)
	tamperedAAD[0] ^= 0x01
	if _, err := fc.DecryptWithAAD([]byte("t|v|s|1"), 1, tamperedAAD); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("DecryptWithAAD tampered CT expected ErrCryptoFailure, got %v", err)
	}
}

func TestNegativeSecretStore(t *testing.T) {
	ctx := context.Background()
	db, fc, _ := newWhiteboxTestStorage(t)

	if _, err := NewSecretStore(nil, fc); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewSecretStore(nil, fc) expected ErrInvalidConfig, got %v", err)
	}
	if _, err := NewSecretStore(db, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewSecretStore(db, nil) expected ErrInvalidConfig, got %v", err)
	}

	store, err := NewSecretStore(db, fc)
	if err != nil {
		t.Fatal(err)
	}

	// Invalid tenant, vertical, secret name, and empty value.
	if err := store.Put(ctx, "BAD TENANT!", "sentinel", "KEY", []byte("v")); !errors.Is(err, kernel.ErrInvalidTenant) {
		t.Fatalf("invalid tenant expected ErrInvalidTenant, got %v", err)
	}
	if err := store.Put(ctx, "acme", "BAD VERTICAL!", "KEY", []byte("v")); !errors.Is(err, kernel.ErrInvalidVertical) {
		t.Fatalf("invalid vertical expected ErrInvalidVertical, got %v", err)
	}
	for _, badName := range []string{"", "   ", "a|b", "a/b", "a\x00b"} {
		if err := store.Put(ctx, "acme", "sentinel", badName, []byte("v")); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("invalid secret name %q expected ErrInvalidInput, got %v", badName, err)
		}
	}
	if err := store.Put(ctx, "acme", "sentinel", "KEY", nil); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("empty secret value expected ErrInvalidInput, got %v", err)
	}

	// Get/Delete/ListNames validation errors.
	if _, err := store.Get(ctx, "BAD!", "sentinel", "KEY"); !errors.Is(err, kernel.ErrInvalidTenant) {
		t.Fatalf("Get invalid tenant expected ErrInvalidTenant, got %v", err)
	}
	if err := store.Delete(ctx, "acme", "BAD!", "KEY"); !errors.Is(err, kernel.ErrInvalidVertical) {
		t.Fatalf("Delete invalid vertical expected ErrInvalidVertical, got %v", err)
	}
	if _, err := store.ListNames(ctx, "BAD!", "sentinel"); !errors.Is(err, kernel.ErrInvalidTenant) {
		t.Fatalf("ListNames invalid tenant expected ErrInvalidTenant, got %v", err)
	}
	if _, err := store.ListNames(ctx, "acme", "BAD!"); !errors.Is(err, kernel.ErrInvalidVertical) {
		t.Fatalf("ListNames invalid vertical expected ErrInvalidVertical, got %v", err)
	}

	// Put, upsert overwrite, ListNames isolation, and Delete.
	if err := store.Put(ctx, "acme", "sentinel", "Z_KEY", []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(ctx, "acme", "sentinel", "A_KEY", []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(ctx, "acme", "sentinel", "A_KEY", []byte("v2-updated")); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(ctx, "globex", "sentinel", "G_KEY", []byte("gv")); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(ctx, "acme", "cloudops", "C_KEY", []byte("cv")); err != nil {
		t.Fatal(err)
	}

	got, err := store.Get(ctx, "acme", "sentinel", "A_KEY")
	if err != nil || string(got) != "v2-updated" {
		t.Fatalf("expected updated secret value, got %q err=%v", got, err)
	}

	names, err := store.ListNames(ctx, "acme", "sentinel")
	if err != nil || len(names) != 2 || names[0] != "A_KEY" || names[1] != "Z_KEY" {
		t.Fatalf("ListNames isolation/order mismatch: got %v err=%v", names, err)
	}

	// Cross-tenant delete fails with ErrSecretNotFound and leaves original intact.
	if err := store.Delete(ctx, "globex", "sentinel", "A_KEY"); !errors.Is(err, kernel.ErrSecretNotFound) {
		t.Fatalf("cross-tenant Delete expected ErrSecretNotFound, got %v", err)
	}
	if err := store.Delete(ctx, "acme", "sentinel", "A_KEY"); err != nil {
		t.Fatalf("Delete existing secret failed: %v", err)
	}
	if err := store.Delete(ctx, "acme", "sentinel", "A_KEY"); !errors.Is(err, kernel.ErrSecretNotFound) {
		t.Fatalf("second Delete expected ErrSecretNotFound, got %v", err)
	}
	if _, err := store.Get(ctx, "acme", "sentinel", "A_KEY"); !errors.Is(err, kernel.ErrSecretNotFound) {
		t.Fatalf("Get after Delete expected ErrSecretNotFound, got %v", err)
	}

	// Cross-tenant tamper in DB rejected by AAD.
	var globexCT []byte
	if err := db.SQL().QueryRowContext(ctx, `SELECT ciphertext FROM secrets WHERE tenant_id='globex' AND name='G_KEY'`).Scan(&globexCT); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE secrets SET ciphertext=? WHERE tenant_id='acme' AND name='Z_KEY'`, globexCT); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, "acme", "sentinel", "Z_KEY"); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("cross-tenant tampered secret expected ErrCryptoFailure, got %v", err)
	}

	// Closed DB errors on Get and ListNames.
	_ = db.Close()
	if _, err := store.Get(ctx, "globex", "sentinel", "G_KEY"); err == nil {
		t.Fatal("Get on closed DB expected error")
	}
	if _, err := store.ListNames(ctx, "globex", "sentinel"); err == nil {
		t.Fatal("ListNames on closed DB expected error")
	}
}

func TestNegativeApprovalStore(t *testing.T) {
	ctx := context.Background()
	db, fc, _ := newWhiteboxTestStorage(t)

	if _, err := NewApprovalStore(nil, fc); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewApprovalStore(nil, fc) expected ErrInvalidConfig, got %v", err)
	}
	if _, err := NewApprovalStore(db, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewApprovalStore(db, nil) expected ErrInvalidConfig, got %v", err)
	}

	store, err := NewApprovalStore(db, fc)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 28, 15, 0, 0, 0, time.UTC)

	// Invalid ticket validations.
	badCases := []struct {
		name     string
		mutate   func(*kernel.ApprovalTicket)
		wantSent error
	}{
		{"empty_id", func(tk *kernel.ApprovalTicket) { tk.ApprovalID = "" }, kernel.ErrInvalidInput},
		{"pipe_in_id", func(tk *kernel.ApprovalTicket) { tk.ApprovalID = "bad|id" }, kernel.ErrInvalidInput},
		{"bad_tenant", func(tk *kernel.ApprovalTicket) { tk.TenantID = "BAD!" }, kernel.ErrInvalidTenant},
		{"bad_vertical", func(tk *kernel.ApprovalTicket) { tk.VerticalID = "BAD!" }, kernel.ErrInvalidVertical},
		{"empty_decision", func(tk *kernel.ApprovalTicket) { tk.DecisionID = "" }, kernel.ErrInvalidInput},
		{"empty_hash", func(tk *kernel.ApprovalTicket) { tk.ActionHash = "" }, kernel.ErrInvalidInput},
		{"empty_nonce", func(tk *kernel.ApprovalTicket) { tk.Nonce = "" }, kernel.ErrInvalidInput},
		{"non_pending", func(tk *kernel.ApprovalTicket) { tk.State = kernel.ApprovalStateApproved }, kernel.ErrInvalidInput},
		{"zero_created", func(tk *kernel.ApprovalTicket) { tk.CreatedAt = time.Time{} }, kernel.ErrInvalidInput},
		{"expires_before_created", func(tk *kernel.ApprovalTicket) { tk.ExpiresAt = tk.CreatedAt }, kernel.ErrInvalidInput},
		{"invalid_proposal", func(tk *kernel.ApprovalTicket) { tk.Proposal.Target = "" }, kernel.ErrInvalidInput},
	}
	for _, tc := range badCases {
		tk := makeValidTicket("apr-bad-"+tc.name, "acme", "sentinel", now)
		tc.mutate(&tk)
		if err := store.Create(ctx, tk); !errors.Is(err, tc.wantSent) {
			t.Fatalf("Create(%s) expected %v, got %v", tc.name, tc.wantSent, err)
		}
	}

	// Create valid tickets across tenants and expirations.
	tkActive := makeValidTicket("apr-active", "acme", "sentinel", now)
	tkExpired := makeValidTicket("apr-expired", "acme", "sentinel", now.Add(-10*time.Minute))
	tkExpired.ExpiresAt = now.Add(-1 * time.Minute)
	tkOther := makeValidTicket("apr-globex", "globex", "sentinel", now)

	for _, tk := range []kernel.ApprovalTicket{tkActive, tkExpired, tkOther} {
		if err := store.Create(ctx, tk); err != nil {
			t.Fatalf("Create(%s): %v", tk.ApprovalID, err)
		}
	}
	// Duplicate ID fails.
	if err := store.Create(ctx, tkActive); err == nil {
		t.Fatal("duplicate ApprovalID expected error")
	}

	// Get validation, not found, and cross-tenant isolation.
	if _, err := store.Get(ctx, "BAD!", "sentinel", "apr-active"); !errors.Is(err, kernel.ErrInvalidTenant) {
		t.Fatalf("Get bad tenant expected ErrInvalidTenant, got %v", err)
	}
	if _, err := store.Get(ctx, "acme", "BAD!", "apr-active"); !errors.Is(err, kernel.ErrInvalidVertical) {
		t.Fatalf("Get bad vertical expected ErrInvalidVertical, got %v", err)
	}
	if _, err := store.Get(ctx, "acme", "sentinel", "nonexistent"); !errors.Is(err, kernel.ErrApprovalNotFound) {
		t.Fatalf("Get missing expected ErrApprovalNotFound, got %v", err)
	}
	if _, err := store.Get(ctx, "globex", "sentinel", "apr-active"); !errors.Is(err, kernel.ErrApprovalNotFound) {
		t.Fatalf("cross-tenant Get expected ErrApprovalNotFound, got %v", err)
	}

	// ListPending validation, expiration filter, and tenant isolation.
	if _, err := store.ListPending(ctx, "BAD!", "sentinel", now); !errors.Is(err, kernel.ErrInvalidTenant) {
		t.Fatalf("ListPending bad tenant expected ErrInvalidTenant, got %v", err)
	}
	if _, err := store.ListPending(ctx, "acme", "BAD!", now); !errors.Is(err, kernel.ErrInvalidVertical) {
		t.Fatalf("ListPending bad vertical expected ErrInvalidVertical, got %v", err)
	}
	pending, err := store.ListPending(ctx, "acme", "sentinel", now)
	if err != nil || len(pending) != 1 || pending[0].ApprovalID != "apr-active" {
		t.Fatalf("ListPending(now) expected only apr-active, got %+v err=%v", pending, err)
	}
	pendingAll, err := store.ListPending(ctx, "acme", "sentinel", time.Time{})
	if err != nil || len(pendingAll) != 2 {
		t.Fatalf("ListPending(zero time) expected 2 pending acme tickets, got %d err=%v", len(pendingAll), err)
	}

	// ResolveAtomic negative cases: bad scope, missing, cross-tenant, wrong nonce, wrong action hash, expired, already resolved, CAS mismatch.
	if _, err := store.ResolveAtomic(ctx, "BAD!", "sentinel", "apr-active", now, nil); !errors.Is(err, kernel.ErrInvalidTenant) {
		t.Fatalf("ResolveAtomic bad tenant expected ErrInvalidTenant, got %v", err)
	}
	if _, err := store.ResolveAtomic(ctx, "acme", "BAD!", "apr-active", now, nil); !errors.Is(err, kernel.ErrInvalidVertical) {
		t.Fatalf("ResolveAtomic bad vertical expected ErrInvalidVertical, got %v", err)
	}
	if _, err := store.ResolveAtomic(ctx, "acme", "sentinel", "missing", now, func(kernel.ApprovalTicket) (kernel.ApprovalState, string, string, error) {
		return kernel.ApprovalStateApproved, "op", "ok", nil
	}); !errors.Is(err, kernel.ErrApprovalNotFound) {
		t.Fatalf("ResolveAtomic missing expected ErrApprovalNotFound, got %v", err)
	}
	if _, err := store.ResolveAtomic(ctx, "globex", "sentinel", "apr-active", now, func(kernel.ApprovalTicket) (kernel.ApprovalState, string, string, error) {
		return kernel.ApprovalStateApproved, "op", "ok", nil
	}); !errors.Is(err, kernel.ErrApprovalNotFound) {
		t.Fatalf("ResolveAtomic cross-tenant expected ErrApprovalNotFound, got %v", err)
	}

	// Wrong nonce leaves ticket pending.
	if _, err := store.ResolveAtomic(ctx, "acme", "sentinel", "apr-active", now, func(cur kernel.ApprovalTicket) (kernel.ApprovalState, string, string, error) {
		if cur.Nonce != "wrong-nonce" {
			return "", "", "", kernel.WrapError(kernel.ErrApprovalInvalidNonce, "test", "nonce mismatch")
		}
		return kernel.ApprovalStateApproved, "op", "ok", nil
	}); !errors.Is(err, kernel.ErrApprovalInvalidNonce) {
		t.Fatalf("wrong nonce expected ErrApprovalInvalidNonce, got %v", err)
	}

	// Wrong action hash leaves ticket pending.
	if _, err := store.ResolveAtomic(ctx, "acme", "sentinel", "apr-active", now, func(cur kernel.ApprovalTicket) (kernel.ApprovalState, string, string, error) {
		if cur.ActionHash != "0000" {
			return "", "", "", kernel.WrapError(kernel.ErrApprovalTampered, "test", "action hash mismatch")
		}
		return kernel.ApprovalStateApproved, "op", "ok", nil
	}); !errors.Is(err, kernel.ErrApprovalTampered) {
		t.Fatalf("wrong action hash expected ErrApprovalTampered, got %v", err)
	}

	// Expired ticket returning decErr MUST commit state='expired' before surfacing ErrApprovalExpired.
	if _, err := store.ResolveAtomic(ctx, "acme", "sentinel", "apr-expired", now, func(cur kernel.ApprovalTicket) (kernel.ApprovalState, string, string, error) {
		if now.After(cur.ExpiresAt) {
			return kernel.ApprovalStateExpired, "system", "ttl expired", kernel.WrapError(kernel.ErrApprovalExpired, "test", "expired")
		}
		return kernel.ApprovalStateApproved, "op", "ok", nil
	}); !errors.Is(err, kernel.ErrApprovalExpired) {
		t.Fatalf("expired ticket expected ErrApprovalExpired, got %v", err)
	}
	// Verify state='expired' and resolved_at were durably committed & parsed cleanly on Get.
	expGot, err := store.Get(ctx, "acme", "sentinel", "apr-expired")
	if err != nil || expGot.State != kernel.ApprovalStateExpired || expGot.ResolvedAt == nil {
		t.Fatalf("expected committed expired state with ResolvedAt set, got %+v err=%v", expGot, err)
	}
	// Re-resolving the now-expired ticket fails CAS because it is no longer pending.
	if _, err := store.ResolveAtomic(ctx, "acme", "sentinel", "apr-expired", now, func(cur kernel.ApprovalTicket) (kernel.ApprovalState, string, string, error) {
		return kernel.ApprovalStateApproved, "op", "late", nil
	}); !errors.Is(err, kernel.ErrApprovalAlreadyConsumed) {
		t.Fatalf("re-resolving expired ticket expected ErrApprovalAlreadyConsumed, got %v", err)
	}

	// Resolve active ticket, then attempt CAS update without checking cur.State -> affected != 1 triggers ErrApprovalAlreadyConsumed.
	if _, err := store.ResolveAtomic(ctx, "acme", "sentinel", "apr-active", now.Add(time.Second), func(cur kernel.ApprovalTicket) (kernel.ApprovalState, string, string, error) {
		return kernel.ApprovalStateApproved, "ops-1", "approved", nil
	}); err != nil {
		t.Fatalf("ResolveAtomic approve failed: %v", err)
	}
	if _, err := store.ResolveAtomic(ctx, "acme", "sentinel", "apr-active", now.Add(2*time.Second), func(cur kernel.ApprovalTicket) (kernel.ApprovalState, string, string, error) {
		// Deliberately return non-empty state to exercise DB CAS WHERE state='pending'.
		return kernel.ApprovalStateConsumed, "ops-2", "replay", nil
	}); !errors.Is(err, kernel.ErrApprovalAlreadyConsumed) {
		t.Fatalf("CAS replay expected ErrApprovalAlreadyConsumed, got %v", err)
	}

	// scanTicket corruption paths: bad nonce CT, bad proposal JSON (valid AAD), bad timestamps.
	tkCorrupt := makeValidTicket("apr-corrupt", "acme", "sentinel", now)
	if err := store.Create(ctx, tkCorrupt); err != nil {
		t.Fatal(err)
	}
	// 1. Valid AAD but corrupted JSON payload -> ErrApprovalTampered.
	badJSONCT, ver, err := fc.Encrypt(approvalsTableName, approvalProposalColumn, approvalAADRowID(tkCorrupt.TenantID, tkCorrupt.VerticalID, tkCorrupt.ApprovalID), []byte("{not-json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE approvals SET key_version=?, proposal_ciphertext=? WHERE approval_id=?`, ver, badJSONCT, tkCorrupt.ApprovalID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, "acme", "sentinel", tkCorrupt.ApprovalID); !errors.Is(err, kernel.ErrApprovalTampered) {
		t.Fatalf("corrupted proposal JSON expected ErrApprovalTampered, got %v", err)
	}
	// ListPending propagates scanTicket error.
	if _, err := store.ListPending(ctx, "acme", "sentinel", now); !errors.Is(err, kernel.ErrApprovalTampered) {
		t.Fatalf("ListPending with corrupted ticket expected ErrApprovalTampered, got %v", err)
	}
	// 2. Corrupted nonce ciphertext -> ErrCryptoFailure.
	if _, err := db.SQL().ExecContext(ctx, `UPDATE approvals SET nonce_ciphertext=X'DEADBEEF' WHERE approval_id=?`, tkCorrupt.ApprovalID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, "acme", "sentinel", tkCorrupt.ApprovalID); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("corrupted nonce CT expected ErrCryptoFailure, got %v", err)
	}
	// 3. Corrupted timestamps on valid encrypted ticket.
	tkTime := makeValidTicket("apr-time", "acme", "sentinel", now)
	if err := store.Create(ctx, tkTime); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE approvals SET resolved_at='not-a-time' WHERE approval_id=?`, tkTime.ApprovalID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, "acme", "sentinel", tkTime.ApprovalID); err == nil {
		t.Fatal("malformed resolved_at expected parse error")
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE approvals SET expires_at='not-a-time' WHERE approval_id=?`, tkTime.ApprovalID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, "acme", "sentinel", tkTime.ApprovalID); err == nil {
		t.Fatal("malformed expires_at expected parse error")
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE approvals SET created_at='not-a-time' WHERE approval_id=?`, tkTime.ApprovalID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, "acme", "sentinel", tkTime.ApprovalID); err == nil {
		t.Fatal("malformed created_at expected parse error")
	}
}

func TestNegativeSessionStoreACLAndTurns(t *testing.T) {
	ctx := context.Background()
	db, fc, _ := newWhiteboxTestStorage(t)

	if _, err := NewSessionStore(SessionStoreConfig{DB: nil, Cipher: fc}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("nil DB expected ErrInvalidConfig, got %v", err)
	}
	if _, err := NewSessionStore(SessionStoreConfig{DB: db, Cipher: nil}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("nil Cipher expected ErrInvalidConfig, got %v", err)
	}
	// Default clock works when nil.
	if _, err := NewSessionStore(SessionStoreConfig{DB: db, Cipher: fc}); err != nil {
		t.Fatalf("NewSessionStore with nil clock failed: %v", err)
	}

	now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	store, err := NewSessionStore(SessionStoreConfig{
		DB:     db,
		Cipher: fc,
		Redact: func(s string) string { return strings.ReplaceAll(s, "RAW_SECRET", "[REDACTED]") },
		LookupRole: func(_, _, principalID string) (kernel.Role, bool) {
			if principalID == "lookup-viewer" {
				return kernel.RoleViewer, true
			}
			return kernel.RoleOperator, true
		},
		Clock: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	owner := kernel.Principal{ID: "owner-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
	collab := kernel.Principal{ID: "collab-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
	observer := kernel.Principal{ID: "obs-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
	viewer := kernel.Principal{ID: "viewer-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleViewer}
	admin := kernel.Principal{ID: "admin-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleSecurityAdmin}
	otherTenant := kernel.Principal{ID: "other-1", TenantID: "globex", VerticalID: "sentinel", Role: kernel.RoleSecurityAdmin}
	otherVert := kernel.Principal{ID: "other-v", TenantID: "acme", VerticalID: "cloudops", Role: kernel.RoleOperator}
	invalidActor := kernel.Principal{ID: "", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}

	// CreateSession negative cases.
	if _, err := store.CreateSession(ctx, invalidActor, kernel.CreateSessionInput{}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("invalid creator expected ErrPermissionDenied, got %v", err)
	}
	if _, err := store.CreateSession(ctx, viewer, kernel.CreateSessionInput{}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("viewer CreateSession expected ErrPermissionDenied, got %v", err)
	}
	if _, err := store.CreateSession(ctx, owner, kernel.CreateSessionInput{TenantID: "globex"}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("cross-tenant CreateSession expected ErrPermissionDenied, got %v", err)
	}
	if _, err := store.CreateSession(ctx, owner, kernel.CreateSessionInput{VerticalID: "cloudops"}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("cross-vertical CreateSession expected ErrPermissionDenied, got %v", err)
	}
	if _, err := store.CreateSession(ctx, owner, kernel.CreateSessionInput{MaxTurns: maxAllowedSessionTurns + 1}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("MaxTurns > max expected ErrInvalidInput, got %v", err)
	}

	// Create with default TenantID/VerticalID/MaxTurns/TTL/CorrelationID.
	s1, err := store.CreateSession(ctx, owner, kernel.CreateSessionInput{Title: "S1"})
	if err != nil || s1.MaxTurns != defaultSessionMaxTurns || s1.CorrelationID != s1.SessionID || s1.TenantID != "acme" {
		t.Fatalf("CreateSession defaults mismatch: %+v err=%v", s1, err)
	}
	sAdmin, err := store.CreateSession(ctx, admin, kernel.CreateSessionInput{Title: "AdminOnly", CorrelationID: "corr-99", TTL: 5 * time.Minute})
	if err != nil || sAdmin.CorrelationID != "corr-99" {
		t.Fatalf("admin CreateSession failed: %+v err=%v", sAdmin, err)
	}
	if _, err := store.CreateSession(ctx, otherTenant, kernel.CreateSessionInput{Title: "Globex"}); err != nil {
		t.Fatal(err)
	}

	// ShareSession negative cases.
	if _, err := store.ShareSession(ctx, invalidActor, kernel.ShareSessionInput{SessionID: s1.SessionID, TargetPrincipal: "x", AccessLevel: kernel.SessionAccessObserver}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("invalid actor ShareSession expected ErrPermissionDenied, got %v", err)
	}
	for _, badIn := range []kernel.ShareSessionInput{
		{SessionID: "", TargetPrincipal: "x", AccessLevel: kernel.SessionAccessObserver},
		{SessionID: s1.SessionID, TargetPrincipal: "", AccessLevel: kernel.SessionAccessObserver},
		{SessionID: s1.SessionID, TargetPrincipal: "ops-*", AccessLevel: kernel.SessionAccessObserver},
		{SessionID: s1.SessionID, TargetPrincipal: "x", AccessLevel: kernel.SessionAccessOwner},
		{SessionID: s1.SessionID, TargetPrincipal: "x", AccessLevel: "invalid"},
	} {
		if _, err := store.ShareSession(ctx, owner, badIn); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("ShareSession(%+v) expected ErrInvalidInput, got %v", badIn, err)
		}
	}
	if _, err := store.ShareSession(ctx, owner, kernel.ShareSessionInput{SessionID: "no-such-sess", TargetPrincipal: "x", AccessLevel: kernel.SessionAccessObserver}); !errors.Is(err, kernel.ErrSessionNotFound) {
		t.Fatalf("ShareSession missing session expected ErrSessionNotFound, got %v", err)
	}
	if _, err := store.ShareSession(ctx, owner, kernel.ShareSessionInput{SessionID: s1.SessionID, TargetPrincipal: owner.ID, AccessLevel: kernel.SessionAccessCollaborator}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("ShareSession targeting owner expected ErrInvalidInput, got %v", err)
	}
	if _, err := store.ShareSession(ctx, owner, kernel.ShareSessionInput{SessionID: s1.SessionID, TargetPrincipal: "x", TargetVerticalID: "cloudops", AccessLevel: kernel.SessionAccessObserver}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("ShareSession cross-vertical target expected ErrPermissionDenied, got %v", err)
	}
	if _, err := store.ShareSession(ctx, owner, kernel.ShareSessionInput{SessionID: s1.SessionID, TargetPrincipal: "explicit-viewer", TargetGlobalRole: kernel.RoleViewer, AccessLevel: kernel.SessionAccessCollaborator}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("ShareSession escalating explicit viewer expected ErrPermissionDenied, got %v", err)
	}
	if _, err := store.ShareSession(ctx, owner, kernel.ShareSessionInput{SessionID: s1.SessionID, TargetPrincipal: "lookup-viewer", AccessLevel: kernel.SessionAccessCollaborator}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("ShareSession escalating lookup viewer expected ErrPermissionDenied, got %v", err)
	}
	if _, err := store.ShareSession(ctx, otherTenant, kernel.ShareSessionInput{SessionID: s1.SessionID, TargetPrincipal: "x", AccessLevel: kernel.SessionAccessObserver}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("cross-tenant ShareSession expected ErrPermissionDenied, got %v", err)
	}

	// Grant collaborator and observer; security_admin can also share.
	if _, err := store.ShareSession(ctx, owner, kernel.ShareSessionInput{SessionID: s1.SessionID, TargetPrincipal: collab.ID, AccessLevel: kernel.SessionAccessCollaborator}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ShareSession(ctx, admin, kernel.ShareSessionInput{SessionID: s1.SessionID, TargetPrincipal: observer.ID, AccessLevel: kernel.SessionAccessObserver}); err != nil {
		t.Fatalf("security_admin ShareSession failed: %v", err)
	}

	// Collaborator CANNOT share, revoke, or close.
	if _, err := store.ShareSession(ctx, collab, kernel.ShareSessionInput{SessionID: s1.SessionID, TargetPrincipal: "new-u", AccessLevel: kernel.SessionAccessObserver}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("collaborator ShareSession expected ErrPermissionDenied, got %v", err)
	}
	if err := store.RevokeParticipant(ctx, collab, kernel.RevokeParticipantInput{SessionID: s1.SessionID, TargetPrincipal: observer.ID}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("collaborator RevokeParticipant expected ErrPermissionDenied, got %v", err)
	}
	if _, err := store.CloseSession(ctx, collab, s1.SessionID); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("collaborator CloseSession expected ErrPermissionDenied, got %v", err)
	}

	// RevokeParticipant negative cases.
	if err := store.RevokeParticipant(ctx, invalidActor, kernel.RevokeParticipantInput{SessionID: s1.SessionID, TargetPrincipal: observer.ID}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("invalid actor Revoke expected ErrPermissionDenied, got %v", err)
	}
	if err := store.RevokeParticipant(ctx, owner, kernel.RevokeParticipantInput{SessionID: "", TargetPrincipal: observer.ID}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("empty sessionID Revoke expected ErrInvalidInput, got %v", err)
	}
	if err := store.RevokeParticipant(ctx, owner, kernel.RevokeParticipantInput{SessionID: "missing", TargetPrincipal: observer.ID}); !errors.Is(err, kernel.ErrSessionNotFound) {
		t.Fatalf("missing session Revoke expected ErrSessionNotFound, got %v", err)
	}
	if err := store.RevokeParticipant(ctx, owner, kernel.RevokeParticipantInput{SessionID: s1.SessionID, TargetPrincipal: owner.ID}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("owner revoking self expected ErrInvalidInput, got %v", err)
	}
	if err := store.RevokeParticipant(ctx, otherTenant, kernel.RevokeParticipantInput{SessionID: s1.SessionID, TargetPrincipal: observer.ID}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("cross-tenant Revoke expected ErrPermissionDenied, got %v", err)
	}

	// CloseSession negative cases.
	if _, err := store.CloseSession(ctx, invalidActor, s1.SessionID); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("invalid actor CloseSession expected ErrPermissionDenied, got %v", err)
	}
	if _, err := store.CloseSession(ctx, owner, ""); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("empty sessionID CloseSession expected ErrInvalidInput, got %v", err)
	}
	if _, err := store.CloseSession(ctx, owner, "missing"); !errors.Is(err, kernel.ErrSessionNotFound) {
		t.Fatalf("missing CloseSession expected ErrSessionNotFound, got %v", err)
	}
	if _, err := store.CloseSession(ctx, otherTenant, s1.SessionID); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("cross-tenant CloseSession expected ErrPermissionDenied, got %v", err)
	}

	// GetSession negative & security_admin + lastTurns truncation cases.
	if _, err := store.GetSession(ctx, invalidActor, s1.SessionID, 10); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("invalid actor GetSession expected ErrPermissionDenied, got %v", err)
	}
	if _, err := store.GetSession(ctx, owner, "", 10); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("empty session_id GetSession expected ErrInvalidInput, got %v", err)
	}
	if _, err := store.GetSession(ctx, owner, "missing", 10); !errors.Is(err, kernel.ErrSessionNotFound) {
		t.Fatalf("missing GetSession expected ErrSessionNotFound, got %v", err)
	}
	if _, err := store.GetSession(ctx, otherVert, s1.SessionID, 10); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("cross-vertical GetSession expected ErrPermissionDenied, got %v", err)
	}
	// security_admin in scope can read even when not explicitly in participants.
	if _, err := store.GetSession(ctx, admin, s1.SessionID, 0); err != nil {
		t.Fatalf("security_admin GetSession failed: %v", err)
	}

	// ListSessions negative, isolation, admin vs operator, and expiry projection.
	if _, err := store.ListSessions(ctx, invalidActor, "", ""); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("invalid actor ListSessions expected ErrPermissionDenied, got %v", err)
	}
	if _, err := store.ListSessions(ctx, owner, "globex", "sentinel"); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("cross-tenant ListSessions expected ErrPermissionDenied, got %v", err)
	}
	if _, err := store.ListSessions(ctx, owner, "acme", "cloudops"); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("cross-vertical ListSessions expected ErrPermissionDenied, got %v", err)
	}
	opList, err := store.ListSessions(ctx, owner, "", "")
	if err != nil || len(opList) != 1 || opList[0].SessionID != s1.SessionID {
		t.Fatalf("operator ListSessions expected only s1, got %+v err=%v", opList, err)
	}
	adminList, err := store.ListSessions(ctx, admin, "acme", "sentinel")
	if err != nil || len(adminList) != 2 {
		t.Fatalf("admin ListSessions expected 2 acme/sentinel sessions, got %d err=%v", len(adminList), err)
	}

	// AppendTurn negative cases.
	if _, err := store.AppendTurn(ctx, invalidActor, kernel.AppendTurnInput{SessionID: s1.SessionID, Kind: kernel.TurnKindUser, Content: "x"}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("invalid actor AppendTurn expected ErrPermissionDenied, got %v", err)
	}
	for _, badTurn := range []kernel.AppendTurnInput{
		{SessionID: "", Kind: kernel.TurnKindUser, Content: "x"},
		{SessionID: s1.SessionID, Kind: "bogus", Content: "x"},
		{SessionID: s1.SessionID, Kind: kernel.TurnKindUser, Content: "   "},
	} {
		if _, err := store.AppendTurn(ctx, owner, badTurn); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("AppendTurn(%+v) expected ErrInvalidInput, got %v", badTurn, err)
		}
	}
	if _, err := store.AppendTurn(ctx, owner, kernel.AppendTurnInput{SessionID: "missing", Kind: kernel.TurnKindUser, Content: "x"}); !errors.Is(err, kernel.ErrSessionNotFound) {
		t.Fatalf("AppendTurn missing session expected ErrSessionNotFound, got %v", err)
	}
	if _, err := store.AppendTurn(ctx, otherTenant, kernel.AppendTurnInput{SessionID: s1.SessionID, Kind: kernel.TurnKindUser, Content: "x"}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("AppendTurn cross-tenant expected ErrPermissionDenied, got %v", err)
	}
	// Non-participant admin still cannot append turns unless invited as participant.
	if _, err := store.AppendTurn(ctx, admin, kernel.AppendTurnInput{SessionID: s1.SessionID, Kind: kernel.TurnKindUser, Content: "x"}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("uninvited admin AppendTurn expected ErrPermissionDenied, got %v", err)
	}
	// Observer write denial -> ErrDenied.
	if _, err := store.AppendTurn(ctx, observer, kernel.AppendTurnInput{SessionID: s1.SessionID, Kind: kernel.TurnKindUser, Content: "x"}); !errors.Is(err, kernel.ErrDenied) {
		t.Fatalf("observer AppendTurn expected ErrDenied, got %v", err)
	}

	// Append 3 turns (with AuthorOverride and redaction), then verify lastTurns=1 returns only seq 3.
	if _, err := store.AppendTurn(ctx, owner, kernel.AppendTurnInput{SessionID: s1.SessionID, Kind: kernel.TurnKindUser, Content: "msg1 RAW_SECRET"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendTurn(ctx, collab, kernel.AppendTurnInput{SessionID: s1.SessionID, Kind: kernel.TurnKindSkillResult, Content: "msg2", AuthorOverride: "skill-x"}); err != nil {
		t.Fatal(err)
	}
	wrongSeq := uint64(99)
	if _, err := store.AppendTurn(ctx, owner, kernel.AppendTurnInput{SessionID: s1.SessionID, Kind: kernel.TurnKindUser, Content: "msg3", ExpectedSeq: &wrongSeq}); !errors.Is(err, kernel.ErrSessionConflict) {
		t.Fatalf("expected_seq mismatch expected ErrSessionConflict, got %v", err)
	}
	if _, err := store.AppendTurn(ctx, owner, kernel.AppendTurnInput{SessionID: s1.SessionID, Kind: kernel.TurnKindUser, Content: "msg3"}); err != nil {
		t.Fatal(err)
	}
	last1, err := store.GetSession(ctx, owner, s1.SessionID, 1)
	if err != nil || len(last1.Turns) != 1 || last1.Turns[0].TurnSeq != 3 {
		t.Fatalf("GetSession(lastTurns=1) expected seq 3 only, got %+v err=%v", last1.Turns, err)
	}

	// Expiry projection on GetSession, ListSessions, and repeated AppendTurn (already expired).
	now = now.Add(10 * time.Minute) // sAdmin had 5m TTL
	expView, err := store.GetSession(ctx, admin, sAdmin.SessionID, 10)
	if err != nil || expView.Status != kernel.SessionStatusExpired {
		t.Fatalf("expected expired status on GetSession, got %+v err=%v", expView.Status, err)
	}
	expList, err := store.ListSessions(ctx, admin, "acme", "sentinel")
	if err != nil {
		t.Fatal(err)
	}
	foundExp := false
	for _, s := range expList {
		if s.SessionID == sAdmin.SessionID && s.Status == kernel.SessionStatusExpired {
			foundExp = true
		}
	}
	if !foundExp {
		t.Fatalf("expected expired status on ListSessions for sAdmin, got %+v", expList)
	}
	// First AppendTurn marks DB status='expired', second hits already-expired branch.
	if _, err := store.AppendTurn(ctx, admin, kernel.AppendTurnInput{SessionID: sAdmin.SessionID, Kind: kernel.TurnKindUser, Content: "late"}); !errors.Is(err, kernel.ErrSessionExpired) {
		t.Fatalf("first expired AppendTurn expected ErrSessionExpired, got %v", err)
	}
	if _, err := store.AppendTurn(ctx, admin, kernel.AppendTurnInput{SessionID: sAdmin.SessionID, Kind: kernel.TurnKindUser, Content: "late2"}); !errors.Is(err, kernel.ErrSessionExpired) {
		t.Fatalf("second expired AppendTurn expected ErrSessionExpired, got %v", err)
	}

	// CloseSession by admin works and rejects further writes.
	if _, err := store.CloseSession(ctx, admin, s1.SessionID); err != nil {
		t.Fatalf("admin CloseSession failed: %v", err)
	}
	if _, err := store.AppendTurn(ctx, owner, kernel.AppendTurnInput{SessionID: s1.SessionID, Kind: kernel.TurnKindUser, Content: "after-close"}); !errors.Is(err, kernel.ErrSessionClosed) {
		t.Fatalf("AppendTurn on closed session expected ErrSessionClosed, got %v", err)
	}
}

func TestNegativePlanStoreFullLifecycleAndTampering(t *testing.T) {
	ctx := context.Background()
	db, fc, _ := newWhiteboxTestStorage(t)

	if _, err := NewPlanStore(nil, fc, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewPlanStore(nil, fc) expected ErrInvalidConfig, got %v", err)
	}
	if _, err := NewPlanStore(db, nil, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewPlanStore(db, nil) expected ErrInvalidConfig, got %v", err)
	}
	// Default clock nil check.
	if _, err := NewPlanStore(db, fc, nil); err != nil {
		t.Fatalf("NewPlanStore default clock failed: %v", err)
	}

	now := time.Date(2026, 11, 28, 16, 0, 0, 0, time.UTC)
	sessStore, err := NewSessionStore(SessionStoreConfig{DB: db, Cipher: fc, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	planStore, err := NewPlanStore(db, fc, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	owner := kernel.Principal{ID: "owner-p", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
	collab := kernel.Principal{ID: "collab-p", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
	observer := kernel.Principal{ID: "obs-p", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
	uninvited := kernel.Principal{ID: "stranger-p", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
	viewer := kernel.Principal{ID: "viewer-p", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleViewer}
	admin := kernel.Principal{ID: "admin-p", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleSecurityAdmin}
	otherTenant := kernel.Principal{ID: "rival-p", TenantID: "globex", VerticalID: "sentinel", Role: kernel.RoleSecurityAdmin}
	invalidActor := kernel.Principal{ID: "", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}

	sess1, err := sessStore.CreateSession(ctx, owner, kernel.CreateSessionInput{Title: "Plan Sess 1"})
	if err != nil {
		t.Fatal(err)
	}
	sess2, err := sessStore.CreateSession(ctx, owner, kernel.CreateSessionInput{Title: "Plan Sess 2"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sessStore.ShareSession(ctx, owner, kernel.ShareSessionInput{SessionID: sess1.SessionID, TargetPrincipal: collab.ID, AccessLevel: kernel.SessionAccessCollaborator}); err != nil {
		t.Fatal(err)
	}
	if _, err := sessStore.ShareSession(ctx, owner, kernel.ShareSessionInput{SessionID: sess1.SessionID, TargetPrincipal: observer.ID, AccessLevel: kernel.SessionAccessObserver}); err != nil {
		t.Fatal(err)
	}

	steps := []kernel.PlannedStep{
		{
			StepIndex: 0,
			Kind:      kernel.ActionKindWASMSkill,
			Target:    "check-sg",
			Rationale: "inspect security group",
			Proposal:  makeValidProposal("acme", "sentinel"),
		},
	}
	hash1, err := ComputePlanHash(steps)
	if err != nil || len(hash1) != 64 {
		t.Fatalf("ComputePlanHash failed: hash=%q err=%v", hash1, err)
	}
	hash2, _ := ComputePlanHash(steps)
	if hash1 != hash2 {
		t.Fatal("ComputePlanHash is not deterministic")
	}

	makePlan := func(planID, sessionID string) kernel.ExecutionPlan {
		return kernel.ExecutionPlan{
			PlanID:     planID,
			TenantID:   "acme",
			VerticalID: "sentinel",
			SessionID:  sessionID,
			TurnSeq:    1,
			Summary:    "Remediate SG",
			Steps:      steps,
		}
	}

	// SavePlan negative cases.
	if err := planStore.SavePlan(ctx, invalidActor, makePlan("pl-0", sess1.SessionID)); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("SavePlan invalid actor expected ErrPermissionDenied, got %v", err)
	}
	if err := planStore.SavePlan(ctx, owner, makePlan("", sess1.SessionID)); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("SavePlan empty plan_id expected ErrInvalidInput, got %v", err)
	}
	if err := planStore.SavePlan(ctx, owner, makePlan("pl-0", "")); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("SavePlan empty session_id expected ErrInvalidInput, got %v", err)
	}
	badHashPlan := makePlan("pl-badhash", sess1.SessionID)
	badHashPlan.PlanHash = "0000000000000000000000000000000000000000000000000000000000000000"
	if err := planStore.SavePlan(ctx, owner, badHashPlan); !errors.Is(err, kernel.ErrPlanTampered) {
		t.Fatalf("SavePlan wrong plan_hash expected ErrPlanTampered, got %v", err)
	}
	if err := planStore.SavePlan(ctx, owner, makePlan("pl-missing-s", "no-session")); !errors.Is(err, kernel.ErrSessionNotFound) {
		t.Fatalf("SavePlan missing session expected ErrSessionNotFound, got %v", err)
	}
	for _, deniedActor := range []kernel.Principal{viewer, observer, uninvited, otherTenant} {
		if err := planStore.SavePlan(ctx, deniedActor, makePlan("pl-denied", sess1.SessionID)); !errors.Is(err, kernel.ErrPermissionDenied) {
			t.Fatalf("SavePlan by %s expected ErrPermissionDenied, got %v", deniedActor.ID, err)
		}
	}
	wrongScopePlan := makePlan("pl-wrong-scope", sess1.SessionID)
	wrongScopePlan.TenantID = "globex"
	if err := planStore.SavePlan(ctx, owner, wrongScopePlan); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("SavePlan mismatched plan scope expected ErrPermissionDenied, got %v", err)
	}

	// Save valid plans (owner, collaborator, security_admin) + duplicate plan rejection.
	p1 := makePlan("pl-1", sess1.SessionID)
	p1.PlanHash = hash1
	if err := planStore.SavePlan(ctx, owner, p1); err != nil {
		t.Fatalf("SavePlan pl-1 failed: %v", err)
	}
	if err := planStore.SavePlan(ctx, owner, p1); err == nil {
		t.Fatal("duplicate PlanID expected error")
	}
	if err := planStore.SavePlan(ctx, collab, makePlan("pl-2", sess1.SessionID)); err != nil {
		t.Fatalf("collaborator SavePlan failed: %v", err)
	}
	// Non-participant security_admin MUST be rejected on plan mutations (avoiding split-brain with SessionStore.AppendTurn),
	// while retaining forensic read access via GetPlan.
	if err := planStore.SavePlan(ctx, admin, makePlan("pl-3", sess1.SessionID)); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("non-participant security_admin SavePlan expected ErrPermissionDenied, got %v", err)
	}
	if err := planStore.SavePlan(ctx, owner, makePlan("pl-3", sess1.SessionID)); err != nil {
		t.Fatalf("owner SavePlan pl-3 failed: %v", err)
	}

	// GetPlan negative & ACL checks.
	if _, err := planStore.GetPlan(ctx, invalidActor, sess1.SessionID, "pl-1"); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("GetPlan invalid actor expected ErrPermissionDenied, got %v", err)
	}
	if _, err := planStore.GetPlan(ctx, owner, "", "pl-1"); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("GetPlan empty session expected ErrInvalidInput, got %v", err)
	}
	if _, err := planStore.GetPlan(ctx, owner, sess1.SessionID, ""); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("GetPlan empty plan expected ErrInvalidInput, got %v", err)
	}
	if _, err := planStore.GetPlan(ctx, owner, "missing-sess", "pl-1"); !errors.Is(err, kernel.ErrSessionNotFound) {
		t.Fatalf("GetPlan missing session expected ErrSessionNotFound, got %v", err)
	}
	for _, deniedActor := range []kernel.Principal{viewer, observer, uninvited, otherTenant} {
		if _, err := planStore.GetPlan(ctx, deniedActor, sess1.SessionID, "pl-1"); !errors.Is(err, kernel.ErrPermissionDenied) {
			t.Fatalf("GetPlan by %s expected ErrPermissionDenied, got %v", deniedActor.ID, err)
		}
	}
	if _, err := planStore.GetPlan(ctx, owner, sess1.SessionID, "missing-plan"); !errors.Is(err, kernel.ErrPlanNotFound) {
		t.Fatalf("GetPlan missing plan expected ErrPlanNotFound, got %v", err)
	}
	// Plan belongs to sess1, queried via sess2 -> ErrPermissionDenied.
	if _, err := planStore.GetPlan(ctx, owner, sess2.SessionID, "pl-1"); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("GetPlan across sessions expected ErrPermissionDenied, got %v", err)
	}

	// Valid GetPlan by owner, collaborator, and security_admin.
	expectedScopedHash, err := ComputeExecutionPlanHash(makePlan("pl-1", sess1.SessionID))
	if err != nil {
		t.Fatalf("ComputeExecutionPlanHash: %v", err)
	}
	loaded, err := planStore.GetPlan(ctx, admin, sess1.SessionID, "pl-1")
	if err != nil || loaded.PlanHash != expectedScopedHash || loaded.Status != kernel.PlanStatusPendingConfirmation {
		t.Fatalf("GetPlan valid mismatch: %+v err=%v", loaded, err)
	}

	// ResolvePlan negative cases, approve, reject, double-resolve, and MarkExecuted.
	if _, err := planStore.ResolvePlan(ctx, invalidActor, sess1.SessionID, "pl-1", true); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("ResolvePlan invalid actor expected ErrPermissionDenied, got %v", err)
	}
	if _, err := planStore.ResolvePlan(ctx, owner, "", "pl-1", true); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("ResolvePlan empty session expected ErrInvalidInput, got %v", err)
	}
	if _, err := planStore.ResolvePlan(ctx, owner, "missing-sess", "pl-1", true); !errors.Is(err, kernel.ErrSessionNotFound) {
		t.Fatalf("ResolvePlan missing session expected ErrSessionNotFound, got %v", err)
	}
	if _, err := planStore.ResolvePlan(ctx, otherTenant, sess1.SessionID, "pl-1", true); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("ResolvePlan cross-tenant expected ErrPermissionDenied, got %v", err)
	}
	if _, err := planStore.ResolvePlan(ctx, owner, sess1.SessionID, "missing-plan", true); !errors.Is(err, kernel.ErrPlanNotFound) {
		t.Fatalf("ResolvePlan missing plan expected ErrPlanNotFound, got %v", err)
	}

	approved, err := planStore.ResolvePlan(ctx, owner, sess1.SessionID, "pl-1", true)
	if err != nil || approved.Status != kernel.PlanStatusApproved || approved.ResolvedBy != owner.ID || approved.ResolvedAt == nil {
		t.Fatalf("ResolvePlan approve failed: %+v err=%v", approved, err)
	}
	// Already resolved plan cannot be resolved again.
	if _, err := planStore.ResolvePlan(ctx, owner, sess1.SessionID, "pl-1", false); !errors.Is(err, kernel.ErrPlanAlreadyResolved) {
		t.Fatalf("re-resolving approved plan expected ErrPlanAlreadyResolved, got %v", err)
	}
	rejected, err := planStore.ResolvePlan(ctx, collab, sess1.SessionID, "pl-2", false)
	if err != nil || rejected.Status != kernel.PlanStatusRejected {
		t.Fatalf("ResolvePlan reject failed: %+v err=%v", rejected, err)
	}
	if _, err := planStore.ResolvePlan(ctx, collab, sess1.SessionID, "pl-2", true); !errors.Is(err, kernel.ErrPlanAlreadyResolved) {
		t.Fatalf("re-resolving rejected plan expected ErrPlanAlreadyResolved, got %v", err)
	}

	// MarkExecuted negative and success paths.
	if err := planStore.MarkExecuted(ctx, invalidActor, sess1.SessionID, "pl-1"); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("MarkExecuted invalid actor expected ErrPermissionDenied, got %v", err)
	}
	if err := planStore.MarkExecuted(ctx, owner, "missing-sess", "pl-1"); !errors.Is(err, kernel.ErrSessionNotFound) {
		t.Fatalf("MarkExecuted missing session expected ErrSessionNotFound, got %v", err)
	}
	if err := planStore.MarkExecuted(ctx, observer, sess1.SessionID, "pl-1"); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("MarkExecuted observer expected ErrPermissionDenied, got %v", err)
	}
	if err := planStore.MarkExecuted(ctx, owner, sess1.SessionID, "missing-plan"); !errors.Is(err, kernel.ErrPlanNotFound) {
		t.Fatalf("MarkExecuted missing plan expected ErrPlanNotFound, got %v", err)
	}
	if err := planStore.MarkExecuted(ctx, owner, sess1.SessionID, "pl-1"); err != nil {
		t.Fatalf("MarkExecuted pl-1 failed: %v", err)
	}
	execLoaded, err := planStore.GetPlan(ctx, owner, sess1.SessionID, "pl-1")
	if err != nil || execLoaded.Status != kernel.PlanStatusExecuted {
		t.Fatalf("expected executed status after MarkExecuted, got %+v err=%v", execLoaded, err)
	}

	// Tamper scenarios on pl-3:
	// 1. Tamper stored plan_hash column -> ErrPlanTampered.
	if _, err := db.SQL().ExecContext(ctx, `UPDATE execution_plans SET plan_hash = 'ffffffff' WHERE plan_id = 'pl-3'`); err != nil {
		t.Fatal(err)
	}
	if _, err := planStore.GetPlan(ctx, owner, sess1.SessionID, "pl-3"); !errors.Is(err, kernel.ErrPlanTampered) {
		t.Fatalf("tampered plan_hash column expected ErrPlanTampered, got %v", err)
	}
	// Restore plan_hash, then replace ciphertext with valid AAD but corrupt JSON -> ErrPlanTampered.
	aad := buildPlanAAD("acme", "sentinel", sess1.SessionID, "pl-3")
	corruptJSONCT, ver, err := fc.EncryptWithAAD(aad, []byte("{corrupt"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE execution_plans SET plan_hash = ?, key_version = ?, plan_ciphertext = ? WHERE plan_id = 'pl-3'`, hash1, ver, corruptJSONCT); err != nil {
		t.Fatal(err)
	}
	if _, err := planStore.GetPlan(ctx, owner, sess1.SessionID, "pl-3"); !errors.Is(err, kernel.ErrPlanTampered) {
		t.Fatalf("corrupted plan JSON expected ErrPlanTampered, got %v", err)
	}
	// 3. Bit-flipped ciphertext -> ErrPlanTampered (wrapping ErrCryptoFailure).
	if _, err := db.SQL().ExecContext(ctx, `UPDATE execution_plans SET plan_ciphertext = X'00112233' WHERE plan_id = 'pl-3'`); err != nil {
		t.Fatal(err)
	}
	if _, err := planStore.ResolvePlan(ctx, owner, sess1.SessionID, "pl-3", true); !errors.Is(err, kernel.ErrPlanTampered) {
		t.Fatalf("tampered plan ciphertext expected ErrPlanTampered, got %v", err)
	}
}

func TestNegativeTopologyAndPlaybookStores(t *testing.T) {
	ctx := context.Background()
	db, fc, _ := newWhiteboxTestStorage(t)

	// TopologyStore constructor nil checks.
	if _, err := NewTopologyStore(ctx, nil, fc, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewTopologyStore(nil, fc) expected ErrInvalidConfig, got %v", err)
	}
	if _, err := NewTopologyStore(ctx, db, nil, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewTopologyStore(db, nil) expected ErrInvalidConfig, got %v", err)
	}
	topo, err := NewTopologyStore(ctx, db, fc, nil)
	if err != nil {
		t.Fatal(err)
	}

	// UpsertSnapshot validation failures.
	if _, err := topo.UpsertSnapshot(ctx, kernel.TopologySnapshot{TenantID: "BAD!", VerticalID: "cloudops"}); !errors.Is(err, kernel.ErrInvalidTenant) {
		t.Fatalf("invalid tenant expected ErrInvalidTenant, got %v", err)
	}
	if _, err := topo.UpsertSnapshot(ctx, kernel.TopologySnapshot{TenantID: "acme", VerticalID: "BAD!"}); !errors.Is(err, kernel.ErrInvalidVertical) {
		t.Fatalf("invalid vertical expected ErrInvalidVertical, got %v", err)
	}
	if _, err := topo.UpsertSnapshot(ctx, kernel.TopologySnapshot{
		TenantID: "acme", VerticalID: "cloudops",
		Nodes: []kernel.AssetNode{{NodeID: "", Kind: "vpc"}},
	}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("empty node_id expected ErrInvalidInput, got %v", err)
	}
	if _, err := topo.UpsertSnapshot(ctx, kernel.TopologySnapshot{
		TenantID: "acme", VerticalID: "cloudops",
		Nodes: []kernel.AssetNode{{NodeID: "n1", Kind: ""}},
	}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("empty kind expected ErrInvalidInput, got %v", err)
	}
	if _, err := topo.UpsertSnapshot(ctx, kernel.TopologySnapshot{
		TenantID: "acme", VerticalID: "cloudops",
		Nodes: []kernel.AssetNode{{NodeID: "n1", Kind: "vpc", Attributes: json.RawMessage(`{bad-json`)}},
	}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("invalid JSON attributes expected ErrInvalidInput, got %v", err)
	}

	// Cyclic graph + self-loop + nil attributes default '{}' + blank edge skipped + dangling edge.
	cyclicSnap := kernel.TopologySnapshot{
		TenantID:   "acme",
		VerticalID: "cloudops",
		Nodes: []kernel.AssetNode{
			{NodeID: "A", Kind: "svc", Attributes: nil}, // nil defaults to {}
			{NodeID: "B", Kind: "svc", Attributes: json.RawMessage(`{"tier":1}`)},
			{NodeID: "C", Kind: "db", Attributes: json.RawMessage(`{"tier":2}`)},
		},
		Edges: []kernel.AssetEdge{
			{SrcNodeID: "", Relation: "skip", DstNodeID: "B"}, // skipped
			{SrcNodeID: "A", Relation: "self", DstNodeID: "A"},
			{SrcNodeID: "A", Relation: "calls", DstNodeID: "B"},
			{SrcNodeID: "B", Relation: "calls", DstNodeID: "C"},
			{SrcNodeID: "C", Relation: "loops", DstNodeID: "A"},
			{SrcNodeID: "C", Relation: "dangling", DstNodeID: "ghost-node"},
		},
	}
	if _, err := topo.UpsertSnapshot(ctx, cyclicSnap); err != nil {
		t.Fatalf("UpsertSnapshot cyclic failed: %v", err)
	}

	// Missing root node -> ErrInvalidInput.
	if _, err := topo.QueryBlastRadius(ctx, "acme", "cloudops", "nonexistent-root", 3); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("missing root expected ErrInvalidInput, got %v", err)
	}

	// maxDepth <= 0 clamped to 3; cyclic graph terminates cleanly.
	brClampLow, err := topo.QueryBlastRadius(ctx, "acme", "cloudops", "A", 0)
	if err != nil || brClampLow.MaxDepth != 3 || len(brClampLow.Nodes) != 3 || brClampLow.DepthByNode["C"] != 2 {
		t.Fatalf("cyclic blast radius clamp low failed: %+v err=%v", brClampLow, err)
	}
	// maxDepth > 16 clamped to 16.
	brClampHigh, err := topo.QueryBlastRadius(ctx, "acme", "cloudops", "A", 99)
	if err != nil || brClampHigh.MaxDepth != 16 {
		t.Fatalf("blast radius clamp high expected MaxDepth=16, got %+v err=%v", brClampHigh, err)
	}

	// Tampered asset node ciphertext fails GetNode with ErrCryptoFailure.
	if _, err := db.SQL().ExecContext(ctx, `UPDATE asset_nodes SET attributes_ciphertext = X'BAADF00D' WHERE tenant_id='acme' AND node_id='A'`); err != nil {
		t.Fatal(err)
	}
	if _, err := topo.GetNode(ctx, "acme", "cloudops", "A"); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("tampered asset node CT expected ErrCryptoFailure, got %v", err)
	}

	// PlaybookStore negative cases.
	if _, err := NewPlaybookStore(nil, fc, nil, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewPlaybookStore(nil, fc) expected ErrInvalidConfig, got %v", err)
	}
	if _, err := NewPlaybookStore(db, nil, nil, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewPlaybookStore(db, nil) expected ErrInvalidConfig, got %v", err)
	}
	pbStore, err := NewPlaybookStore(db, fc, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	op := kernel.Principal{ID: "op-1", TenantID: "acme", VerticalID: "cloudops", Role: kernel.RoleOperator}
	admin := kernel.Principal{ID: "adm-1", TenantID: "acme", VerticalID: "cloudops", Role: kernel.RoleSecurityAdmin}
	viewer := kernel.Principal{ID: "vw-1", TenantID: "acme", VerticalID: "cloudops", Role: kernel.RoleViewer}
	badActor := kernel.Principal{ID: "", TenantID: "acme", VerticalID: "cloudops", Role: kernel.RoleOperator}

	if _, err := pbStore.SavePlaybook(ctx, badActor, kernel.SavePlaybookInput{Title: "T", Resolution: "R"}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("invalid actor SavePlaybook expected ErrPermissionDenied, got %v", err)
	}
	if _, err := pbStore.SavePlaybook(ctx, viewer, kernel.SavePlaybookInput{Title: "T", Resolution: "R"}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("viewer SavePlaybook expected ErrPermissionDenied, got %v", err)
	}
	if _, err := pbStore.SavePlaybook(ctx, op, kernel.SavePlaybookInput{VerticalID: "sentinel", Title: "T", Resolution: "R"}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("cross-vertical SavePlaybook expected ErrPermissionDenied, got %v", err)
	}
	if _, err := pbStore.SavePlaybook(ctx, op, kernel.SavePlaybookInput{Title: "", Resolution: "R"}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("empty title SavePlaybook expected ErrInvalidInput, got %v", err)
	}
	if _, err := pbStore.SavePlaybook(ctx, op, kernel.SavePlaybookInput{Title: "T", Resolution: "   "}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("empty resolution SavePlaybook expected ErrInvalidInput, got %v", err)
	}

	// Save 12 playbooks (including by security_admin and with blank tags) to test limit clamping (<=0 -> 3, >10 -> 10).
	var newestID string
	for i := 0; i < 12; i++ {
		actor := op
		if i == 0 {
			actor = admin
		}
		pb, err := pbStore.SavePlaybook(ctx, actor, kernel.SavePlaybookInput{
			Title:      fmt.Sprintf("Firewall Remediation Runbook %d", i),
			Tags:       []string{"firewall", "   ", "network"},
			Resolution: fmt.Sprintf("Step %d: close port 22", i),
		})
		if err != nil {
			t.Fatalf("SavePlaybook #%d: %v", i, err)
		}
		newestID = pb.PlaybookID
	}

	// SearchPlaybooks validation, empty/keyword-only query, >12 token cap + dedup, limit clamping.
	if _, err := pbStore.SearchPlaybooks(ctx, "BAD!", "cloudops", "firewall", 3); !errors.Is(err, kernel.ErrInvalidTenant) {
		t.Fatalf("SearchPlaybooks invalid tenant expected ErrInvalidTenant, got %v", err)
	}
	if _, err := pbStore.SearchPlaybooks(ctx, "acme", "BAD!", "firewall", 3); !errors.Is(err, kernel.ErrInvalidVertical) {
		t.Fatalf("SearchPlaybooks invalid vertical expected ErrInvalidVertical, got %v", err)
	}
	if hits, err := pbStore.SearchPlaybooks(ctx, "acme", "cloudops", "   AND OR NOT NEAR a ! @ #", 3); err != nil || len(hits) != 0 {
		t.Fatalf("empty/keyword-only query expected nil/empty, got hits=%v err=%v", hits, err)
	}
	hitsDefaultLimit, err := pbStore.SearchPlaybooks(ctx, "acme", "cloudops", "firewall", 0)
	if err != nil || len(hitsDefaultLimit) != 3 {
		t.Fatalf("limit<=0 expected clamp to 3, got %d err=%v", len(hitsDefaultLimit), err)
	}
	// >12 tokens + duplicate token exercises buildSafeFTS5Query truncation and dedup.
	longQuery := "firewall firewall tok01 tok02 tok03 tok04 tok05 tok06 tok07 tok08 tok09 tok10 tok11 tok12 tok13 tok14"
	hitsMaxLimit, err := pbStore.SearchPlaybooks(ctx, "acme", "cloudops", longQuery, 50)
	if err != nil || len(hitsMaxLimit) != 10 {
		t.Fatalf("limit>10 expected clamp to 10, got %d err=%v", len(hitsMaxLimit), err)
	}

	// Tampered playbook resolution ciphertext fails SearchPlaybooks with ErrCryptoFailure.
	_ = newestID
	if _, err := db.SQL().ExecContext(ctx, `UPDATE playbooks SET resolution_ciphertext = X'11223344' WHERE playbook_id = ?`, hitsMaxLimit[0].PlaybookID); err != nil {
		t.Fatal(err)
	}
	if _, err := pbStore.SearchPlaybooks(ctx, "acme", "cloudops", "firewall", 10); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("tampered playbook ciphertext expected ErrCryptoFailure, got %v", err)
	}

	// Closed DB fails hydrateCache on NewTopologyStore, GetNode, and SearchPlaybooks.
	_ = db.Close()
	if _, err := NewTopologyStore(ctx, db, fc, nil); err == nil {
		t.Fatal("NewTopologyStore on closed DB expected hydrateCache error")
	}
	if _, err := topo.GetNode(ctx, "acme", "cloudops", "B"); err == nil {
		t.Fatal("GetNode on closed DB expected error")
	}
	if _, err := pbStore.SearchPlaybooks(ctx, "acme", "cloudops", "firewall", 3); err == nil {
		t.Fatal("SearchPlaybooks on closed DB expected error")
	}
}

func TestHardeningPlanStateMachineTopologyOrderAndPlaybookTagRedaction(t *testing.T) {
	ctx := context.Background()
	db, fc, _ := newWhiteboxTestStorage(t)
	now := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	rbacRoles := map[string]kernel.Role{"carol": kernel.RoleViewer, "alice": kernel.RoleOperator}
	sessStore, err := NewSessionStore(SessionStoreConfig{
		DB: db, Cipher: fc, Clock: clock,
		LookupRole: func(_, _, p string) (kernel.Role, bool) { r, ok := rbacRoles[p]; return r, ok },
	})
	if err != nil {
		t.Fatal(err)
	}
	planStore, err := NewPlanStore(db, fc, clock)
	if err != nil {
		t.Fatal(err)
	}
	alice := kernel.Principal{ID: "alice", TenantID: "acme", VerticalID: "secops", Role: kernel.RoleOperator, AuthMethod: "mtls"}

	// 1. ShareSession MUST enforce authoritative LookupRole even if caller spoofed TargetGlobalRole="operator"!
	sess, err := sessStore.CreateSession(ctx, alice, kernel.CreateSessionInput{TenantID: "acme", VerticalID: "secops", Title: "acl-check", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sessStore.ShareSession(ctx, alice, kernel.ShareSessionInput{
		SessionID: sess.SessionID, TargetPrincipal: "carol", TargetGlobalRole: kernel.RoleOperator, AccessLevel: kernel.SessionAccessCollaborator,
	}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("spoofed TargetGlobalRole must NOT override authoritative viewer binding, got %v", err)
	}

	// 2. PlanStore: MarkExecuted rejects pending_confirmation; ResolvePlan rejects closed and expired sessions!
	steps := []kernel.PlannedStep{{StepIndex: 1, Kind: kernel.ActionKindNativeActuator, Target: "noop"}}
	h, _ := ComputePlanHash(steps)
	pl := kernel.ExecutionPlan{
		PlanID: "pl-state", TenantID: "acme", VerticalID: "secops", SessionID: sess.SessionID,
		TurnSeq: 1, PlanHash: h, Summary: "check", Steps: steps, Status: kernel.PlanStatusPendingConfirmation,
	}
	if err := planStore.SavePlan(ctx, alice, pl); err != nil {
		t.Fatal(err)
	}
	if err := planStore.MarkExecuted(ctx, alice, sess.SessionID, "pl-state"); !errors.Is(err, kernel.ErrPlanAlreadyResolved) {
		t.Fatalf("MarkExecuted on pending_confirmation plan expected ErrPlanAlreadyResolved, got %v", err)
	}
	if _, err := sessStore.CloseSession(ctx, alice, sess.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := planStore.ResolvePlan(ctx, alice, sess.SessionID, "pl-state", true); !errors.Is(err, kernel.ErrSessionClosed) {
		t.Fatalf("ResolvePlan on closed session expected ErrSessionClosed, got %v", err)
	}

	// Expired session plan rejection.
	sessExp, err := sessStore.CreateSession(ctx, alice, kernel.CreateSessionInput{TenantID: "acme", VerticalID: "secops", Title: "exp", TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	plExp := pl
	plExp.PlanID = "pl-exp"
	plExp.SessionID = sessExp.SessionID
	if err := planStore.SavePlan(ctx, alice, plExp); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if _, err := planStore.ResolvePlan(ctx, alice, sessExp.SessionID, "pl-exp", true); !errors.Is(err, kernel.ErrSessionExpired) {
		t.Fatalf("ResolvePlan on expired session expected ErrSessionExpired, got %v", err)
	}

	// 3. PlaybookStore redacts secrets inside Tags before persisting to SQLite & FTS5.
	pbStore, err := NewPlaybookStore(db, fc, func(s string) string {
		return strings.ReplaceAll(s, "sk-secret-999", "[REDACTED]")
	}, clock)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := pbStore.SavePlaybook(ctx, alice, kernel.SavePlaybookInput{
		Title: "Runbook", Tags: []string{"aws", "tok=sk-secret-999"}, Resolution: "rotate",
	})
	if err != nil {
		t.Fatal(err)
	}
	var rawTags string
	if err := db.SQL().QueryRowContext(ctx, `SELECT tags FROM playbooks WHERE playbook_id = ?`, pb.PlaybookID).Scan(&rawTags); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawTags, "sk-secret-999") {
		t.Fatalf("SECURITY FAILURE: PlaybookStore stored unredacted secret in tags: %q", rawTags)
	}

	// 4. TopologyStore concurrent UpsertSnapshot maintains strict SQLite-to-cache consistency.
	topo, err := NewTopologyStore(ctx, db, fc, clock)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _ = topo.UpsertSnapshot(ctx, kernel.TopologySnapshot{
				TenantID: "acme", VerticalID: "secops",
				Nodes: []kernel.AssetNode{{
					NodeID: "sg-1", Kind: "sg", ExposedPublic: idx%2 == 0,
					Attributes: json.RawMessage(fmt.Sprintf(`{"rev":%d}`, idx)),
				}},
			})
		}(i)
	}
	wg.Wait()
	node, err := topo.GetNode(ctx, "acme", "secops", "sg-1")
	if err != nil {
		t.Fatal(err)
	}
	if topo.IsPublic("acme", "secops", "sg-1") != node.ExposedPublic {
		t.Fatalf("TopologyStore cache desynced from SQLite: cache=%v db=%v", topo.IsPublic("acme", "secops", "sg-1"), node.ExposedPublic)
	}
}
