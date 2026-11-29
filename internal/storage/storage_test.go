package storage_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/kernel"
)

func openTestStorage(t *testing.T) (*storage.DB, *storage.FieldCipher, *crypto.KeyRing) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "vraxter.db")
	db, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("db.Close: %v", err)
		}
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
	fc, err := storage.NewFieldCipher(aead, 1)
	if err != nil {
		t.Fatalf("NewFieldCipher: %v", err)
	}
	return db, fc, kr
}

func TestSQLiteWALPragmasAndPersistentSalt(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "state.db")

	db1, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open #1: %v", err)
	}
	salt1, err := db1.LoadOrInitSalt(ctx)
	if err != nil {
		t.Fatalf("LoadOrInitSalt #1: %v", err)
	}

	var mode string
	var syncVal, fkVal, busyVal int
	if err := db1.SQL().QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("expected WAL journal_mode, got %q (err=%v)", mode, err)
	}
	if err := db1.SQL().QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&syncVal); err != nil || syncVal < 2 {
		t.Fatalf("expected synchronous=FULL (>=2), got %d (err=%v)", syncVal, err)
	}
	if err := db1.SQL().QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fkVal); err != nil || fkVal != 1 {
		t.Fatalf("expected foreign_keys=1, got %d (err=%v)", fkVal, err)
	}
	if err := db1.SQL().QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busyVal); err != nil || busyVal != 5000 {
		t.Fatalf("expected busy_timeout=5000, got %d (err=%v)", busyVal, err)
	}
	if err := db1.Close(); err != nil {
		t.Fatalf("Close #1: %v", err)
	}

	// Reopen and confirm salt persists identically across restarts.
	db2, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open #2: %v", err)
	}
	defer db2.Close()
	salt2, err := db2.LoadOrInitSalt(ctx)
	if err != nil || !bytes.Equal(salt1, salt2) {
		t.Fatalf("persisted HKDF salt changed across reopen: err=%v", err)
	}
}

func TestAdversarialExclusiveOSLock(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "locked.db")

	db1, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("first Open failed: %v", err)
	}

	// Second concurrent instance attempting to open the exact same DB must fail with ErrStorageLocked.
	db2, err := storage.Open(ctx, dbPath)
	if !errors.Is(err, kernel.ErrStorageLocked) {
		if db2 != nil {
			_ = db2.Close()
		}
		t.Fatalf("concurrent Open must fail with ErrStorageLocked, got %v", err)
	}

	// After closing instance #1, instance #2 succeeds cleanly.
	if err := db1.Close(); err != nil {
		t.Fatalf("Close db1: %v", err)
	}
	db3, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open after lock release failed: %v", err)
	}
	if err := db3.Close(); err != nil {
		t.Fatalf("Close db3: %v", err)
	}
}

func TestAdversarialMultiTenantSecretIsolationAndNoPlaintextOnDisk(t *testing.T) {
	ctx := context.Background()
	db, fc, _ := openTestStorage(t)
	store, err := storage.NewSecretStore(db, fc)
	if err != nil {
		t.Fatalf("NewSecretStore: %v", err)
	}

	const secretAcme = "ACME_ULTRA_SENSITIVE_TOKEN_987654321"
	const secretGlobex = "GLOBEX_ULTRA_SENSITIVE_TOKEN_123456789"
	const secretDefault = "DEFAULT_TENANT_KEY_000111222"

	if err := store.Put(ctx, "acme", "sentinel", "API_KEY", []byte(secretAcme)); err != nil {
		t.Fatalf("Put acme: %v", err)
	}
	if err := store.Put(ctx, "globex", "sentinel", "API_KEY", []byte(secretGlobex)); err != nil {
		t.Fatalf("Put globex: %v", err)
	}
	if err := store.Put(ctx, "", "sentinel", "API_KEY", []byte(secretDefault)); err != nil {
		t.Fatalf("Put default: %v", err)
	}

	gotAcme, err := store.Get(ctx, "acme", "sentinel", "API_KEY")
	if err != nil || string(gotAcme) != secretAcme {
		t.Fatalf("Get acme mismatch: got=%q err=%v", gotAcme, err)
	}
	gotGlobex, err := store.Get(ctx, "globex", "sentinel", "API_KEY")
	if err != nil || string(gotGlobex) != secretGlobex {
		t.Fatalf("Get globex mismatch: got=%q err=%v", gotGlobex, err)
	}
	gotDefault, err := store.Get(ctx, "default", "sentinel", "API_KEY")
	if err != nil || string(gotDefault) != secretDefault {
		t.Fatalf("Get default mismatch: got=%q err=%v", gotDefault, err)
	}

	// Cross-tenant and cross-vertical isolation.
	if _, err := store.Get(ctx, "attacker", "sentinel", "API_KEY"); !errors.Is(err, kernel.ErrSecretNotFound) {
		t.Fatalf("unknown tenant must receive ErrSecretNotFound, got %v", err)
	}
	if _, err := store.Get(ctx, "acme", "other-vertical", "API_KEY"); !errors.Is(err, kernel.ErrSecretNotFound) {
		t.Fatalf("other vertical must receive ErrSecretNotFound, got %v", err)
	}

	// Verify raw SQLite DB and WAL files on disk contain ZERO plaintext secrets.
	for _, suffix := range []string{"", "-wal"} {
		data, readErr := os.ReadFile(db.Path() + suffix)
		if readErr != nil {
			continue
		}
		for _, needle := range []string{secretAcme, secretGlobex, secretDefault} {
			if bytes.Contains(data, []byte(needle)) {
				t.Fatalf("plaintext secret leaked into %s on disk!", filepath.Base(db.Path()+suffix))
			}
		}
	}
}

func TestAdversarialColumnAndRowCiphertextSwapAAD(t *testing.T) {
	ctx := context.Background()
	db, fc, _ := openTestStorage(t)
	secrets, err := storage.NewSecretStore(db, fc)
	if err != nil {
		t.Fatalf("NewSecretStore: %v", err)
	}
	approvals, err := storage.NewApprovalStore(db, fc)
	if err != nil {
		t.Fatalf("NewApprovalStore: %v", err)
	}

	t.Run("row_ciphertext_swap_in_secrets_rejected_by_AAD", func(t *testing.T) {
		if err := secrets.Put(ctx, "acme", "sentinel", "TOKEN", []byte("acme-secret")); err != nil {
			t.Fatal(err)
		}
		if err := secrets.Put(ctx, "globex", "sentinel", "TOKEN", []byte("globex-secret")); err != nil {
			t.Fatal(err)
		}
		// Attacker directly swaps encrypted blob from acme row into globex row in SQLite.
		var acmeCT []byte
		if err := db.SQL().QueryRowContext(ctx, `SELECT ciphertext FROM secrets WHERE tenant_id='acme' AND vertical_id='sentinel' AND name='TOKEN'`).Scan(&acmeCT); err != nil {
			t.Fatal(err)
		}
		if _, err := db.SQL().ExecContext(ctx, `UPDATE secrets SET ciphertext = ? WHERE tenant_id='globex' AND vertical_id='sentinel' AND name='TOKEN'`, acmeCT); err != nil {
			t.Fatal(err)
		}
		if _, err := secrets.Get(ctx, "globex", "sentinel", "TOKEN"); !errors.Is(err, kernel.ErrCryptoFailure) {
			t.Fatalf("row ciphertext swap must fail AAD auth with ErrCryptoFailure, got %v", err)
		}
	})

	t.Run("column_ciphertext_swap_in_approvals_rejected_by_AAD", func(t *testing.T) {
		now := time.Now().UTC()
		ticket := makeTestTicket("01937000-0000-7000-8000-000000000010", "acme", "sentinel", now)
		if err := approvals.Create(ctx, ticket); err != nil {
			t.Fatalf("Create ticket: %v", err)
		}
		// Attacker copies nonce_ciphertext into proposal_ciphertext on the exact SAME row.
		var nonceCT []byte
		if err := db.SQL().QueryRowContext(ctx, `SELECT nonce_ciphertext FROM approvals WHERE approval_id = ?`, ticket.ApprovalID).Scan(&nonceCT); err != nil {
			t.Fatal(err)
		}
		if _, err := db.SQL().ExecContext(ctx, `UPDATE approvals SET proposal_ciphertext = ? WHERE approval_id = ?`, nonceCT, ticket.ApprovalID); err != nil {
			t.Fatal(err)
		}
		if _, err := approvals.Get(ctx, "acme", "sentinel", ticket.ApprovalID); !errors.Is(err, kernel.ErrCryptoFailure) {
			t.Fatalf("same-row column ciphertext swap must fail AAD auth with ErrCryptoFailure, got %v", err)
		}
	})
}

func TestConcurrentSerializedWritesAndApprovalAtomicCAS(t *testing.T) {
	ctx := context.Background()
	db, fc, _ := openTestStorage(t)
	secrets, err := storage.NewSecretStore(db, fc)
	if err != nil {
		t.Fatal(err)
	}
	approvals, err := storage.NewApprovalStore(db, fc)
	if err != nil {
		t.Fatal(err)
	}

	// 20 concurrent secret writes must succeed with zero SQLITE_BUSY errors.
	var wg sync.WaitGroup
	errCh := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			name := fmt.Sprintf("SECRET_%02d", idx)
			if err := secrets.Put(ctx, "default", "sentinel", name, []byte("val-"+name)); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent WriteTx produced error (possible SQLITE_BUSY): %v", err)
	}

	// 20 concurrent goroutines racing to resolve the exact same pending HITL ticket.
	now := time.Now().UTC()
	ticket := makeTestTicket("01937000-0000-7000-8000-000000000099", "default", "sentinel", now)
	if err := approvals.Create(ctx, ticket); err != nil {
		t.Fatalf("Create ticket: %v", err)
	}

	var winners atomic.Int32
	var alreadyConsumed atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := approvals.ResolveAtomic(ctx, "default", "sentinel", ticket.ApprovalID, now.Add(time.Second), func(cur kernel.ApprovalTicket) (kernel.ApprovalState, string, string, error) {
				if cur.State != kernel.ApprovalStatePending {
					return "", "", "", kernel.WrapError(kernel.ErrApprovalAlreadyConsumed, "test", "already consumed")
				}
				return kernel.ApprovalStateConsumed, fmt.Sprintf("ops-%d", idx), "approved", nil
			})
			switch {
			case err == nil:
				winners.Add(1)
			case errors.Is(err, kernel.ErrApprovalAlreadyConsumed):
				alreadyConsumed.Add(1)
			default:
				t.Errorf("unexpected ResolveAtomic error: %v", err)
			}
		}(i)
	}
	wg.Wait()

	if winners.Load() != 1 || alreadyConsumed.Load() != 19 {
		t.Fatalf("expected 1 winner and 19 ErrApprovalAlreadyConsumed, got winners=%d consumed=%d", winners.Load(), alreadyConsumed.Load())
	}
}

func makeTestTicket(id, tenantID, verticalID string, now time.Time) kernel.ApprovalTicket {
	return kernel.ApprovalTicket{
		ApprovalID: id,
		TenantID:   tenantID,
		VerticalID: verticalID,
		DecisionID: "dec-01",
		ActionHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Nonce:      "nonce-secret-value-0123456789abcdef",
		State:      kernel.ApprovalStatePending,
		Proposal: kernel.ActionProposal{
			ProposalID: "prop-01",
			TenantID:   tenantID,
			VerticalID: verticalID,
			EventID:    "evt-01",
			Origin:     kernel.OriginFastPath,
			ActionKind: kernel.ActionKindWASMSkill,
			Target:     "isolate-host",
			Parameters: json.RawMessage(`{"host":"node-1"}`),
		},
		RequestedBy: "fast-path",
		CreatedAt:   now,
		ExpiresAt:   now.Add(5 * time.Minute),
	}
}
