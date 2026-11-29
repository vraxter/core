package storage_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vraxter/core/internal/audit"
	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/kernel"
)

func newTestSessionEnv(t *testing.T, dbPath string, masterKey []byte, clock func() time.Time) (*storage.DB, *crypto.KeyRing, *storage.SessionStore) {
	t.Helper()
	ctx := context.Background()
	db, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	salt, err := db.LoadOrInitSalt(ctx)
	if err != nil {
		t.Fatalf("LoadOrInitSalt: %v", err)
	}
	kr, err := crypto.NewKeyRing(masterKey, salt)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	aead, err := kr.DBFieldAEAD()
	if err != nil {
		t.Fatalf("DBFieldAEAD: %v", err)
	}
	fc, err := storage.NewFieldCipher(aead, 1)
	if err != nil {
		t.Fatalf("NewFieldCipher: %v", err)
	}
	redactor := audit.NewRedactor()
	store, err := storage.NewSessionStore(storage.SessionStoreConfig{
		DB:     db,
		Cipher: fc,
		Redact: redactor.RedactString,
		LookupRole: func(tenantID, verticalID, principalID string) (kernel.Role, bool) {
			if principalID == "global-viewer" {
				return kernel.RoleViewer, true
			}
			return kernel.RoleOperator, true
		},
		Clock: clock,
	})
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	return db, kr, store
}

func TestSessionStoreEncryptedPersistenceRestartAndAADSwapTamper(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "sessions.db")
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	db, kr, store := newTestSessionEnv(t, dbPath, masterKey, nil)
	owner := kernel.Principal{ID: "uid:1000", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}

	sess, err := store.CreateSession(ctx, owner, kernel.CreateSessionInput{
		TenantID: "acme", VerticalID: "sentinel", Title: "Incident #42", MaxTurns: 3, TTL: time.Hour,
	})
	if err != nil || sess.Status != kernel.SessionStatusOpen || sess.NextSeq != 1 {
		t.Fatalf("CreateSession failed: sess=%+v err=%v", sess, err)
	}

	const secretText = "Bearer super-secret-jwt-token-xyz98765"
	const plainNote = "classified-incident-analysis-alpha-77"
	t1, err := store.AppendTurn(ctx, owner, kernel.AppendTurnInput{
		SessionID: sess.SessionID, Kind: kernel.TurnKindUser,
		Content: plainNote + " auth=" + secretText,
	})
	if err != nil || t1.TurnSeq != 1 || strings.Contains(t1.Content, "super-secret-jwt-token-xyz98765") {
		t.Fatalf("AppendTurn #1 failed or failed redaction: turn=%+v err=%v", t1, err)
	}
	if _, err := store.AppendTurn(ctx, owner, kernel.AppendTurnInput{
		SessionID: sess.SessionID, Kind: kernel.TurnKindAssistant, Content: "second-turn-body", AuthorOverride: "assistant",
	}); err != nil {
		t.Fatalf("AppendTurn #2: %v", err)
	}

	// Verify raw plaintext and secret NEVER appear anywhere in SQLite file on disk!
	kr.Close()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	rawDB, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawDB, []byte(plainNote)) || bytes.Contains(rawDB, []byte("super-secret-jwt-token-xyz98765")) {
		t.Fatal("SECURITY LEAK: session turn plaintext or secret found unencrypted in SQLite file")
	}

	// Reopen DB and verify decrypted turns survive restart cleanly.
	db2, kr2, store2 := newTestSessionEnv(t, dbPath, masterKey, nil)
	defer func() { kr2.Close(); _ = db2.Close() }()

	loaded, err := store2.GetSession(ctx, owner, sess.SessionID, 10)
	if err != nil || len(loaded.Turns) != 2 || !strings.Contains(loaded.Turns[0].Content, plainNote) {
		t.Fatalf("GetSession after restart failed: loaded=%+v err=%v", loaded, err)
	}

	// Verify max_turns=3 sliding window pruning (append turns 3 and 4 -> seq 1 pruned).
	for _, msg := range []string{"turn-3", "turn-4"} {
		if _, err := store2.AppendTurn(ctx, owner, kernel.AppendTurnInput{
			SessionID: sess.SessionID, Kind: kernel.TurnKindUser, Content: msg,
		}); err != nil {
			t.Fatal(err)
		}
	}
	windowed, err := store2.GetSession(ctx, owner, sess.SessionID, 10)
	if err != nil || len(windowed.Turns) != 3 || windowed.Turns[0].TurnSeq != 2 || windowed.Turns[2].TurnSeq != 4 {
		t.Fatalf("max_turns=3 window pruning failed: turns=%+v err=%v", windowed.Turns, err)
	}

	// Adversarial AAD test: swap ciphertexts between turn_seq 2 and 3 -> GCM auth MUST fail!
	var ct2, ct3 []byte
	_ = db2.SQL().QueryRowContext(ctx, `SELECT content_ciphertext FROM session_turns WHERE session_id=? AND turn_seq=2`, sess.SessionID).Scan(&ct2)
	_ = db2.SQL().QueryRowContext(ctx, `SELECT content_ciphertext FROM session_turns WHERE session_id=? AND turn_seq=3`, sess.SessionID).Scan(&ct3)
	if _, err := db2.SQL().ExecContext(ctx, `UPDATE session_turns SET content_ciphertext=? WHERE session_id=? AND turn_seq=2`, ct3, sess.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := store2.GetSession(ctx, owner, sess.SessionID, 10); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("expected ErrCryptoFailure after turn_seq ciphertext swap (AAD binding), got %v", err)
	}
}

func TestSessionStoreMultiUserACLOptimisticConflictTTLAndClose(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "acl.db")
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	db, kr, store := newTestSessionEnv(t, dbPath, masterKey, func() time.Time { return now })
	defer func() { kr.Close(); _ = db.Close() }()

	owner := kernel.Principal{ID: "uid:1000", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	collab := kernel.Principal{ID: "uid:1001", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	observer := kernel.Principal{ID: "uid:1002", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	uninvited := kernel.Principal{ID: "uid:1003", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	otherTenant := kernel.Principal{ID: "uid:9999", TenantID: "globex", VerticalID: "sentinel", Role: kernel.RoleSecurityAdmin, AuthMethod: "mtls"}

	sess, err := store.CreateSession(ctx, owner, kernel.CreateSessionInput{
		TenantID: "acme", VerticalID: "sentinel", Title: "Collab War Room", TTL: 10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Share with collaborator and observer.
	if _, err := store.ShareSession(ctx, owner, kernel.ShareSessionInput{
		SessionID: sess.SessionID, TargetPrincipal: collab.ID, AccessLevel: kernel.SessionAccessCollaborator,
	}); err != nil {
		t.Fatalf("ShareSession collaborator: %v", err)
	}
	if _, err := store.ShareSession(ctx, owner, kernel.ShareSessionInput{
		SessionID: sess.SessionID, TargetPrincipal: observer.ID, AccessLevel: kernel.SessionAccessObserver,
	}); err != nil {
		t.Fatalf("ShareSession observer: %v", err)
	}

	// Global viewer CANNOT be granted collaborator, CAN be granted observer!
	if _, err := store.ShareSession(ctx, owner, kernel.ShareSessionInput{
		SessionID: sess.SessionID, TargetPrincipal: "global-viewer", AccessLevel: kernel.SessionAccessCollaborator,
	}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("global viewer granted collaborator must fail with ErrPermissionDenied, got %v", err)
	}
	if _, err := store.ShareSession(ctx, owner, kernel.ShareSessionInput{
		SessionID: sess.SessionID, TargetPrincipal: "global-viewer", AccessLevel: kernel.SessionAccessObserver,
	}); err != nil {
		t.Fatalf("global viewer granted observer must succeed, got %v", err)
	}

	// Cross-tenant share rejected fail-closed!
	if _, err := store.ShareSession(ctx, owner, kernel.ShareSessionInput{
		SessionID: sess.SessionID, TargetPrincipal: "bob", TargetTenantID: "globex", AccessLevel: kernel.SessionAccessObserver,
	}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("cross-tenant ShareSession must fail with ErrPermissionDenied, got %v", err)
	}

	// Both owner and collaborator append turns with optimistic expected_seq!
	seq1 := uint64(1)
	if _, err := store.AppendTurn(ctx, owner, kernel.AppendTurnInput{
		SessionID: sess.SessionID, Kind: kernel.TurnKindUser, Content: "owner-msg", ExpectedSeq: &seq1,
	}); err != nil {
		t.Fatalf("owner AppendTurn seq=1: %v", err)
	}
	// Stale expected_seq=1 MUST fail with ErrSessionConflict!
	if _, err := store.AppendTurn(ctx, collab, kernel.AppendTurnInput{
		SessionID: sess.SessionID, Kind: kernel.TurnKindHandoff, Content: "stale-conflict", ExpectedSeq: &seq1,
	}); !errors.Is(err, kernel.ErrSessionConflict) {
		t.Fatalf("stale expected_seq must return ErrSessionConflict, got %v", err)
	}
	seq2 := uint64(2)
	if _, err := store.AppendTurn(ctx, collab, kernel.AppendTurnInput{
		SessionID: sess.SessionID, Kind: kernel.TurnKindHandoff, Content: "collab-handoff", ExpectedSeq: &seq2,
	}); err != nil {
		t.Fatalf("collab AppendTurn seq=2: %v", err)
	}

	// Observer can read, MUST be rejected with ErrDenied on write!
	obsView, err := store.GetSession(ctx, observer, sess.SessionID, 10)
	if err != nil || len(obsView.Turns) != 2 {
		t.Fatalf("observer GetSession failed: turns=%d err=%v", len(obsView.Turns), err)
	}
	if _, err := store.AppendTurn(ctx, observer, kernel.AppendTurnInput{
		SessionID: sess.SessionID, Kind: kernel.TurnKindUser, Content: "observer-write-attempt",
	}); !errors.Is(err, kernel.ErrDenied) {
		t.Fatalf("observer AppendTurn must return ErrDenied, got %v", err)
	}

	// Uninvited & cross-tenant users rejected on GetSession!
	if _, err := store.GetSession(ctx, uninvited, sess.SessionID, 10); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("uninvited GetSession must fail with ErrPermissionDenied, got %v", err)
	}
	if _, err := store.GetSession(ctx, otherTenant, sess.SessionID, 10); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("cross-tenant GetSession must fail with ErrPermissionDenied, got %v", err)
	}

	// Revoke collaborator -> loses access immediately!
	if err := store.RevokeParticipant(ctx, owner, kernel.RevokeParticipantInput{
		SessionID: sess.SessionID, TargetPrincipal: collab.ID,
	}); err != nil {
		t.Fatalf("RevokeParticipant: %v", err)
	}
	if _, err := store.GetSession(ctx, collab, sess.SessionID, 10); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("revoked collaborator must fail GetSession immediately, got %v", err)
	}

	// CloseSession rejects further writes with ErrSessionClosed!
	if _, err := store.CloseSession(ctx, owner, sess.SessionID); err != nil {
		t.Fatalf("CloseSession: %v", err)
	}
	if _, err := store.AppendTurn(ctx, owner, kernel.AppendTurnInput{
		SessionID: sess.SessionID, Kind: kernel.TurnKindUser, Content: "after-close",
	}); !errors.Is(err, kernel.ErrSessionClosed) {
		t.Fatalf("AppendTurn on closed session must return ErrSessionClosed, got %v", err)
	}

	// TTL expiry test on a second session.
	expSess, err := store.CreateSession(ctx, owner, kernel.CreateSessionInput{
		TenantID: "acme", VerticalID: "sentinel", Title: "Short TTL", TTL: 2 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(3 * time.Minute)
	if _, err := store.AppendTurn(ctx, owner, kernel.AppendTurnInput{
		SessionID: expSess.SessionID, Kind: kernel.TurnKindUser, Content: "after-ttl",
	}); !errors.Is(err, kernel.ErrSessionExpired) {
		t.Fatalf("AppendTurn on expired session must return ErrSessionExpired, got %v", err)
	}
}
