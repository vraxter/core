package crypto_test

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

func TestHKDFDomainSeparationAndKeyRingZeroize(t *testing.T) {
	master, err := crypto.GenerateRandomBytes(crypto.MasterKeySize)
	if err != nil {
		t.Fatalf("generate master key: %v", err)
	}
	salt, err := crypto.GenerateRandomBytes(crypto.SaltSize)
	if err != nil {
		t.Fatalf("generate salt: %v", err)
	}

	kDB, err := crypto.DeriveSubKey(master, salt, crypto.DomainDBFieldEncryption, 32)
	if err != nil {
		t.Fatalf("derive db key: %v", err)
	}
	kAudit, err := crypto.DeriveSubKey(master, salt, crypto.DomainAuditSigning, 32)
	if err != nil {
		t.Fatalf("derive audit key: %v", err)
	}
	kBackup, err := crypto.DeriveSubKey(master, salt, crypto.DomainBackupSealing, 32)
	if err != nil {
		t.Fatalf("derive backup key: %v", err)
	}

	if bytes.Equal(kDB, kAudit) || bytes.Equal(kDB, kBackup) || bytes.Equal(kAudit, kBackup) {
		t.Fatal("HKDF domain separation failed: derived sub-keys collided")
	}

	// Deterministic re-derivation with same master+salt.
	kDB2, err := crypto.DeriveSubKey(master, salt, crypto.DomainDBFieldEncryption, 32)
	if err != nil || !bytes.Equal(kDB, kDB2) {
		t.Fatal("HKDF derivation must be deterministic for identical inputs")
	}

	// Changing salt must yield completely independent keys.
	otherSalt, _ := crypto.GenerateRandomBytes(crypto.SaltSize)
	kDBOtherSalt, err := crypto.DeriveSubKey(master, otherSalt, crypto.DomainDBFieldEncryption, 32)
	if err != nil || bytes.Equal(kDB, kDBOtherSalt) {
		t.Fatal("different HKDF salts must produce distinct sub-keys")
	}

	// Invalid key/salt sizes fail closed.
	if _, err := crypto.DeriveSubKey(master[:16], salt, crypto.DomainDBFieldEncryption, 32); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("short master key must fail with ErrCryptoFailure, got %v", err)
	}

	kr, err := crypto.NewKeyRing(master, salt)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	dbCipher, err := kr.DBFieldAEAD()
	if err != nil {
		t.Fatalf("DBFieldAEAD: %v", err)
	}
	backupCipher, err := kr.BackupSealAEAD()
	if err != nil {
		t.Fatalf("BackupSealAEAD: %v", err)
	}

	// Adversarial: ciphertext sealed by db-field-encryption key MUST NOT decrypt under backup-sealing key.
	aad := []byte("secrets|ciphertext|row-1|1")
	sealed, err := dbCipher.Seal([]byte("super-secret"), aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := backupCipher.Open(sealed, aad); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("cross-domain key decryption must fail with ErrCryptoFailure, got %v", err)
	}

	// Zeroize scrubs buffers.
	buf := []byte("sensitive-material-1234")
	crypto.Zeroize(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("Zeroize left non-zero byte at index %d", i)
		}
	}
	kr.Close()
}

func TestAEADMandatoryAADAndTamperResistance(t *testing.T) {
	key, _ := crypto.GenerateRandomBytes(32)
	aead, err := crypto.NewAEAD(key)
	if err != nil {
		t.Fatalf("NewAEAD: %v", err)
	}

	// Empty AAD must fail closed on Seal and Open.
	if _, err := aead.Seal([]byte("data"), nil); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("Seal with empty AAD must fail with ErrCryptoFailure, got %v", err)
	}
	aad := []byte("secrets|ciphertext|default/sentinel/tok|1")
	sealed, err := aead.Seal([]byte("top-secret-token"), aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := aead.Open(sealed, nil); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("Open with empty AAD must fail with ErrCryptoFailure, got %v", err)
	}

	// Valid roundtrip.
	plain, err := aead.Open(sealed, aad)
	if err != nil || string(plain) != "top-secret-token" {
		t.Fatalf("Open failed: plain=%q err=%v", plain, err)
	}

	// Adversarial: AAD mismatch (row/column swap) must fail authentication.
	wrongAAD := []byte("secrets|ciphertext|tenant-b/sentinel/tok|1")
	if _, err := aead.Open(sealed, wrongAAD); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("Open with mismatched AAD must fail with ErrCryptoFailure, got %v", err)
	}

	// Adversarial: 1-bit flip in ciphertext fails authentication.
	corrupted := append([]byte(nil), sealed...)
	corrupted[len(corrupted)-1] ^= 0x01
	if _, err := aead.Open(corrupted, aad); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("corrupted ciphertext must fail with ErrCryptoFailure, got %v", err)
	}

	// Nonce uniqueness: sealing identical plaintext twice produces distinct ciphertexts.
	sealed2, err := aead.Seal([]byte("top-secret-token"), aad)
	if err != nil || bytes.Equal(sealed, sealed2) {
		t.Fatal("distinct Seal calls must use fresh random nonces")
	}
}

func TestEd25519SigningAndCanonicalJCS(t *testing.T) {
	master, _ := crypto.GenerateRandomBytes(32)
	salt, _ := crypto.GenerateRandomBytes(32)
	kr, err := crypto.NewKeyRing(master, salt)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	defer kr.Close()

	msg := []byte("audit-entry-hash")
	sigHex, err := crypto.SignEd25519Hex(kr.AuditSigningKey(), msg)
	if err != nil {
		t.Fatalf("SignEd25519Hex: %v", err)
	}
	if !crypto.VerifyEd25519Hex(kr.AuditPublicKey(), msg, sigHex) {
		t.Fatal("valid Ed25519 signature did not verify")
	}
	if crypto.VerifyEd25519Hex(kr.AuditPublicKey(), []byte("tampered"), sigHex) {
		t.Fatal("signature must fail on altered message")
	}
	if crypto.VerifyEd25519(ed25519.PublicKey("short"), msg, []byte("short")) {
		t.Fatal("malformed public key/sig must return false")
	}

	// RFC 8785 JCS equivalence across whitespace, key ordering, and HTML chars.
	j1 := []byte(`{ "b": 1.0, "a": "<tag>&ok", "z": -0.0, "nested": {"y": true, "x": [3, 2, 1]} }`)
	j2 := []byte(`{"nested":{"x":[3,2,1],"y":true},"z":0,"a":"<tag>&ok","b":1}`)
	c1, err := crypto.CanonicalizeJSON(j1)
	if err != nil {
		t.Fatalf("CanonicalizeJSON(j1): %v", err)
	}
	c2, err := crypto.CanonicalizeJSON(j2)
	if err != nil {
		t.Fatalf("CanonicalizeJSON(j2): %v", err)
	}
	expected := `{"a":"<tag>&ok","b":1,"nested":{"x":[3,2,1],"y":true},"z":0}`
	if string(c1) != expected || !bytes.Equal(c1, c2) {
		t.Fatalf("JCS mismatch:\nc1=%s\nc2=%s\nwant=%s", c1, c2, expected)
	}

	h1, err := crypto.CanonicalSHA256Hex(j1)
	if err != nil {
		t.Fatalf("CanonicalSHA256Hex(j1): %v", err)
	}
	h2, err := crypto.CanonicalSHA256Hex(j2)
	if err != nil {
		t.Fatalf("CanonicalSHA256Hex(j2): %v", err)
	}
	if h1 != h2 {
		t.Fatalf("canonical hashes diverged: %s vs %s", h1, h2)
	}

	// Trailing garbage rejected fail-closed.
	if _, err := crypto.CanonicalizeJSON([]byte(`{"a":1}{"b":2}`)); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("trailing JSON must fail with ErrInvalidInput, got %v", err)
	}
}
