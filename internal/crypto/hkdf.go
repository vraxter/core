package crypto

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"sync"

	"github.com/vraxter/core/pkg/kernel"
)

const (
	// MasterKeySize is the exact required length (256-bit) of the root master key.
	MasterKeySize = 32
	// SaltSize is the required length (256-bit) of the installation HKDF salt.
	SaltSize = 32

	// Strict domain-separation info labels for HKDF-SHA256 derivation.
	DomainDBFieldEncryption = "vraxter/core/v1/db-field-encryption"
	DomainAuditSigning      = "vraxter/core/v1/audit-signing"
	DomainBackupSealing     = "vraxter/core/v1/backup-sealing"
	DomainAOTCacheMAC       = "vraxter/core/v1/aot-cache-mac"
)

// KeyRing holds independent domain-separated sub-keys derived from one MasterKey.
type KeyRing struct {
	mu            sync.RWMutex
	closed        bool
	dbFieldKey    []byte
	backupSealKey []byte
	aotCacheKey   []byte
	auditSeed     []byte
	auditPriv     ed25519.PrivateKey
	auditPub      ed25519.PublicKey
}

// GenerateRandomBytes fills a slice of length n with CSPRNG bytes.
func GenerateRandomBytes(n int) ([]byte, error) {
	if n <= 0 {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "GenerateRandomBytes", "length must be positive")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "GenerateRandomBytes", "CSPRNG read failed")
	}
	return buf, nil
}

// DeriveSubKey derives a length-byte sub-key from masterKey and salt bound to a
// non-empty domain info label using RFC 5869 HKDF-SHA256.
func DeriveSubKey(masterKey, salt []byte, domain string, length int) ([]byte, error) {
	if len(masterKey) != MasterKeySize {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "DeriveSubKey", "master key must be exactly 32 bytes")
	}
	if len(salt) != SaltSize {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "DeriveSubKey", "salt must be exactly 32 bytes")
	}
	if domain == "" || length <= 0 {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "DeriveSubKey", "domain and positive length are required")
	}
	derived, err := hkdf.Key(sha256.New, masterKey, salt, domain, length)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "DeriveSubKey", "hkdf derivation failed")
	}
	return derived, nil
}

// NewKeyRing derives all kernel sub-keys from masterKey and salt with strict
// domain separation. Call Close when the kernel shuts down to zeroize key material.
func NewKeyRing(masterKey, salt []byte) (*KeyRing, error) {
	dbKey, err := DeriveSubKey(masterKey, salt, DomainDBFieldEncryption, 32)
	if err != nil {
		return nil, err
	}
	auditSeed, err := DeriveSubKey(masterKey, salt, DomainAuditSigning, ed25519.SeedSize)
	if err != nil {
		Zeroize(dbKey)
		return nil, err
	}
	backupKey, err := DeriveSubKey(masterKey, salt, DomainBackupSealing, 32)
	if err != nil {
		Zeroize(dbKey)
		Zeroize(auditSeed)
		return nil, err
	}
	aotKey, err := DeriveSubKey(masterKey, salt, DomainAOTCacheMAC, 32)
	if err != nil {
		Zeroize(dbKey)
		Zeroize(auditSeed)
		Zeroize(backupKey)
		return nil, err
	}

	auditPriv := ed25519.NewKeyFromSeed(auditSeed)
	auditPub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(auditPub, auditPriv.Public().(ed25519.PublicKey))

	return &KeyRing{
		dbFieldKey:    dbKey,
		backupSealKey: backupKey,
		aotCacheKey:   aotKey,
		auditSeed:     auditSeed,
		auditPriv:     auditPriv,
		auditPub:      auditPub,
	}, nil
}

// DBFieldAEAD constructs an AES-256-GCM cipher using the db-field-encryption sub-key.
func (kr *KeyRing) DBFieldAEAD() (*AEAD, error) {
	if kr == nil {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "KeyRing.DBFieldAEAD", "keyring is closed")
	}
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	if kr.closed {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "KeyRing.DBFieldAEAD", "keyring is closed")
	}
	return NewAEAD(kr.dbFieldKey)
}

// BackupSealAEAD constructs an AES-256-GCM cipher using the backup-sealing sub-key.
func (kr *KeyRing) BackupSealAEAD() (*AEAD, error) {
	if kr == nil {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "KeyRing.BackupSealAEAD", "keyring is closed")
	}
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	if kr.closed {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "KeyRing.BackupSealAEAD", "keyring is closed")
	}
	return NewAEAD(kr.backupSealKey)
}

// AuditSigningKey returns a defensive copy of the Ed25519 audit signing key,
// or nil if the KeyRing has been closed and zeroized.
func (kr *KeyRing) AuditSigningKey() ed25519.PrivateKey {
	if kr == nil {
		return nil
	}
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	if kr.closed {
		return nil
	}
	cp := make(ed25519.PrivateKey, len(kr.auditPriv))
	copy(cp, kr.auditPriv)
	return cp
}

// AuditPublicKey returns a copy of the Ed25519 public key for offline audit verification.
func (kr *KeyRing) AuditPublicKey() ed25519.PublicKey {
	if kr == nil {
		return nil
	}
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	cp := make(ed25519.PublicKey, len(kr.auditPub))
	copy(cp, kr.auditPub)
	return cp
}

// AOTCacheMACKey returns a defensive copy of the HKDF-derived 32-byte MAC key
// used to authenticate disk-backed Wazero AOT compilation caches.
func (kr *KeyRing) AOTCacheMACKey() ([]byte, error) {
	if kr == nil {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "KeyRing.AOTCacheMACKey", "keyring is closed")
	}
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	if kr.closed {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "KeyRing.AOTCacheMACKey", "keyring is closed")
	}
	cp := make([]byte, len(kr.aotCacheKey))
	copy(cp, kr.aotCacheKey)
	return cp, nil
}

// Close marks the KeyRing closed and scrubs all derived secret material from memory.
func (kr *KeyRing) Close() {
	if kr == nil {
		return
	}
	kr.mu.Lock()
	defer kr.mu.Unlock()
	kr.closed = true
	Zeroize(kr.dbFieldKey)
	Zeroize(kr.backupSealKey)
	Zeroize(kr.aotCacheKey)
	Zeroize(kr.auditSeed)
	Zeroize(kr.auditPriv)
}
