package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"io"

	"github.com/vraxter/core/pkg/kernel"
)

const (
	aeadEnvelopeVersion byte = 0x01
	aes256KeySize            = 32
)

// AEAD wraps AES-256-GCM and enforces non-empty Additional Authenticated Data
// (AAD) on every Seal and Open call so ciphertexts cannot be transplanted
// across contexts, tables, columns, or rows.
type AEAD struct {
	gcm cipher.AEAD
}

// NewAEAD initializes an AES-256-GCM cipher from a 32-byte key.
func NewAEAD(key []byte) (*AEAD, error) {
	if len(key) != aes256KeySize {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "NewAEAD", "AES-256-GCM key must be exactly 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "NewAEAD", "failed to construct AES cipher")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "NewAEAD", "failed to construct GCM mode")
	}
	return &AEAD{gcm: gcm}, nil
}

// Seal encrypts plaintext under a fresh random 96-bit nonce and authenticates
// aad. Returns version(1) || nonce(12) || ciphertext || tag(16).
func (a *AEAD) Seal(plaintext, aad []byte) ([]byte, error) {
	if a == nil || a.gcm == nil {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "AEAD.Seal", "cipher is not initialized")
	}
	if len(aad) == 0 {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "AEAD.Seal", "non-empty AAD is mandatory")
	}
	nonceSize := a.gcm.NonceSize()
	out := make([]byte, 1+nonceSize, 1+nonceSize+len(plaintext)+a.gcm.Overhead())
	out[0] = aeadEnvelopeVersion
	nonce := out[1 : 1+nonceSize]
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "AEAD.Seal", "nonce generation failed")
	}
	out = a.gcm.Seal(out, nonce, plaintext, aad)
	return out, nil
}

// Open authenticates aad and decrypts a versioned AES-256-GCM envelope.
func (a *AEAD) Open(sealed, aad []byte) ([]byte, error) {
	if a == nil || a.gcm == nil {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "AEAD.Open", "cipher is not initialized")
	}
	if len(aad) == 0 {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "AEAD.Open", "non-empty AAD is mandatory")
	}
	nonceSize := a.gcm.NonceSize()
	minLen := 1 + nonceSize + a.gcm.Overhead()
	if len(sealed) < minLen {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "AEAD.Open", "ciphertext envelope too short")
	}
	if sealed[0] != aeadEnvelopeVersion {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "AEAD.Open", "unsupported ciphertext envelope version")
	}
	nonce := sealed[1 : 1+nonceSize]
	ciphertext := sealed[1+nonceSize:]
	plaintext, err := a.gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "AEAD.Open", "authentication failed")
	}
	return plaintext, nil
}
