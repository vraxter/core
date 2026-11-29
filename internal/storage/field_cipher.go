package storage

import (
	"fmt"
	"strings"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

// FieldCipher encrypts and authenticates individual database columns using
// AES-256-GCM bound to AAD "table|column|row_id|version".
type FieldCipher struct {
	aead       *crypto.AEAD
	keyVersion uint32
}

// NewFieldCipher creates a column-level cipher with a positive keyVersion.
func NewFieldCipher(aead *crypto.AEAD, keyVersion uint32) (*FieldCipher, error) {
	if aead == nil {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "NewFieldCipher", "AEAD cipher is required")
	}
	if keyVersion == 0 {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "NewFieldCipher", "keyVersion must be >= 1")
	}
	return &FieldCipher{
		aead:       aead,
		keyVersion: keyVersion,
	}, nil
}

// Encrypt seals plaintext bound to the exact table, column, rowID, and active keyVersion.
func (fc *FieldCipher) Encrypt(table, column, rowID string, plaintext []byte) ([]byte, uint32, error) {
	aad, err := buildFieldAAD(table, column, rowID, fc.keyVersion)
	if err != nil {
		return nil, 0, err
	}
	sealed, err := fc.aead.Seal(plaintext, aad)
	if err != nil {
		return nil, 0, err
	}
	return sealed, fc.keyVersion, nil
}

// Decrypt authenticates ciphertext against the exact table, column, rowID, and keyVersion.
// Moving a ciphertext between rows, columns, or tables causes authentication failure.
func (fc *FieldCipher) Decrypt(table, column, rowID string, keyVersion uint32, ciphertext []byte) ([]byte, error) {
	aad, err := buildFieldAAD(table, column, rowID, keyVersion)
	if err != nil {
		return nil, err
	}
	return fc.aead.Open(ciphertext, aad)
}

// EncryptWithAAD seals plaintext bound to an explicit caller-supplied AAD
// authenticated together with the active keyVersion ("<aad>|v<keyVersion>").
func (fc *FieldCipher) EncryptWithAAD(aad, plaintext []byte) ([]byte, uint32, error) {
	if len(aad) == 0 {
		return nil, 0, kernel.WrapError(kernel.ErrCryptoFailure, "FieldCipher.EncryptWithAAD", "mandatory AAD cannot be empty")
	}
	sealed, err := fc.aead.Seal(plaintext, versionedAAD(aad, fc.keyVersion))
	if err != nil {
		return nil, 0, err
	}
	return sealed, fc.keyVersion, nil
}

// DecryptWithAAD authenticates and opens ciphertext bound to explicit AAD and keyVersion.
func (fc *FieldCipher) DecryptWithAAD(aad []byte, keyVersion uint32, ciphertext []byte) ([]byte, error) {
	if len(aad) == 0 || keyVersion == 0 {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "FieldCipher.DecryptWithAAD", "mandatory AAD and keyVersion required")
	}
	return fc.aead.Open(ciphertext, versionedAAD(aad, keyVersion))
}

func versionedAAD(aad []byte, keyVersion uint32) []byte {
	return []byte(fmt.Sprintf("%s|v%d", string(aad), keyVersion))
}

func rejectAADDelimiter(op, field, val string) error {
	if strings.ContainsRune(val, '|') {
		return kernel.WrapError(kernel.ErrInvalidInput, op, field+" cannot contain AAD delimiter '|'")
	}
	return nil
}

func buildFieldAAD(table, column, rowID string, version uint32) ([]byte, error) {
	if table == "" || column == "" || rowID == "" || version == 0 {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "buildFieldAAD", "table, column, rowID, and version are mandatory")
	}
	if strings.ContainsRune(table, '|') || strings.ContainsRune(column, '|') || strings.ContainsRune(rowID, '|') {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "buildFieldAAD", "AAD segments cannot contain delimiter '|'")
	}
	return []byte(fmt.Sprintf("%s|%s|%s|%d", table, column, rowID, version)), nil
}
