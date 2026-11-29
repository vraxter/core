package crypto

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"

	"github.com/vraxter/core/pkg/kernel"
)

// SignEd25519 signs msg using a validated 64-byte Ed25519 private key.
func SignEd25519(priv ed25519.PrivateKey, msg []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "SignEd25519", "invalid Ed25519 private key length")
	}
	return ed25519.Sign(priv, msg), nil
}

// SignEd25519Hex signs msg and returns the lowercase hex-encoded 64-byte signature.
func SignEd25519Hex(priv ed25519.PrivateKey, msg []byte) (string, error) {
	sig, err := SignEd25519(priv, msg)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sig), nil
}

// VerifyEd25519 verifies sig against pub and msg, failing closed on malformed keys/signatures.
func VerifyEd25519(pub ed25519.PublicKey, msg, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}

// VerifyEd25519Hex decodes a hex signature and verifies it against pub and msg.
func VerifyEd25519Hex(pub ed25519.PublicKey, msg []byte, sigHex string) bool {
	if len(sigHex) != ed25519.SignatureSize*2 {
		return false
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return false
	}
	return VerifyEd25519(pub, msg, sig)
}

// VerifyWithTrustedKeys checks whether sig verifies against at least one trusted public key.
func VerifyWithTrustedKeys(trusted []ed25519.PublicKey, msg, sig []byte) bool {
	if len(trusted) == 0 || len(sig) != ed25519.SignatureSize {
		return false
	}
	for _, pub := range trusted {
		if VerifyEd25519(pub, msg, sig) {
			return true
		}
	}
	return false
}

// ConstantTimeEqual compares two byte slices in constant time.
func ConstantTimeEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}
