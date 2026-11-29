// Package crypto implements the unified pure-stdlib cryptographic primitives
// for the Vraxter kernel: HKDF-SHA256 domain-separated key hierarchy,
// AES-256-GCM authenticated encryption with mandatory AAD, Ed25519 signatures,
// RFC 8785 (JCS) deterministic JSON canonicalization, and buffer zeroization.
package crypto

import "runtime"

// Zeroize overwrites sensitive byte buffers in place and retains a liveness
// barrier to discourage dead-store elimination.
func Zeroize(buf []byte) {
	if len(buf) == 0 {
		return
	}
	clear(buf)
	runtime.KeepAlive(buf)
}
