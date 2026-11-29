package crypto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"sync"
	"testing"

	"github.com/vraxter/core/pkg/kernel"
)

func TestHKDFAndKeyRingNegativeAndClosed(t *testing.T) {
	// GenerateRandomBytes non-positive lengths fail closed.
	for _, n := range []int{0, -1, -1024} {
		if _, err := GenerateRandomBytes(n); !errors.Is(err, kernel.ErrCryptoFailure) {
			t.Fatalf("GenerateRandomBytes(%d): expected ErrCryptoFailure, got %v", n, err)
		}
	}

	validMaster, err := GenerateRandomBytes(MasterKeySize)
	if err != nil {
		t.Fatalf("GenerateRandomBytes(master): %v", err)
	}
	validSalt, err := GenerateRandomBytes(SaltSize)
	if err != nil {
		t.Fatalf("GenerateRandomBytes(salt): %v", err)
	}

	// DeriveSubKey negative cases: bad master key size, bad/empty salt, empty domain, bad output length, HKDF max length overflow.
	deriveCases := []struct {
		name   string
		master []byte
		salt   []byte
		domain string
		length int
	}{
		{"nil_master", nil, validSalt, DomainDBFieldEncryption, 32},
		{"empty_master", []byte{}, validSalt, DomainDBFieldEncryption, 32},
		{"short_master_16", validMaster[:16], validSalt, DomainDBFieldEncryption, 32},
		{"short_master_31", validMaster[:31], validSalt, DomainDBFieldEncryption, 32},
		{"long_master_33", append(append([]byte(nil), validMaster...), 0x01), validSalt, DomainDBFieldEncryption, 32},
		{"nil_salt", validMaster, nil, DomainDBFieldEncryption, 32},
		{"empty_salt", validMaster, []byte{}, DomainDBFieldEncryption, 32},
		{"short_salt_16", validMaster, validSalt[:16], DomainDBFieldEncryption, 32},
		{"short_salt_31", validMaster, validSalt[:31], DomainDBFieldEncryption, 32},
		{"long_salt_33", validMaster, append(append([]byte(nil), validSalt...), 0x02), DomainDBFieldEncryption, 32},
		{"empty_domain", validMaster, validSalt, "", 32},
		{"zero_length", validMaster, validSalt, DomainDBFieldEncryption, 0},
		{"negative_length", validMaster, validSalt, DomainDBFieldEncryption, -16},
		{"hkdf_length_overflow", validMaster, validSalt, DomainDBFieldEncryption, 255*32 + 1},
	}
	for _, tc := range deriveCases {
		t.Run("DeriveSubKey_"+tc.name, func(t *testing.T) {
			if _, err := DeriveSubKey(tc.master, tc.salt, tc.domain, tc.length); !errors.Is(err, kernel.ErrCryptoFailure) {
				t.Fatalf("expected ErrCryptoFailure, got %v", err)
			}
		})
	}

	// NewKeyRing invalid master key / empty or short salt.
	ringCases := []struct {
		name   string
		master []byte
		salt   []byte
	}{
		{"nil_master", nil, validSalt},
		{"short_master", validMaster[:16], validSalt},
		{"long_master", make([]byte, 64), validSalt},
		{"nil_salt", validMaster, nil},
		{"empty_salt", validMaster, []byte{}},
		{"short_salt", validMaster, validSalt[:8]},
		{"long_salt", validMaster, make([]byte, 33)},
	}
	for _, tc := range ringCases {
		t.Run("NewKeyRing_"+tc.name, func(t *testing.T) {
			if _, err := NewKeyRing(tc.master, tc.salt); !errors.Is(err, kernel.ErrCryptoFailure) {
				t.Fatalf("expected ErrCryptoFailure, got %v", err)
			}
		})
	}

	// Closing a nil KeyRing must be a safe no-op.
	var nilKR *KeyRing
	nilKR.Close()

	// Closed KeyRing scrubs all secret material so pre-close ciphertexts and signatures cannot be produced or opened.
	kr, err := NewKeyRing(validMaster, validSalt)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	aad := []byte("table|col|row-1|v1")
	dbAEADBefore, err := kr.DBFieldAEAD()
	if err != nil {
		t.Fatalf("DBFieldAEAD: %v", err)
	}
	sealedDB, err := dbAEADBefore.Seal([]byte("db-secret"), aad)
	if err != nil {
		t.Fatalf("db Seal: %v", err)
	}

	backupAEADBefore, err := kr.BackupSealAEAD()
	if err != nil {
		t.Fatalf("BackupSealAEAD: %v", err)
	}
	sealedBackup, err := backupAEADBefore.Seal([]byte("backup-secret"), aad)
	if err != nil {
		t.Fatalf("backup Seal: %v", err)
	}

	pubBefore := kr.AuditPublicKey()
	privCopy := kr.AuditSigningKey()
	// Mutating defensive copies must not affect internal KeyRing state.
	for i := range privCopy {
		privCopy[i] ^= 0xFF
	}
	msg := []byte("forensic-hash-001")
	validSig, err := SignEd25519(kr.AuditSigningKey(), msg)
	if err != nil || !VerifyEd25519(pubBefore, msg, validSig) {
		t.Fatalf("defensive copy mutation affected KeyRing signing key: err=%v", err)
	}

	kr.Close()
	kr.Close() // idempotent double close

	for name, buf := range map[string][]byte{
		"dbFieldKey":    kr.dbFieldKey,
		"backupSealKey": kr.backupSealKey,
		"auditSeed":     kr.auditSeed,
		"auditPriv":     kr.auditPriv,
	} {
		for i, b := range buf {
			if b != 0 {
				t.Fatalf("KeyRing.Close left non-zero byte in %s at index %d", name, i)
			}
		}
	}

	// Post-close KeyRing MUST fail closed with ErrCryptoFailure instead of deriving all-zero keys.
	if _, err := kr.DBFieldAEAD(); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("post-close DBFieldAEAD must fail with ErrCryptoFailure, got %v", err)
	}
	if _, err := kr.BackupSealAEAD(); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("post-close BackupSealAEAD must fail with ErrCryptoFailure, got %v", err)
	}
	if privAfter := kr.AuditSigningKey(); privAfter != nil {
		t.Fatalf("post-close AuditSigningKey must return nil, got %d bytes", len(privAfter))
	}
	_ = sealedDB
	_ = sealedBackup
	_ = pubBefore
	if nilKR.AuditPublicKey() != nil {
		t.Fatal("nil KeyRing AuditPublicKey must return nil")
	}
}

func TestJCSExactInt64AndUint64NanosecondPrecision(t *testing.T) {
	// Values above 2^53 (9007199254740992) that collapse under float64 MUST remain distinct.
	a, err := CanonicalizeJSON([]byte(`{"timestamp_ns":1795810000123456789,"seq":18446744073709551615}`))
	if err != nil {
		t.Fatalf("CanonicalizeJSON a: %v", err)
	}
	b, err := CanonicalizeJSON([]byte(`{"timestamp_ns":1795810000123456790,"seq":18446744073709551615}`))
	if err != nil {
		t.Fatalf("CanonicalizeJSON b: %v", err)
	}
	if string(a) != `{"seq":18446744073709551615,"timestamp_ns":1795810000123456789}` {
		t.Fatalf("unexpected exact int64/uint64 canonical JSON: %s", string(a))
	}
	if bytes.Equal(a, b) {
		t.Fatalf("1ns difference lost during JCS canonicalization: a=%s b=%s", a, b)
	}
	// Direct int64/uint64 path in writeCanonicalValue.
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, int64(-9223372036854775808)); err != nil || buf.String() != "-9223372036854775808" {
		t.Fatalf("direct int64 write failed: %q err=%v", buf.String(), err)
	}
	buf.Reset()
	if err := writeCanonicalValue(&buf, uint64(18446744073709551615)); err != nil || buf.String() != "18446744073709551615" {
		t.Fatalf("direct uint64 write failed: %q err=%v", buf.String(), err)
	}
}

func TestAEADNegativeBoundaries(t *testing.T) {
	// Invalid key lengths.
	for _, keyLen := range []int{0, 1, 16, 24, 31, 33, 64} {
		key := make([]byte, keyLen)
		if _, err := NewAEAD(key); !errors.Is(err, kernel.ErrCryptoFailure) {
			t.Fatalf("NewAEAD(len=%d): expected ErrCryptoFailure, got %v", keyLen, err)
		}
	}
	if _, err := NewAEAD(nil); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("NewAEAD(nil): expected ErrCryptoFailure, got %v", err)
	}

	// Nil and zero-value (uninitialized) AEAD instances fail closed.
	var nilAEAD *AEAD
	uninitAEAD := &AEAD{}
	for _, inst := range []*AEAD{nilAEAD, uninitAEAD} {
		if _, err := inst.Seal([]byte("pt"), []byte("aad")); !errors.Is(err, kernel.ErrCryptoFailure) {
			t.Fatalf("uninitialized Seal: expected ErrCryptoFailure, got %v", err)
		}
		if _, err := inst.Open(make([]byte, 64), []byte("aad")); !errors.Is(err, kernel.ErrCryptoFailure) {
			t.Fatalf("uninitialized Open: expected ErrCryptoFailure, got %v", err)
		}
	}

	key, err := GenerateRandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := NewAEAD(key)
	if err != nil {
		t.Fatal(err)
	}

	// Empty AAD slice (non-nil) fails closed on Seal and Open.
	if _, err := aead.Seal([]byte("hello"), []byte{}); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("Seal with empty AAD: expected ErrCryptoFailure, got %v", err)
	}

	aad := []byte("ctx|row|1")
	// Empty plaintext with valid AAD roundtrips cleanly.
	sealedEmpty, err := aead.Seal(nil, aad)
	if err != nil {
		t.Fatalf("Seal(empty plaintext): %v", err)
	}
	if len(sealedEmpty) != 1+12+16 {
		t.Fatalf("expected minimum envelope length 29, got %d", len(sealedEmpty))
	}
	openedEmpty, err := aead.Open(sealedEmpty, aad)
	if err != nil || len(openedEmpty) != 0 {
		t.Fatalf("Open(empty plaintext): got %q, err=%v", openedEmpty, err)
	}

	if _, err := aead.Open(sealedEmpty, []byte{}); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("Open with empty AAD: expected ErrCryptoFailure, got %v", err)
	}

	// Truncated envelopes (below minLen = 29).
	for _, truncLen := range []int{0, 1, 12, 13, 28} {
		if _, err := aead.Open(sealedEmpty[:truncLen], aad); !errors.Is(err, kernel.ErrCryptoFailure) {
			t.Fatalf("Open(truncated len=%d): expected ErrCryptoFailure, got %v", truncLen, err)
		}
	}

	// Unsupported envelope versions.
	sealed, err := aead.Seal([]byte("sensitive-payload"), aad)
	if err != nil {
		t.Fatal(err)
	}
	for _, ver := range []byte{0x00, 0x02, 0x7f, 0xff} {
		badVer := append([]byte(nil), sealed...)
		badVer[0] = ver
		if _, err := aead.Open(badVer, aad); !errors.Is(err, kernel.ErrCryptoFailure) {
			t.Fatalf("Open(version=0x%02x): expected ErrCryptoFailure, got %v", ver, err)
		}
	}

	// Tampered nonce, tampered ciphertext body, and tampered GCM tag.
	for _, pos := range []int{1, 6, 12, 13, 18, len(sealed) - 16, len(sealed) - 1} {
		mut := append([]byte(nil), sealed...)
		mut[pos] ^= 0x80
		if _, err := aead.Open(mut, aad); !errors.Is(err, kernel.ErrCryptoFailure) {
			t.Fatalf("Open(flipped byte at %d): expected ErrCryptoFailure, got %v", pos, err)
		}
	}
}

func TestEd25519AndConstantTimeNegative(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub2, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("canonical-ledger-entry")

	// SignEd25519 and SignEd25519Hex with malformed private key lengths.
	for _, badLen := range []int{0, 1, 32, 63, 65} {
		badPriv := ed25519.PrivateKey(make([]byte, badLen))
		if _, err := SignEd25519(badPriv, msg); !errors.Is(err, kernel.ErrCryptoFailure) {
			t.Fatalf("SignEd25519(len=%d): expected ErrCryptoFailure, got %v", badLen, err)
		}
		if _, err := SignEd25519Hex(badPriv, msg); !errors.Is(err, kernel.ErrCryptoFailure) {
			t.Fatalf("SignEd25519Hex(len=%d): expected ErrCryptoFailure, got %v", badLen, err)
		}
	}

	sig, err := SignEd25519(priv, msg)
	if err != nil {
		t.Fatalf("SignEd25519: %v", err)
	}
	sigHex, err := SignEd25519Hex(priv, msg)
	if err != nil {
		t.Fatalf("SignEd25519Hex: %v", err)
	}
	if sigHex != hex.EncodeToString(sig) {
		t.Fatal("SignEd25519Hex did not match hex(SignEd25519)")
	}

	// VerifyEd25519 negative cases.
	if VerifyEd25519(nil, msg, sig) {
		t.Fatal("nil pubkey must not verify")
	}
	if VerifyEd25519(pub[:31], msg, sig) {
		t.Fatal("short pubkey must not verify")
	}
	if VerifyEd25519(pub, msg, sig[:63]) {
		t.Fatal("short sig must not verify")
	}
	if VerifyEd25519(pub2, msg, sig) {
		t.Fatal("wrong pubkey must not verify")
	}
	if VerifyEd25519(pub, []byte("altered"), sig) {
		t.Fatal("tampered message must not verify")
	}
	badSig := append([]byte(nil), sig...)
	badSig[0] ^= 0x01
	if VerifyEd25519(pub, msg, badSig) {
		t.Fatal("tampered signature must not verify")
	}

	// VerifyEd25519Hex negative cases.
	if VerifyEd25519Hex(pub, msg, "") {
		t.Fatal("empty sigHex must fail")
	}
	if VerifyEd25519Hex(pub, msg, sigHex[:126]) {
		t.Fatal("short sigHex must fail")
	}
	if VerifyEd25519Hex(pub, msg, sigHex+"00") {
		t.Fatal("long sigHex must fail")
	}
	if VerifyEd25519Hex(pub, msg, strings.Repeat("z", ed25519.SignatureSize*2)) {
		t.Fatal("non-hex sigHex must fail")
	}
	if VerifyEd25519Hex(pub[:10], msg, sigHex) {
		t.Fatal("bad pubkey with valid sigHex must fail")
	}

	// VerifyWithTrustedKeys negative & multi-key cases.
	if VerifyWithTrustedKeys(nil, msg, sig) {
		t.Fatal("nil trusted keys must fail")
	}
	if VerifyWithTrustedKeys([]ed25519.PublicKey{}, msg, sig) {
		t.Fatal("empty trusted keys must fail")
	}
	if VerifyWithTrustedKeys([]ed25519.PublicKey{pub}, msg, sig[:10]) {
		t.Fatal("malformed sig length must fail")
	}
	if VerifyWithTrustedKeys([]ed25519.PublicKey{ed25519.PublicKey("short"), pub2}, msg, sig) {
		t.Fatal("untrusted keys must fail")
	}
	if !VerifyWithTrustedKeys([]ed25519.PublicKey{ed25519.PublicKey("short"), pub2, pub}, msg, sig) {
		t.Fatal("signature matching one trusted key must verify")
	}
	if VerifyWithTrustedKeys([]ed25519.PublicKey{pub2, pub}, []byte("tampered"), sig) {
		t.Fatal("tampered message must fail across all trusted keys")
	}

	// ConstantTimeEqual boundary and mismatch cases.
	if !ConstantTimeEqual([]byte("abc123"), []byte("abc123")) {
		t.Fatal("identical slices must be equal")
	}
	if !ConstantTimeEqual(nil, []byte{}) {
		t.Fatal("empty slices of length 0 must be equal")
	}
	if ConstantTimeEqual([]byte("abc"), []byte("abcd")) {
		t.Fatal("length mismatch must return false")
	}
	if ConstantTimeEqual([]byte("abc"), nil) {
		t.Fatal("non-empty vs nil must return false")
	}
	if ConstantTimeEqual([]byte("abc123"), []byte("abc124")) {
		t.Fatal("differing same-length slices must return false")
	}
}

func TestZeroizeEmptyAndNil(t *testing.T) {
	Zeroize(nil)
	Zeroize([]byte{})

	buf := []byte{0xde, 0xad, 0xbe, 0xef}
	Zeroize(buf)
	if !bytes.Equal(buf, []byte{0, 0, 0, 0}) {
		t.Fatalf("Zeroize did not scrub buffer: %x", buf)
	}
}

func TestRFC8785CanonicalizationAdversarial(t *testing.T) {
	// Invalid JSON, trailing data, and overflowing JSON numbers.
	invalidInputs := []struct {
		name string
		raw  []byte
	}{
		{"empty", []byte("")},
		{"whitespace_only", []byte("   \n\t ")},
		{"unclosed_object", []byte(`{"a":1`)},
		{"trailing_comma", []byte(`[1,2,]`)},
		{"unquoted_key", []byte(`{a:1}`)},
		{"bare_nan", []byte(`NaN`)},
		{"bare_inf", []byte(`Infinity`)},
		{"raw_invalid_utf8_token", []byte{0xff, 0xfe}},
		{"trailing_object", []byte(`{"a":1}{"b":2}`)},
		{"trailing_garbage", []byte(`{"a":1} trailing`)},
		{"overflow_positive_number", []byte(`{"x":1e400}`)},
		{"overflow_negative_number", []byte(`{"x":-1e400}`)},
		{"overflow_inside_array", []byte(`[1, 2, 1e400]`)},
	}
	for _, tc := range invalidInputs {
		t.Run("CanonicalizeJSON_"+tc.name, func(t *testing.T) {
			if _, err := CanonicalizeJSON(tc.raw); !errors.Is(err, kernel.ErrInvalidInput) {
				t.Fatalf("CanonicalizeJSON(%q): expected ErrInvalidInput, got %v", tc.raw, err)
			}
			if _, err := CanonicalSHA256Hex(tc.raw); !errors.Is(err, kernel.ErrInvalidInput) {
				t.Fatalf("CanonicalSHA256Hex(%q): expected ErrInvalidInput, got %v", tc.raw, err)
			}
		})
	}

	// CanonicalMarshal & CanonicalHashValue valid + unmarshalable inputs.
	type sample struct {
		Z float64        `json:"z"`
		A []any          `json:"a"`
		M map[string]any `json:"m"`
	}
	v := sample{
		Z: 0,
		A: []any{nil, false, true, "hi"},
		M: map[string]any{"b": 2, "a": 1},
	}
	marshaled, err := CanonicalMarshal(v)
	if err != nil {
		t.Fatalf("CanonicalMarshal: %v", err)
	}
	want := `{"a":[null,false,true,"hi"],"m":{"a":1,"b":2},"z":0}`
	if string(marshaled) != want {
		t.Fatalf("CanonicalMarshal mismatch:\ngot:  %s\nwant: %s", marshaled, want)
	}
	hashVal, err := CanonicalHashValue(v)
	if err != nil {
		t.Fatalf("CanonicalHashValue: %v", err)
	}
	hashRaw, err := CanonicalSHA256Hex(marshaled)
	if err != nil {
		t.Fatalf("CanonicalSHA256Hex: %v", err)
	}
	if hashVal != hashRaw {
		t.Fatalf("CanonicalHashValue (%s) != CanonicalSHA256Hex (%s)", hashVal, hashRaw)
	}

	for _, bad := range []any{make(chan int), math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, err := CanonicalMarshal(bad); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("CanonicalMarshal(%T): expected ErrInvalidInput, got %v", bad, err)
		}
		if _, err := CanonicalHashValue(bad); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("CanonicalHashValue(%T): expected ErrInvalidInput, got %v", bad, err)
		}
	}

	// Direct internal JCS float & value boundaries (NaN, +/-Inf, -0, scientific exponents, unsupported Go types).
	for _, badFloat := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		var buf bytes.Buffer
		if err := writeJCSFloat(&buf, badFloat); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("writeJCSFloat(%v): expected ErrInvalidInput, got %v", badFloat, err)
		}
		buf.Reset()
		if err := writeCanonicalValue(&buf, badFloat); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("writeCanonicalValue(%v): expected ErrInvalidInput, got %v", badFloat, err)
		}
	}

	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, struct{}{}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("writeCanonicalValue(struct): expected ErrInvalidInput, got %v", err)
	}
	buf.Reset()
	if err := writeCanonicalValue(&buf, []any{1.5, math.NaN()}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("writeCanonicalValue([]any with NaN): expected ErrInvalidInput, got %v", err)
	}
	buf.Reset()
	if err := writeCanonicalValue(&buf, map[string]any{"ok": 1.0, "bad": math.Inf(-1)}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("writeCanonicalValue(map with -Inf): expected ErrInvalidInput, got %v", err)
	}

	floatCases := []struct {
		in   float64
		want string
	}{
		{0, "0"},
		{math.Copysign(0, -1), "0"},
		{1e-6, "0.000001"},
		{1e-7, "1e-7"},
		{-1.5e-7, "-1.5e-7"},
		{1e-10, "1e-10"},
		{1e20, "100000000000000000000"},
		{1e21, "1e+21"},
		{-1.25e25, "-1.25e+25"},
		{3.5, "3.5"},
	}
	for _, tc := range floatCases {
		buf.Reset()
		if err := writeCanonicalValue(&buf, tc.in); err != nil {
			t.Fatalf("writeCanonicalValue(%g): %v", tc.in, err)
		}
		if buf.String() != tc.want {
			t.Fatalf("writeJCSFloat(%g): got %q, want %q", tc.in, buf.String(), tc.want)
		}
	}

	// RFC 8785 Section 3.2.2.2 string escapes (quotes, backslash, control chars).
	rawEscaped, err := json.Marshal(map[string]string{
		"s": "q\"bs\\b\bf\fn\nr\rt\tc0\x00c1\x01c1f\x1f",
	})
	if err != nil {
		t.Fatal(err)
	}
	canonEscaped, err := CanonicalizeJSON(rawEscaped)
	if err != nil {
		t.Fatalf("CanonicalizeJSON(escapes): %v", err)
	}
	wantEscaped := `{"s":"q\"bs\\b\bf\fn\nr\rt\tc0\u0000c1\u0001c1f\u001f"}`
	if string(canonEscaped) != wantEscaped {
		t.Fatalf("string escape mismatch:\ngot:  %s\nwant: %s", canonEscaped, wantEscaped)
	}

	// RFC 8785 Section 3.2.3 UTF-16 code unit key ordering:
	// U+1F600 (surrogate 0xD83D 0xDE00) must sort BEFORE U+E000 (0xE000),
	// and prefix "a" before "ab" (and vice-versa to exercise both len branches in lessUTF16).
	utf16Input := []byte(`{"\ue000":1,"\ud83d\ude00":2,"ab":3,"a":4,"":5}`)
	utf16Canon, err := CanonicalizeJSON(utf16Input)
	if err != nil {
		t.Fatalf("CanonicalizeJSON(utf16): %v", err)
	}
	wantUTF16 := "{\"\":5,\"a\":4,\"ab\":3,\"\U0001f600\":2,\"\ue000\":1}"
	if string(utf16Canon) != wantUTF16 {
		t.Fatalf("UTF-16 ordering mismatch:\ngot:  %s\nwant: %s", utf16Canon, wantUTF16)
	}
	if !lessUTF16("a", "ab") || lessUTF16("ab", "a") || lessUTF16("a", "a") {
		t.Fatal("lessUTF16 prefix/equality invariant violated")
	}
}

func TestKeyRingConcurrentAccessWithClose(t *testing.T) {
	mk, err := GenerateRandomBytes(MasterKeySize)
	if err != nil {
		t.Fatal(err)
	}
	salt, err := GenerateRandomBytes(SaltSize)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := NewKeyRing(mk, salt)
	if err != nil {
		t.Fatal(err)
	}
	pub := kr.AuditPublicKey()
	aad := []byte("tenant|vert|row|1")

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 200; j++ {
				if aead, err := kr.DBFieldAEAD(); err == nil {
					if ct, err := aead.Seal([]byte("payload"), aad); err != nil {
						t.Errorf("valid DBFieldAEAD failed Seal: %v", err)
						return
					} else if _, err := aead.Open(ct, aad); err != nil {
						t.Errorf("valid DBFieldAEAD failed Open: %v", err)
						return
					}
				} else if !errors.Is(err, kernel.ErrCryptoFailure) {
					t.Errorf("unexpected DBFieldAEAD err: %v", err)
					return
				}
				if aead, err := kr.BackupSealAEAD(); err == nil {
					if _, err := aead.Seal([]byte("bak"), aad); err != nil {
						t.Errorf("valid BackupSealAEAD failed Seal: %v", err)
						return
					}
				} else if !errors.Is(err, kernel.ErrCryptoFailure) {
					t.Errorf("unexpected BackupSealAEAD err: %v", err)
					return
				}
				if priv := kr.AuditSigningKey(); priv != nil {
					sig, err := SignEd25519(priv, []byte("msg"))
					if err != nil || !VerifyEd25519(pub, []byte("msg"), sig) {
						t.Errorf("corrupted/torn signing key observed during concurrent Close: err=%v", err)
						return
					}
				}
				_ = kr.AuditPublicKey()
			}
		}()
	}
	close(start)
	kr.Close()
	wg.Wait()

	if _, err := kr.DBFieldAEAD(); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("post-close DBFieldAEAD expected ErrCryptoFailure, got %v", err)
	}
	if kr.AuditSigningKey() != nil {
		t.Fatal("post-close AuditSigningKey expected nil")
	}
}
