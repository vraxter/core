package crypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/vraxter/core/pkg/kernel"
)

// CanonicalizeJSON transforms valid JSON into RFC 8785 (JCS) deterministic
// canonical JSON bytes suitable for cross-platform SHA-256 hashing.
func CanonicalizeJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidInput, "CanonicalizeJSON", "invalid JSON input")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, kernel.WrapError(kernel.ErrInvalidInput, "CanonicalizeJSON", "unexpected trailing JSON data")
	}

	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CanonicalMarshal marshals v to JSON and canonicalizes it per RFC 8785 (JCS).
func CanonicalMarshal(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidInput, "CanonicalMarshal", "marshal failed")
	}
	return CanonicalizeJSON(raw)
}

// CanonicalSHA256Hex returns the lowercase hex SHA-256 digest of RFC 8785
// canonicalized JSON bytes.
func CanonicalSHA256Hex(raw []byte) (string, error) {
	canon, err := CanonicalizeJSON(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// CanonicalHashValue marshals v to JCS canonical JSON and returns its SHA-256 hex digest.
func CanonicalHashValue(v any) (string, error) {
	canon, err := CanonicalMarshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case string:
		writeJCSString(buf, val)
		return nil
	case json.Number:
		return writeJCSNumber(buf, val)
	case int64:
		buf.WriteString(strconv.FormatInt(val, 10))
		return nil
	case uint64:
		buf.WriteString(strconv.FormatUint(val, 10))
		return nil
	case float64:
		return writeJCSFloat(buf, val)
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return lessUTF16(keys[i], keys[j])
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		return kernel.WrapError(kernel.ErrInvalidInput, "writeCanonicalValue", fmt.Sprintf("unsupported JSON value type %T", v))
	}
}

func writeJCSNumber(buf *bytes.Buffer, n json.Number) error {
	raw := string(n)
	// Preserve exact 64-bit integer precision (e.g. int64 UnixNano timestamps)
	// without lossy IEEE-754 float64 rounding above 2^53. All int64/uint64 values
	// have magnitude < 1e21 so exact decimal serialization stays canonical.
	if !strings.ContainsAny(raw, ".eE") && raw != "-0" {
		if i64, err := strconv.ParseInt(raw, 10, 64); err == nil {
			buf.WriteString(strconv.FormatInt(i64, 10))
			return nil
		}
		if u64, err := strconv.ParseUint(raw, 10, 64); err == nil {
			buf.WriteString(strconv.FormatUint(u64, 10))
			return nil
		}
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return kernel.WrapError(kernel.ErrInvalidInput, "writeJCSNumber", "invalid JSON number")
	}
	return writeJCSFloat(buf, f)
}

// writeJCSFloat implements ES6/RFC 8785 deterministic IEEE-754 formatting.
func writeJCSFloat(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return kernel.WrapError(kernel.ErrInvalidInput, "writeJCSFloat", "NaN and Infinity are forbidden in JCS")
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	abs := math.Abs(f)
	if abs >= 1e-6 && abs < 1e21 {
		buf.WriteString(strconv.FormatFloat(f, 'f', -1, 64))
		return nil
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	// RFC 8785 / ES6 strips leading zero in two-digit exponents (e.g. e+05 -> e+5).
	idx := bytes.IndexByte([]byte(s), 'e')
	if idx > 0 && idx+2 < len(s) {
		mantissa := s[:idx]
		sign := s[idx+1]
		expDigits := s[idx+2:]
		for len(expDigits) > 1 && expDigits[0] == '0' {
			expDigits = expDigits[1:]
		}
		buf.WriteString(mantissa)
		buf.WriteByte('e')
		buf.WriteByte(sign)
		buf.WriteString(expDigits)
		return nil
	}
	buf.WriteString(s)
	return nil
}

// writeJCSString implements RFC 8785 Section 3.2.2.2 string serialization.
func writeJCSString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// lessUTF16 compares two strings by UTF-16 code unit order as required by RFC 8785 Section 3.2.3.
func lessUTF16(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}
