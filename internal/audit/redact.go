// Package audit implements the single fail-closed forensic AuditLedger backed
// by dual sinks (SQLite WAL + rotating fsynced JSONL), Ed25519 hash-chain
// signatures, dual-layer secret redaction, and offline cryptographic verification.
package audit

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

const redactedToken = "[REDACTED]"

// basicAuthPattern matches HTTP Basic credentials either preceded by an
// Authorization/Proxy-Authorization header (always redacted fail-closed) or
// standalone "Basic <token>" where the token is verified as Base64-encoded
// "user:pass" credentials so ordinary English prose like "Basic Application"
// is never over-redacted.
var basicAuthPattern = regexp.MustCompile(`(?i)((?:(?:proxy-)?authorization\s*:\s*)?)\b(basic\s+)([A-Za-z0-9+/]+=*)`)

// Redactor scrubs known secret patterns, sensitive JSON keys, and dynamically
// registered live secret values so plaintext credentials never reach audit logs.
type Redactor struct {
	mu            sync.RWMutex
	patterns      []*regexp.Regexp
	activeSecrets map[string]int
}

// NewRedactor initializes a standalone Redactor instance (zero global state).
func NewRedactor() *Redactor {
	rawPatterns := []string{
		`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`,
		`(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*`,
		`\bsk-ant-[A-Za-z0-9\-_]{16,}\b`,
		`\bsk-(?:proj-)?[A-Za-z0-9\-_]{16,}\b`,
		`\bAIza[0-9A-Za-z\-_]{20,}\b`,
		`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`,
		`\bgithub_pat_[A-Za-z0-9_]{20,}\b`,
		`\bAKIA[0-9A-Z]{16}\b`,
		`\bxox[baprs]-[0-9A-Za-z\-]{10,}\b`,
		`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`,
		`([a-zA-Z][a-zA-Z0-9+.-]*://)([^:@/\s]+):([^@/\s]+)@`,
	}
	compiled := make([]*regexp.Regexp, 0, len(rawPatterns))
	for _, p := range rawPatterns {
		compiled = append(compiled, regexp.MustCompile(p))
	}
	return &Redactor{
		patterns:      compiled,
		activeSecrets: make(map[string]int),
	}
}

// RegisterSecret registers an active plaintext secret (e.g. from SecretBroker)
// so exact and base64-encoded occurrences are scrubbed even without known prefixes.
func (r *Redactor) RegisterSecret(secret string) {
	if r == nil || len(secret) < 4 {
		return
	}
	r.mu.Lock()
	r.activeSecrets[secret]++
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	if len(b64) >= 6 {
		r.activeSecrets[b64]++
	}
	r.mu.Unlock()
}

// UnregisterSecret decrements the active reference count for a registered secret.
func (r *Redactor) UnregisterSecret(secret string) {
	if r == nil || len(secret) < 4 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	decrementSecret(r.activeSecrets, secret)
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	if len(b64) >= 6 {
		decrementSecret(r.activeSecrets, b64)
	}
}

func decrementSecret(m map[string]int, key string) {
	if count := m[key]; count <= 1 {
		delete(m, key)
	} else {
		m[key] = count - 1
	}
}

// RedactString scrubs all active literal secrets and recognized secret patterns.
func (r *Redactor) RedactString(s string) string {
	if r == nil || s == "" {
		return s
	}
	out := s
	for _, secret := range r.snapshotSecrets() {
		if strings.Contains(out, secret) {
			out = strings.ReplaceAll(out, secret, redactedToken)
		}
	}
	for i, re := range r.patterns {
		switch i {
		case 1: // Bearer preserves prefix
			out = re.ReplaceAllString(out, "${1}"+redactedToken)
		case len(r.patterns) - 1: // URL userinfo preserves scheme
			out = re.ReplaceAllString(out, "${1}"+redactedToken+"@")
		default:
			out = re.ReplaceAllString(out, redactedToken)
		}
	}
	out = redactBasicAuth(out)
	return out
}

func redactBasicAuth(s string) string {
	matches := basicAuthPattern.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, m := range matches {
		b.WriteString(s[last:m[0]])
		authHeader := s[m[2]:m[3]]
		basicPrefix := s[m[4]:m[5]]
		token := s[m[6]:m[7]]
		if authHeader != "" || isBasicAuthCredentialToken(token) {
			b.WriteString(authHeader)
			b.WriteString(basicPrefix)
			b.WriteString(redactedToken)
		} else {
			b.WriteString(s[m[0]:m[1]])
		}
		last = m[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// isBasicAuthCredentialToken returns true iff token decodes as valid Base64
// into printable UTF-8 containing a ":" separator (RFC 7617 userid:password).
func isBasicAuthCredentialToken(token string) bool {
	if len(token) < 4 {
		return false
	}
	var decoded []byte
	var err error
	if strings.ContainsRune(token, '=') {
		decoded, err = base64.StdEncoding.DecodeString(token)
	} else {
		decoded, err = base64.RawStdEncoding.DecodeString(token)
	}
	if err != nil || len(decoded) < 3 || !utf8.Valid(decoded) {
		return false
	}
	colonIdx := strings.IndexByte(string(decoded), ':')
	if colonIdx <= 0 {
		return false
	}
	for _, r := range string(decoded) {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// RedactJSON recursively redacts sensitive object keys and string values while
// preserving valid JSON structure.
func (r *Redactor) RedactJSON(raw json.RawMessage) json.RawMessage {
	if r == nil || len(raw) == 0 {
		return nil
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		safe, mErr := json.Marshal(r.RedactString(string(raw)))
		if mErr != nil {
			return json.RawMessage(`"[REDACTED]"`)
		}
		return safe
	}
	cleaned := r.redactValue(parsed)
	out, err := json.Marshal(cleaned)
	if err != nil {
		return json.RawMessage(`"[REDACTED]"`)
	}
	return out
}

func (r *Redactor) redactValue(v any) any {
	switch val := v.(type) {
	case string:
		return r.RedactString(val)
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = r.redactValue(elem)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, elem := range val {
			if isSensitiveJSONKey(k) {
				out[k] = redactedToken
				continue
			}
			out[k] = r.redactValue(elem)
		}
		return out
	default:
		return v
	}
}

func (r *Redactor) snapshotSecrets() []string {
	r.mu.RLock()
	if len(r.activeSecrets) == 0 {
		r.mu.RUnlock()
		return nil
	}
	secrets := make([]string, 0, len(r.activeSecrets))
	for s := range r.activeSecrets {
		secrets = append(secrets, s)
	}
	r.mu.RUnlock()
	// Longest-first replacement prevents partial leaks when one secret embeds another.
	sort.Slice(secrets, func(i, j int) bool {
		if len(secrets[i]) != len(secrets[j]) {
			return len(secrets[i]) > len(secrets[j])
		}
		return secrets[i] < secrets[j]
	})
	return secrets
}

func isSensitiveJSONKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, marker := range []string{
		"password", "passwd", "secret", "api_key", "apikey",
		"access_token", "refresh_token", "auth_token", "bearer",
		"private_key", "authorization", "credential", "nonce",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return lower == "token" || lower == "cookie" || lower == "x-api-key"
}
