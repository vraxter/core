package sandbox

import (
	"context"
	"net/netip"
	"strings"
	"sync"

	"github.com/vraxter/core/internal/audit"
	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/kernel"
)

// SecretBroker resolves skill secret_refs lazily from the multi-tenant
// encrypted SecretStore, enforces explicit target domain bindings, and
// registers live secret values with the AuditLedger Redactor so neither guest
// outputs nor audit entries can leak plaintext credentials.
type SecretBroker struct {
	store    *storage.SecretStore
	redactor *audit.Redactor
}

// NewSecretBroker constructs a SecretBroker bound to store and redactor.
func NewSecretBroker(store *storage.SecretStore, redactor *audit.Redactor) (*SecretBroker, error) {
	if store == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewSecretBroker", "SecretStore is required")
	}
	if redactor == nil {
		redactor = audit.NewRedactor()
	}
	return &SecretBroker{
		store:    store,
		redactor: redactor,
	}, nil
}

// InvocationSecrets tracks active secrets resolved during a single skill
// invocation so they stay registered in the Redactor until stdout/stderr
// scrubbing completes, then are cleanly unregistered.
type InvocationSecrets struct {
	broker     *SecretBroker
	tenantID   string
	verticalID string
	bindings   map[string]kernel.SecretBinding

	mu         sync.Mutex
	registered []string
}

// NewInvocationScope binds a single skill execution to its declared SecretRefs.
func (b *SecretBroker) NewInvocationScope(tenantID, verticalID string, bindings []kernel.SecretBinding) *InvocationSecrets {
	index := make(map[string]kernel.SecretBinding, len(bindings))
	for _, sb := range bindings {
		ref := strings.TrimSpace(sb.Ref)
		if ref != "" {
			index[ref] = sb
		}
	}
	return &InvocationSecrets{
		broker:     b,
		tenantID:   kernel.NormalizeTenantID(tenantID),
		verticalID: strings.TrimSpace(verticalID),
		bindings:   index,
	}
}

// ResolveForHTTPHeader resolves secret ref ONLY if ref is declared in the
// skill's SecretRefs AND targetHost explicitly matches the binding's
// AllowedDomains (default deny). The returned zeroize func scrubs the plaintext
// slice immediately after the HTTP header is assembled.
func (s *InvocationSecrets) ResolveForHTTPHeader(ctx context.Context, ref, targetHost string) ([]byte, func(), error) {
	binding, ok := s.bindings[strings.TrimSpace(ref)]
	if !ok {
		return nil, nil, kernel.WrapError(kernel.ErrSecretAccessDenied, "SecretBroker.ResolveForHTTPHeader", "secret_ref not declared in skill manifest: "+ref)
	}
	if !matchesSecretDomainBinding(binding.AllowedDomains, targetHost) {
		return nil, nil, kernel.WrapError(
			kernel.ErrSecretAccessDenied,
			"SecretBroker.ResolveForHTTPHeader",
			"target host "+targetHost+" is not bound to secret_ref "+ref,
		)
	}

	val, err := s.broker.store.Get(ctx, s.tenantID, s.verticalID, binding.Ref)
	if err != nil {
		return nil, nil, err
	}

	// Register in the live Redactor BEFORE outbound transmission so echoed
	// responses, stdout, stderr, and audit logs are scrubbed automatically.
	secretStr := string(val)
	s.broker.redactor.RegisterSecret(secretStr)
	s.mu.Lock()
	s.registered = append(s.registered, secretStr)
	s.mu.Unlock()

	zeroize := func() {
		crypto.Zeroize(val)
	}
	return val, zeroize, nil
}

// ScrubBytes scrubs all registered live secrets and known credential patterns
// from guest stdout/stderr/HTTP echoes.
func (s *InvocationSecrets) ScrubBytes(raw []byte) []byte {
	if s == nil || s.broker == nil || len(raw) == 0 {
		return raw
	}
	return []byte(s.broker.redactor.RedactString(string(raw)))
}

// Release unregisters invocation-scoped secrets from the Redactor after
// output scrubbing has completed.
func (s *InvocationSecrets) Release() {
	if s == nil || s.broker == nil {
		return
	}
	s.mu.Lock()
	toRelease := s.registered
	s.registered = nil
	s.mu.Unlock()

	for _, sec := range toRelease {
		s.broker.redactor.UnregisterSecret(sec)
	}
}

func matchesSecretDomainBinding(allowed []string, targetHost string) bool {
	if len(allowed) == 0 {
		return false
	}
	normTarget := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(targetHost), "."))
	if normTarget == "" {
		return false
	}
	targetAddr, targetIsIP := netip.ParseAddr(normTarget)
	if targetIsIP == nil {
		targetAddr = targetAddr.Unmap()
	}

	for _, entry := range allowed {
		normAllowed := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(entry), "."))
		if normAllowed == "" || strings.Contains(normAllowed, "*") {
			continue
		}
		if targetIsIP == nil {
			if allowedAddr, err := netip.ParseAddr(normAllowed); err == nil && allowedAddr.Unmap() == targetAddr {
				return true
			}
			continue
		}
		if normAllowed == normTarget {
			return true
		}
	}
	return false
}
