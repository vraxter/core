// Package transport implements segregated multi-user gRPC services over
// hardened Unix Domain Sockets (0600/0660 with OS peer-credential extraction)
// and TCP mTLS 1.3 with X.509 identity/RBAC enforcement and fail-closed auditing.
package transport

import (
	"context"
	"slices"
	"strings"

	"github.com/vraxter/core/pkg/kernel"
)

type peerIdentityKey struct{}

// PeerIdentity represents the cryptographically or kernel-verified caller
// attached to a gRPC connection or RPC context.
type PeerIdentity struct {
	Principal       kernel.Principal
	OrigPrincipalID string
	OrigRole        kernel.Role
	OrigAuthMethod  string
	AllowedTenants  []string
	UID             uint32
	GID             uint32
	PID             int32
	WindowsSID      string
	CertSerial      string
}

// CanAccessTenant reports whether the caller is authorized for tenantID.
func (p PeerIdentity) CanAccessTenant(tenantID string) bool {
	norm := kernel.NormalizeTenantID(tenantID)
	if len(p.AllowedTenants) > 0 {
		return slices.Contains(p.AllowedTenants, norm)
	}
	return p.Principal.TenantID == norm
}

// WithPeerIdentity binds a verified PeerIdentity into ctx.
func WithPeerIdentity(ctx context.Context, id PeerIdentity) context.Context {
	return context.WithValue(ctx, peerIdentityKey{}, id)
}

// PeerIdentityFromContext retrieves the verified PeerIdentity from ctx.
func PeerIdentityFromContext(ctx context.Context) (PeerIdentity, bool) {
	if ctx == nil {
		return PeerIdentity{}, false
	}
	id, ok := ctx.Value(peerIdentityKey{}).(PeerIdentity)
	return id, ok
}

// RawPeerCred holds kernel-extracted local OS credentials from a UDS connection.
type RawPeerCred struct {
	HasUnix    bool
	UID        uint32
	GID        uint32
	PID        int32
	WindowsSID string
}

// PeerCredMapping maps verified local OS credentials (UID/GID on Unix or SID
// on Windows) to an explicit RBAC Principal and AllowedTenants list.
type PeerCredMapping struct {
	UID            *uint32
	GID            *uint32
	WindowsSID     string
	PrincipalID    string
	TenantID       string
	VerticalID     string
	Role           kernel.Role
	AllowedTenants []string
}

// PeerMapper resolves RawPeerCred to PeerIdentity strictly fail-closed:
// unmapped OS accounts are always rejected with ErrPermissionDenied.
type PeerMapper struct {
	mappings []PeerCredMapping
}

// NewPeerMapper constructs an immutable PeerMapper from explicit bindings.
func NewPeerMapper(mappings []PeerCredMapping) *PeerMapper {
	cp := make([]PeerCredMapping, len(mappings))
	copy(cp, mappings)
	return &PeerMapper{mappings: cp}
}

// Resolve maps kernel-verified OS peer credentials to a validated PeerIdentity.
func (m *PeerMapper) Resolve(cred RawPeerCred) (PeerIdentity, error) {
	if m == nil || len(m.mappings) == 0 {
		return PeerIdentity{}, kernel.WrapError(kernel.ErrPermissionDenied, "PeerMapper.Resolve", "no UDS peer credential mappings configured (default deny)")
	}
	for _, rule := range m.mappings {
		if !matchesPeerMapping(rule, cred) {
			continue
		}
		p := kernel.Principal{
			ID:         strings.TrimSpace(rule.PrincipalID),
			TenantID:   kernel.NormalizeTenantID(rule.TenantID),
			VerticalID: strings.TrimSpace(rule.VerticalID),
			Role:       rule.Role,
			AuthMethod: "uds_peercred",
		}
		if err := p.Validate(); err != nil {
			return PeerIdentity{}, kernel.WrapError(kernel.ErrPermissionDenied, "PeerMapper.Resolve", "mapped principal is invalid")
		}
		allowed := make([]string, 0, len(rule.AllowedTenants))
		for _, t := range rule.AllowedTenants {
			allowed = append(allowed, kernel.NormalizeTenantID(t))
		}
		return PeerIdentity{
			Principal:      p,
			AllowedTenants: allowed,
			UID:            cred.UID,
			GID:            cred.GID,
			PID:            cred.PID,
			WindowsSID:     cred.WindowsSID,
		}, nil
	}
	return PeerIdentity{}, kernel.WrapError(kernel.ErrPermissionDenied, "PeerMapper.Resolve", "OS peer credentials not mapped to any authorized role")
}

func matchesPeerMapping(rule PeerCredMapping, cred RawPeerCred) bool {
	if cred.HasUnix {
		if rule.UID == nil && rule.GID == nil {
			return false
		}
		if rule.UID != nil && *rule.UID != cred.UID {
			return false
		}
		if rule.GID != nil && *rule.GID != cred.GID {
			return false
		}
		return true
	}
	if cred.WindowsSID != "" && rule.WindowsSID != "" {
		return strings.EqualFold(strings.TrimSpace(rule.WindowsSID), strings.TrimSpace(cred.WindowsSID))
	}
	return false
}
