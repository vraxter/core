package kernel

import "strings"

const (
	// DefaultTenantID is applied whenever TenantID is omitted so single-tenant
	// deployments remain isolated under a deterministic canonical namespace.
	DefaultTenantID = "default"

	maxIdentifierLen = 64
)

// Role defines the explicit RBAC roles enforced across the kernel and transport.
type Role string

const (
	RoleViewer        Role = "viewer"
	RoleOperator      Role = "operator"
	RoleSecurityAdmin Role = "security_admin"
	RoleIdentityAdmin Role = "identity_admin"
	RolePolicyAdmin   Role = "policy_admin"
	RoleCryptoAdmin   Role = "crypto_admin"
)

// Valid reports whether r is one of the recognized RBAC roles.
func (r Role) Valid() bool {
	switch r {
	case RoleViewer, RoleOperator, RoleSecurityAdmin, RoleIdentityAdmin, RolePolicyAdmin, RoleCryptoAdmin:
		return true
	default:
		return false
	}
}

// CanResolveApprovals reports whether the role is allowed to resolve HITL tickets.
func (r Role) CanResolveApprovals() bool {
	return r == RoleOperator || r == RoleSecurityAdmin
}

// CanManageIdentities reports whether the role may manage operators, RBAC bindings,
// and principal revocations.
func (r Role) CanManageIdentities() bool {
	return r == RoleIdentityAdmin || r == RoleSecurityAdmin
}

// CanManagePolicy reports whether the role may manage policy rules, governance,
// and versioned configuration changes/rollbacks.
func (r Role) CanManagePolicy() bool {
	return r == RolePolicyAdmin || r == RoleSecurityAdmin
}

// CanManageCrypto reports whether the role may manage PKI, trusted keys,
// certificate/key revocations, and signed WASM skill loading.
func (r Role) CanManageCrypto() bool {
	return r == RoleCryptoAdmin || r == RoleSecurityAdmin
}

// CanManageConfig reports whether the role may invoke administrative config
// management (compound security_admin or specialized policy_admin).
func (r Role) CanManageConfig() bool {
	return r == RoleSecurityAdmin || r == RolePolicyAdmin
}

// CanLoadSkills reports whether the role may load signed WASM skill bundles.
func (r Role) CanLoadSkills() bool {
	return r == RoleSecurityAdmin || r == RoleCryptoAdmin
}

// NormalizeTenantID trims whitespace and maps empty values to DefaultTenantID.
func NormalizeTenantID(tenantID string) string {
	trimmed := strings.TrimSpace(tenantID)
	if trimmed == "" {
		return DefaultTenantID
	}
	return trimmed
}

// ValidateIdentifier enforces a strict, filesystem-safe and AAD-safe identifier:
// lowercase ASCII alphanumeric start followed by up to 63 chars in [a-z0-9_-].
// Dots, slashes, whitespace, and AAD delimiters ('|') are explicitly rejected.
func ValidateIdentifier(id string) error {
	if len(id) == 0 || len(id) > maxIdentifierLen {
		return WrapError(ErrInvalidInput, "ValidateIdentifier", "identifier length must be between 1 and 64")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isSep := c == '-' || c == '_'
		if i == 0 && !(isLower || isDigit) {
			return WrapError(ErrInvalidInput, "ValidateIdentifier", "identifier must start with [a-z0-9]")
		}
		if !(isLower || isDigit || isSep) {
			return WrapError(ErrInvalidInput, "ValidateIdentifier", "identifier contains forbidden characters")
		}
	}
	return nil
}

// ValidateTenantID validates a normalized tenant identifier.
func ValidateTenantID(tenantID string) error {
	if err := ValidateIdentifier(tenantID); err != nil {
		return WrapError(ErrInvalidTenant, "ValidateTenantID", err.Error())
	}
	return nil
}

// ValidateVerticalID validates a vertical identifier.
func ValidateVerticalID(verticalID string) error {
	if err := ValidateIdentifier(verticalID); err != nil {
		return WrapError(ErrInvalidVertical, "ValidateVerticalID", err.Error())
	}
	return nil
}

// Principal represents an authenticated caller identity scoped to a tenant,
// vertical, and explicit RBAC role.
type Principal struct {
	ID         string `json:"id"`
	TenantID   string `json:"tenant_id"`
	VerticalID string `json:"vertical_id"`
	Role       Role   `json:"role"`
	AuthMethod string `json:"auth_method,omitempty"`
}

// Normalize canonicalizes Principal fields without relaxing security checks.
func (p *Principal) Normalize() {
	p.ID = strings.TrimSpace(p.ID)
	p.TenantID = NormalizeTenantID(p.TenantID)
	p.VerticalID = strings.TrimSpace(p.VerticalID)
	p.AuthMethod = strings.TrimSpace(p.AuthMethod)
}

// Validate verifies that the principal carries a well-formed identity and role.
func (p Principal) Validate() error {
	if p.ID == "" {
		return WrapError(ErrPermissionDenied, "Principal.Validate", "principal id is required")
	}
	if err := ValidateTenantID(p.TenantID); err != nil {
		return err
	}
	if err := ValidateVerticalID(p.VerticalID); err != nil {
		return err
	}
	if !p.Role.Valid() {
		return WrapError(ErrPermissionDenied, "Principal.Validate", "unknown or unassigned RBAC role")
	}
	return nil
}
