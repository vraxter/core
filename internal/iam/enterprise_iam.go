// Package iam implements P4.3 Enterprise IAM abstraction (OIDC/SAML/LDAP) and
// multi-organization scoping strictly separated from local Trust Kernel
// authorization. IdP outages NEVER become a runtime dependency for autonomous
// local operations; new IdP logins fail closed while audited break-glass works.
package iam

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

// ExternalIdentity is the verified identity returned by an external IdP
// (OIDC, SAML, or LDAP) before local RBAC mapping.
type ExternalIdentity struct {
	Provider  string    `json:"provider"` // oidc | saml | ldap
	Subject   string    `json:"subject"`
	Email     string    `json:"email,omitempty"`
	Groups    []string  `json:"groups,omitempty"`
	OrgID     string    `json:"org_id,omitempty"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// IdentityProvider abstracts external enterprise authentication (OIDC/SAML/LDAP).
type IdentityProvider interface {
	Name() string
	VerifyCredential(ctx context.Context, rawToken string, now time.Time) (ExternalIdentity, error)
}

// ClaimRoleRule maps an IdP group/claim to an explicit local Vraxter scope+role.
type ClaimRoleRule struct {
	Provider       string                  `json:"provider"`
	RequiredGroup  string                  `json:"required_group"`
	OrganizationID string                  `json:"organization_id"`
	TenantID       string                  `json:"tenant_id"`
	VerticalID     string                  `json:"vertical_id"`
	IsolationMode  kernel.OrgIsolationMode `json:"isolation_mode"`
	LocalRole      kernel.Role             `json:"local_role"`
}

// OIDCProvider verifies signed EdDSA JWT-like tokens (header.payload.sig) from
// an OIDC issuer (e.g. Entra ID / Keycloak / Okta) with outage simulation support.
type OIDCProvider struct {
	mu       sync.RWMutex
	issuer   string
	audience string
	pubKey   ed25519.PublicKey
	offline  bool
}

// NewOIDCProvider constructs an OIDC EdDSA token verifier.
func NewOIDCProvider(issuer, audience string, pubKey ed25519.PublicKey) *OIDCProvider {
	return &OIDCProvider{issuer: issuer, audience: audience, pubKey: pubKey}
}

// Name returns "oidc".
func (p *OIDCProvider) Name() string { return "oidc" }

// SetUnavailable simulates an external IdP outage (new auths fail closed).
func (p *OIDCProvider) SetUnavailable(down bool) {
	p.mu.Lock()
	p.offline = down
	p.mu.Unlock()
}

// IssueTestToken signs a compact EdDSA OIDC token (base64url header.payload.sig).
func IssueTestToken(priv ed25519.PrivateKey, issuer, audience string, id ExternalIdentity) (string, error) {
	hdr, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "JWT"})
	claims := struct {
		Iss    string   `json:"iss"`
		Aud    string   `json:"aud"`
		Sub    string   `json:"sub"`
		Email  string   `json:"email,omitempty"`
		Groups []string `json:"groups,omitempty"`
		OrgID  string   `json:"org_id,omitempty"`
		Iat    int64    `json:"iat"`
		Exp    int64    `json:"exp"`
	}{
		Iss: issuer, Aud: audience, Sub: id.Subject, Email: id.Email,
		Groups: id.Groups, OrgID: id.OrgID, Iat: id.IssuedAt.Unix(), Exp: id.ExpiresAt.Unix(),
	}
	pay, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	sig := ed25519.Sign(priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyCredential validates an OIDC token and fails closed on IdP outage.
func (p *OIDCProvider) VerifyCredential(_ context.Context, rawToken string, now time.Time) (ExternalIdentity, error) {
	p.mu.RLock()
	down := p.offline
	pub := p.pubKey
	p.mu.RUnlock()
	if down {
		return ExternalIdentity{}, kernel.WrapError(kernel.ErrIdPUnavailable, "OIDCProvider.Verify", "external OIDC provider unreachable")
	}
	parts := strings.Split(strings.TrimSpace(rawToken), ".")
	if len(parts) != 3 {
		return ExternalIdentity{}, kernel.WrapError(kernel.ErrPermissionDenied, "OIDCProvider.Verify", "malformed JWT token")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return ExternalIdentity{}, kernel.WrapError(kernel.ErrPermissionDenied, "OIDCProvider.Verify", "invalid JWT signature encoding")
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sigBytes) {
		return ExternalIdentity{}, kernel.WrapError(kernel.ErrPermissionDenied, "OIDCProvider.Verify", "JWT EdDSA signature invalid")
	}
	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ExternalIdentity{}, kernel.WrapError(kernel.ErrPermissionDenied, "OIDCProvider.Verify", "invalid JWT payload encoding")
	}
	var claims struct {
		Iss    string   `json:"iss"`
		Aud    string   `json:"aud"`
		Sub    string   `json:"sub"`
		Email  string   `json:"email"`
		Groups []string `json:"groups"`
		OrgID  string   `json:"org_id"`
		Iat    int64    `json:"iat"`
		Exp    int64    `json:"exp"`
	}
	if err := json.Unmarshal(payBytes, &claims); err != nil {
		return ExternalIdentity{}, kernel.WrapError(kernel.ErrPermissionDenied, "OIDCProvider.Verify", "malformed JWT claims")
	}
	if claims.Iss != p.issuer || claims.Aud != p.audience {
		return ExternalIdentity{}, kernel.WrapError(kernel.ErrPermissionDenied, "OIDCProvider.Verify", "issuer or audience mismatch")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	exp := time.Unix(claims.Exp, 0).UTC()
	if !now.Before(exp) {
		return ExternalIdentity{}, kernel.WrapError(kernel.ErrSessionExpired, "OIDCProvider.Verify", "OIDC token expired")
	}
	return ExternalIdentity{
		Provider: "oidc", Subject: claims.Sub, Email: claims.Email,
		Groups: claims.Groups, OrgID: claims.OrgID,
		IssuedAt: time.Unix(claims.Iat, 0).UTC(), ExpiresAt: exp,
	}, nil
}

// BreakGlassChallenge is a short-lived local emergency credential signed by a
// pre-enrolled offline Ed25519 break-glass key for use during total IdP outage.
type BreakGlassChallenge struct {
	DomainSeparator string    `json:"domain_separator"`
	PrincipalID     string    `json:"principal_id"`
	OrganizationID  string    `json:"organization_id,omitempty"`
	TenantID        string    `json:"tenant_id"`
	VerticalID      string    `json:"vertical_id"`
	Reason          string    `json:"reason"`
	IssuedAt        time.Time `json:"issued_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	PubKeyHex       string    `json:"pub_key_hex"`
	Signature       string    `json:"signature"`
}

const BreakGlassDomainSeparator = "vraxter.breakglass.v1"

// SignBreakGlass signs a short-lived local break-glass challenge offline.
func SignBreakGlass(priv ed25519.PrivateKey, ch BreakGlassChallenge) (BreakGlassChallenge, error) {
	ch.DomainSeparator = BreakGlassDomainSeparator
	ch.PubKeyHex = hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	ch.Signature = ""
	canon, err := crypto.CanonicalMarshal(ch)
	if err != nil {
		return BreakGlassChallenge{}, err
	}
	sig, err := crypto.SignEd25519Hex(priv, canon)
	if err != nil {
		return BreakGlassChallenge{}, err
	}
	ch.Signature = sig
	return ch, nil
}

// Authenticator maps verified external IdP identities to local Vraxter
// Principals and enforces strict fail-closed outage & break-glass rules.
type Authenticator struct {
	providers      map[string]IdentityProvider
	rules          []ClaimRoleRule
	breakGlassKeys map[string]ed25519.PublicKey // principalID -> enrolled pubkey
	maxBreakGlass  time.Duration
}

// NewAuthenticator creates an Enterprise IAM Authenticator.
func NewAuthenticator(rules []ClaimRoleRule, breakGlassKeys map[string]ed25519.PublicKey, maxBreakGlass time.Duration) *Authenticator {
	if maxBreakGlass <= 0 {
		maxBreakGlass = 30 * time.Minute
	}
	return &Authenticator{
		providers:      make(map[string]IdentityProvider),
		rules:          append([]ClaimRoleRule(nil), rules...),
		breakGlassKeys: breakGlassKeys,
		maxBreakGlass:  maxBreakGlass,
	}
}

// RegisterProvider attaches an OIDC, SAML, or LDAP IdentityProvider.
func (a *Authenticator) RegisterProvider(p IdentityProvider) {
	if p != nil {
		a.providers[strings.ToLower(p.Name())] = p
	}
}

// Authenticate verifies rawToken via providerName and maps claims to a local
// kernel.Principal + OrganizationScope (default-deny if no rule matches).
func (a *Authenticator) Authenticate(ctx context.Context, providerName, rawToken string, now time.Time) (kernel.Principal, kernel.OrganizationScope, error) {
	p, ok := a.providers[strings.ToLower(strings.TrimSpace(providerName))]
	if !ok {
		return kernel.Principal{}, kernel.OrganizationScope{}, kernel.WrapError(kernel.ErrPermissionDenied, "IAM.Authenticate", "unknown identity provider")
	}
	ext, err := p.VerifyCredential(ctx, rawToken, now)
	if err != nil {
		return kernel.Principal{}, kernel.OrganizationScope{}, err
	}
	for _, r := range a.rules {
		if !strings.EqualFold(r.Provider, ext.Provider) {
			continue
		}
		if r.OrganizationID != "" && ext.OrgID != "" && r.OrganizationID != ext.OrgID {
			continue
		}
		matched := r.RequiredGroup == ""
		for _, g := range ext.Groups {
			if g == r.RequiredGroup {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		pr := kernel.Principal{
			ID:         ext.Subject,
			TenantID:   kernel.NormalizeTenantID(r.TenantID),
			VerticalID: strings.TrimSpace(r.VerticalID),
			Role:       r.LocalRole,
			AuthMethod: "iam_" + ext.Provider,
		}
		if err := pr.Validate(); err != nil {
			return kernel.Principal{}, kernel.OrganizationScope{}, err
		}
		iso := r.IsolationMode
		if iso == "" {
			iso = kernel.IsolationCryptographic
		}
		return pr, kernel.OrganizationScope{
			OrganizationID: r.OrganizationID,
			TenantID:       pr.TenantID,
			VerticalID:     pr.VerticalID,
			IsolationMode:  iso,
		}, nil
	}
	return kernel.Principal{}, kernel.OrganizationScope{}, kernel.WrapError(kernel.ErrPermissionDenied, "IAM.Authenticate", fmt.Sprintf("no local RBAC mapping for %s subject %q", ext.Provider, ext.Subject))
}

// VerifyBreakGlass validates an emergency offline-signed BreakGlassChallenge.
func (a *Authenticator) VerifyBreakGlass(ch BreakGlassChallenge, now time.Time) (kernel.Principal, error) {
	if ch.DomainSeparator != BreakGlassDomainSeparator || strings.TrimSpace(ch.Reason) == "" {
		return kernel.Principal{}, kernel.WrapError(kernel.ErrPermissionDenied, "IAM.VerifyBreakGlass", "invalid break-glass challenge or missing reason")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if ch.ExpiresAt.Sub(ch.IssuedAt) > a.maxBreakGlass || !now.Before(ch.ExpiresAt) || now.Before(ch.IssuedAt) {
		return kernel.Principal{}, kernel.WrapError(kernel.ErrSessionExpired, "IAM.VerifyBreakGlass", "break-glass challenge expired or exceeds max TTL")
	}
	pub, ok := a.breakGlassKeys[ch.PrincipalID]
	if !ok || !strings.EqualFold(ch.PubKeyHex, hex.EncodeToString(pub)) {
		return kernel.Principal{}, kernel.WrapError(kernel.ErrPermissionDenied, "IAM.VerifyBreakGlass", "untrusted break-glass principal key")
	}
	unsigned := ch
	unsigned.Signature = ""
	canon, err := crypto.CanonicalMarshal(unsigned)
	if err != nil {
		return kernel.Principal{}, err
	}
	if !crypto.VerifyEd25519Hex(pub, canon, ch.Signature) {
		return kernel.Principal{}, kernel.WrapError(kernel.ErrPermissionDenied, "IAM.VerifyBreakGlass", "break-glass Ed25519 signature invalid")
	}
	pr := kernel.Principal{
		ID:         ch.PrincipalID,
		TenantID:   kernel.NormalizeTenantID(ch.TenantID),
		VerticalID: strings.TrimSpace(ch.VerticalID),
		Role:       kernel.RoleSecurityAdmin,
		AuthMethod: "local_break_glass",
	}
	if err := pr.Validate(); err != nil {
		return kernel.Principal{}, err
	}
	return pr, nil
}
