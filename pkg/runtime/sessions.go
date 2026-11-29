package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/vraxter/core/internal/ooda"
	"github.com/vraxter/core/pkg/kernel"
)

const maxRuntimeSessionTurns = 500

// WithCallerPrincipal binds the verified Principal to ctx for session-aware
// OODA event processing.
func WithCallerPrincipal(ctx context.Context, principal kernel.Principal) context.Context {
	return ooda.WithCallerPrincipal(ctx, principal)
}

// CreateSession pre-validates authorization and inputs, commits SESSION_CREATED
// to AuditLedger fail-closed BEFORE persisting the session, and creates it.
func (k *Kernel) CreateSession(ctx context.Context, principal kernel.Principal, in kernel.CreateSessionInput) (kernel.Session, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.Session{}, k.auditSessionDenialIfNeeded(ctx, principal, "CreateSession", err)
	}
	if principal.Role != kernel.RoleOperator && principal.Role != kernel.RoleSecurityAdmin {
		err := kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.CreateSession", "role "+string(principal.Role)+" cannot create sessions")
		return kernel.Session{}, k.auditSessionDenialIfNeeded(ctx, principal, "CreateSession", err)
	}
	tID := kernel.NormalizeTenantID(in.TenantID)
	if in.TenantID == "" {
		tID = principal.TenantID
	}
	vID := strings.TrimSpace(in.VerticalID)
	if vID == "" {
		vID = principal.VerticalID
	}
	if tID != principal.TenantID || vID != principal.VerticalID {
		err := kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.CreateSession", "cross-tenant or cross-vertical session creation denied")
		return kernel.Session{}, k.auditSessionDenialIfNeeded(ctx, principal, "CreateSession", err)
	}
	if in.MaxTurns > maxRuntimeSessionTurns {
		return kernel.Session{}, kernel.WrapError(kernel.ErrInvalidInput, "Kernel.CreateSession", fmt.Sprintf("max_turns cannot exceed %d", maxRuntimeSessionTurns))
	}

	payload, _ := json.Marshal(map[string]any{
		"correlation_id": strings.TrimSpace(in.CorrelationID),
		"title":          strings.TrimSpace(in.Title),
		"max_turns":      in.MaxTurns,
		"ttl_ns":         int64(in.TTL),
	})
	if _, auditErr := k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      tID,
		VerticalID:    vID,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          kernel.AuditSessionCreated,
		CorrelationID: strings.TrimSpace(in.CorrelationID),
		Summary:       fmt.Sprintf("session creation authorized for %s (%s)", principal.ID, strings.TrimSpace(in.Title)),
		Payload:       payload,
	}); auditErr != nil {
		return kernel.Session{}, kernel.WrapError(kernel.ErrAuditFailure, "Kernel.CreateSession", auditErr.Error())
	}

	sess, err := k.sessionStore.CreateSession(ctx, principal, in)
	if err != nil {
		return kernel.Session{}, k.auditSessionDenialIfNeeded(ctx, principal, "CreateSession", err)
	}
	return sess, nil
}

// GetSession retrieves session metadata, participants, and decrypted turns if
// principal holds ACL membership (or security_admin in the same scope).
func (k *Kernel) GetSession(ctx context.Context, principal kernel.Principal, sessionID string, lastTurns int) (kernel.Session, error) {
	sess, err := k.sessionStore.GetSession(ctx, principal, sessionID, lastTurns)
	if err != nil {
		return kernel.Session{}, k.auditSessionDenialIfNeeded(ctx, principal, "GetSession:"+sessionID, err)
	}
	return sess, nil
}

// ListSessions lists all sessions accessible by principal within (tenantID, verticalID).
func (k *Kernel) ListSessions(ctx context.Context, principal kernel.Principal, tenantID, verticalID string) ([]kernel.Session, error) {
	list, err := k.sessionStore.ListSessions(ctx, principal, tenantID, verticalID)
	if err != nil {
		return nil, k.auditSessionDenialIfNeeded(ctx, principal, "ListSessions", err)
	}
	return list, nil
}

// AppendSessionTurn appends a redacted, AES-256-GCM encrypted turn to a session
// enforcing write ACL, TTL, status, and optional optimistic concurrency.
func (k *Kernel) AppendSessionTurn(ctx context.Context, principal kernel.Principal, in kernel.AppendTurnInput) (kernel.SessionTurn, error) {
	turn, err := k.sessionStore.AppendTurn(ctx, principal, in)
	if err != nil {
		return kernel.SessionTurn{}, k.auditSessionDenialIfNeeded(ctx, principal, "AppendSessionTurn:"+in.SessionID, err)
	}
	return turn, nil
}

// ShareSession pre-validates ACL and RBAC ceiling, persists SESSION_SHARED
// fail-closed BEFORE mutating session_participants, and grants access.
func (k *Kernel) ShareSession(ctx context.Context, principal kernel.Principal, in kernel.ShareSessionInput) (kernel.SessionParticipant, error) {
	principal.Normalize()
	sess, err := k.precheckSessionOwnerOrAdmin(ctx, principal, in.SessionID, "ShareSession")
	if err != nil {
		return kernel.SessionParticipant{}, err
	}
	target := strings.TrimSpace(in.TargetPrincipal)
	if target == "" || strings.Contains(target, "*") ||
		(in.AccessLevel != kernel.SessionAccessCollaborator && in.AccessLevel != kernel.SessionAccessObserver) {
		return kernel.SessionParticipant{}, kernel.WrapError(kernel.ErrInvalidInput, "Kernel.ShareSession", "valid target_principal and access_level (collaborator|observer) are required")
	}
	if target == sess.OwnerPrincipal {
		return kernel.SessionParticipant{}, k.auditSessionDenialIfNeeded(ctx, principal, "ShareSession:"+in.SessionID,
			kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.ShareSession", "cannot overwrite session owner"))
	}
	if in.TargetTenantID != "" && kernel.NormalizeTenantID(in.TargetTenantID) != sess.TenantID {
		return kernel.SessionParticipant{}, k.auditSessionDenialIfNeeded(ctx, principal, "ShareSession:"+in.SessionID,
			kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.ShareSession", "cross-tenant session sharing denied"))
	}
	if v := strings.TrimSpace(in.TargetVerticalID); v != "" && v != sess.VerticalID {
		return kernel.SessionParticipant{}, k.auditSessionDenialIfNeeded(ctx, principal, "ShareSession:"+in.SessionID,
			kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.ShareSession", "cross-vertical session sharing denied"))
	}
	// Always resolve authoritative global RBAC role server-side; client-supplied
	// TargetGlobalRole can never weaken or override RBAC bindings.
	var authoritativeRole kernel.Role
	if k.rbacLookup != nil {
		if looked, ok := k.rbacLookup.Lookup(sess.TenantID, sess.VerticalID, target); ok {
			authoritativeRole = looked
		}
	}
	if in.AccessLevel == kernel.SessionAccessCollaborator &&
		(authoritativeRole == kernel.RoleViewer || in.TargetGlobalRole == kernel.RoleViewer) {
		return kernel.SessionParticipant{}, k.auditSessionDenialIfNeeded(ctx, principal, "ShareSession:"+in.SessionID,
			kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.ShareSession", "cannot escalate global viewer to collaborator"))
	}
	if authoritativeRole != "" {
		in.TargetGlobalRole = authoritativeRole
	} else {
		in.TargetGlobalRole = ""
	}

	payload, _ := json.Marshal(map[string]any{
		"session_id":       sess.SessionID,
		"target_principal": target,
		"access_level":     in.AccessLevel,
	})
	if _, auditErr := k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      sess.TenantID,
		VerticalID:    sess.VerticalID,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          kernel.AuditSessionShared,
		CorrelationID: sess.CorrelationID,
		Summary:       fmt.Sprintf("session %s shared with %s as %s by %s", sess.SessionID, target, in.AccessLevel, principal.ID),
		Payload:       payload,
	}); auditErr != nil {
		return kernel.SessionParticipant{}, kernel.WrapError(kernel.ErrAuditFailure, "Kernel.ShareSession", auditErr.Error())
	}

	part, err := k.sessionStore.ShareSession(ctx, principal, in)
	if err != nil {
		return kernel.SessionParticipant{}, k.auditSessionDenialIfNeeded(ctx, principal, "ShareSession:"+in.SessionID, err)
	}
	return part, nil
}

// RevokeSessionParticipant pre-validates ACL, persists SESSION_ACCESS_REVOKED
// fail-closed BEFORE revoking participant access, and revokes it.
func (k *Kernel) RevokeSessionParticipant(ctx context.Context, principal kernel.Principal, in kernel.RevokeParticipantInput) error {
	principal.Normalize()
	sess, err := k.precheckSessionOwnerOrAdmin(ctx, principal, in.SessionID, "RevokeSessionParticipant")
	if err != nil {
		return err
	}
	target := strings.TrimSpace(in.TargetPrincipal)
	if target == "" {
		return kernel.WrapError(kernel.ErrInvalidInput, "Kernel.RevokeSessionParticipant", "target_principal is required")
	}
	if target == sess.OwnerPrincipal {
		return k.auditSessionDenialIfNeeded(ctx, principal, "RevokeSessionParticipant:"+in.SessionID,
			kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.RevokeSessionParticipant", "cannot revoke session owner"))
	}

	payload, _ := json.Marshal(map[string]any{
		"session_id":       sess.SessionID,
		"target_principal": target,
	})
	if _, auditErr := k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      sess.TenantID,
		VerticalID:    sess.VerticalID,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          kernel.AuditSessionAccessRevoked,
		CorrelationID: sess.CorrelationID,
		Summary:       fmt.Sprintf("session %s access revoked for %s by %s", sess.SessionID, target, principal.ID),
		Payload:       payload,
	}); auditErr != nil {
		return kernel.WrapError(kernel.ErrAuditFailure, "Kernel.RevokeSessionParticipant", auditErr.Error())
	}

	if err := k.sessionStore.RevokeParticipant(ctx, principal, in); err != nil {
		return k.auditSessionDenialIfNeeded(ctx, principal, "RevokeSessionParticipant:"+in.SessionID, err)
	}
	return nil
}

// CloseSession pre-validates owner/admin ACL, commits SESSION_CLOSED fail-closed
// BEFORE mutating session status, and closes the session.
func (k *Kernel) CloseSession(ctx context.Context, principal kernel.Principal, sessionID string) (kernel.Session, error) {
	principal.Normalize()
	sess, err := k.precheckSessionOwnerOrAdmin(ctx, principal, sessionID, "CloseSession")
	if err != nil {
		return kernel.Session{}, err
	}

	payload, _ := json.Marshal(map[string]any{
		"session_id": sess.SessionID,
		"status":     kernel.SessionStatusClosed,
	})
	if _, auditErr := k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      sess.TenantID,
		VerticalID:    sess.VerticalID,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          kernel.AuditSessionClosed,
		CorrelationID: sess.CorrelationID,
		Summary:       fmt.Sprintf("session %s closed by %s", sess.SessionID, principal.ID),
		Payload:       payload,
	}); auditErr != nil {
		return kernel.Session{}, kernel.WrapError(kernel.ErrAuditFailure, "Kernel.CloseSession", auditErr.Error())
	}

	closed, err := k.sessionStore.CloseSession(ctx, principal, sessionID)
	if err != nil {
		return kernel.Session{}, k.auditSessionDenialIfNeeded(ctx, principal, "CloseSession:"+sessionID, err)
	}
	return closed, nil
}

func (k *Kernel) precheckSessionOwnerOrAdmin(ctx context.Context, principal kernel.Principal, sessionID, op string) (kernel.Session, error) {
	if err := principal.Validate(); err != nil {
		return kernel.Session{}, k.auditSessionDenialIfNeeded(ctx, principal, op+":"+sessionID, err)
	}
	sess, err := k.sessionStore.GetSession(ctx, principal, sessionID, 1)
	if err != nil {
		return kernel.Session{}, k.auditSessionDenialIfNeeded(ctx, principal, op+":"+sessionID, err)
	}
	if principal.Role != kernel.RoleSecurityAdmin && principal.ID != sess.OwnerPrincipal {
		denied := kernel.WrapError(kernel.ErrPermissionDenied, "Kernel."+op, "only session owner or security_admin may perform "+op)
		return kernel.Session{}, k.auditSessionDenialIfNeeded(ctx, principal, op+":"+sessionID, denied)
	}
	return sess, nil
}

func (k *Kernel) auditSessionDenialIfNeeded(ctx context.Context, principal kernel.Principal, op string, err error) error {
	if !errors.Is(err, kernel.ErrPermissionDenied) && !errors.Is(err, kernel.ErrDenied) {
		return err
	}
	cfg := k.Config()
	tenant := principal.TenantID
	if tenant == "" {
		tenant = cfg.TenantID
	}
	vertical := principal.VerticalID
	if vertical == "" {
		vertical = cfg.VerticalID
	}
	if _, auditErr := k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      tenant,
		VerticalID:    vertical,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          kernel.AuditAccessDenied,
		Summary:       fmt.Sprintf("session access denied (%s): %s", op, err.Error()),
	}); auditErr != nil {
		return errors.Join(err, kernel.WrapError(kernel.ErrAuditFailure, "Kernel.auditSessionDenial", auditErr.Error()))
	}
	return err
}
