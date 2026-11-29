package storage

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

type sqlQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// ShareSession grants collaborator or observer access to targetPrincipal inside
// a BEGIN IMMEDIATE transaction. Only the session owner or a security_admin in
// the same (tenant_id, vertical_id) may share. Cross-tenant grants and granting
// collaborator access to a global RBAC viewer are rejected fail-closed.
func (s *SessionStore) ShareSession(ctx context.Context, actor kernel.Principal, in kernel.ShareSessionInput) (kernel.SessionParticipant, error) {
	actor.Normalize()
	if err := actor.Validate(); err != nil {
		return kernel.SessionParticipant{}, err
	}
	sid := strings.TrimSpace(in.SessionID)
	target := strings.TrimSpace(in.TargetPrincipal)
	if sid == "" || target == "" || strings.Contains(target, "*") {
		return kernel.SessionParticipant{}, kernel.WrapError(kernel.ErrInvalidInput, "SessionStore.ShareSession", "session_id and explicit non-wildcard target_principal are required")
	}
	if in.AccessLevel != kernel.SessionAccessCollaborator && in.AccessLevel != kernel.SessionAccessObserver {
		return kernel.SessionParticipant{}, kernel.WrapError(kernel.ErrInvalidInput, "SessionStore.ShareSession", "access_level must be collaborator or observer")
	}

	var granted kernel.SessionParticipant
	err := s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		sess, err := loadSessionQuery(ctx, tx, sid)
		if err != nil {
			return err
		}
		if err := verifyAdminOrOwnerTx(ctx, tx, sess, actor, "SessionStore.ShareSession"); err != nil {
			return err
		}
		if strings.TrimSpace(in.TargetTenantID) != "" && kernel.NormalizeTenantID(in.TargetTenantID) != sess.TenantID {
			return kernel.WrapError(kernel.ErrPermissionDenied, "SessionStore.ShareSession", "cross-tenant session sharing is strictly forbidden")
		}
		if strings.TrimSpace(in.TargetVerticalID) != "" && strings.TrimSpace(in.TargetVerticalID) != sess.VerticalID {
			return kernel.WrapError(kernel.ErrPermissionDenied, "SessionStore.ShareSession", "cross-vertical session sharing is strictly forbidden")
		}
		if target == sess.OwnerPrincipal {
			return kernel.WrapError(kernel.ErrInvalidInput, "SessionStore.ShareSession", "cannot overwrite session owner access level")
		}

		// Fail-closed global RBAC ceiling: authoritative lookup ALWAYS takes precedence
		// so a global viewer can NEVER be escalated to collaborator.
		var authoritativeRole kernel.Role
		if s.lookupRole != nil {
			if resolved, ok := s.lookupRole(sess.TenantID, sess.VerticalID, target); ok {
				authoritativeRole = resolved
			}
		}
		if in.AccessLevel == kernel.SessionAccessCollaborator &&
			(authoritativeRole == kernel.RoleViewer || in.TargetGlobalRole == kernel.RoleViewer) {
			return kernel.WrapError(kernel.ErrPermissionDenied, "SessionStore.ShareSession", "global viewer role cannot be granted collaborator access (observer only)")
		}

		now := s.clock().UTC()
		const upsertPart = `
INSERT INTO session_participants (session_id, principal, access_level, granted_by, granted_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (session_id, principal) DO UPDATE SET
	access_level = excluded.access_level,
	granted_by   = excluded.granted_by,
	granted_at   = excluded.granted_at`
		if _, err := tx.ExecContext(ctx, upsertPart,
			sid, target, string(in.AccessLevel), actor.ID, now.Format(time.RFC3339Nano),
		); err != nil {
			return fmt.Errorf("upsert session participant: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET updated_at = ? WHERE session_id = ?`,
			now.Format(time.RFC3339Nano), sid,
		); err != nil {
			return fmt.Errorf("touch session updated_at: %w", err)
		}

		granted = kernel.SessionParticipant{
			SessionID:   sid,
			Principal:   target,
			AccessLevel: in.AccessLevel,
			GrantedBy:   actor.ID,
			GrantedAt:   now,
		}
		return nil
	})
	if err != nil {
		return kernel.SessionParticipant{}, err
	}
	return granted, nil
}

// RevokeParticipant removes targetPrincipal from session_participants immediately.
// Allowed exclusively for the session owner or a security_admin in the same scope.
func (s *SessionStore) RevokeParticipant(ctx context.Context, actor kernel.Principal, in kernel.RevokeParticipantInput) error {
	actor.Normalize()
	if err := actor.Validate(); err != nil {
		return err
	}
	sid := strings.TrimSpace(in.SessionID)
	target := strings.TrimSpace(in.TargetPrincipal)
	if sid == "" || target == "" {
		return kernel.WrapError(kernel.ErrInvalidInput, "SessionStore.RevokeParticipant", "session_id and target_principal are required")
	}

	return s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		sess, err := loadSessionQuery(ctx, tx, sid)
		if err != nil {
			return err
		}
		if err := verifyAdminOrOwnerTx(ctx, tx, sess, actor, "SessionStore.RevokeParticipant"); err != nil {
			return err
		}
		if target == sess.OwnerPrincipal {
			return kernel.WrapError(kernel.ErrInvalidInput, "SessionStore.RevokeParticipant", "cannot revoke the session owner")
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM session_participants WHERE session_id = ? AND principal = ?`, sid, target); err != nil {
			return fmt.Errorf("delete session participant: %w", err)
		}
		now := s.clock().UTC()
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET updated_at = ? WHERE session_id = ?`,
			now.Format(time.RFC3339Nano), sid,
		); err != nil {
			return fmt.Errorf("update session timestamp: %w", err)
		}
		return nil
	})
}

// CloseSession transitions a session to status="closed", blocking future turn writes.
// Allowed exclusively for the session owner or a security_admin in the same scope.
func (s *SessionStore) CloseSession(ctx context.Context, actor kernel.Principal, sessionID string) (kernel.Session, error) {
	actor.Normalize()
	if err := actor.Validate(); err != nil {
		return kernel.Session{}, err
	}
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return kernel.Session{}, kernel.WrapError(kernel.ErrInvalidInput, "SessionStore.CloseSession", "session_id is required")
	}

	var closed kernel.Session
	err := s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		sess, err := loadSessionQuery(ctx, tx, sid)
		if err != nil {
			return err
		}
		if err := verifyAdminOrOwnerTx(ctx, tx, sess, actor, "SessionStore.CloseSession"); err != nil {
			return err
		}
		now := s.clock().UTC()
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET status = ?, updated_at = ? WHERE session_id = ?`,
			string(kernel.SessionStatusClosed), now.Format(time.RFC3339Nano), sid,
		); err != nil {
			return fmt.Errorf("close session: %w", err)
		}
		sess.Status = kernel.SessionStatusClosed
		sess.UpdatedAt = now
		closed = sess
		return nil
	})
	if err != nil {
		return kernel.Session{}, err
	}
	return closed, nil
}

func verifyAdminOrOwnerTx(ctx context.Context, tx *sql.Tx, sess kernel.Session, actor kernel.Principal, op string) error {
	if sess.TenantID != actor.TenantID || sess.VerticalID != actor.VerticalID {
		return kernel.WrapError(kernel.ErrPermissionDenied, op, "cross-tenant or cross-vertical session management denied")
	}
	if actor.Role == kernel.RoleSecurityAdmin {
		return nil
	}
	level, ok, err := loadParticipantLevelQuery(ctx, tx, sess.SessionID, actor.ID)
	if err != nil {
		return err
	}
	if !ok || level != kernel.SessionAccessOwner {
		return kernel.WrapError(kernel.ErrPermissionDenied, op, "only session owner or security_admin may manage session ACL/lifecycle")
	}
	return nil
}

func loadSessionQuery(ctx context.Context, q sqlQuerier, sessionID string) (kernel.Session, error) {
	row := q.QueryRowContext(ctx, `
SELECT session_id, tenant_id, vertical_id, correlation_id, title,
       owner_principal, status, next_seq, max_turns, expires_at, created_at, updated_at
FROM sessions WHERE session_id = ?`, sessionID)
	sess, err := scanSessionRow(row)
	if isNoRows(err) {
		return kernel.Session{}, kernel.WrapError(kernel.ErrSessionNotFound, "loadSessionQuery", "session "+sessionID)
	}
	return sess, err
}

func scanSessionRow(sc rowScanner) (kernel.Session, error) {
	var (
		sess             kernel.Session
		statusStr        string
		expStr, crStr, u string
	)
	if err := sc.Scan(
		&sess.SessionID, &sess.TenantID, &sess.VerticalID, &sess.CorrelationID, &sess.Title,
		&sess.OwnerPrincipal, &statusStr, &sess.NextSeq, &sess.MaxTurns, &expStr, &crStr, &u,
	); err != nil {
		return kernel.Session{}, err
	}
	sess.Status = kernel.SessionStatus(statusStr)
	sess.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expStr)
	sess.CreatedAt, _ = time.Parse(time.RFC3339Nano, crStr)
	sess.UpdatedAt, _ = time.Parse(time.RFC3339Nano, u)
	return sess, nil
}

func loadParticipantLevelQuery(ctx context.Context, q sqlQuerier, sessionID, principal string) (kernel.SessionAccessLevel, bool, error) {
	var raw string
	err := q.QueryRowContext(ctx, `SELECT access_level FROM session_participants WHERE session_id = ? AND principal = ?`, sessionID, principal).Scan(&raw)
	if isNoRows(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("query session participant: %w", err)
	}
	return kernel.SessionAccessLevel(raw), true, nil
}

func listParticipantsQuery(ctx context.Context, q sqlQuerier, sessionID string) ([]kernel.SessionParticipant, error) {
	rows, err := q.QueryContext(ctx, `
SELECT session_id, principal, access_level, granted_by, granted_at
FROM session_participants
WHERE session_id = ?
ORDER BY granted_at ASC, principal ASC`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("list session participants: %w", err)
	}
	defer rows.Close()

	var out []kernel.SessionParticipant
	for rows.Next() {
		var (
			p        kernel.SessionParticipant
			lvl, gAt string
		)
		if err := rows.Scan(&p.SessionID, &p.Principal, &lvl, &p.GrantedBy, &gAt); err != nil {
			return nil, fmt.Errorf("scan participant: %w", err)
		}
		p.AccessLevel = kernel.SessionAccessLevel(lvl)
		p.GrantedAt, _ = time.Parse(time.RFC3339Nano, gAt)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *SessionStore) listRecentTurns(ctx context.Context, sess kernel.Session, limit int) ([]kernel.SessionTurn, error) {
	rows, err := s.db.SQL().QueryContext(ctx, `
SELECT turn_seq, author_principal, author_role, kind, key_version, content_ciphertext, created_at
FROM (
	SELECT turn_seq, author_principal, author_role, kind, key_version, content_ciphertext, created_at
	FROM session_turns
	WHERE session_id = ?
	ORDER BY turn_seq DESC
	LIMIT ?
)
ORDER BY turn_seq ASC`, sess.SessionID, limit)
	if err != nil {
		return nil, fmt.Errorf("query session turns: %w", err)
	}
	defer rows.Close()

	var out []kernel.SessionTurn
	for rows.Next() {
		var (
			turn          kernel.SessionTurn
			roleStr, kStr string
			keyVer        uint32
			ct            []byte
			createdStr    string
		)
		if err := rows.Scan(&turn.TurnSeq, &turn.AuthorPrincipal, &roleStr, &kStr, &keyVer, &ct, &createdStr); err != nil {
			return nil, fmt.Errorf("scan session turn: %w", err)
		}
		aad := buildSessionTurnAAD(sess.TenantID, sess.VerticalID, sess.SessionID, turn.TurnSeq)
		plain, decErr := s.cipher.DecryptWithAAD(aad, keyVer, ct)
		if decErr != nil {
			return nil, decErr
		}
		turn.SessionID = sess.SessionID
		turn.AuthorRole = kernel.Role(roleStr)
		turn.Kind = kernel.SessionTurnKind(kStr)
		turn.Content = string(plain)
		turn.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		out = append(out, turn)
	}
	return out, rows.Err()
}

func buildSessionTurnAAD(tenantID, verticalID, sessionID string, turnSeq uint64) []byte {
	return []byte(fmt.Sprintf("session_turns|content_ciphertext|%s|%s|%s|%d", tenantID, verticalID, sessionID, turnSeq))
}
