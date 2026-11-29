package storage

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

// ListSessions lists all sessions within (tenantID, verticalID) accessible by
// actor (owned or shared with actor, or all scope sessions for security_admin).
func (s *SessionStore) ListSessions(ctx context.Context, actor kernel.Principal, tenantID, verticalID string) ([]kernel.Session, error) {
	actor.Normalize()
	if err := actor.Validate(); err != nil {
		return nil, err
	}
	tID := kernel.NormalizeTenantID(tenantID)
	if tenantID == "" {
		tID = actor.TenantID
	}
	vID := strings.TrimSpace(verticalID)
	if vID == "" {
		vID = actor.VerticalID
	}
	if tID != actor.TenantID || vID != actor.VerticalID {
		return nil, kernel.WrapError(kernel.ErrPermissionDenied, "SessionStore.ListSessions", "cross-tenant or cross-vertical listing denied")
	}

	var rows *sql.Rows
	var err error
	if actor.Role == kernel.RoleSecurityAdmin {
		rows, err = s.db.SQL().QueryContext(ctx, `
SELECT session_id, tenant_id, vertical_id, correlation_id, title,
       owner_principal, status, next_seq, max_turns, expires_at, created_at, updated_at
FROM sessions
WHERE tenant_id = ? AND vertical_id = ?
ORDER BY updated_at DESC`, tID, vID)
	} else {
		rows, err = s.db.SQL().QueryContext(ctx, `
SELECT s.session_id, s.tenant_id, s.vertical_id, s.correlation_id, s.title,
       s.owner_principal, s.status, s.next_seq, s.max_turns, s.expires_at, s.created_at, s.updated_at
FROM sessions s
INNER JOIN session_participants p ON p.session_id = s.session_id
WHERE s.tenant_id = ? AND s.vertical_id = ? AND p.principal = ?
ORDER BY s.updated_at DESC`, tID, vID, actor.ID)
	}
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	defer rows.Close()

	now := s.clock().UTC()
	var out []kernel.Session
	for rows.Next() {
		sess, scanErr := scanSessionRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		if sess.Status == kernel.SessionStatusOpen && !now.Before(sess.ExpiresAt) {
			sess.Status = kernel.SessionStatusExpired
		}
		out = append(out, sess)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sessions: %w", err)
	}
	return out, nil
}

// AppendTurn enforces status/TTL, write ACL (owner|collaborator; observers
// rejected with ErrDenied), optional expected_seq optimistic concurrency
// (ErrSessionConflict), secret redaction, AES-256-GCM encryption bound to
// tenant|vertical|session|turn_seq, and max_turns sliding-window pruning.
func (s *SessionStore) AppendTurn(ctx context.Context, actor kernel.Principal, in kernel.AppendTurnInput) (kernel.SessionTurn, error) {
	actor.Normalize()
	if err := actor.Validate(); err != nil {
		return kernel.SessionTurn{}, err
	}
	sid := strings.TrimSpace(in.SessionID)
	if sid == "" || !in.Kind.Valid() || strings.TrimSpace(in.Content) == "" {
		return kernel.SessionTurn{}, kernel.WrapError(kernel.ErrInvalidInput, "SessionStore.AppendTurn", "session_id, valid kind, and non-empty content are required")
	}
	if err := rejectAADDelimiter("SessionStore.AppendTurn", "session_id", sid); err != nil {
		return kernel.SessionTurn{}, err
	}

	var (
		createdTurn kernel.SessionTurn
		expiredHit  bool
	)
	err := s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		sess, err := loadSessionQuery(ctx, tx, sid)
		if err != nil {
			return err
		}
		if sess.TenantID != actor.TenantID || sess.VerticalID != actor.VerticalID {
			return kernel.WrapError(kernel.ErrPermissionDenied, "SessionStore.AppendTurn", "cross-tenant or cross-vertical turn write denied")
		}

		level, isMember, err := loadParticipantLevelQuery(ctx, tx, sid, actor.ID)
		if err != nil {
			return err
		}
		if !isMember {
			return kernel.WrapError(kernel.ErrPermissionDenied, "SessionStore.AppendTurn", "principal is not a participant of this session")
		}
		if !level.CanWrite() || actor.Role == kernel.RoleViewer {
			return kernel.WrapError(kernel.ErrDenied, "SessionStore.AppendTurn", "observer or viewer role is strictly read-only")
		}

		now := s.clock().UTC()
		if sess.Status == kernel.SessionStatusClosed {
			return kernel.WrapError(kernel.ErrSessionClosed, "SessionStore.AppendTurn", "cannot append to closed session")
		}
		if sess.Status == kernel.SessionStatusExpired || !now.Before(sess.ExpiresAt) {
			if sess.Status != kernel.SessionStatusExpired {
				if _, updErr := tx.ExecContext(ctx, `UPDATE sessions SET status = ?, updated_at = ? WHERE session_id = ?`,
					string(kernel.SessionStatusExpired), now.Format(time.RFC3339Nano), sid); updErr != nil {
					return fmt.Errorf("mark session expired: %w", updErr)
				}
			}
			expiredHit = true
			return nil
		}

		if in.ExpectedSeq != nil && *in.ExpectedSeq != sess.NextSeq {
			return kernel.WrapError(kernel.ErrSessionConflict, "SessionStore.AppendTurn",
				fmt.Sprintf("expected_seq %d does not match current next_seq %d", *in.ExpectedSeq, sess.NextSeq))
		}

		turnSeq := sess.NextSeq
		content := in.Content
		if s.redact != nil {
			content = s.redact(content)
		}
		aad := buildSessionTurnAAD(sess.TenantID, sess.VerticalID, sid, turnSeq)
		ct, keyVer, encErr := s.cipher.EncryptWithAAD(aad, []byte(content))
		if encErr != nil {
			return encErr
		}

		author := actor.ID
		if (in.Kind == kernel.TurnKindAssistant || in.Kind == kernel.TurnKindSkillResult) && strings.TrimSpace(in.AuthorOverride) != "" {
			author = strings.TrimSpace(in.AuthorOverride)
		}

		const insTurn = `
INSERT INTO session_turns (
	session_id, turn_seq, author_principal, author_role, kind, key_version, content_ciphertext, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
		if _, err := tx.ExecContext(ctx, insTurn,
			sid, turnSeq, author, string(actor.Role), string(in.Kind), keyVer, ct, now.Format(time.RFC3339Nano),
		); err != nil {
			return fmt.Errorf("insert session turn: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET next_seq = ?, updated_at = ? WHERE session_id = ?`,
			turnSeq+1, now.Format(time.RFC3339Nano), sid,
		); err != nil {
			return fmt.Errorf("update session next_seq: %w", err)
		}
		if sess.MaxTurns > 0 && turnSeq > uint64(sess.MaxTurns) {
			cutoff := turnSeq - uint64(sess.MaxTurns)
			if _, err := tx.ExecContext(ctx, `DELETE FROM session_turns WHERE session_id = ? AND turn_seq <= ?`, sid, cutoff); err != nil {
				return fmt.Errorf("prune session turns: %w", err)
			}
		}

		createdTurn = kernel.SessionTurn{
			SessionID:       sid,
			TurnSeq:         turnSeq,
			AuthorPrincipal: author,
			AuthorRole:      actor.Role,
			Kind:            in.Kind,
			Content:         content,
			CreatedAt:       now,
		}
		return nil
	})
	if err != nil {
		return kernel.SessionTurn{}, err
	}
	if expiredHit {
		return kernel.SessionTurn{}, kernel.WrapError(kernel.ErrSessionExpired, "SessionStore.AppendTurn", "session TTL has expired")
	}
	return createdTurn, nil
}
