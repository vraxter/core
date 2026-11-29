package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/pkg/kernel"
)

const (
	defaultSessionMaxTurns = 50
	maxAllowedSessionTurns = 500
	defaultSessionTTL      = 24 * time.Hour
)

// TextRedactor scrubs secrets from turn content before AES-256-GCM encryption.
type TextRedactor func(string) string

// GlobalRoleLookup resolves a principal's configured global RBAC role within
// (tenantID, verticalID) so ShareSession prevents escalating global viewers.
type GlobalRoleLookup func(tenantID, verticalID, principalID string) (kernel.Role, bool)

// SessionStoreConfig configures the persistent encrypted collaborative SessionStore.
type SessionStoreConfig struct {
	DB         *DB
	Cipher     *FieldCipher
	Redact     TextRedactor
	LookupRole GlobalRoleLookup
	Clock      func() time.Time
}

// SessionStore implements kernel.SessionStore over SQLite WAL with BEGIN IMMEDIATE
// transactions, per-session ACL enforcement, optimistic concurrency, secret
// redaction, and AES-256-GCM turn encryption bound to tenant|vertical|session|seq.
type SessionStore struct {
	db         *DB
	cipher     *FieldCipher
	redact     TextRedactor
	lookupRole GlobalRoleLookup
	clock      func() time.Time
}

// NewSessionStore validates mandatory dependencies and constructs SessionStore.
func NewSessionStore(cfg SessionStoreConfig) (*SessionStore, error) {
	if cfg.DB == nil || cfg.Cipher == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewSessionStore", "db and field cipher are required")
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	return &SessionStore{
		db:         cfg.DB,
		cipher:     cfg.Cipher,
		redact:     cfg.Redact,
		lookupRole: cfg.LookupRole,
		clock:      clock,
	}, nil
}

// CreateSession creates a new encrypted session inside a BEGIN IMMEDIATE
// transaction and registers creator automatically as its owner participant.
func (s *SessionStore) CreateSession(ctx context.Context, creator kernel.Principal, in kernel.CreateSessionInput) (kernel.Session, error) {
	creator.Normalize()
	if err := creator.Validate(); err != nil {
		return kernel.Session{}, err
	}
	if creator.Role != kernel.RoleOperator && creator.Role != kernel.RoleSecurityAdmin {
		return kernel.Session{}, kernel.WrapError(kernel.ErrPermissionDenied, "SessionStore.CreateSession", "role "+string(creator.Role)+" cannot create sessions")
	}

	tenantID := kernel.NormalizeTenantID(in.TenantID)
	if in.TenantID == "" {
		tenantID = creator.TenantID
	}
	verticalID := strings.TrimSpace(in.VerticalID)
	if verticalID == "" {
		verticalID = creator.VerticalID
	}
	if tenantID != creator.TenantID || verticalID != creator.VerticalID {
		return kernel.Session{}, kernel.WrapError(kernel.ErrPermissionDenied, "SessionStore.CreateSession", "cross-tenant or cross-vertical session creation denied")
	}

	maxTurns := in.MaxTurns
	if maxTurns <= 0 {
		maxTurns = defaultSessionMaxTurns
	}
	if maxTurns > maxAllowedSessionTurns {
		return kernel.Session{}, kernel.WrapError(kernel.ErrInvalidInput, "SessionStore.CreateSession", fmt.Sprintf("max_turns cannot exceed %d", maxAllowedSessionTurns))
	}
	ttl := in.TTL
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}

	id, err := uuid.NewV7()
	if err != nil {
		return kernel.Session{}, kernel.WrapError(kernel.ErrCryptoFailure, "SessionStore.CreateSession", "failed generating UUIDv7")
	}
	sessionID := id.String()
	corrID := strings.TrimSpace(in.CorrelationID)
	if corrID == "" {
		corrID = sessionID
	}
	title := strings.TrimSpace(in.Title)
	now := s.clock().UTC()
	expiresAt := now.Add(ttl)

	ownerPart := kernel.SessionParticipant{
		SessionID:   sessionID,
		Principal:   creator.ID,
		AccessLevel: kernel.SessionAccessOwner,
		GrantedBy:   creator.ID,
		GrantedAt:   now,
	}

	err = s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		const insSess = `
INSERT INTO sessions (
	session_id, tenant_id, vertical_id, correlation_id, title,
	owner_principal, status, next_seq, max_turns, expires_at, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)`
		if _, err := tx.ExecContext(ctx, insSess,
			sessionID, tenantID, verticalID, corrID, title,
			creator.ID, string(kernel.SessionStatusOpen), maxTurns,
			expiresAt.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano),
		); err != nil {
			return fmt.Errorf("insert session: %w", err)
		}
		const insPart = `
INSERT INTO session_participants (session_id, principal, access_level, granted_by, granted_at)
VALUES (?, ?, ?, ?, ?)`
		if _, err := tx.ExecContext(ctx, insPart,
			sessionID, creator.ID, string(kernel.SessionAccessOwner), creator.ID, now.Format(time.RFC3339Nano),
		); err != nil {
			return fmt.Errorf("insert owner participant: %w", err)
		}
		return nil
	})
	if err != nil {
		return kernel.Session{}, err
	}

	return kernel.Session{
		SessionID:      sessionID,
		TenantID:       tenantID,
		VerticalID:     verticalID,
		CorrelationID:  corrID,
		Title:          title,
		OwnerPrincipal: creator.ID,
		Status:         kernel.SessionStatusOpen,
		NextSeq:        1,
		MaxTurns:       maxTurns,
		ExpiresAt:      expiresAt,
		CreatedAt:      now,
		UpdatedAt:      now,
		Participants:   []kernel.SessionParticipant{ownerPart},
	}, nil
}

// GetSession verifies session membership (or security_admin in the exact same
// tenant/vertical) and returns session metadata, participants, and the last N
// decrypted turns authenticated via AAD tenant_id|vertical_id|session_id|turn_seq.
func (s *SessionStore) GetSession(ctx context.Context, actor kernel.Principal, sessionID string, lastTurns int) (kernel.Session, error) {
	actor.Normalize()
	if err := actor.Validate(); err != nil {
		return kernel.Session{}, err
	}
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return kernel.Session{}, kernel.WrapError(kernel.ErrInvalidInput, "SessionStore.GetSession", "session_id is required")
	}

	sess, err := loadSessionQuery(ctx, s.db.SQL(), sid)
	if err != nil {
		return kernel.Session{}, err
	}
	if sess.TenantID != actor.TenantID || sess.VerticalID != actor.VerticalID {
		return kernel.Session{}, kernel.WrapError(kernel.ErrPermissionDenied, "SessionStore.GetSession", "cross-tenant or cross-vertical session access denied")
	}

	level, isMember, err := loadParticipantLevelQuery(ctx, s.db.SQL(), sid, actor.ID)
	if err != nil {
		return kernel.Session{}, err
	}
	if !isMember && actor.Role != kernel.RoleSecurityAdmin {
		return kernel.Session{}, kernel.WrapError(kernel.ErrPermissionDenied, "SessionStore.GetSession", "principal is not a participant of this session")
	}
	_ = level

	now := s.clock().UTC()
	if sess.Status == kernel.SessionStatusOpen && !now.Before(sess.ExpiresAt) {
		sess.Status = kernel.SessionStatusExpired
	}

	participants, err := listParticipantsQuery(ctx, s.db.SQL(), sid)
	if err != nil {
		return kernel.Session{}, err
	}
	limit := lastTurns
	if limit <= 0 || limit > sess.MaxTurns {
		limit = sess.MaxTurns
	}
	turns, err := s.listRecentTurns(ctx, sess, limit)
	if err != nil {
		return kernel.Session{}, err
	}
	sess.Participants = participants
	sess.Turns = turns
	return sess, nil
}

func isNoRows(err error) bool { return errors.Is(err, sql.ErrNoRows) }
