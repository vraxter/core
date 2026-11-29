package kernel

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// SessionStatus represents the lifecycle state of a collaborative session.
type SessionStatus string

const (
	SessionStatusOpen    SessionStatus = "open"
	SessionStatusClosed  SessionStatus = "closed"
	SessionStatusExpired SessionStatus = "expired"
)

// SessionAccessLevel governs per-session authorization in session_participants.
type SessionAccessLevel string

const (
	SessionAccessOwner        SessionAccessLevel = "owner"
	SessionAccessCollaborator SessionAccessLevel = "collaborator"
	SessionAccessObserver     SessionAccessLevel = "observer"
)

// Valid reports whether l is a recognized SessionAccessLevel.
func (l SessionAccessLevel) Valid() bool {
	return l == SessionAccessOwner || l == SessionAccessCollaborator || l == SessionAccessObserver
}

// CanWrite reports whether l allows appending turns to a session.
func (l SessionAccessLevel) CanWrite() bool {
	return l == SessionAccessOwner || l == SessionAccessCollaborator
}

// SessionTurnKind classifies a persisted encrypted session turn.
type SessionTurnKind string

const (
	TurnKindUser        SessionTurnKind = "user"
	TurnKindAssistant   SessionTurnKind = "assistant"
	TurnKindSkillResult SessionTurnKind = "skill_result"
	TurnKindHandoff     SessionTurnKind = "handoff"
)

// Valid reports whether k is a supported SessionTurnKind.
func (k SessionTurnKind) Valid() bool {
	switch k {
	case TurnKindUser, TurnKindAssistant, TurnKindSkillResult, TurnKindHandoff:
		return true
	default:
		return false
	}
}

// SessionParticipant records an ACL grant on a single session.
type SessionParticipant struct {
	SessionID   string             `json:"session_id"`
	Principal   string             `json:"principal"`
	AccessLevel SessionAccessLevel `json:"access_level"`
	GrantedBy   string             `json:"granted_by"`
	GrantedAt   time.Time          `json:"granted_at"`
}

// SessionTurn represents a single decrypted, author-attributed session message.
type SessionTurn struct {
	SessionID       string          `json:"session_id"`
	TurnSeq         uint64          `json:"turn_seq"`
	AuthorPrincipal string          `json:"author_principal"`
	AuthorRole      Role            `json:"author_role"`
	Kind            SessionTurnKind `json:"kind"`
	Content         string          `json:"content"`
	CreatedAt       time.Time       `json:"created_at"`
}

// FormatAttributedTurn renders a turn with explicit multi-engineer attribution
// for cognitive context injection: "[author_principal (kind)]: content".
func FormatAttributedTurn(t SessionTurn) string {
	return fmt.Sprintf("[%s (%s)]: %s", strings.TrimSpace(t.AuthorPrincipal), t.Kind, t.Content)
}

// Session models a persistent encrypted collaborative session scoped strictly
// to (TenantID, VerticalID).
type Session struct {
	SessionID      string               `json:"session_id"`
	TenantID       string               `json:"tenant_id"`
	VerticalID     string               `json:"vertical_id"`
	CorrelationID  string               `json:"correlation_id"`
	Title          string               `json:"title"`
	OwnerPrincipal string               `json:"owner_principal"`
	Status         SessionStatus        `json:"status"`
	NextSeq        uint64               `json:"next_seq"`
	MaxTurns       int                  `json:"max_turns"`
	ExpiresAt      time.Time            `json:"expires_at"`
	CreatedAt      time.Time            `json:"created_at"`
	UpdatedAt      time.Time            `json:"updated_at"`
	Participants   []SessionParticipant `json:"participants,omitempty"`
	Turns          []SessionTurn        `json:"turns,omitempty"`
}

// CreateSessionInput specifies parameters for creating a new encrypted session.
type CreateSessionInput struct {
	TenantID      string        `json:"tenant_id"`
	VerticalID    string        `json:"vertical_id"`
	CorrelationID string        `json:"correlation_id,omitempty"`
	Title         string        `json:"title,omitempty"`
	MaxTurns      int           `json:"max_turns,omitempty"`
	TTL           time.Duration `json:"ttl,omitempty"`
}

// AppendTurnInput specifies a turn to append with optional optimistic locking.
type AppendTurnInput struct {
	SessionID      string          `json:"session_id"`
	Kind           SessionTurnKind `json:"kind"`
	Content        string          `json:"content"`
	ExpectedSeq    *uint64         `json:"expected_seq,omitempty"`
	AuthorOverride string          `json:"author_override,omitempty"`
}

// ShareSessionInput grants collaborator or observer access to a target principal.
type ShareSessionInput struct {
	SessionID        string             `json:"session_id"`
	TargetPrincipal  string             `json:"target_principal"`
	TargetTenantID   string             `json:"target_tenant_id,omitempty"`
	TargetVerticalID string             `json:"target_vertical_id,omitempty"`
	TargetGlobalRole Role               `json:"target_global_role,omitempty"`
	AccessLevel      SessionAccessLevel `json:"access_level"`
}

// RevokeParticipantInput removes a participant's ACL entry from a session.
type RevokeParticipantInput struct {
	SessionID       string `json:"session_id"`
	TargetPrincipal string `json:"target_principal"`
}

// SessionStore is the orthogonal kernel persistence boundary for encrypted
// multi-user sessions with per-session ACL enforcement.
type SessionStore interface {
	CreateSession(ctx context.Context, creator Principal, in CreateSessionInput) (Session, error)
	GetSession(ctx context.Context, actor Principal, sessionID string, lastTurns int) (Session, error)
	ListSessions(ctx context.Context, actor Principal, tenantID, verticalID string) ([]Session, error)
	AppendTurn(ctx context.Context, actor Principal, in AppendTurnInput) (SessionTurn, error)
	ShareSession(ctx context.Context, actor Principal, in ShareSessionInput) (SessionParticipant, error)
	RevokeParticipant(ctx context.Context, actor Principal, in RevokeParticipantInput) error
	CloseSession(ctx context.Context, actor Principal, sessionID string) (Session, error)
}
