package kernel

import (
	"context"
	"time"
)

// Playbook represents a verified, tenant-isolated episodic runbook persisted
// with FTS5 lexical indexing over title/tags and AES-256-GCM encrypted resolution.
type Playbook struct {
	PlaybookID      string    `json:"playbook_id"`
	TenantID        string    `json:"tenant_id"`
	VerticalID      string    `json:"vertical_id"`
	SourceSessionID string    `json:"source_session_id,omitempty"`
	Title           string    `json:"title"`
	Tags            []string  `json:"tags,omitempty"`
	Resolution      string    `json:"resolution"`
	VerifiedBy      string    `json:"verified_by"`
	CreatedAt       time.Time `json:"created_at"`
}

// SavePlaybookInput captures fields required to persist a verified local runbook.
type SavePlaybookInput struct {
	TenantID        string   `json:"tenant_id"`
	VerticalID      string   `json:"vertical_id"`
	SourceSessionID string   `json:"source_session_id,omitempty"`
	Title           string   `json:"title"`
	Tags            []string `json:"tags,omitempty"`
	Resolution      string   `json:"resolution"`
}

// PromoteSessionInput promotes a closed collaborative session into a verified Playbook.
type PromoteSessionInput struct {
	SessionID          string   `json:"session_id"`
	Title              string   `json:"title"`
	Tags               []string `json:"tags,omitempty"`
	ResolutionOverride string   `json:"resolution_override,omitempty"`
}

// PlaybookStore persists and searches tenant-scoped local runbooks offline via FTS5.
type PlaybookStore interface {
	SavePlaybook(ctx context.Context, actor Principal, in SavePlaybookInput) (Playbook, error)
	SearchPlaybooks(ctx context.Context, tenantID, verticalID, query string, limit int) ([]Playbook, error)
}
