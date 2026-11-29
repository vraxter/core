package kernel

import "time"

// ArtifactSpec declares a typed deliverable (e.g. OpenTofu .tf patch, ISO 27001
// Markdown report, or post-mortem) emitted by the cognitive plane or a skill.
type ArtifactSpec struct {
	Filename    string `json:"filename"`
	MediaType   string `json:"media_type"`
	Content     string `json:"content"`
	Description string `json:"description,omitempty"`
}

// ArtifactOutput captures the cryptographically hashed, safely written artifact
// materialized by ArtifactWriter and audited fail-closed in AuditLedger.
type ArtifactOutput struct {
	ArtifactID  string    `json:"artifact_id"`
	Filename    string    `json:"filename"`
	MediaType   string    `json:"media_type"`
	SHA256      string    `json:"sha256"`
	ByteSize    int64     `json:"byte_size"`
	StoragePath string    `json:"storage_path"`
	CreatedAt   time.Time `json:"created_at"`
}
