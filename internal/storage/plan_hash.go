package storage

import (
	"strings"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

// ComputePlanHash computes the deterministic RFC 8785 (JCS) SHA-256 hash over
// the ordered PlannedSteps of an ExecutionPlan to prevent plan tampering.
func ComputePlanHash(steps []kernel.PlannedStep) (string, error) {
	return crypto.CanonicalHashValue(steps)
}

type scopedPlanHashPayload struct {
	TenantID   string                `json:"tenant_id"`
	VerticalID string                `json:"vertical_id"`
	SessionID  string                `json:"session_id"`
	Steps      []kernel.PlannedStep  `json:"steps"`
	Artifacts  []kernel.ArtifactSpec `json:"artifacts,omitempty"`
}

// ComputeExecutionPlanHash binds TenantID, VerticalID, SessionID, Steps, and
// Artifacts into a canonical RFC 8785 SHA-256 digest so plans cannot be replayed
// across sessions/tenants or have artifacts injected post-approval.
func ComputeExecutionPlanHash(plan kernel.ExecutionPlan) (string, error) {
	return crypto.CanonicalHashValue(scopedPlanHashPayload{
		TenantID:   kernel.NormalizeTenantID(plan.TenantID),
		VerticalID: strings.TrimSpace(plan.VerticalID),
		SessionID:  strings.TrimSpace(plan.SessionID),
		Steps:      plan.Steps,
		Artifacts:  plan.Artifacts,
	})
}
