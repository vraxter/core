package kernel

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// AuditEventKind classifies immutable forensic records written to AuditLedger.
type AuditEventKind string

const (
	AuditActionIntent      AuditEventKind = "action_intent"
	AuditActionOutcome     AuditEventKind = "action_outcome"
	AuditActionFailed      AuditEventKind = "action_failed"
	AuditActionDenied      AuditEventKind = "action_denied"
	AuditPolicyDenied                     = AuditActionDenied
	AuditApprovalRequested AuditEventKind = "approval_requested"
	AuditApprovalResolved  AuditEventKind = "approval_resolved"
	AuditSkillLoaded       AuditEventKind = "skill_loaded"
	AuditSkillRejected     AuditEventKind = "skill_rejected"
	AuditConfigChanged        AuditEventKind = "config_changed"
	AuditAirgapDowngrade      AuditEventKind = "airgap_downgrade"
	AuditAccessDenied         AuditEventKind = "access_denied"
	AuditSessionCreated       AuditEventKind = "session_created"
	AuditSessionShared        AuditEventKind = "session_shared"
	AuditSessionAccessRevoked AuditEventKind = "session_access_revoked"
	AuditSessionClosed        AuditEventKind = "session_closed"
	AuditPlanProposed         AuditEventKind = "plan_proposed"
	AuditPlanApproved         AuditEventKind = "plan_approved"
	AuditPlanRejected         AuditEventKind = "plan_rejected"
	AuditArtifactEmitted      AuditEventKind = "artifact_emitted"
	AuditPlaybookSaved        AuditEventKind = "playbook_saved"
	AuditDaemonStarted        AuditEventKind = "daemon_started"
	AuditGovernanceDowngrade  AuditEventKind = "governance_downgrade"
	AuditRecoveryDetected     AuditEventKind = "recovery_detected"
	AuditOperationReconciled  AuditEventKind = "operation_reconciled"
	AuditBackupCreated        AuditEventKind = "backup_created"
	AuditBackupRestored       AuditEventKind = "backup_restored"
	AuditObjectiveCreated     AuditEventKind = "objective_created"
	AuditObjectivePlanVersion AuditEventKind = "objective_plan_versioned"
	AuditObjectiveEvaluating  AuditEventKind = "objective_evaluating"
	AuditObjectiveReplanning  AuditEventKind = "objective_replanning"
	AuditObjectiveCompleted   AuditEventKind = "objective_completed"
	AuditObjectiveFailed      AuditEventKind = "objective_failed"
	AuditObjectiveAborted     AuditEventKind = "objective_aborted"
	AuditEvidenceEmitted      AuditEventKind = "evidence_emitted"
	AuditRevocationCreated    AuditEventKind = "revocation_created"
	AuditConfigRolledBack     AuditEventKind = "config_rolled_back"
	AuditLicenseChecked       AuditEventKind = "license_checked"
	AuditClockAnomaly         AuditEventKind = "clock_anomaly"
	AuditLedgerAnchored       AuditEventKind = "ledger_anchored"
	AuditAnchorForkDetected   AuditEventKind = "anchor_fork_detected"
	AuditVerticalInstalled    AuditEventKind = "vertical_installed"
	AuditDelegationIssued     AuditEventKind = "delegation_issued"
	AuditDelegationExecuted   AuditEventKind = "delegation_executed"
	AuditDelegationDenied     AuditEventKind = "delegation_denied"
	AuditLeaseAcquired        AuditEventKind = "lease_acquired"
	AuditLeaseFenced          AuditEventKind = "lease_fenced"
	AuditIAMBreakGlass        AuditEventKind = "iam_break_glass"
	AuditSidecarCall          AuditEventKind = "sidecar_call"
	AuditSidecarFailSafe      AuditEventKind = "sidecar_fail_safe"
)

// AuditEntryInput is the caller-supplied payload submitted to AuditLedger.Append.
type AuditEntryInput struct {
	TenantID             string          `json:"tenant_id"`
	VerticalID           string          `json:"vertical_id"`
	PrincipalID          string          `json:"principal_id,omitempty"`
	PrincipalRole        Role            `json:"principal_role,omitempty"`
	Kind                 AuditEventKind  `json:"kind"`
	DecisionID           string          `json:"decision_id,omitempty"`
	ApprovalID           string          `json:"approval_id,omitempty"`
	ActionHash           string          `json:"action_hash,omitempty"`
	ParentEventID        string          `json:"parent_event_id,omitempty"`
	CorrelationID        string          `json:"correlation_id,omitempty"`
	ConfigHash           string          `json:"config_hash,omitempty"`
	PolicyHash           string          `json:"policy_hash,omitempty"`
	ExecutionContextHash string          `json:"execution_context_hash,omitempty"`
	KernelVersion        string          `json:"kernel_version,omitempty"`
	ObjectiveID          string          `json:"objective_id,omitempty"`
	PlanHash             string          `json:"plan_hash,omitempty"`
	RequestedBy          string          `json:"requested_by,omitempty"`
	ApprovedBy           string          `json:"approved_by,omitempty"`
	SkillVersion         string          `json:"skill_version,omitempty"`
	WASMSHA256           string          `json:"wasm_sha256,omitempty"`
	EventID              string          `json:"event_id,omitempty"`
	Source               string          `json:"source,omitempty"`
	NodeID               string          `json:"node_id,omitempty"`
	OriginatingClient    string          `json:"originating_client,omitempty"`
	Summary              string          `json:"summary"`
	Payload              json.RawMessage `json:"payload,omitempty"`
}

// Normalize canonicalizes TenantID and trims whitespace.
func (a *AuditEntryInput) Normalize() {
	a.TenantID = NormalizeTenantID(a.TenantID)
	a.VerticalID = strings.TrimSpace(a.VerticalID)
	a.PrincipalID = strings.TrimSpace(a.PrincipalID)
	a.ParentEventID = strings.TrimSpace(a.ParentEventID)
	a.CorrelationID = strings.TrimSpace(a.CorrelationID)
	a.ConfigHash = strings.TrimSpace(a.ConfigHash)
	a.PolicyHash = strings.TrimSpace(a.PolicyHash)
	a.ExecutionContextHash = strings.TrimSpace(a.ExecutionContextHash)
	a.KernelVersion = strings.TrimSpace(a.KernelVersion)
	a.ObjectiveID = strings.TrimSpace(a.ObjectiveID)
	a.PlanHash = strings.TrimSpace(a.PlanHash)
	a.RequestedBy = strings.TrimSpace(a.RequestedBy)
	a.ApprovedBy = strings.TrimSpace(a.ApprovedBy)
	a.SkillVersion = strings.TrimSpace(a.SkillVersion)
	a.WASMSHA256 = strings.ToLower(strings.TrimSpace(a.WASMSHA256))
	a.EventID = strings.TrimSpace(a.EventID)
	a.Source = strings.TrimSpace(a.Source)
	a.NodeID = strings.TrimSpace(a.NodeID)
	a.OriginatingClient = strings.TrimSpace(a.OriginatingClient)
	a.Summary = strings.TrimSpace(a.Summary)
}

// AuditEntry is a signed, hash-chained forensic ledger record.
type AuditEntry struct {
	Seq                  uint64          `json:"seq"`
	ID                   string          `json:"id"`
	Timestamp            time.Time       `json:"timestamp"`
	PrevHash             string          `json:"prev_hash"`
	EntryHash            string          `json:"entry_hash"`
	Signature            string          `json:"signature"`
	TenantID             string          `json:"tenant_id"`
	VerticalID           string          `json:"vertical_id"`
	PrincipalID          string          `json:"principal_id,omitempty"`
	PrincipalRole        Role            `json:"principal_role,omitempty"`
	Kind                 AuditEventKind  `json:"kind"`
	DecisionID           string          `json:"decision_id,omitempty"`
	ApprovalID           string          `json:"approval_id,omitempty"`
	ActionHash           string          `json:"action_hash,omitempty"`
	ParentEventID        string          `json:"parent_event_id,omitempty"`
	CorrelationID        string          `json:"correlation_id,omitempty"`
	ConfigHash           string          `json:"config_hash,omitempty"`
	PolicyHash           string          `json:"policy_hash,omitempty"`
	ExecutionContextHash string          `json:"execution_context_hash,omitempty"`
	KernelVersion        string          `json:"kernel_version,omitempty"`
	ObjectiveID          string          `json:"objective_id,omitempty"`
	PlanHash             string          `json:"plan_hash,omitempty"`
	RequestedBy          string          `json:"requested_by,omitempty"`
	ApprovedBy           string          `json:"approved_by,omitempty"`
	SkillVersion         string          `json:"skill_version,omitempty"`
	WASMSHA256           string          `json:"wasm_sha256,omitempty"`
	EventID              string          `json:"event_id,omitempty"`
	Source               string          `json:"source,omitempty"`
	NodeID               string          `json:"node_id,omitempty"`
	OriginatingClient    string          `json:"originating_client,omitempty"`
	Summary              string          `json:"summary"`
	Payload              json.RawMessage `json:"payload,omitempty"`
}

// AuditFilter scopes forensic log queries.
type AuditFilter struct {
	TenantID      string         `json:"tenant_id,omitempty"`
	VerticalID    string         `json:"vertical_id,omitempty"`
	Kind          AuditEventKind `json:"kind,omitempty"`
	CorrelationID string         `json:"correlation_id,omitempty"`
	Since         *time.Time     `json:"since,omitempty"`
	Until         *time.Time     `json:"until,omitempty"`
	AfterSeq      uint64         `json:"after_seq,omitempty"`
	Limit         int            `json:"limit,omitempty"`
}

// VerificationReport summarizes offline cryptographic verification of the ledger.
type VerificationReport struct {
	Valid              bool   `json:"valid"`
	EntriesChecked     uint64 `json:"entries_checked"`
	FirstSeq           uint64 `json:"first_seq"`
	LastSeq            uint64 `json:"last_seq"`
	LastHash           string `json:"last_hash"`
	BrokenAtSeq        uint64 `json:"broken_at_seq,omitempty"`
	FailureReason      string `json:"failure_reason,omitempty"`
	DualSinkConsistent bool   `json:"dual_sink_consistent"`
}

// AuditLedger is the single fail-closed forensic ledger per kernel lifecycle.
// If Append returns an error, the caller must abort before side effects occur.
type AuditLedger interface {
	Append(ctx context.Context, input AuditEntryInput) (AuditEntry, error)
	Query(ctx context.Context, filter AuditFilter) ([]AuditEntry, error)
	Verify(ctx context.Context) (VerificationReport, error)
}
