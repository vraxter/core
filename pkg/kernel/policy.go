package kernel

import (
	"context"
	"strings"
	"time"
)

// PolicyEffect defines the deterministic verdict of a policy rule.
type PolicyEffect string

const (
	EffectAllow           PolicyEffect = "allow"
	EffectDeny            PolicyEffect = "deny"
	EffectRequireApproval PolicyEffect = "require_approval"
)

// Valid reports whether e is a recognized PolicyEffect.
func (e PolicyEffect) Valid() bool {
	return e == EffectAllow || e == EffectDeny || e == EffectRequireApproval
}

// PolicyDecision is the authoritative authorization token minted by PolicyGate.
// No ActionExecutor may run without Allowed == true and a non-empty DecisionID.
type PolicyDecision struct {
	DecisionID       string       `json:"decision_id"`
	TenantID         string       `json:"tenant_id"`
	VerticalID       string       `json:"vertical_id"`
	PrincipalID      string       `json:"principal_id"`
	RequestedBy      string       `json:"requested_by,omitempty"`
	Effect           PolicyEffect `json:"effect"`
	Allowed          bool         `json:"allowed"`
	RequiresApproval bool         `json:"requires_approval"`
	ApprovalID       string       `json:"approval_id,omitempty"`
	ActionHash       string       `json:"action_hash"`
	RuleID           string       `json:"rule_id,omitempty"`
	Reason           string       `json:"reason,omitempty"`
	DecidedAt        time.Time    `json:"decided_at"`
}

// ApprovalState tracks the lifecycle of a persisted HITL approval ticket.
type ApprovalState string

const (
	ApprovalStatePending  ApprovalState = "pending"
	ApprovalStateApproved ApprovalState = "approved"
	ApprovalStateRejected ApprovalState = "rejected"
	ApprovalStateExpired  ApprovalState = "expired"
	ApprovalStateConsumed ApprovalState = "consumed"
)

// ApprovalTicket is persisted server-side when a policy requires human approval.
// Resumption strictly requires matching approval_id, constant-time nonce, valid
// TTL, and unchanged canonical action_hash.
type ApprovalTicket struct {
	ApprovalID           string         `json:"approval_id"`
	TenantID             string         `json:"tenant_id"`
	VerticalID           string         `json:"vertical_id"`
	DecisionID           string         `json:"decision_id"`
	RuleID               string         `json:"rule_id,omitempty"`
	ActionHash           string         `json:"action_hash"`
	PolicyHash           string         `json:"policy_hash,omitempty"`
	ExecutionContextHash string         `json:"execution_context_hash,omitempty"`
	ConfigHash           string         `json:"config_hash,omitempty"`
	Nonce                string         `json:"nonce,omitempty"`
	State                ApprovalState  `json:"state"`
	Proposal             ActionProposal `json:"proposal"`
	RequestedBy          string         `json:"requested_by"`
	ResolvedBy           string         `json:"resolved_by,omitempty"`
	ApproverPubKey       string         `json:"approver_pub_key,omitempty"`
	ApproverSignature    string         `json:"approver_signature,omitempty"`
	SignedApprovalJSON   string         `json:"signed_approval_json,omitempty"`
	Reason               string         `json:"reason,omitempty"`
	CreatedAt            time.Time      `json:"created_at"`
	ExpiresAt            time.Time      `json:"expires_at"`
	ResolvedAt           *time.Time     `json:"resolved_at,omitempty"`
}

// Normalize canonicalizes TenantID and trims whitespace.
func (t *ApprovalTicket) Normalize() {
	t.ApprovalID = strings.TrimSpace(t.ApprovalID)
	t.TenantID = NormalizeTenantID(t.TenantID)
	t.VerticalID = strings.TrimSpace(t.VerticalID)
	t.Proposal.Normalize()
}

// ApprovalDecision is the explicit human resolution choice for an ApprovalTicket.
type ApprovalDecision string

const (
	ApprovalApprove ApprovalDecision = "approve"
	ApprovalReject  ApprovalDecision = "reject"
)

// ApprovalResolution carries the inputs required to resolve a pending HITL ticket.
type ApprovalResolution struct {
	ApprovalID                   string           `json:"approval_id"`
	TenantID                     string           `json:"tenant_id"`
	VerticalID                   string           `json:"vertical_id"`
	Nonce                        string           `json:"nonce"`
	ExpectedActionHash           string           `json:"expected_action_hash,omitempty"`
	ExpectedPolicyHash           string           `json:"expected_policy_hash,omitempty"`
	ExpectedExecutionContextHash string           `json:"expected_execution_context_hash,omitempty"`
	Decision                     ApprovalDecision `json:"decision"`
	Approver                     Principal             `json:"approver"`
	Reason                       string                `json:"reason,omitempty"`
	SignedApproval               *SignedApprovalObject `json:"signed_approval,omitempty"`
}

// ApprovalResolutionResult returns the updated ticket and, when approved, the
// freshly minted PolicyDecision authorizing execution of the exact verified payload.
type ApprovalResolutionResult struct {
	Ticket         ApprovalTicket  `json:"ticket"`
	PolicyDecision *PolicyDecision `json:"policy_decision,omitempty"`
}

// PolicyGate is the single, non-bypassable policy interception point.
type PolicyGate interface {
	Evaluate(ctx context.Context, principal Principal, proposal ActionProposal, actionHash string) (PolicyDecision, error)
	ResolveApproval(ctx context.Context, req ApprovalResolution) (ApprovalResolutionResult, error)
	GetApproval(ctx context.Context, principal Principal, approvalID string) (ApprovalTicket, error)
	ListPendingApprovals(ctx context.Context, principal Principal, tenantID, verticalID string) ([]ApprovalTicket, error)
}
