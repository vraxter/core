package kernel

import (
	"encoding/json"
	"time"
)

// CapabilityMetadata describes a discoverable operational capability exposed
// by a verified provider (initially mapped 1:1 to a signed WASM skill bundle).
type CapabilityMetadata struct {
	CapabilityID    string              `json:"capability_id"`
	Operation       string              `json:"operation"`
	ProviderType    string              `json:"provider_type"`
	ProviderName    string              `json:"provider_name"`
	ProviderVersion string              `json:"provider_version"`
	WASMSHA256      string              `json:"wasm_sha256,omitempty"`
	TrustTier       TrustTier           `json:"trust_tier"`
	Description     string              `json:"description,omitempty"`
	InputSchema     json.RawMessage     `json:"input_schema,omitempty"`
	OutputSchema    json.RawMessage     `json:"output_schema,omitempty"`
	Limits          ResourceLimits      `json:"limits"`
	Network         NetworkPolicy       `json:"network"`
	SecretRefs      []string            `json:"secret_refs,omitempty"`
	Idempotency     IdempotencyContract `json:"idempotency,omitzero"`
	ReadOnly        bool                `json:"read_only"`
	RiskClass       string              `json:"risk_class"`
	Tags            []string            `json:"tags,omitempty"`
}

// EvidenceAssuranceLevel documents the cryptographic trust anchor backing an
// EvidenceBundle so verifiers know the exact security boundary.
type EvidenceAssuranceLevel string

const (
	// AssuranceLocalHostKey indicates the bundle is signed with the host-local
	// audit.key Ed25519 key (protects integrity against external tampering and
	// non-root actors; does not defend against full root compromise until P2
	// external anchoring / HSM custody is configured).
	AssuranceLocalHostKey       EvidenceAssuranceLevel = "local_host_key"
	AssuranceExternallyAnchored EvidenceAssuranceLevel = "externally_anchored"
)

// EvidencePlanRecord captures an immutable PlanVersion inside an EvidenceBundle.
type EvidencePlanRecord struct {
	PlanVersion          int            `json:"plan_version"`
	ParentPlanHash       string         `json:"parent_plan_hash,omitempty"`
	PlanHash             string         `json:"plan_hash"`
	PlannerID            string         `json:"planner_id"`
	PlannerVersion       string         `json:"planner_version"`
	PolicyHash           string         `json:"policy_hash"`
	ExecutionContextHash string         `json:"execution_context_hash"`
	ConfigHash           string         `json:"config_hash"`
	WorkflowStatus       WorkflowStatus `json:"workflow_status"`
	ApprovedBy           []string       `json:"approved_by,omitempty"`
	CreatedAt            time.Time      `json:"created_at"`
}

// EvidenceNodeRecord captures the verifiable execution trace of a workflow node.
type EvidenceNodeRecord struct {
	PlanVersion         int                 `json:"plan_version"`
	NodeID              string              `json:"node_id"`
	Capability          string              `json:"capability,omitempty"`
	Target              string              `json:"target"`
	Status              WorkflowNodeStatus  `json:"status"`
	OperationID         string              `json:"operation_id,omitempty"`
	ExecutionState      ExecutionState      `json:"execution_state,omitempty"`
	ExternalEffectState ExternalEffectState `json:"external_effect_state,omitempty"`
	ReconciliationState ReconciliationState `json:"reconciliation_state,omitempty"`
	SkillVersion        string              `json:"skill_version,omitempty"`
	WASMSHA256          string              `json:"wasm_sha256,omitempty"`
	InputSHA256         string              `json:"input_sha256,omitempty"`
	OutputSHA256        string              `json:"output_sha256,omitempty"`
	Output              json.RawMessage     `json:"output,omitempty"`
	Artifacts           []ArtifactOutput    `json:"artifacts,omitempty"`
	Error               string              `json:"error,omitempty"`
	Attempts            int                 `json:"attempts"`
	Verifier            bool                `json:"verifier,omitempty"`
}

// EvidenceCriterionResult captures the evaluation result of one AcceptanceCriterion.
type EvidenceCriterionResult struct {
	CriterionID string `json:"criterion_id"`
	Description string `json:"description,omitempty"`
	NodeID      string `json:"node_id,omitempty"`
	Passed      bool   `json:"passed"`
	Detail      string `json:"detail,omitempty"`
}

// EvidenceBundle is a cryptographically signed forensic dossier emitted for
// completed, failed, aborted, or interrupted Objectives and verifiable offline.
type EvidenceBundle struct {
	BundleVersion        int                       `json:"bundle_version"`
	BundleID             string                    `json:"bundle_id"`
	GeneratedAt          time.Time                 `json:"generated_at"`
	AssuranceLevel       EvidenceAssuranceLevel    `json:"assurance_level"`
	AssuranceNote        string                    `json:"assurance_note"`
	ObjectiveID          string                    `json:"objective_id"`
	ExecutionKind        string                    `json:"execution_kind,omitempty"`
	EventID              string                    `json:"event_id,omitempty"`
	Source               string                    `json:"source,omitempty"`
	OriginatingClient    string                    `json:"originating_client,omitempty"`
	TenantID             string                    `json:"tenant_id"`
	VerticalID           string                    `json:"vertical_id"`
	Title                string                    `json:"title"`
	Goal                 string                    `json:"goal"`
	FinalStatus          ObjectiveStatus           `json:"final_status"`
	EvaluationSummary    string                    `json:"evaluation_summary,omitempty"`
	FailureReason        string                    `json:"failure_reason,omitempty"`
	RequestedBy          string                    `json:"requested_by"`
	ApprovedBy           []string                  `json:"approved_by,omitempty"`
	KernelVersion        string                    `json:"kernel_version"`
	ConfigHash           string                    `json:"config_hash"`
	PolicyHash           string                    `json:"policy_hash"`
	ExecutionContextHash string                    `json:"execution_context_hash"`
	Plans                []EvidencePlanRecord      `json:"plans"`
	Nodes                []EvidenceNodeRecord      `json:"nodes"`
	CriteriaResults      []EvidenceCriterionResult `json:"criteria_results,omitempty"`
	AuditSeqFrom         uint64                    `json:"audit_seq_from"`
	AuditSeqTo           uint64                    `json:"audit_seq_to"`
	AuditHeadHash        string                    `json:"audit_head_hash"`
	Artifacts            []ArtifactOutput          `json:"artifacts,omitempty"`
	SignerPubKey         string                    `json:"signer_pub_key"`
	Signature            string                    `json:"signature"`
}

// ExecuteSkillRequest invokes a single skill through the unified Objective
// (trivial 1-node Plan v1) governance pipeline without requiring an LLM.
type ExecuteSkillRequest struct {
	Principal      Principal       `json:"principal"`
	SkillName      string          `json:"skill_name"`
	Input          json.RawMessage `json:"input,omitempty"`
	SecretRefs     []string        `json:"secret_refs,omitempty"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
}

// CreateObjectiveRequest submits a new Objective (either deterministic with an
// explicit InitialDAG or goal-driven via Planner) for execution.
type CreateObjectiveRequest struct {
	Principal              Principal             `json:"principal"`
	Title                  string                `json:"title"`
	Goal                   string                `json:"goal"`
	TerminationPolicy      TerminationPolicy     `json:"termination_policy,omitempty"`
	Budget                 ObjectiveBudget       `json:"budget,omitempty"`
	Deadline               *time.Time            `json:"deadline,omitempty"`
	OperationalConstraints []string              `json:"operational_constraints,omitempty"`
	EscalationConditions   []string              `json:"escalation_conditions,omitempty"`
	AcceptanceCriteria     []AcceptanceCriterion `json:"acceptance_criteria,omitempty"`
	InitialDAG             *WorkflowDAGSpec      `json:"initial_dag,omitempty"`
}

// ObjectiveRunResult returns the persisted Objective snapshot, active PlanVersion,
// node states, evaluation criteria results, and optional signed EvidenceBundle.
type ObjectiveRunResult struct {
	Objective       Objective                 `json:"objective"`
	Plans           []PlanVersion             `json:"plans"`
	Nodes           []WorkflowNodeRecord      `json:"nodes"`
	CriteriaResults []EvidenceCriterionResult `json:"criteria_results,omitempty"`
	Evidence        *EvidenceBundle           `json:"evidence,omitempty"`
}
