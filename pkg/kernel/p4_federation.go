package kernel

import (
	"strings"
	"time"
)

const (
	// DelegationDomainSeparator prevents cross-protocol Ed25519 signature reuse.
	DelegationDomainSeparator = "vraxter.delegation.v1"
	// ReceiptDomainSeparator binds signed cross-node execution receipts.
	ReceiptDomainSeparator = "vraxter.receipt.v1"
)

// NodeIdentityProvider classifies how a Vraxter node authenticates across nodes.
type NodeIdentityProvider string

const (
	NodeIdentityLocalEd25519 NodeIdentityProvider = "local_ed25519"
	NodeIdentitySPIFFE       NodeIdentityProvider = "spiffe"
)

// NodeIdentity is a provider-agnostic node identity (supporting local Ed25519
// keys in air-gapped deployments and optional SPIFFE/SPIRE URIs).
type NodeIdentity struct {
	NodeID       string               `json:"node_id"`
	Provider     NodeIdentityProvider `json:"provider"`
	SPIFFEID     string               `json:"spiffe_id,omitempty"`
	PublicKeyHex string               `json:"public_key_hex"`
}

// Validate checks basic node identity invariants.
func (n NodeIdentity) Validate() error {
	if err := ValidateIdentifier(strings.TrimSpace(n.NodeID)); err != nil {
		return WrapError(ErrInvalidInput, "NodeIdentity.Validate", "invalid node_id: "+err.Error())
	}
	if strings.TrimSpace(n.PublicKeyHex) == "" {
		return WrapError(ErrInvalidInput, "NodeIdentity.Validate", "public_key_hex is required")
	}
	if n.Provider == NodeIdentitySPIFFE && !strings.HasPrefix(strings.TrimSpace(n.SPIFFEID), "spiffe://") {
		return WrapError(ErrInvalidInput, "NodeIdentity.Validate", "spiffe_id must start with spiffe://")
	}
	return nil
}

// DelegationAttenuation restricts EVERY operational dimension of a delegated
// operation. Re-delegations MUST strictly intersect/narrow parent bounds.
type DelegationAttenuation struct {
	AllowedCapabilities []string      `json:"allowed_capabilities,omitempty"`
	AllowedTargets      []string      `json:"allowed_targets,omitempty"`
	AllowedActionKinds  []ActionKind  `json:"allowed_action_kinds,omitempty"`
	ReadOnlyOnly        bool          `json:"read_only_only,omitempty"`
	MaxNodeExecutions   int           `json:"max_node_executions,omitempty"`
	MaxTimeout          time.Duration `json:"max_timeout,omitempty"`
	MaxFuel             uint64        `json:"max_fuel,omitempty"`
	MaxDelegationDepth  int           `json:"max_delegation_depth"`
	RequireLocalHITL    bool          `json:"require_local_hitl,omitempty"`
	AllowedNetworkModes []NetworkMode `json:"allowed_network_modes,omitempty"`
	AllowedSecretRefs   []string      `json:"allowed_secret_refs,omitempty"`
}

// DelegationToken is a signed, strictly attenuated delegation from IssuerNodeID
// to RecipientNodeID. Recipient's local Trust Kernel ALWAYS re-evaluates local
// policies and HITL before executing.
type DelegationToken struct {
	DomainSeparator    string                `json:"domain_separator"`
	DelegationID       string                `json:"delegation_id"`
	ParentDelegationID string                `json:"parent_delegation_id,omitempty"`
	Depth              int                   `json:"depth"`
	OrganizationID     string                `json:"organization_id,omitempty"`
	TenantID           string                `json:"tenant_id"`
	VerticalID         string                `json:"vertical_id"`
	IssuerNodeID       string                `json:"issuer_node_id"`
	IssuerSPIFFEID     string                `json:"issuer_spiffe_id,omitempty"`
	IssuerPubKey       string                `json:"issuer_pub_key"`
	RecipientNodeID    string                `json:"recipient_node_id"`
	OriginPrincipal    string                `json:"origin_principal"`
	Attenuation        DelegationAttenuation `json:"attenuation"`
	IssuedAt           time.Time             `json:"issued_at"`
	ExpiresAt          time.Time             `json:"expires_at"`
	Signature          string                `json:"signature"`
}

// DelegationReceipt is the verifiable Ed25519 receipt emitted by a receiving
// node after locally authorizing and executing a delegated operation.
// TraceID (W3C traceparent) is strictly for observability, never security.
type DelegationReceipt struct {
	DomainSeparator    string          `json:"domain_separator"`
	ExecutionID        string          `json:"execution_id"`
	CorrelationID      string          `json:"correlation_id"`
	TraceID            string          `json:"trace_id,omitempty"`
	DelegationID       string          `json:"delegation_id"`
	IssuerNodeID       string          `json:"issuer_node_id"`
	RecipientNodeID    string          `json:"recipient_node_id"`
	EffectivePrincipal string          `json:"effective_principal"`
	ObjectiveID        string          `json:"objective_id,omitempty"`
	PlanHash           string          `json:"plan_hash"`
	PolicyHash         string          `json:"policy_hash"`
	Status             ObjectiveStatus `json:"status"`
	OutputSHA256       string          `json:"output_sha256,omitempty"`
	EvidenceBundleID   string          `json:"evidence_bundle_id,omitempty"`
	AuditSeq           uint64          `json:"audit_seq"`
	CompletedAt        time.Time       `json:"completed_at"`
	RecipientPubKey    string          `json:"recipient_pub_key"`
	Signature          string          `json:"signature"`
}

// OperationConsistencyClass distinguishes local autonomous work from shared-
// resource mutations requiring lease + monotonic fencing tokens during partitions.
type OperationConsistencyClass string

const (
	ConsistencyLocalAutonomous OperationConsistencyClass = "local_autonomous"
	ConsistencySharedResource  OperationConsistencyClass = "shared_resource"
)

// ResourceLease grants bounded mutual exclusion over a shared resource with a
// strictly monotonic FencingToken validated by the target/adapter.
type ResourceLease struct {
	LeaseID      string    `json:"lease_id"`
	ResourceID   string    `json:"resource_id"`
	HolderNodeID string    `json:"holder_node_id"`
	FencingToken uint64    `json:"fencing_token"`
	AcquiredAt   time.Time `json:"acquired_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// OrgIsolationMode explicitly differentiates logical multi-org grouping from
// cryptographic/process isolation (never forcing shared multi-tenancy).
type OrgIsolationMode string

const (
	IsolationLogical       OrgIsolationMode = "logical"
	IsolationCryptographic OrgIsolationMode = "cryptographic"
)

// OrganizationScope captures the P4.3 enterprise hierarchy:
// organization -> tenant -> vertical -> principals / policies / resources.
type OrganizationScope struct {
	OrganizationID string           `json:"organization_id"`
	TenantID       string           `json:"tenant_id"`
	VerticalID     string           `json:"vertical_id"`
	IsolationMode  OrgIsolationMode `json:"isolation_mode"`
}
