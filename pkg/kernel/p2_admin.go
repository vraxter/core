package kernel

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// ApprovalDomainSeparator is embedded inside every canonical SignedApprovalObject
// to prevent cross-protocol signature reuse.
const ApprovalDomainSeparator = "vraxter.approval.v1"

// SignedApprovalObject is the canonical RFC 8785 JCS approval transaction
// signed by an approver's personal Ed25519 key (strictly separated from mTLS
// transport channel authentication). Proves personal key authorship; full
// organizational non-repudiation additionally requires enrollment, custody,
// revocation, and trusted timestamping.
type SignedApprovalObject struct {
	DomainSeparator      string           `json:"domain_separator"`
	ApprovalID           string           `json:"approval_id"`
	DecisionID           string           `json:"decision_id,omitempty"`
	ObjectiveID          string           `json:"objective_id,omitempty"`
	PlanHash             string           `json:"plan_hash,omitempty"`
	PolicyHash           string           `json:"policy_hash"`
	ExecutionContextHash string           `json:"execution_context_hash"`
	ActionHash           string           `json:"action_hash,omitempty"`
	TenantID             string           `json:"tenant_id"`
	VerticalID           string           `json:"vertical_id"`
	RequestedBy          string           `json:"requested_by"`
	ApprovedBy           string           `json:"approved_by"`
	Decision             ApprovalDecision `json:"decision"`
	Nonce                string           `json:"nonce"`
	SignedAt             string           `json:"signed_at,omitempty"`
	ExpiresAt            string           `json:"expires_at"`
	SignerPubKey         string           `json:"signer_pub_key"`
	Signature            string           `json:"signature"`
}

// RevocationKind classifies persistent security revocations.
type RevocationKind string

const (
	RevocationPrincipal  RevocationKind = "principal"
	RevocationCertSerial RevocationKind = "cert_serial"
	RevocationPublicKey  RevocationKind = "public_key"
	RevocationSession    RevocationKind = "session"
)

// Valid reports whether k is a supported RevocationKind.
func (k RevocationKind) Valid() bool {
	switch k {
	case RevocationPrincipal, RevocationCertSerial, RevocationPublicKey, RevocationSession:
		return true
	default:
		return false
	}
}

// RevocationRecord is a persistent, audited revocation that actively terminates
// live sessions/streams and survives daemon restarts.
type RevocationRecord struct {
	RevocationID string         `json:"revocation_id"`
	TenantID     string         `json:"tenant_id"`
	VerticalID   string         `json:"vertical_id"`
	Kind         RevocationKind `json:"kind"`
	Subject      string         `json:"subject"`
	RevokedBy    string         `json:"revoked_by"`
	Reason       string         `json:"reason"`
	RevokedAt    time.Time      `json:"revoked_at"`
}

// Normalize canonicalizes scope and subject fields.
func (r *RevocationRecord) Normalize() {
	r.TenantID = NormalizeTenantID(r.TenantID)
	r.VerticalID = strings.TrimSpace(r.VerticalID)
	r.Subject = strings.TrimSpace(r.Subject)
	r.RevokedBy = strings.TrimSpace(r.RevokedBy)
	r.Reason = strings.TrimSpace(r.Reason)
}

// RevocationStore persists security revocations durably in SQLite.
type RevocationStore interface {
	Revoke(ctx context.Context, rec RevocationRecord) error
	IsRevoked(ctx context.Context, tenantID, verticalID string, kind RevocationKind, subject string) (bool, RevocationRecord, error)
	List(ctx context.Context, tenantID, verticalID string, kind RevocationKind) ([]RevocationRecord, error)
}

// ConfigVersionRecord stores an immutable canonical configuration snapshot
// enabling `config history`, `config diff`, and audited `config rollback`.
type ConfigVersionRecord struct {
	Version              int       `json:"version"`
	PrevVersion          int       `json:"prev_version"`
	TenantID             string    `json:"tenant_id"`
	VerticalID           string    `json:"vertical_id"`
	ConfigHash           string    `json:"config_hash"`
	PolicyHash           string    `json:"policy_hash"`
	ExecutionContextHash string    `json:"execution_context_hash"`
	Author               string    `json:"author"`
	Reason               string    `json:"reason"`
	SignedBy             string    `json:"signed_by,omitempty"`
	ValidationStatus     string    `json:"validation_status"`
	CanonicalYAML        string    `json:"canonical_yaml"`
	SignatureHex         string    `json:"signature_hex,omitempty"`
	CreatedAt            time.Time `json:"created_at"`
}

// ConfigDiffEntry describes one canonical difference between two config versions.
type ConfigDiffEntry struct {
	Path   string `json:"path"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	Change string `json:"change"` // added | removed | modified
}

// ConfigProposal is the canonical change artifact produced by Prepare -> Sign
// Offline -> Apply so production hosts never need `config_admin.key` on disk.
type ConfigProposal struct {
	ProposalID           string    `json:"proposal_id"`
	TenantID             string    `json:"tenant_id"`
	VerticalID           string    `json:"vertical_id"`
	BaseConfigHash       string    `json:"base_config_hash"`
	ProposedConfigHash   string    `json:"proposed_config_hash"`
	ProposedPolicyHash   string    `json:"proposed_policy_hash"`
	Author               string    `json:"author"`
	Reason               string    `json:"reason"`
	CanonicalYAML        string    `json:"canonical_yaml"`
	CreatedAt            time.Time `json:"created_at"`
	OfflineSignerPubKey  string    `json:"offline_signer_pub_key,omitempty"`
	OfflineSignatureHex  string    `json:"offline_signature_hex,omitempty"`
}

// CapabilityRequirement declares a semantic capability contract required by a
// `.vxvert` vertical package (verified at install time beyond abi_version).
type CapabilityRequirement struct {
	CapabilityID       string          `json:"capability_id"`
	MinVersion         string          `json:"min_version,omitempty"`
	RequiredReadOnly   bool            `json:"required_read_only,omitempty"`
	InputSchemaDigest  string          `json:"input_schema_digest,omitempty"`
	ExpectedParameters json.RawMessage `json:"expected_parameters,omitempty"`
}

// VerticalSkillRef pins an exact verified skill artifact inside a `.vxvert`.
type VerticalSkillRef struct {
	Name       string    `json:"name"`
	Version    string    `json:"version"`
	WASMSHA256 string    `json:"wasm_sha256"`
	TrustTier  TrustTier `json:"trust_tier"`
}

// VerticalPackageManifest is the signed, secret-free manifest of a `.vxvert`
// vertical package (strictly excluding secrets, private keys, and local identities).
type VerticalPackageManifest struct {
	FormatVersion        int                     `json:"format_version"`
	Name                 string                  `json:"name"`
	Version              string                  `json:"version"`
	Description          string                  `json:"description,omitempty"`
	ABIVersion           string                  `json:"abi_version"`
	MinCoreVersion       string                  `json:"min_core_version"`
	MaxCoreVersion       string                  `json:"max_core_version,omitempty"`
	RequiredCapabilities []CapabilityRequirement `json:"required_capabilities,omitempty"`
	Skills               []VerticalSkillRef      `json:"skills,omitempty"`
	Workflows            []WorkflowDAGSpec       `json:"workflows,omitempty"`
	PolicyRulesJSON      json.RawMessage         `json:"policy_rules_json,omitempty"`
	GovernanceJSON       json.RawMessage         `json:"governance_json,omitempty"`
	ParametersSchema     json.RawMessage         `json:"parameters_schema,omitempty"`
	Documentation        string                  `json:"documentation,omitempty"`
	CreatedAt            time.Time               `json:"created_at"`
	SignerPubKey         string                  `json:"signer_pub_key"`
	Signature            string                  `json:"signature"`
}

// ClockAnomalyLevel classifies offline clock observations honestly.
type ClockAnomalyLevel string

const (
	ClockNormal           ClockAnomalyLevel = "normal"
	ClockMinorAdjustment  ClockAnomalyLevel = "minor_adjustment"
	ClockAnomalyGrace     ClockAnomalyLevel = "anomaly_grace"
	ClockUntrustedExpired ClockAnomalyLevel = "untrusted_expired"
)

// LicensePayload is the canonical signed commercial license payload (zero phone-home).
type LicensePayload struct {
	FormatVersion        int              `json:"format_version"`
	LicenseID            string           `json:"license_id"`
	Licensee             string           `json:"licensee"`
	Product              string           `json:"product"`
	Edition              string           `json:"edition"`
	IssuedAt             time.Time        `json:"issued_at"`
	ExpiresAt            time.Time        `json:"expires_at"`
	GraceDays            int              `json:"grace_days"`
	LicensedCapabilities []string         `json:"licensed_capabilities,omitempty"`
	CommercialLimits     map[string]int64 `json:"commercial_limits,omitempty"`
}

// LicenseFile wraps a LicensePayload with Vraxter LLC's Ed25519 signature.
type LicenseFile struct {
	Payload      LicensePayload `json:"payload"`
	SignerPubKey string         `json:"signer_pub_key"`
	Signature    string         `json:"signature"`
}

// LicenseStatus reports the non-destructive evaluation of an offline license.
type LicenseStatus struct {
	Valid                bool              `json:"valid"`
	NonDestructivePolicy string            `json:"non_destructive_policy"`
	TemporalHonestyNote  string            `json:"temporal_honesty_note"`
	LicenseID            string            `json:"license_id,omitempty"`
	Licensee             string            `json:"licensee,omitempty"`
	Edition              string            `json:"edition,omitempty"`
	ClockLevel           ClockAnomalyLevel `json:"clock_level"`
	InGracePeriod        bool              `json:"in_grace_period"`
	Expired              bool              `json:"expired"`
	HighWaterMarkUTC     string            `json:"high_water_mark_utc,omitempty"`
	ObservedClockUTC     string            `json:"observed_clock_utc"`
	ClockDeltaSeconds    int64             `json:"clock_delta_seconds"`
	Summary              string            `json:"summary"`
}

// AnchorPayload is the tamper-evident ledger checkpoint sent to an external
// append-only/WORM anchor sink to detect local truncation or ledger forks.
type AnchorPayload struct {
	NodeID         string    `json:"node_id"`
	NodeGeneration uint64    `json:"node_generation"`
	Seq            uint64    `json:"seq"`
	EntryHash      string    `json:"entry_hash"`
	PrevAnchorHash string    `json:"prev_anchor_hash,omitempty"`
	Timestamp      time.Time `json:"timestamp"`
}

// AnchorReceipt is the signed confirmation returned by an external WORM anchor sink.
type AnchorReceipt struct {
	AnchorID        string        `json:"anchor_id"`
	Payload         AnchorPayload `json:"payload"`
	AnchorPubKey    string        `json:"anchor_pub_key"`
	ReceiptSig      string        `json:"receipt_sig"`
	AnchoredAt      time.Time     `json:"anchored_at"`
	ForkDetected    bool          `json:"fork_detected,omitempty"`
	ForkDetail      string        `json:"fork_detail,omitempty"`
}
