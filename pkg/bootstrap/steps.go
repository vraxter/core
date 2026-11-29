// Package bootstrap implements a pure, UI-agnostic, headless state machine for
// initializing a Vraxter Core deployment (cryptographic key generation,
// encrypted SecretStore seeding, fail-closed config validation, and Ed25519
// signed config.yaml generation) with zero terminal or UI dependencies.
package bootstrap

// StepKind identifies the input control semantics required by any external UI
// adapter (CLI, TUI, Web, or programmatic automation).
type StepKind string

const (
	StepSelect StepKind = "select"
	StepText   StepKind = "text"
	StepSecret StepKind = "secret"
	StepBool   StepKind = "bool"
)

// Profile defines the operational security posture selected during bootstrap.
type Profile string

const (
	ProfileAirgap        Profile = "airgap"
	ProfileCloud         Profile = "cloud"
	ProfileDeterministic Profile = "deterministic"
)

// TransportMode selects the primary gRPC transport listener.
type TransportMode string

const (
	TransportUDS  TransportMode = "uds"
	TransportMTLS TransportMode = "mtls"
)

// Canonical step identifiers emitted deterministically by Session.CurrentStep.
const (
	StepIDProfile        = "profile"
	StepIDTenantID       = "tenant_id"
	StepIDVerticalID     = "vertical_id"
	StepIDProvider       = "provider"
	StepIDModel          = "model"
	StepIDBaseURL        = "base_url"
	StepIDAPIKey         = "api_key"
	StepIDAdminPrincipal = "admin_principal"
	StepIDTransport      = "transport"
)

// StepOption represents a selectable value paired with an i18n-ready label key.
type StepOption struct {
	Value    string `json:"value"`
	LabelKey string `json:"label_key"`
}

// Step is a pure declarative descriptor returned by Session.CurrentStep so any
// UI layer can render prompts without embedding business or security logic.
type Step struct {
	ID        string       `json:"id"`
	Kind      StepKind     `json:"kind"`
	PromptKey string       `json:"prompt_key"`
	Default   string       `json:"default,omitempty"`
	Options   []StepOption `json:"options,omitempty"`
	Required  bool         `json:"required"`
}

// CommitResult reports the materialized file paths and public verification keys
// produced by Session.Commit. Never contains secret or private key material.
type CommitResult struct {
	OutDir             string `json:"out_dir"`
	ConfigPath         string `json:"config_path"`
	ConfigSigPath      string `json:"config_sig_path"`
	MasterKeyPath      string `json:"master_key_path"`
	AuditKeyPath       string `json:"audit_key_path"`
	ConfigAdminKeyPath string `json:"config_admin_key_path"`
	ConfigAdminPubPath string `json:"config_admin_pub_path"`
	ConfigAdminPubHex  string `json:"config_admin_pub_hex"`
	AuditPubHex        string `json:"audit_pub_hex"`
	SQLitePath         string `json:"sqlite_path"`
	AuditJSONLPath     string `json:"audit_jsonl_path"`
	SocketPath         string `json:"socket_path,omitempty"`
	MTLSAddr           string `json:"mtls_addr,omitempty"`
	ClientCertPath     string `json:"client_cert_path,omitempty"`
	ClientKeyPath      string `json:"client_key_path,omitempty"`
	SecretSeeded       bool   `json:"secret_seeded"`
}
