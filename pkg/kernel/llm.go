package kernel

import (
	"context"
	"encoding/json"
	"time"
)

// TargetSpec describes an authorized action target advertised to the cognitive
// plane so the model emits strictly schema-conformant ActionProposals.
type TargetSpec struct {
	ActionKind       ActionKind      `json:"action_kind"`
	Target           string          `json:"target"`
	Description      string          `json:"description"`
	ParametersSchema json.RawMessage `json:"parameters_schema"`
	SecretRefs       []string        `json:"secret_refs,omitempty"`
}

// SpecialistProfile advertises a domain specialist profile available to the
// cognitive planner for routing complex multi-step natural language tasks.
type SpecialistProfile struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Targets     []string `json:"targets,omitempty"`
}

// CognitiveRequest is the structured input delivered to a StructuredDecider
// when an event is escalated from the Fast-Path or invoked via ConverseStream.
type CognitiveRequest struct {
	TenantID             string              `json:"tenant_id"`
	VerticalID           string              `json:"vertical_id"`
	SessionID            string              `json:"session_id,omitempty"`
	SessionHistory       []string            `json:"session_history,omitempty"`
	Event                Event               `json:"event"`
	Snapshot             StateSnapshot       `json:"snapshot"`
	FastPathSummary      string              `json:"fast_path_summary,omitempty"`
	AvailableTargets     []TargetSpec        `json:"available_targets"`
	Specialists          []SpecialistProfile `json:"specialists,omitempty"`
	RelevantPlaybooks    []Playbook          `json:"relevant_playbooks,omitempty"`
	ModelProfileOverride string              `json:"model_profile_override,omitempty"`
	SynthesisResults     []ActionResult      `json:"synthesis_results,omitempty"`
	MaxTokens            int                 `json:"max_tokens"`
}

// TokenUsage captures provider-reported token consumption for budget tracking.
type TokenUsage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

// CognitiveResponse holds strictly validated ActionProposals and optional
// operator-facing synthesis signals and typed artifacts emitted by an LLM.
type CognitiveResponse struct {
	Proposals         []ActionProposal `json:"proposals"`
	Artifacts         []ArtifactSpec   `json:"artifacts,omitempty"`
	AssistantMessage  string           `json:"assistant_message,omitempty"`
	RequiresSynthesis bool             `json:"requires_synthesis,omitempty"`
	Usage             TokenUsage       `json:"usage"`
	Provider          string           `json:"provider"`
	Model             string           `json:"model"`
	Latency           time.Duration    `json:"latency"`
}

// StructuredDecider is the minimal LLM boundary. Implementations must enforce
// Temperature=0 and native tool calling or strict JSON Schema guided decoding.
type StructuredDecider interface {
	Decide(ctx context.Context, req CognitiveRequest) (CognitiveResponse, error)
}
