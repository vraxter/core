// Package config defines the declarative configuration schema, Ed25519
// signed-configuration verifier, and fail-closed validator for Vraxter verticals.
package config

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

// LLMProvider identifies a supported StructuredDecider backend.
type LLMProvider string

const (
	LLMProviderOpenAI    LLMProvider = "openai"
	LLMProviderAnthropic LLMProvider = "anthropic"
	LLMProviderGemini    LLMProvider = "gemini"
	LLMProviderOllama    LLMProvider = "ollama"
	LLMProviderVLLM      LLMProvider = "vllm"
)

// Valid reports whether p is a recognized LLMProvider.
func (p LLMProvider) Valid() bool {
	switch p {
	case LLMProviderOpenAI, LLMProviderAnthropic, LLMProviderGemini, LLMProviderOllama, LLMProviderVLLM:
		return true
	default:
		return false
	}
}

// IsRemoteCloud reports whether p is an external cloud-hosted LLM provider.
// Remote cloud providers are unconditionally rejected under AirgapMode.
func (p LLMProvider) IsRemoteCloud() bool {
	switch p {
	case LLMProviderOpenAI, LLMProviderAnthropic, LLMProviderGemini:
		return true
	default:
		return false
	}
}

// IsLocalCapable reports whether p supports self-hosted localhost/LAN inference.
func (p LLMProvider) IsLocalCapable() bool {
	return p == LLMProviderVLLM || p == LLMProviderOllama
}

const (
	// DefaultMaxParallelActions is the default fan-out worker pool cap per OODA cycle.
	DefaultMaxParallelActions = 4
	// MaxAllowedParallelActions is the hard upper bound on parallel actions per cycle.
	MaxAllowedParallelActions = 32
)

// OODAConfig bounds deterministic fan-out/fan-in parallelism per OODA cycle.
type OODAConfig struct {
	MaxParallelActions int `json:"max_parallel_actions" yaml:"max_parallel_actions"`
}

// StateLimitsConfig bounds the deterministic OODA StateProjector memory usage.
type StateLimitsConfig struct {
	MaxEntities     int `json:"max_entities" yaml:"max_entities"`
	MaxRecentEvents int `json:"max_recent_events" yaml:"max_recent_events"`
	MaxEntityBytes  int `json:"max_entity_bytes" yaml:"max_entity_bytes"`
}

// FastPathRuleConfig defines a compiled CEL rule executed in <1ms during the
// deterministic Decide stage without invoking any LLM.
type FastPathRuleConfig struct {
	ID                 string            `json:"id" yaml:"id"`
	EventKind          string            `json:"event_kind" yaml:"event_kind"`
	Expression         string            `json:"expression" yaml:"expression"`
	ActionKind         kernel.ActionKind `json:"action_kind,omitempty" yaml:"action_kind,omitempty"`
	Target             string            `json:"target,omitempty" yaml:"target,omitempty"`
	ParametersTemplate json.RawMessage   `json:"parameters_template,omitempty" yaml:"parameters_template,omitempty"`
	SecretRefs         []string          `json:"secret_refs,omitempty" yaml:"secret_refs,omitempty"`
	EscalateCognitive  bool              `json:"escalate_cognitive,omitempty" yaml:"escalate_cognitive,omitempty"`
	Priority           int               `json:"priority,omitempty" yaml:"priority,omitempty"`
}

// CircuitBreakerConfig bounds failure isolation and backoff for cognitive calls.
type CircuitBreakerConfig struct {
	FailureThreshold int           `json:"failure_threshold" yaml:"failure_threshold"`
	ResetTimeout     time.Duration `json:"reset_timeout" yaml:"reset_timeout"`
	HalfOpenProbes   int           `json:"half_open_probes" yaml:"half_open_probes"`
	MaxRetries       int           `json:"max_retries" yaml:"max_retries"`
	BaseBackoff      time.Duration `json:"base_backoff" yaml:"base_backoff"`
	MaxBackoff       time.Duration `json:"max_backoff" yaml:"max_backoff"`
}

// VLLMConfig holds dedicated options for the vLLM Guided Decoding adapter.
type VLLMConfig struct {
	GuidedDecoding bool     `json:"guided_decoding" yaml:"guided_decoding"`
	Seed           *int64   `json:"seed,omitempty" yaml:"seed,omitempty"`
	TopP           *float64 `json:"top_p,omitempty" yaml:"top_p,omitempty"`
}

// CognitiveConfig governs the optional Slow-Path LLM plane.
type CognitiveConfig struct {
	Enabled              bool                 `json:"enabled" yaml:"enabled"`
	Provider             LLMProvider          `json:"provider,omitempty" yaml:"provider,omitempty"`
	Model                string               `json:"model,omitempty" yaml:"model,omitempty"`
	BaseURL              string               `json:"base_url,omitempty" yaml:"base_url,omitempty"`
	APIKeySecretRef      string               `json:"api_key_secret_ref,omitempty" yaml:"api_key_secret_ref,omitempty"`
	AllowPrivateEndpoint bool                 `json:"allow_private_endpoint,omitempty" yaml:"allow_private_endpoint,omitempty"`
	RequestTimeout       time.Duration        `json:"request_timeout,omitempty" yaml:"request_timeout,omitempty"`
	MaxTokensPerCycle    int                  `json:"max_tokens_per_cycle,omitempty" yaml:"max_tokens_per_cycle,omitempty"`
	TokenWindowBudget    int                  `json:"token_window_budget,omitempty" yaml:"token_window_budget,omitempty"`
	TokenWindowDuration  time.Duration        `json:"token_window_duration,omitempty" yaml:"token_window_duration,omitempty"`
	MaxCallsPerWindow    int                  `json:"max_calls_per_window,omitempty" yaml:"max_calls_per_window,omitempty"`
	CircuitBreaker       CircuitBreakerConfig `json:"circuit_breaker,omitempty" yaml:"circuit_breaker,omitempty"`
	VLLM                 VLLMConfig           `json:"vllm,omitempty" yaml:"vllm,omitempty"`
}

// ScheduleConfig defines a proactive pure-Go interval or daily UTC schedule
// that injects typed "schedule.tick" events into the OODA loop without overlaps.
type ScheduleConfig struct {
	ID               string        `json:"id" yaml:"id"`
	Enabled          bool          `json:"enabled" yaml:"enabled"`
	Interval         time.Duration `json:"interval,omitempty" yaml:"interval,omitempty"`
	DailyUTC         string        `json:"daily_utc,omitempty" yaml:"daily_utc,omitempty"`
	Jitter           time.Duration `json:"jitter,omitempty" yaml:"jitter,omitempty"`
	TargetSessionID  string        `json:"target_session_id,omitempty" yaml:"target_session_id,omitempty"`
	PromptOrRuleHint string        `json:"prompt_or_rule_hint,omitempty" yaml:"prompt_or_rule_hint,omitempty"`
}

// VerticalConfig is the root declarative specification for an external vertical.
type VerticalConfig struct {
	TenantID             string                `json:"tenant_id" yaml:"tenant_id"`
	VerticalID           string                `json:"vertical_id" yaml:"vertical_id"`
	DisplayName          string                `json:"display_name,omitempty" yaml:"display_name,omitempty"`
	Governance           GovernanceConfig      `json:"governance,omitempty" yaml:"governance,omitempty"`
	OODA                 OODAConfig            `json:"ooda,omitempty" yaml:"ooda,omitempty"`
	StateLimits          StateLimitsConfig     `json:"state_limits" yaml:"state_limits"`
	FastPathRules        []FastPathRuleConfig  `json:"fast_path_rules,omitempty" yaml:"fast_path_rules,omitempty"`
	Schedules            []ScheduleConfig      `json:"schedules,omitempty" yaml:"schedules,omitempty"`
	Cognitive            CognitiveConfig       `json:"cognitive" yaml:"cognitive"`
	Security             SecurityConfig        `json:"security" yaml:"security"`
	DefaultSandboxLimits kernel.ResourceLimits `json:"default_sandbox_limits" yaml:"default_sandbox_limits"`
	Transport            TransportConfig       `json:"transport" yaml:"transport"`
}

// Normalize canonicalizes TenantID to "default" when omitted and trims
// whitespace on identifier fields without weakening any security invariants.
func (c *VerticalConfig) Normalize() {
	c.TenantID = kernel.NormalizeTenantID(c.TenantID)
	c.VerticalID = strings.TrimSpace(c.VerticalID)
	c.DisplayName = strings.TrimSpace(c.DisplayName)
	if c.OODA.MaxParallelActions == 0 {
		c.OODA.MaxParallelActions = DefaultMaxParallelActions
	}
	c.Cognitive.Model = strings.TrimSpace(c.Cognitive.Model)
	c.Cognitive.BaseURL = strings.TrimSpace(c.Cognitive.BaseURL)
	c.Cognitive.APIKeySecretRef = strings.TrimSpace(c.Cognitive.APIKeySecretRef)
	if len(c.Security.RBAC.Bindings) > 0 {
		bindings := make([]RoleBinding, len(c.Security.RBAC.Bindings))
		for i, b := range c.Security.RBAC.Bindings {
			b.PrincipalID = strings.TrimSpace(b.PrincipalID)
			b.TenantID = kernel.NormalizeTenantID(b.TenantID)
			b.VerticalID = strings.TrimSpace(b.VerticalID)
			bindings[i] = b
		}
		c.Security.RBAC.Bindings = bindings
	}
}
