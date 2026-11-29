package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/vraxter/core/pkg/kernel"
)

func testValidConfig() VerticalConfig {
	cfg := VerticalConfig{
		TenantID:   "acme",
		VerticalID: "sentinel",
		OODA:       OODAConfig{MaxParallelActions: 4},
		StateLimits: StateLimitsConfig{
			MaxEntities:     256,
			MaxRecentEvents: 128,
			MaxEntityBytes:  2048,
		},
		FastPathRules: []FastPathRuleConfig{
			{
				ID:                 "fp-1",
				EventKind:          "alert",
				Expression:         `event.kind == "alert"`,
				ActionKind:         kernel.ActionKindWASMSkill,
				Target:             "triage-skill",
				ParametersTemplate: json.RawMessage(`{"mode":"fast"}`),
			},
		},
		Cognitive: CognitiveConfig{
			Enabled:             true,
			Provider:            LLMProviderOpenAI,
			Model:               "gpt-4.1-mini",
			BaseURL:             "https://api.openai.com/v1",
			APIKeySecretRef:     "OPENAI_API_KEY",
			RequestTimeout:      15 * time.Second,
			MaxTokensPerCycle:   1024,
			TokenWindowBudget:   16384,
			TokenWindowDuration: time.Hour,
			CircuitBreaker: CircuitBreakerConfig{
				FailureThreshold: 3,
				ResetTimeout:     30 * time.Second,
				HalfOpenProbes:   1,
				MaxRetries:       2,
				BaseBackoff:      100 * time.Millisecond,
				MaxBackoff:       2 * time.Second,
			},
		},
		Security: SecurityConfig{
			AirgapMode: false,
			RBAC: RBACConfig{
				Bindings: []RoleBinding{
					{PrincipalID: "admin-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleSecurityAdmin},
				},
			},
			Policy: PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []PolicyRuleConfig{
					{
						ID:           "pol-1",
						Effect:       kernel.EffectAllow,
						AllowedRoles: []kernel.Role{kernel.RoleSecurityAdmin},
						Principals:   []string{"admin-1"},
						ActionKinds:  []kernel.ActionKind{kernel.ActionKindWASMSkill},
						Targets:      []string{"triage-skill"},
						RateLimit:    RateLimitConfig{Requests: 10, Window: time.Minute},
					},
				},
			},
			Network: NetworkAllowlistConfig{
				DefaultMode: kernel.NetworkModeNone,
			},
			Crypto: CryptoConfig{
				SQLitePath:        "/var/lib/vraxter/state.db",
				AuditJSONLPath:    "/var/lib/vraxter/audit.jsonl",
				AuditMaxFileBytes: 4 << 20,
				AuditMaxBackups:   3,
				SandboxWorkDir:    "/var/lib/vraxter/sandbox",
			},
		},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel:        1_000_000,
			MaxMemoryPages: 64,
			Timeout:        5 * time.Second,
			MaxDiskBytes:   1 << 20,
			MaxFiles:       16,
			MaxFileBytes:   256 << 10,
			MaxStdoutBytes: 64 << 10,
			MaxStderrBytes: 16 << 10,
		},
		Transport: TransportConfig{
			UDS: UDSConfig{
				Enabled:    true,
				SocketPath: "/run/vraxter/core.sock",
				FileMode:   0o600,
			},
			MTLS: MTLSConfig{
				Enabled:        true,
				ListenAddr:     "127.0.0.1:8443",
				ServerCertPath: "/etc/vraxter/server.crt",
				ServerKeyPath:  "/etc/vraxter/server.key",
				ClientCAPath:   "/etc/vraxter/ca.crt",
				MinTLSVersion:  tls.VersionTLS13,
			},
			MaxRecvMsgBytes: DefaultMaxRecvMsgBytes,
			MaxSendMsgBytes: DefaultMaxSendMsgBytes,
		},
	}
	cfg.Normalize()
	return cfg
}

func TestLLMProviderPredicates(t *testing.T) {
	cases := []struct {
		provider    LLMProvider
		valid       bool
		remoteCloud bool
		localCap    bool
	}{
		{LLMProviderOpenAI, true, true, false},
		{LLMProviderAnthropic, true, true, false},
		{LLMProviderGemini, true, true, false},
		{LLMProviderOllama, true, false, true},
		{LLMProviderVLLM, true, false, true},
		{"", false, false, false},
		{"bedrock", false, false, false},
		{"OPENAI", false, false, false},
	}
	for _, tc := range cases {
		if got := tc.provider.Valid(); got != tc.valid {
			t.Errorf("LLMProvider(%q).Valid() = %v, want %v", tc.provider, got, tc.valid)
		}
		if got := tc.provider.IsRemoteCloud(); got != tc.remoteCloud {
			t.Errorf("LLMProvider(%q).IsRemoteCloud() = %v, want %v", tc.provider, got, tc.remoteCloud)
		}
		if got := tc.provider.IsLocalCapable(); got != tc.localCap {
			t.Errorf("LLMProvider(%q).IsLocalCapable() = %v, want %v", tc.provider, got, tc.localCap)
		}
	}
}

func TestValidateRemoteCloudAndLocalCognitiveAndCircuitBreaker(t *testing.T) {
	badTopPLow := 0.0
	badTopPHigh := 1.01
	goodTopP := 0.85

	cases := []struct {
		name     string
		mutate   func(*VerticalConfig)
		expected error
	}{
		// validateCognitive top-level failures
		{
			name:     "unsupported_provider",
			mutate:   func(c *VerticalConfig) { c.Cognitive.Provider = "bedrock" },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "empty_model",
			mutate:   func(c *VerticalConfig) { c.Cognitive.Model = "   " },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "non_positive_request_timeout",
			mutate:   func(c *VerticalConfig) { c.Cognitive.RequestTimeout = 0 },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "non_positive_max_tokens",
			mutate:   func(c *VerticalConfig) { c.Cognitive.MaxTokensPerCycle = 0 },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "window_budget_less_than_cycle",
			mutate:   func(c *VerticalConfig) { c.Cognitive.TokenWindowBudget = c.Cognitive.MaxTokensPerCycle - 1 },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "non_positive_window_duration",
			mutate:   func(c *VerticalConfig) { c.Cognitive.TokenWindowDuration = 0 },
			expected: kernel.ErrInvalidConfig,
		},
		// validateCircuitBreaker failures
		{
			name:     "cb_negative_failure_threshold",
			mutate:   func(c *VerticalConfig) { c.Cognitive.CircuitBreaker.FailureThreshold = -1 },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "cb_negative_half_open_probes",
			mutate:   func(c *VerticalConfig) { c.Cognitive.CircuitBreaker.HalfOpenProbes = -1 },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "cb_negative_max_retries",
			mutate:   func(c *VerticalConfig) { c.Cognitive.CircuitBreaker.MaxRetries = -1 },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "cb_negative_reset_timeout",
			mutate:   func(c *VerticalConfig) { c.Cognitive.CircuitBreaker.ResetTimeout = -time.Second },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "cb_negative_base_backoff",
			mutate:   func(c *VerticalConfig) { c.Cognitive.CircuitBreaker.BaseBackoff = -time.Millisecond },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "cb_negative_max_backoff",
			mutate:   func(c *VerticalConfig) { c.Cognitive.CircuitBreaker.MaxBackoff = -time.Millisecond },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name: "cb_base_backoff_exceeds_max_backoff",
			mutate: func(c *VerticalConfig) {
				c.Cognitive.CircuitBreaker.BaseBackoff = 5 * time.Second
				c.Cognitive.CircuitBreaker.MaxBackoff = 1 * time.Second
			},
			expected: kernel.ErrInvalidConfig,
		},
		// validateRemoteCloudCognitive failures
		{
			name:     "remote_cloud_missing_api_key_secret_ref",
			mutate:   func(c *VerticalConfig) { c.Cognitive.APIKeySecretRef = "   " },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "remote_cloud_allow_private_endpoint_forbidden",
			mutate:   func(c *VerticalConfig) { c.Cognitive.AllowPrivateEndpoint = true },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "remote_cloud_http_rejected",
			mutate:   func(c *VerticalConfig) { c.Cognitive.BaseURL = "http://api.openai.com/v1" },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "remote_cloud_invalid_url",
			mutate:   func(c *VerticalConfig) { c.Cognitive.BaseURL = "://not-a-url" },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "remote_cloud_userinfo_rejected",
			mutate:   func(c *VerticalConfig) { c.Cognitive.BaseURL = "https://user:pass@api.openai.com/v1" },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "remote_cloud_empty_hostname_rejected",
			mutate:   func(c *VerticalConfig) { c.Cognitive.BaseURL = "https://:443/v1" },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "remote_cloud_invalid_port_zero",
			mutate:   func(c *VerticalConfig) { c.Cognitive.BaseURL = "https://api.openai.com:0/v1" },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "remote_cloud_invalid_port_overflow",
			mutate:   func(c *VerticalConfig) { c.Cognitive.BaseURL = "https://api.openai.com:70000/v1" },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "remote_cloud_imds_host_rejected",
			mutate:   func(c *VerticalConfig) { c.Cognitive.BaseURL = "https://metadata.google.internal/v1" },
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name:     "remote_cloud_imds_subdomain_rejected",
			mutate:   func(c *VerticalConfig) { c.Cognitive.BaseURL = "https://sub.metadata.google.internal/v1" },
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name:     "remote_cloud_imds_ip_rejected",
			mutate:   func(c *VerticalConfig) { c.Cognitive.BaseURL = "https://169.254.169.254/v1" },
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name:     "remote_cloud_private_ip_rejected",
			mutate:   func(c *VerticalConfig) { c.Cognitive.BaseURL = "https://10.0.0.5/v1" },
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name:     "remote_cloud_loopback_ip_rejected",
			mutate:   func(c *VerticalConfig) { c.Cognitive.BaseURL = "https://127.0.0.1/v1" },
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name:     "remote_cloud_unspecified_ip_rejected",
			mutate:   func(c *VerticalConfig) { c.Cognitive.BaseURL = "https://0.0.0.0/v1" },
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name:     "remote_cloud_multicast_ip_rejected",
			mutate:   func(c *VerticalConfig) { c.Cognitive.BaseURL = "https://224.0.0.1/v1" },
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name:     "remote_cloud_localhost_rejected",
			mutate:   func(c *VerticalConfig) { c.Cognitive.BaseURL = "https://localhost/v1" },
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name:     "remote_cloud_dot_local_rejected",
			mutate:   func(c *VerticalConfig) { c.Cognitive.BaseURL = "https://gpu.local/v1" },
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name:     "remote_cloud_dot_internal_rejected",
			mutate:   func(c *VerticalConfig) { c.Cognitive.BaseURL = "https://llm.internal./v1" },
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name:     "remote_cloud_dot_home_arpa_rejected",
			mutate:   func(c *VerticalConfig) { c.Cognitive.BaseURL = "https://box.home.arpa/v1" },
			expected: kernel.ErrSSRFBlocked,
		},
		// validateLocalCapableCognitive failures
		{
			name: "vllm_top_p_zero_rejected",
			mutate: func(c *VerticalConfig) {
				c.Cognitive.Provider = LLMProviderVLLM
				c.Cognitive.BaseURL = "http://127.0.0.1:8000/v1"
				c.Cognitive.AllowPrivateEndpoint = true
				c.Cognitive.VLLM.GuidedDecoding = true
				c.Cognitive.VLLM.TopP = &badTopPLow
			},
			expected: kernel.ErrInvalidConfig,
		},
		{
			name: "vllm_top_p_above_one_rejected",
			mutate: func(c *VerticalConfig) {
				c.Cognitive.Provider = LLMProviderVLLM
				c.Cognitive.BaseURL = "http://127.0.0.1:8000/v1"
				c.Cognitive.AllowPrivateEndpoint = true
				c.Cognitive.VLLM.GuidedDecoding = true
				c.Cognitive.VLLM.TopP = &badTopPHigh
			},
			expected: kernel.ErrInvalidConfig,
		},
		{
			name: "local_provider_empty_base_url",
			mutate: func(c *VerticalConfig) {
				c.Cognitive.Provider = LLMProviderOllama
				c.Cognitive.BaseURL = ""
			},
			expected: kernel.ErrInvalidConfig,
		},
		{
			name: "local_provider_missing_port",
			mutate: func(c *VerticalConfig) {
				c.Cognitive.Provider = LLMProviderOllama
				c.Cognitive.BaseURL = "http://127.0.0.1/v1"
				c.Cognitive.AllowPrivateEndpoint = true
			},
			expected: kernel.ErrInvalidConfig,
		},
		{
			name: "local_provider_bad_scheme_ftp",
			mutate: func(c *VerticalConfig) {
				c.Cognitive.Provider = LLMProviderOllama
				c.Cognitive.BaseURL = "ftp://127.0.0.1:11434"
				c.Cognitive.AllowPrivateEndpoint = true
			},
			expected: kernel.ErrInvalidConfig,
		},
		{
			name: "local_provider_unspecified_ip",
			mutate: func(c *VerticalConfig) {
				c.Cognitive.Provider = LLMProviderOllama
				c.Cognitive.BaseURL = "http://0.0.0.0:11434"
				c.Cognitive.AllowPrivateEndpoint = true
			},
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name: "local_provider_non_airgap_localhost_without_allow_private",
			mutate: func(c *VerticalConfig) {
				c.Cognitive.Provider = LLMProviderOllama
				c.Cognitive.BaseURL = "http://localhost:11434"
				c.Cognitive.AllowPrivateEndpoint = false
			},
			expected: kernel.ErrSSRFBlocked,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testValidConfig()
			tc.mutate(&cfg)
			if err := Validate(cfg); !errors.Is(err, tc.expected) {
				t.Fatalf("Validate() = %v, want %v", err, tc.expected)
			}
		})
	}

	// Positive edge cases for local & remote cognitive.
	okPublicIPRemote := testValidConfig()
	okPublicIPRemote.Cognitive.BaseURL = "https://1.1.1.1:443/v1"
	if err := Validate(okPublicIPRemote); err != nil {
		t.Fatalf("remote cloud with public IP over HTTPS should pass: %v", err)
	}

	okLocalHost := testValidConfig()
	okLocalHost.Cognitive.Provider = LLMProviderVLLM
	okLocalHost.Cognitive.BaseURL = "http://gpu-01.lan:8000/v1"
	okLocalHost.Cognitive.AllowPrivateEndpoint = true
	okLocalHost.Cognitive.VLLM.GuidedDecoding = true
	okLocalHost.Cognitive.VLLM.TopP = &goodTopP
	if err := Validate(okLocalHost); err != nil {
		t.Fatalf("non-airgap vLLM with .lan host and AllowPrivateEndpoint should pass: %v", err)
	}

	okLocalPublicIP := testValidConfig()
	okLocalPublicIP.Cognitive.Provider = LLMProviderOllama
	okLocalPublicIP.Cognitive.BaseURL = "https://8.8.8.8:11434/v1"
	okLocalPublicIP.Cognitive.AllowPrivateEndpoint = false
	if err := Validate(okLocalPublicIP); err != nil {
		t.Fatalf("non-airgap ollama with public IP should pass: %v", err)
	}

	okLocalPublicDomain := testValidConfig()
	okLocalPublicDomain.Cognitive.Provider = LLMProviderOllama
	okLocalPublicDomain.Cognitive.BaseURL = "https://ollama.example.com:443/v1"
	okLocalPublicDomain.Cognitive.AllowPrivateEndpoint = false
	if err := Validate(okLocalPublicDomain); err != nil {
		t.Fatalf("non-airgap ollama with public domain should pass: %v", err)
	}
}

func TestPinnedLocalEndpointAndNetworkHelperBoundaries(t *testing.T) {
	validPinned := []ExplicitEndpointConfig{
		{Scheme: "http", Host: "127.0.0.1", Port: 8000},
		{Scheme: "HTTPS", Host: "10.0.0.25", Port: 8443},
		{Scheme: "tcp", Host: "::1", Port: 11434},
		{Scheme: "tls", Host: "fd00::1", Port: 9443},
	}
	for _, ep := range validPinned {
		if err := validatePinnedLocalEndpoint(ep); err != nil {
			t.Errorf("valid pinned endpoint %+v rejected: %v", ep, err)
		}
	}

	invalidPinned := []struct {
		name     string
		ep       ExplicitEndpointConfig
		expected error
	}{
		{"bad_scheme", ExplicitEndpointConfig{Scheme: "udp", Host: "127.0.0.1", Port: 8000}, kernel.ErrInvalidConfig},
		{"empty_host", ExplicitEndpointConfig{Scheme: "http", Host: "", Port: 8000}, kernel.ErrInvalidConfig},
		{"zero_port", ExplicitEndpointConfig{Scheme: "http", Host: "127.0.0.1", Port: 0}, kernel.ErrInvalidConfig},
		{"imds_hostname", ExplicitEndpointConfig{Scheme: "http", Host: "metadata.google.internal", Port: 80}, kernel.ErrSSRFBlocked},
		{"imds_ipv4_host", ExplicitEndpointConfig{Scheme: "http", Host: "169.254.169.254", Port: 80}, kernel.ErrSSRFBlocked},
		{"dns_localhost_forbidden", ExplicitEndpointConfig{Scheme: "http", Host: "localhost", Port: 8000}, kernel.ErrAirgapViolation},
		{"link_local_ipv4", ExplicitEndpointConfig{Scheme: "http", Host: "169.254.1.2", Port: 8000}, kernel.ErrAirgapViolation},
		{"aws_ipv6_imds", ExplicitEndpointConfig{Scheme: "http", Host: "fd00:ec2::254", Port: 80}, kernel.ErrSSRFBlocked},
		{"aws_ipv6_imds_zone", ExplicitEndpointConfig{Scheme: "http", Host: "fd00:ec2::254%eth0", Port: 80}, kernel.ErrSSRFBlocked},
		{"public_ip_forbidden", ExplicitEndpointConfig{Scheme: "https", Host: "8.8.8.8", Port: 443}, kernel.ErrAirgapViolation},
	}
	for _, tc := range invalidPinned {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testValidConfig()
			cfg.Security.Network.PinnedLocal = []ExplicitEndpointConfig{tc.ep}
			if err := Validate(cfg); !errors.Is(err, tc.expected) {
				t.Fatalf("Validate(PinnedLocal=%+v) = %v, want %v", tc.ep, err, tc.expected)
			}
		})
	}

	// Direct checks on isAirgapLocalHost, isCloudIMDSPrefix, isPrivateOrLoopbackAddr/Prefix.
	for _, local := range []string{"localhost", "LOCALHOST.", "a.localhost", "srv.local", "db.internal", "nas.lan", "router.home.arpa"} {
		if !isAirgapLocalHost(local) {
			t.Errorf("isAirgapLocalHost(%q) = false, want true", local)
		}
	}
	for _, nonLocal := range []string{"", ".local", "example.com", "api.openai.com"} {
		if isAirgapLocalHost(nonLocal) {
			t.Errorf("isAirgapLocalHost(%q) = true, want false", nonLocal)
		}
	}

	// Supernet overlapping 169.254.0.0/16 whose network address itself is not in 169.254.0.0/16.
	if !isCloudIMDSPrefix(netip.MustParsePrefix("169.252.0.0/14")) {
		t.Fatal("169.252.0.0/14 overlaps 169.254.0.0/16 and must be detected as Cloud IMDS prefix")
	}
	if isPrivateOrLoopbackAddr(netip.MustParseAddr("169.254.169.254")) {
		t.Fatal("IMDS addr must never be considered private or loopback")
	}
	if isPrivateOrLoopbackPrefix(netip.MustParsePrefix("169.254.169.254/32")) {
		t.Fatal("IMDS prefix must never be considered private or loopback")
	}
	if !isPrivateOrLoopbackPrefix(netip.MustParsePrefix("10.10.0.0/16")) {
		t.Fatal("10.10.0.0/16 must be accepted as private prefix")
	}
	if isPrivateOrLoopbackPrefix(netip.MustParsePrefix("10.0.0.0/7")) {
		t.Fatal("10.0.0.0/7 is broader than 10.0.0.0/8 and must be rejected")
	}
}

func TestValidateCoreSectionsNegativeCoverage(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(*VerticalConfig)
		expected error
	}{
		// Root tenant/vertical
		{"invalid_tenant", func(c *VerticalConfig) { c.TenantID = "../bad" }, kernel.ErrInvalidTenant},
		{"invalid_vertical", func(c *VerticalConfig) { c.VerticalID = "BAD!" }, kernel.ErrInvalidVertical},
		// StateLimits
		{"zero_max_entities", func(c *VerticalConfig) { c.StateLimits.MaxEntities = 0 }, kernel.ErrInvalidConfig},
		{"zero_max_recent_events", func(c *VerticalConfig) { c.StateLimits.MaxRecentEvents = 0 }, kernel.ErrInvalidConfig},
		{"zero_max_entity_bytes", func(c *VerticalConfig) { c.StateLimits.MaxEntityBytes = -1 }, kernel.ErrInvalidConfig},
		// FastPathRules
		{"fp_empty_id", func(c *VerticalConfig) { c.FastPathRules[0].ID = "  " }, kernel.ErrInvalidConfig},
		{"fp_duplicate_id", func(c *VerticalConfig) { c.FastPathRules = append(c.FastPathRules, c.FastPathRules[0]) }, kernel.ErrInvalidConfig},
		{"fp_empty_event_kind", func(c *VerticalConfig) { c.FastPathRules[0].EventKind = "" }, kernel.ErrInvalidConfig},
		{"fp_empty_expression", func(c *VerticalConfig) { c.FastPathRules[0].Expression = "" }, kernel.ErrInvalidConfig},
		{
			"fp_no_action_and_no_escalate",
			func(c *VerticalConfig) {
				c.FastPathRules[0].ActionKind = ""
				c.FastPathRules[0].Target = ""
				c.FastPathRules[0].EscalateCognitive = false
			},
			kernel.ErrInvalidConfig,
		},
		{"fp_invalid_action_kind", func(c *VerticalConfig) { c.FastPathRules[0].ActionKind = "shell" }, kernel.ErrInvalidConfig},
		{"fp_empty_target_with_action", func(c *VerticalConfig) { c.FastPathRules[0].Target = "" }, kernel.ErrInvalidConfig},
		{"fp_wildcard_target", func(c *VerticalConfig) { c.FastPathRules[0].Target = "*" }, kernel.ErrInvalidConfig},
		{"fp_invalid_params_json", func(c *VerticalConfig) { c.FastPathRules[0].ParametersTemplate = json.RawMessage(`{bad`) }, kernel.ErrInvalidConfig},
		// Security keys
		{"bad_config_pubkey_hex", func(c *VerticalConfig) { c.Security.TrustedConfigPubKeys = []string{"not-hex"} }, kernel.ErrInvalidConfig},
		{"bad_skill_pubkey_hex", func(c *VerticalConfig) { c.Security.TrustedSkillPubKeys = []string{"abcd"} }, kernel.ErrInvalidConfig},
		{"require_signed_without_keys", func(c *VerticalConfig) { c.Security.RequireSignedConfig = true; c.Security.TrustedConfigPubKeys = nil }, kernel.ErrInvalidConfig},
		// RBAC
		{"rbac_empty_principal", func(c *VerticalConfig) { c.Security.RBAC.Bindings[0].PrincipalID = " " }, kernel.ErrInvalidConfig},
		{"rbac_wildcard_principal", func(c *VerticalConfig) { c.Security.RBAC.Bindings[0].PrincipalID = "*" }, kernel.ErrInvalidConfig},
		{"rbac_invalid_tenant", func(c *VerticalConfig) { c.Security.RBAC.Bindings[0].TenantID = "BAD" }, kernel.ErrInvalidTenant},
		{"rbac_invalid_vertical", func(c *VerticalConfig) { c.Security.RBAC.Bindings[0].VerticalID = "../v" }, kernel.ErrInvalidVertical},
		// Policy
		{"policy_empty_rule_id", func(c *VerticalConfig) { c.Security.Policy.Rules[0].ID = "" }, kernel.ErrInvalidConfig},
		{"policy_duplicate_rule_id", func(c *VerticalConfig) { c.Security.Policy.Rules = append(c.Security.Policy.Rules, c.Security.Policy.Rules[0]) }, kernel.ErrInvalidConfig},
		{"policy_invalid_effect", func(c *VerticalConfig) { c.Security.Policy.Rules[0].Effect = "audit" }, kernel.ErrInvalidConfig},
		{"policy_empty_action_kinds", func(c *VerticalConfig) { c.Security.Policy.Rules[0].ActionKinds = nil }, kernel.ErrInvalidConfig},
		{"policy_empty_targets", func(c *VerticalConfig) { c.Security.Policy.Rules[0].Targets = nil }, kernel.ErrInvalidConfig},
		{"policy_invalid_action_kind", func(c *VerticalConfig) { c.Security.Policy.Rules[0].ActionKinds = []kernel.ActionKind{"exec"} }, kernel.ErrInvalidConfig},
		{"policy_empty_target_entry", func(c *VerticalConfig) { c.Security.Policy.Rules[0].Targets = []string{"  "} }, kernel.ErrInvalidConfig},
		{"policy_empty_principal_entry", func(c *VerticalConfig) { c.Security.Policy.Rules[0].Principals = []string{""} }, kernel.ErrInvalidConfig},
		{"policy_invalid_allowed_role", func(c *VerticalConfig) { c.Security.Policy.Rules[0].AllowedRoles = []kernel.Role{"super"} }, kernel.ErrInvalidConfig},
		{"policy_negative_max_concurrency", func(c *VerticalConfig) { c.Security.Policy.Rules[0].MaxConcurrency = -1 }, kernel.ErrInvalidConfig},
		{"policy_negative_rate_requests", func(c *VerticalConfig) { c.Security.Policy.Rules[0].RateLimit.Requests = -1 }, kernel.ErrInvalidConfig},
		{"policy_negative_rate_window", func(c *VerticalConfig) { c.Security.Policy.Rules[0].RateLimit.Window = -time.Second }, kernel.ErrInvalidConfig},
		{"policy_positive_rate_zero_window", func(c *VerticalConfig) { c.Security.Policy.Rules[0].RateLimit = RateLimitConfig{Requests: 5, Window: 0} }, kernel.ErrInvalidConfig},
		// Network
		{"network_invalid_mode", func(c *VerticalConfig) { c.Security.Network.DefaultMode = "open" }, kernel.ErrInvalidConfig},
		{"network_empty_domain", func(c *VerticalConfig) { c.Security.Network.AllowedDomains = []string{"  "} }, kernel.ErrInvalidConfig},
		{"network_wildcard_domain", func(c *VerticalConfig) { c.Security.Network.AllowedDomains = []string{"*.example.com"} }, kernel.ErrInvalidConfig},
		{"network_imds_domain", func(c *VerticalConfig) { c.Security.Network.AllowedDomains = []string{"metadata.google.internal"} }, kernel.ErrSSRFBlocked},
		{"network_invalid_cidr", func(c *VerticalConfig) { c.Security.Network.AllowedCIDRs = []string{"not-a-cidr"} }, kernel.ErrInvalidConfig},
		{"network_imds_overlapping_cidr", func(c *VerticalConfig) { c.Security.Network.AllowedCIDRs = []string{"169.252.0.0/14"} }, kernel.ErrSSRFBlocked},
		// Crypto
		{"crypto_empty_sqlite", func(c *VerticalConfig) { c.Security.Crypto.SQLitePath = "" }, kernel.ErrInvalidConfig},
		{"crypto_empty_audit", func(c *VerticalConfig) { c.Security.Crypto.AuditJSONLPath = "" }, kernel.ErrInvalidConfig},
		{"crypto_empty_sandbox_dir", func(c *VerticalConfig) { c.Security.Crypto.SandboxWorkDir = "" }, kernel.ErrInvalidConfig},
		{"crypto_zero_audit_bytes", func(c *VerticalConfig) { c.Security.Crypto.AuditMaxFileBytes = 0 }, kernel.ErrInvalidConfig},
		{"crypto_zero_audit_backups", func(c *VerticalConfig) { c.Security.Crypto.AuditMaxBackups = 0 }, kernel.ErrInvalidConfig},
		// Transport
		{"transport_negative_recv", func(c *VerticalConfig) { c.Transport.MaxRecvMsgBytes = -1 }, kernel.ErrInvalidConfig},
		{"transport_negative_send", func(c *VerticalConfig) { c.Transport.MaxSendMsgBytes = -1 }, kernel.ErrInvalidConfig},
		{"transport_uds_empty_path", func(c *VerticalConfig) { c.Transport.UDS.SocketPath = "" }, kernel.ErrInvalidConfig},
		{"transport_uds_mode_0640", func(c *VerticalConfig) { c.Transport.UDS.FileMode = 0o640 }, kernel.ErrInvalidConfig},
		{"transport_mtls_missing_listen", func(c *VerticalConfig) { c.Transport.MTLS.ListenAddr = "" }, kernel.ErrInvalidConfig},
		{"transport_mtls_missing_cert", func(c *VerticalConfig) { c.Transport.MTLS.ServerCertPath = "" }, kernel.ErrInvalidConfig},
		{"transport_mtls_missing_key", func(c *VerticalConfig) { c.Transport.MTLS.ServerKeyPath = "" }, kernel.ErrInvalidConfig},
		{"transport_mtls_missing_ca", func(c *VerticalConfig) { c.Transport.MTLS.ClientCAPath = "" }, kernel.ErrInvalidConfig},
		// Schedules additional branches
		{"schedule_empty_id", func(c *VerticalConfig) { c.Schedules = []ScheduleConfig{{ID: "  ", Enabled: true, Interval: time.Minute}} }, kernel.ErrInvalidConfig},
		{"schedule_negative_interval", func(c *VerticalConfig) { c.Schedules = []ScheduleConfig{{ID: "s1", Enabled: true, Interval: -time.Second, DailyUTC: "08:00"}} }, kernel.ErrInvalidConfig},
		{"schedule_negative_jitter", func(c *VerticalConfig) { c.Schedules = []ScheduleConfig{{ID: "s1", Enabled: true, Interval: time.Minute, Jitter: -time.Second}} }, kernel.ErrInvalidConfig},
		{"schedule_bad_daily_format", func(c *VerticalConfig) { c.Schedules = []ScheduleConfig{{ID: "s1", Enabled: true, DailyUTC: "8:00"}} }, kernel.ErrInvalidConfig},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testValidConfig()
			tc.mutate(&cfg)
			if err := Validate(cfg); !errors.Is(err, tc.expected) {
				t.Fatalf("Validate() = %v, want %v", err, tc.expected)
			}
		})
	}

	// Valid disabled schedule + valid airgap private CIDR + valid non-airgap domain + escalate-only fast-path rule.
	ok := testValidConfig()
	ok.Schedules = []ScheduleConfig{{ID: "disabled-sched", Enabled: false}}
	ok.FastPathRules = []FastPathRuleConfig{{ID: "esc", EventKind: "ev", Expression: "true", EscalateCognitive: true}}
	ok.Security.Network.DefaultMode = kernel.NetworkModeAllowlist
	ok.Security.Network.AllowedDomains = []string{"api.example.com"}
	ok.Security.Network.AllowedCIDRs = []string{"10.0.0.0/24"}
	ok.Security.Network.PinnedLocal = []ExplicitEndpointConfig{{Scheme: "http", Host: "127.0.0.1", Port: 8000}}
	if err := Validate(ok); err != nil {
		t.Fatalf("valid extended config rejected: %v", err)
	}
}

func TestSignatureDecodingVerificationAndLoadPaths(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)

	// DecodeEd25519Signature edge cases.
	sig := ed25519.Sign(priv, []byte("payload"))
	rawB64 := base64.RawStdEncoding.EncodeToString(sig)
	decoded, err := DecodeEd25519Signature([]byte("  " + rawB64 + "\n"))
	if err != nil || len(decoded) != ed25519.SignatureSize {
		t.Fatalf("RawStdEncoding signature failed: len=%d err=%v", len(decoded), err)
	}
	if _, err := DecodeEd25519Signature([]byte("   \n\t ")); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
		t.Fatalf("empty signature must fail with ErrConfigSignatureInvalid, got %v", err)
	}
	if _, err := DecodeEd25519Signature([]byte(strings.Repeat("z", 128))); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
		t.Fatalf("malformed 128-char signature must fail with ErrConfigSignatureInvalid, got %v", err)
	}
	if _, err := DecodeEd25519Signature([]byte("not-a-sig")); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
		t.Fatalf("short signature must fail with ErrConfigSignatureInvalid, got %v", err)
	}

	// VerifyConfigSignature negative and malformed-key skipping.
	if err := VerifyConfigSignature(nil, sig, []ed25519.PublicKey{pub}); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
		t.Fatalf("empty payload must fail with ErrConfigSignatureInvalid, got %v", err)
	}
	if err := VerifyConfigSignature([]byte("payload"), sig, nil); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
		t.Fatalf("empty trustedKeys must fail with ErrConfigSignatureInvalid, got %v", err)
	}
	if err := VerifyConfigSignature([]byte("payload"), []byte("bad"), []ed25519.PublicKey{pub}); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
		t.Fatalf("malformed sig must fail with ErrConfigSignatureInvalid, got %v", err)
	}
	if err := VerifyConfigSignature([]byte("payload"), sig, []ed25519.PublicKey{ed25519.PublicKey("short"), pub}); err != nil {
		t.Fatalf("short key followed by valid key should succeed, got %v", err)
	}
	if err := VerifyConfigSignature([]byte("payload"), sig, []ed25519.PublicKey{ed25519.PublicKey("short")}); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
		t.Fatalf("only short key must fail with ErrConfigSignatureInvalid, got %v", err)
	}

	dir := t.TempDir()
	missingPath := filepath.Join(dir, "does-not-exist.json")
	if _, err := VerifyConfigFileSignature(missingPath, []ed25519.PublicKey{pub}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("missing config file in VerifyConfigFileSignature: got %v, want ErrInvalidConfig", err)
	}
	if _, err := LoadAndVerifyJSON(missingPath, LoadOptions{}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("missing config file in LoadAndVerifyJSON: got %v, want ErrInvalidConfig", err)
	}

	// Trailing JSON document rejected.
	cfg := testValidConfig()
	cfg.Security.Crypto.SQLitePath = ""
	cfg.Security.Crypto.AuditJSONLPath = ""
	cfg.Security.Crypto.SandboxWorkDir = ""
	rawJSON, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}

	trailingPath := filepath.Join(dir, "trailing.json")
	_ = os.WriteFile(trailingPath, append(append([]byte(nil), rawJSON...), []byte(` {"extra":1}`)...), 0o600)
	if _, err := LoadAndVerifyJSON(trailingPath, LoadOptions{StorageDir: dir}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("trailing JSON must fail with ErrInvalidConfig, got %v", err)
	}

	// applyStorageDirDefaults fills omitted crypto paths when StorageDir is provided, and fails validation when omitted.
	noPathsJSON := filepath.Join(dir, "no_paths.json")
	_ = os.WriteFile(noPathsJSON, rawJSON, 0o600)
	if _, err := LoadAndVerifyJSON(noPathsJSON, LoadOptions{}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("missing crypto paths without StorageDir must fail Validate with ErrInvalidConfig, got %v", err)
	}
	loadedWithDefaults, err := LoadAndVerifyJSON(noPathsJSON, LoadOptions{StorageDir: dir})
	if err != nil {
		t.Fatalf("LoadAndVerifyJSON with StorageDir defaults failed: %v", err)
	}
	if loadedWithDefaults.Security.Crypto.SQLitePath != filepath.Join(dir, "state.db") ||
		loadedWithDefaults.Security.Crypto.AuditJSONLPath != filepath.Join(dir, "audit.jsonl") ||
		loadedWithDefaults.Security.Crypto.SandboxWorkDir != filepath.Join(dir, "sandbox") {
		t.Fatalf("StorageDir defaults not applied: %+v", loadedWithDefaults.Security.Crypto)
	}

	// Self-declared require_signed_config in JSON (opts.RequireSignedConfig == false).
	selfSignedCfg := testValidConfig()
	selfSignedCfg.Security.RequireSignedConfig = true
	selfSignedCfg.Security.TrustedConfigPubKeys = []string{pubHex}
	selfSignedRaw, _ := json.Marshal(selfSignedCfg)
	selfSignedPath := filepath.Join(dir, "self_signed.json")
	_ = os.WriteFile(selfSignedPath, selfSignedRaw, 0o600)

	// Missing .sig -> ErrConfigSignatureInvalid.
	if _, err := LoadAndVerifyJSON(selfSignedPath, LoadOptions{}); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
		t.Fatalf("self-signed JSON missing .sig: got %v, want ErrConfigSignatureInvalid", err)
	}
	// Bad .sig -> ErrConfigSignatureInvalid.
	_ = os.WriteFile(selfSignedPath+".sig", []byte("00"), 0o600)
	if _, err := LoadAndVerifyJSON(selfSignedPath, LoadOptions{}); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
		t.Fatalf("self-signed JSON bad .sig: got %v, want ErrConfigSignatureInvalid", err)
	}
	// Valid .sig verified via config's own TrustedConfigPubKeys.
	_ = os.WriteFile(selfSignedPath+".sig", []byte(hex.EncodeToString(ed25519.Sign(priv, selfSignedRaw))), 0o600)
	if _, err := LoadAndVerifyJSON(selfSignedPath, LoadOptions{}); err != nil {
		t.Fatalf("self-signed JSON with valid .sig failed: %v", err)
	}
	// Invalid TrustedConfigPubKeys in self-signed JSON -> ErrInvalidConfig.
	badKeyCfg := selfSignedCfg
	badKeyCfg.Security.TrustedConfigPubKeys = []string{"not-hex"}
	badKeyRaw, _ := json.Marshal(badKeyCfg)
	badKeyPath := filepath.Join(dir, "bad_key.json")
	_ = os.WriteFile(badKeyPath, badKeyRaw, 0o600)
	if _, err := LoadAndVerifyJSON(badKeyPath, LoadOptions{}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("self-signed JSON with invalid pubkey hex: got %v, want ErrInvalidConfig", err)
	}

	// LoadAndVerifyFile auto-detection (.json, .yml, extensionless JSON, extensionless YAML, missing file).
	if _, err := LoadAndVerifyFile(selfSignedPath, LoadOptions{}); err != nil {
		t.Fatalf("LoadAndVerifyFile(.json) failed: %v", err)
	}
	extlessJSON := filepath.Join(dir, "config_json_noext")
	_ = os.WriteFile(extlessJSON, rawJSON, 0o600)
	if _, err := LoadAndVerifyFile(extlessJSON, LoadOptions{StorageDir: dir}); err != nil {
		t.Fatalf("LoadAndVerifyFile(extensionless JSON) failed: %v", err)
	}
	if _, err := LoadAndVerifyFile(filepath.Join(dir, "missing_noext"), LoadOptions{}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("LoadAndVerifyFile(missing extensionless) must fail with ErrInvalidConfig, got %v", err)
	}
}

func TestYAMLNegativeAndScalarEdgeCases(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()

	// Missing YAML file.
	if _, err := LoadAndVerifyYAML(filepath.Join(dir, "missing.yaml"), LoadOptions{}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("missing YAML file must fail with ErrInvalidConfig, got %v", err)
	}

	// Empty YAML, invalid YAML syntax, invalid duration, invalid parameters_template JSON, non-scalar key, sequence error.
	badYAMLs := []struct {
		name string
		body string
	}{
		{"empty_yaml", "   \n\t  "},
		{"syntax_error", "tenant_id: [unclosed"},
		{"invalid_duration", "default_sandbox_limits:\n  timeout: not-a-duration\n"},
		{"invalid_params_template_json", "fast_path_rules:\n  - id: r1\n    parameters_template: '{broken'\n"},
		{"non_scalar_mapping_key", "[a, b]: value\n"},
		{"alias_inside_sequence", "base: &x 1\nfast_path_rules:\n  - *x\n"},
		{"bad_typed_scalar", "ooda:\n  max_parallel_actions: !!int notanint\n"},
	}
	for _, tc := range badYAMLs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeYAMLStrict([]byte(tc.body)); !errors.Is(err, kernel.ErrInvalidConfig) {
				t.Fatalf("DecodeYAMLStrict(%s) = %v, want ErrInvalidConfig", tc.name, err)
			}
		})
	}

	// Direct yamlNodeToJSONValue edge branches (nil, empty DocumentNode, malformed MappingNode, unknown Kind).
	if v, err := yamlNodeToJSONValue(nil, ""); err != nil || v != nil {
		t.Fatalf("yamlNodeToJSONValue(nil) = (%v, %v), want (nil, nil)", v, err)
	}
	if _, err := yamlNodeToJSONValue(&yaml.Node{Kind: yaml.DocumentNode}, ""); err == nil {
		t.Fatal("empty DocumentNode must fail")
	}
	if _, err := yamlNodeToJSONValue(&yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{{Kind: yaml.ScalarNode, Value: "k"}}}, ""); err == nil {
		t.Fatal("odd MappingNode must fail")
	}
	if _, err := yamlNodeToJSONValue(&yaml.Node{Kind: yaml.Kind(99)}, ""); err == nil {
		t.Fatal("unsupported YAML node kind must fail")
	}

	// YAML with null scalar, JSON string parameters_template, blank string parameters_template, self-signed verification, and extensionless YAML detection.
	yamlDoc := []byte(`tenant_id: acme
vertical_id: sentinel-yaml
display_name: null
state_limits:
  max_entities: 64
  max_recent_events: 64
  max_entity_bytes: 1024
fast_path_rules:
  - id: r-json-str
    event_kind: probe
    expression: 'true'
    action_kind: wasm_skill
    target: echo-skill
    parameters_template: '{"k":"v"}'
  - id: r-empty-str
    event_kind: probe
    expression: 'true'
    escalate_cognitive: true
    parameters_template: "   "
cognitive:
  enabled: false
security:
  airgap_mode: true
  require_signed_config: true
  trusted_config_pub_keys:
    - "` + hex.EncodeToString(pub) + `"
  policy:
    default_effect: deny
  network:
    default_mode: none
  crypto:
    audit_max_file_bytes: 1048576
    audit_max_backups: 3
default_sandbox_limits:
  max_fuel: 2000000
  max_memory_pages: 64
  timeout: 5s
  max_disk_bytes: 1048576
  max_files: 16
  max_file_bytes: 262144
  max_stdout_bytes: 65536
  max_stderr_bytes: 16384
transport:
  uds:
    enabled: false
  mtls:
    enabled: false
`)
	ymlPath := filepath.Join(dir, "config.yml")
	_ = os.WriteFile(ymlPath, yamlDoc, 0o600)

	// Missing .sig for self-declared require_signed_config -> ErrConfigSignatureInvalid.
	if _, err := LoadAndVerifyFile(ymlPath, LoadOptions{StorageDir: dir}); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
		t.Fatalf("self-signed YAML missing .sig: got %v, want ErrConfigSignatureInvalid", err)
	}
	// Bad .sig -> ErrConfigSignatureInvalid.
	_ = os.WriteFile(ymlPath+".sig", []byte("deadbeef"), 0o600)
	if _, err := LoadAndVerifyYAML(ymlPath, LoadOptions{StorageDir: dir}); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
		t.Fatalf("self-signed YAML bad .sig: got %v, want ErrConfigSignatureInvalid", err)
	}
	// Valid .sig -> succeeds, applies StorageDir defaults, and parses JSON-string parameters_template.
	sigHex := hex.EncodeToString(ed25519.Sign(priv, yamlDoc))
	_ = os.WriteFile(ymlPath+".sig", []byte(sigHex), 0o600)
	loaded, err := LoadAndVerifyFile(ymlPath, LoadOptions{StorageDir: dir})
	if err != nil {
		t.Fatalf("self-signed YAML with valid .sig and StorageDir failed: %v", err)
	}
	if string(loaded.FastPathRules[0].ParametersTemplate) != `{"k":"v"}` {
		t.Fatalf("unexpected parameters_template: %s", string(loaded.FastPathRules[0].ParametersTemplate))
	}
	if loaded.Security.Crypto.SQLitePath != filepath.Join(dir, "state.db") {
		t.Fatalf("expected StorageDir SQLitePath default, got %q", loaded.Security.Crypto.SQLitePath)
	}

	// Extensionless YAML auto-detection via LoadAndVerifyFile.
	extlessYAML := filepath.Join(dir, "config_yaml_noext")
	_ = os.WriteFile(extlessYAML, yamlDoc, 0o600)
	_ = os.WriteFile(extlessYAML+".sig", []byte(sigHex), 0o600)
	if _, err := LoadAndVerifyFile(extlessYAML, LoadOptions{StorageDir: dir}); err != nil {
		t.Fatalf("LoadAndVerifyFile(extensionless YAML) failed: %v", err)
	}

	// Self-signed YAML with invalid trusted_config_pub_keys hex -> ErrInvalidConfig.
	badKeyYAML := strings.ReplaceAll(string(yamlDoc), hex.EncodeToString(pub), "not-valid-hex")
	badKeyYAMLPath := filepath.Join(dir, "bad_key.yaml")
	_ = os.WriteFile(badKeyYAMLPath, []byte(badKeyYAML), 0o600)
	if _, err := LoadAndVerifyYAML(badKeyYAMLPath, LoadOptions{StorageDir: dir}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("self-signed YAML with invalid pubkey: got %v, want ErrInvalidConfig", err)
	}

	// Valid YAML syntax that fails Validate(cfg) (missing StorageDir -> empty crypto paths).
	if _, err := LoadAndVerifyYAML(ymlPath, LoadOptions{}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("YAML failing Validate must return ErrInvalidConfig, got %v", err)
	}

	// LoadAndVerifyYAML when DecodeYAMLStrict fails.
	badSyntaxPath := filepath.Join(dir, "bad_syntax.yaml")
	_ = os.WriteFile(badSyntaxPath, []byte("tenant_id: [broken"), 0o600)
	if _, err := LoadAndVerifyYAML(badSyntaxPath, LoadOptions{}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("LoadAndVerifyYAML(bad syntax) must return ErrInvalidConfig, got %v", err)
	}
}
