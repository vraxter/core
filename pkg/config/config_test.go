package config_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

func validBaseConfig() config.VerticalConfig {
	cfg := config.VerticalConfig{
		TenantID:   "", // deliberately empty to verify normalization to "default"
		VerticalID: "sentinel-edr",
		StateLimits: config.StateLimitsConfig{
			MaxEntities:     1024,
			MaxRecentEvents: 256,
			MaxEntityBytes:  4096,
		},
		FastPathRules: []config.FastPathRuleConfig{
			{
				ID:                "detect-suspicious-exec",
				EventKind:         "process_exec",
				Expression:        `event.payload.severity == "critical"`,
				ActionKind:        kernel.ActionKindWASMSkill,
				Target:            "quarantine-process",
				EscalateCognitive: true,
			},
		},
		Cognitive: config.CognitiveConfig{
			Enabled:             true,
			Provider:            config.LLMProviderOpenAI,
			Model:               "gpt-4.1-mini",
			APIKeySecretRef:     "OPENAI_API_KEY",
			RequestTimeout:      15 * time.Second,
			MaxTokensPerCycle:   2048,
			TokenWindowBudget:   20000,
			TokenWindowDuration: time.Hour,
			CircuitBreaker: config.CircuitBreakerConfig{
				FailureThreshold: 3,
				ResetTimeout:     30 * time.Second,
				HalfOpenProbes:   1,
				MaxRetries:       2,
				BaseBackoff:      200 * time.Millisecond,
				MaxBackoff:       2 * time.Second,
			},
		},
		Security: config.SecurityConfig{
			AirgapMode: false,
			RBAC: config.RBACConfig{
				Bindings: []config.RoleBinding{
					{PrincipalID: "admin-1", VerticalID: "sentinel-edr", Role: kernel.RoleSecurityAdmin},
					{PrincipalID: "ops-1", VerticalID: "sentinel-edr", Role: kernel.RoleOperator},
				},
			},
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{
						ID:                 "allow-quarantine-hitl",
						Effect:             kernel.EffectRequireApproval,
						AllowedRoles:       []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:        []kernel.ActionKind{kernel.ActionKindWASMSkill},
						Targets:            []string{"quarantine-process"},
						RequireApprovalTTL: 5 * time.Minute,
						RateLimit:          config.RateLimitConfig{Requests: 10, Window: time.Minute},
						MaxConcurrency:     2,
					},
				},
			},
			Network: config.NetworkAllowlistConfig{
				DefaultMode: kernel.NetworkModeNone,
			},
			Crypto: config.CryptoConfig{
				SQLitePath:        "/var/lib/vraxter/state.db",
				AuditJSONLPath:    "/var/lib/vraxter/audit.jsonl",
				AuditMaxFileBytes: 10 << 20,
				AuditMaxBackups:   5,
				SandboxWorkDir:    "/var/lib/vraxter/sandbox",
			},
		},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel:        5_000_000,
			MaxMemoryPages: 256,
			Timeout:        5 * time.Second,
			MaxDiskBytes:   1 << 20,
			MaxFiles:       16,
			MaxFileBytes:   256 << 10,
			MaxStdoutBytes: 256 << 10,
			MaxStderrBytes: 64 << 10,
		},
		Transport: config.TransportConfig{
			UDS: config.UDSConfig{
				Enabled:    true,
				SocketPath: "/run/vraxter/core.sock",
				FileMode:   0o660,
				GroupName:  "vraxter",
			},
			MTLS: config.MTLSConfig{
				Enabled:        true,
				ListenAddr:     "127.0.0.1:9443",
				ServerCertPath: "/etc/vraxter/server.crt",
				ServerKeyPath:  "/etc/vraxter/server.key",
				ClientCAPath:   "/etc/vraxter/clients-ca.crt",
				MinTLSVersion:  tls.VersionTLS13,
			},
		},
	}
	cfg.Normalize()
	return cfg
}

func TestValidateBaselineAndVLLMConfigs(t *testing.T) {
	cfg := validBaseConfig()
	if cfg.TenantID != kernel.DefaultTenantID {
		t.Fatalf("expected default tenant_id, got %q", cfg.TenantID)
	}
	if cfg.Security.RBAC.Bindings[0].TenantID != kernel.DefaultTenantID {
		t.Fatalf("expected RBAC binding tenant_id normalized to default")
	}
	if err := config.Validate(cfg); err != nil {
		t.Fatalf("baseline config must validate cleanly, got: %v", err)
	}

	// Airgap deterministic-only mode (Cognitive disabled).
	airgapDet := validBaseConfig()
	airgapDet.Security.AirgapMode = true
	airgapDet.Cognitive.Enabled = false
	if err := config.Validate(airgapDet); err != nil {
		t.Fatalf("airgap deterministic-only config must pass, got: %v", err)
	}

	// Airgap local vLLM with Guided Decoding and optional API key omitted.
	airgapVLLM := validBaseConfig()
	airgapVLLM.Security.AirgapMode = true
	airgapVLLM.Cognitive.Provider = config.LLMProviderVLLM
	airgapVLLM.Cognitive.Model = "qwen2.5-7b-instruct"
	airgapVLLM.Cognitive.BaseURL = "http://127.0.0.1:8000/v1"
	airgapVLLM.Cognitive.APIKeySecretRef = ""
	airgapVLLM.Cognitive.AllowPrivateEndpoint = true
	airgapVLLM.Cognitive.VLLM.GuidedDecoding = true
	if err := config.Validate(airgapVLLM); err != nil {
		t.Fatalf("airgap local vLLM config must pass, got: %v", err)
	}

	// Airgap LAN vLLM with API key secret ref on RFC1918 GPU node.
	airgapLAN := airgapVLLM
	airgapLAN.Cognitive.BaseURL = "https://10.24.0.15:8443/v1"
	airgapLAN.Cognitive.APIKeySecretRef = "VLLM_INTERNAL_TOKEN"
	if err := config.Validate(airgapLAN); err != nil {
		t.Fatalf("airgap LAN vLLM config must pass, got: %v", err)
	}

	// Airgap local Ollama on IPv6 loopback.
	airgapOllama := airgapVLLM
	airgapOllama.Cognitive.Provider = config.LLMProviderOllama
	airgapOllama.Cognitive.BaseURL = "http://[::1]:11434/v1"
	airgapOllama.Cognitive.VLLM.GuidedDecoding = false
	if err := config.Validate(airgapOllama); err != nil {
		t.Fatalf("airgap local Ollama config must pass, got: %v", err)
	}
}

func TestAdversarialFailClosedConfigValidation(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(*config.VerticalConfig)
		expected error
	}{
		{
			name:     "default policy allow rejected",
			mutate:   func(c *config.VerticalConfig) { c.Security.Policy.DefaultEffect = kernel.EffectAllow },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "empty policy default effect rejected",
			mutate:   func(c *config.VerticalConfig) { c.Security.Policy.DefaultEffect = "" },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "wildcard target in policy rule rejected",
			mutate:   func(c *config.VerticalConfig) { c.Security.Policy.Rules[0].Targets = []string{"*"} },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "wildcard principal in policy rule rejected",
			mutate:   func(c *config.VerticalConfig) { c.Security.Policy.Rules[0].Principals = []string{"ops-*"} },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "RBAC default role non-empty rejected",
			mutate:   func(c *config.VerticalConfig) { c.Security.RBAC.DefaultRole = kernel.RoleViewer },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "RBAC invalid role rejected",
			mutate:   func(c *config.VerticalConfig) { c.Security.RBAC.Bindings[0].Role = "root" },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "zero WASM fuel rejected",
			mutate:   func(c *config.VerticalConfig) { c.DefaultSandboxLimits.MaxFuel = 0 },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "MaxFileBytes exceeding MaxDiskBytes rejected",
			mutate:   func(c *config.VerticalConfig) { c.DefaultSandboxLimits.MaxFileBytes = c.DefaultSandboxLimits.MaxDiskBytes + 1 },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "HITL rule without positive TTL rejected",
			mutate:   func(c *config.VerticalConfig) { c.Security.Policy.Rules[0].RequireApprovalTTL = 0 },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "world-accessible UDS 0666 rejected",
			mutate:   func(c *config.VerticalConfig) { c.Transport.UDS.FileMode = 0o666 },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "UDS 0660 without group_name rejected",
			mutate:   func(c *config.VerticalConfig) { c.Transport.UDS.FileMode = 0o660; c.Transport.UDS.GroupName = "" },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "mTLS TLS 1.2 downgrade rejected",
			mutate:   func(c *config.VerticalConfig) { c.Transport.MTLS.MinTLSVersion = tls.VersionTLS12 },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name: "vLLM without guided decoding rejected",
			mutate: func(c *config.VerticalConfig) {
				c.Cognitive.Provider = config.LLMProviderVLLM
				c.Cognitive.BaseURL = "http://127.0.0.1:8000/v1"
				c.Cognitive.AllowPrivateEndpoint = true
				c.Cognitive.VLLM.GuidedDecoding = false
			},
			expected: kernel.ErrInvalidConfig,
		},
		{
			name: "vLLM private endpoint without explicit opt-in rejected",
			mutate: func(c *config.VerticalConfig) {
				c.Cognitive.Provider = config.LLMProviderVLLM
				c.Cognitive.BaseURL = "http://127.0.0.1:8000/v1"
				c.Cognitive.AllowPrivateEndpoint = false
				c.Cognitive.VLLM.GuidedDecoding = true
			},
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name: "vLLM URL with embedded userinfo rejected",
			mutate: func(c *config.VerticalConfig) {
				c.Cognitive.Provider = config.LLMProviderVLLM
				c.Cognitive.BaseURL = "http://admin:secret@127.0.0.1:8000/v1"
				c.Cognitive.AllowPrivateEndpoint = true
				c.Cognitive.VLLM.GuidedDecoding = true
			},
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "catch-all 0.0.0.0/0 CIDR rejected",
			mutate:   func(c *config.VerticalConfig) { c.Security.Network.AllowedCIDRs = []string{"0.0.0.0/0"} },
			expected: kernel.ErrInvalidConfig,
		},
		{
			name:     "Cloud IMDS CIDR 169.254.169.254/32 rejected",
			mutate:   func(c *config.VerticalConfig) { c.Security.Network.AllowedCIDRs = []string{"169.254.169.254/32"} },
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name:     "IPv4-mapped IPv6 CIDR smuggling rejected",
			mutate:   func(c *config.VerticalConfig) { c.Security.Network.AllowedCIDRs = []string{"::ffff:0.0.0.0/96"} },
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name:     "AWS IPv6 IMDS fd00:ec2::254/128 rejected",
			mutate:   func(c *config.VerticalConfig) { c.Security.Network.AllowedCIDRs = []string{"fd00:ec2::254/128"} },
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name:     "Alibaba IMDS 100.100.100.200/32 rejected",
			mutate:   func(c *config.VerticalConfig) { c.Security.Network.AllowedCIDRs = []string{"100.100.100.200/32"} },
			expected: kernel.ErrSSRFBlocked,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validBaseConfig()
			tc.mutate(&cfg)
			err := config.Validate(cfg)
			if !errors.Is(err, tc.expected) {
				t.Fatalf("expected %v, got %v", tc.expected, err)
			}
		})
	}
}

func TestAdversarialAirgapModeAndAntiDowngrade(t *testing.T) {
	airgapCases := []struct {
		name     string
		mutate   func(*config.VerticalConfig)
		expected error
	}{
		{
			name:     "Airgap blocks OpenAI provider",
			mutate:   func(c *config.VerticalConfig) { c.Cognitive.Provider = config.LLMProviderOpenAI },
			expected: kernel.ErrAirgapViolation,
		},
		{
			name:     "Airgap blocks Anthropic provider",
			mutate:   func(c *config.VerticalConfig) { c.Cognitive.Provider = config.LLMProviderAnthropic },
			expected: kernel.ErrAirgapViolation,
		},
		{
			name:     "Airgap blocks Gemini provider",
			mutate:   func(c *config.VerticalConfig) { c.Cognitive.Provider = config.LLMProviderGemini },
			expected: kernel.ErrAirgapViolation,
		},
		{
			name: "Airgap blocks vLLM pointing to public IP",
			mutate: func(c *config.VerticalConfig) {
				c.Cognitive.Provider = config.LLMProviderVLLM
				c.Cognitive.BaseURL = "https://8.8.8.8:8000/v1"
				c.Cognitive.AllowPrivateEndpoint = true
				c.Cognitive.VLLM.GuidedDecoding = true
			},
			expected: kernel.ErrAirgapViolation,
		},
		{
			name: "Airgap blocks vLLM pointing to IPv4-mapped IPv6 public IP",
			mutate: func(c *config.VerticalConfig) {
				c.Cognitive.Provider = config.LLMProviderVLLM
				c.Cognitive.BaseURL = "https://[::ffff:1.1.1.1]:8000/v1"
				c.Cognitive.AllowPrivateEndpoint = true
				c.Cognitive.VLLM.GuidedDecoding = true
			},
			expected: kernel.ErrAirgapViolation,
		},
		{
			name: "Airgap blocks vLLM pointing to external public domain",
			mutate: func(c *config.VerticalConfig) {
				c.Cognitive.Provider = config.LLMProviderVLLM
				c.Cognitive.BaseURL = "https://gpu.example.com:8000/v1"
				c.Cognitive.AllowPrivateEndpoint = true
				c.Cognitive.VLLM.GuidedDecoding = true
			},
			expected: kernel.ErrAirgapViolation,
		},
		{
			name: "Airgap blocks vLLM hostname localhost requiring literal IP (zero-DNS)",
			mutate: func(c *config.VerticalConfig) {
				c.Cognitive.Provider = config.LLMProviderVLLM
				c.Cognitive.BaseURL = "http://localhost:8000/v1"
				c.Cognitive.AllowPrivateEndpoint = true
				c.Cognitive.VLLM.GuidedDecoding = true
			},
			expected: kernel.ErrAirgapViolation,
		},
		{
			name: "Airgap blocks vLLM LAN hostname requiring literal IP (zero-DNS)",
			mutate: func(c *config.VerticalConfig) {
				c.Cognitive.Provider = config.LLMProviderVLLM
				c.Cognitive.BaseURL = "http://gpu-01.local:8000/v1"
				c.Cognitive.AllowPrivateEndpoint = true
				c.Cognitive.VLLM.GuidedDecoding = true
			},
			expected: kernel.ErrAirgapViolation,
		},
		{
			name: "Airgap + AllowPrivateEndpoint still blocks IPv4 Cloud IMDS",
			mutate: func(c *config.VerticalConfig) {
				c.Cognitive.Provider = config.LLMProviderVLLM
				c.Cognitive.BaseURL = "http://169.254.169.254:80/v1"
				c.Cognitive.AllowPrivateEndpoint = true
				c.Cognitive.VLLM.GuidedDecoding = true
			},
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name: "Airgap + AllowPrivateEndpoint still blocks metadata.google.internal",
			mutate: func(c *config.VerticalConfig) {
				c.Cognitive.Provider = config.LLMProviderVLLM
				c.Cognitive.BaseURL = "http://metadata.google.internal:80/v1"
				c.Cognitive.AllowPrivateEndpoint = true
				c.Cognitive.VLLM.GuidedDecoding = true
			},
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name: "Airgap + AllowPrivateEndpoint still blocks IPv4-mapped IMDS",
			mutate: func(c *config.VerticalConfig) {
				c.Cognitive.Provider = config.LLMProviderVLLM
				c.Cognitive.BaseURL = "http://[::ffff:169.254.169.254]:80/v1"
				c.Cognitive.AllowPrivateEndpoint = true
				c.Cognitive.VLLM.GuidedDecoding = true
			},
			expected: kernel.ErrSSRFBlocked,
		},
		{
			name: "Airgap blocks network allowlist mode",
			mutate: func(c *config.VerticalConfig) {
				c.Cognitive.Enabled = false
				c.Security.Network.DefaultMode = kernel.NetworkModeAllowlist
			},
			expected: kernel.ErrAirgapViolation,
		},
		{
			name: "Airgap blocks public CIDR in network allowlist",
			mutate: func(c *config.VerticalConfig) {
				c.Cognitive.Enabled = false
				c.Security.Network.AllowedCIDRs = []string{"1.1.1.0/24"}
			},
			expected: kernel.ErrAirgapViolation,
		},
		{
			name: "Airgap blocks external domain in network allowlist",
			mutate: func(c *config.VerticalConfig) {
				c.Cognitive.Enabled = false
				c.Security.Network.AllowedDomains = []string{"api.github.com"}
			},
			expected: kernel.ErrAirgapViolation,
		},
	}

	for _, tc := range airgapCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validBaseConfig()
			cfg.Security.AirgapMode = true
			tc.mutate(&cfg)
			err := config.Validate(cfg)
			if !errors.Is(err, tc.expected) {
				t.Fatalf("expected %v, got %v", tc.expected, err)
			}
		})
	}

	// Runtime AirgapMode downgrade RBAC enforcement.
	prev := validBaseConfig()
	prev.Security.AirgapMode = true
	next := prev
	next.Security.AirgapMode = false

	viewer := kernel.Principal{ID: "v1", TenantID: "default", VerticalID: "sentinel-edr", Role: kernel.RoleViewer}
	operator := kernel.Principal{ID: "o1", TenantID: "default", VerticalID: "sentinel-edr", Role: kernel.RoleOperator}
	admin := kernel.Principal{ID: "a1", TenantID: "default", VerticalID: "sentinel-edr", Role: kernel.RoleSecurityAdmin}

	if err := config.ValidateAirgapDowngrade(viewer, prev, next); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("viewer disabling airgap_mode must fail with ErrPermissionDenied, got %v", err)
	}
	if err := config.ValidateAirgapDowngrade(operator, prev, next); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("operator disabling airgap_mode must fail with ErrPermissionDenied, got %v", err)
	}
	if err := config.ValidateAirgapDowngrade(admin, prev, next); err != nil {
		t.Fatalf("security_admin disabling airgap_mode must pass RBAC check, got %v", err)
	}
}

func TestAdversarialSignedConfigEd25519(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	roguePub, roguePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate rogue key: %v", err)
	}
	_ = roguePub

	cfg := validBaseConfig()
	cfg.Security.AirgapMode = true
	cfg.Cognitive.Enabled = false
	cfg.Security.RequireSignedConfig = true
	cfg.Security.TrustedConfigPubKeys = []string{hex.EncodeToString(pub)}

	rawJSON, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	sig := ed25519.Sign(priv, rawJSON)

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	sigPath := cfgPath + ".sig"
	if err := os.WriteFile(cfgPath, rawJSON, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// Verify raw, hex, and base64 detached signature encodings.
	encodings := map[string][]byte{
		"raw":    sig,
		"hex":    []byte(hex.EncodeToString(sig) + "\n"),
		"base64": []byte(base64.StdEncoding.EncodeToString(sig) + "\n"),
	}
	for name, encodedSig := range encodings {
		t.Run("valid_"+name, func(t *testing.T) {
			if err := os.WriteFile(sigPath, encodedSig, 0o600); err != nil {
				t.Fatalf("write sig: %v", err)
			}
			loaded, err := config.LoadAndVerifyJSON(cfgPath, config.LoadOptions{
				RequireSignedConfig:  true,
				TrustedConfigPubKeys: []ed25519.PublicKey{pub},
			})
			if err != nil {
				t.Fatalf("expected valid signed config (%s), got: %v", name, err)
			}
			if !loaded.Security.AirgapMode || loaded.TenantID != kernel.DefaultTenantID {
				t.Fatalf("loaded config mismatch: %+v", loaded)
			}
		})
	}

	t.Run("valid_config_yaml_sig", func(t *testing.T) {
		yamlPath := filepath.Join(dir, "config.yaml")
		yamlBytes := []byte("vertical_id: sentinel-edr\nsecurity:\n  airgap_mode: true\n")
		yamlSig := ed25519.Sign(priv, yamlBytes)
		if err := os.WriteFile(yamlPath, yamlBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(yamlPath+".sig", []byte(hex.EncodeToString(yamlSig)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := config.VerifyConfigFileSignature(yamlPath, []ed25519.PublicKey{pub}); err != nil {
			t.Fatalf("valid config.yaml.sig rejected: %v", err)
		}
	})

	t.Run("tampered_1byte_config_rejected", func(t *testing.T) {
		tamperedPath := filepath.Join(dir, "tampered_1byte.json")
		tampered := append([]byte(nil), rawJSON...)
		tampered[len(tampered)-2] ^= 0x01 // flip exactly 1 bit / 1 byte in config
		if err := os.WriteFile(tamperedPath, tampered, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tamperedPath+".sig", []byte(hex.EncodeToString(sig)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := config.LoadAndVerifyJSON(tamperedPath, config.LoadOptions{
			RequireSignedConfig:  true,
			TrustedConfigPubKeys: []ed25519.PublicKey{pub},
		}); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
			t.Fatalf("1-byte tampered config must fail with ErrConfigSignatureInvalid, got %v", err)
		}
	})

	t.Run("tampered_airgap_yaml_rejected", func(t *testing.T) {
		yamlPath := filepath.Join(dir, "config_tampered.yaml")
		yamlBytes := []byte("vertical_id: sentinel-edr\nsecurity:\n  airgap_mode: true\n")
		yamlSig := ed25519.Sign(priv, yamlBytes)
		tamperedYAML := []byte(strings.ReplaceAll(string(yamlBytes), "airgap_mode: true", "airgap_mode: false"))
		if err := os.WriteFile(yamlPath, tamperedYAML, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(yamlPath+".sig", []byte(hex.EncodeToString(yamlSig)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := config.VerifyConfigFileSignature(yamlPath, []ed25519.PublicKey{pub}); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
			t.Fatalf("tampered config.yaml must fail with ErrConfigSignatureInvalid, got %v", err)
		}
	})

	t.Run("untrusted_key_signature_and_downgrade_rejected", func(t *testing.T) {
		roguePath := filepath.Join(dir, "rogue.json")
		tamperedJSON := strings.ReplaceAll(string(rawJSON), `"airgap_mode": true`, `"airgap_mode": false`)
		tamperedJSON = strings.ReplaceAll(tamperedJSON, `"require_signed_config": true`, `"require_signed_config": false`)
		rogueSig := ed25519.Sign(roguePriv, []byte(tamperedJSON))
		if err := os.WriteFile(roguePath, []byte(tamperedJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(roguePath+".sig", []byte(hex.EncodeToString(rogueSig)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := config.LoadAndVerifyJSON(roguePath, config.LoadOptions{
			RequireSignedConfig:  true,
			TrustedConfigPubKeys: []ed25519.PublicKey{pub},
		}); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
			t.Fatalf("untrusted Ed25519 key must fail with ErrConfigSignatureInvalid, got %v", err)
		}
	})

	t.Run("missing_sig_file_rejected", func(t *testing.T) {
		missingSigPath := filepath.Join(dir, "no_sig.json")
		if err := os.WriteFile(missingSigPath, rawJSON, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := config.LoadAndVerifyJSON(missingSigPath, config.LoadOptions{
			RequireSignedConfig:  true,
			TrustedConfigPubKeys: []ed25519.PublicKey{pub},
		}); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
			t.Fatalf("missing .sig file must fail with ErrConfigSignatureInvalid, got %v", err)
		}
	})

	t.Run("unknown_json_field_rejected", func(t *testing.T) {
		unknownPath := filepath.Join(dir, "unknown.json")
		withUnknown := strings.TrimSuffix(strings.TrimSpace(string(rawJSON)), "}") + `,"rogue_backdoor":true}`
		if err := os.WriteFile(unknownPath, []byte(withUnknown), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := config.LoadAndVerifyJSON(unknownPath, config.LoadOptions{}); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("unknown JSON field must fail with ErrInvalidConfig, got %v", err)
		}
	})
}
