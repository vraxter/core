package config

import (
	"reflect"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

func testP0BaseConfig() VerticalConfig {
	cfg := VerticalConfig{
		TenantID:    "default",
		VerticalID:  "vraxter-sentinel",
		DisplayName: "Sentinel",
		Governance: GovernanceConfig{
			Profile: ProfileProduction,
			Approval: ApprovalGovernanceConfig{
				FourEyes: FourEyesConfig{
					Enabled:     true,
					Enforcement: FourEyesMandatory,
				},
			},
		},
		OODA:        OODAConfig{MaxParallelActions: 4},
		StateLimits: StateLimitsConfig{MaxEntities: 100, MaxRecentEvents: 100, MaxEntityBytes: 1024},
		Cognitive: CognitiveConfig{
			Enabled:              true,
			Provider:             LLMProviderOllama,
			Model:                "qwen2.5:3b",
			BaseURL:              "http://127.0.0.1:11434",
			AllowPrivateEndpoint: true,
			RequestTimeout:       30 * time.Second,
			MaxTokensPerCycle:    1024,
			TokenWindowBudget:    32000,
			TokenWindowDuration:  time.Hour,
		},
		Security: SecurityConfig{
			AirgapMode:           true,
			RequireSignedConfig:  true,
			TrustedConfigPubKeys: []string{"1c86feb31552137a004a22d0228781887bb1f80efb442a0290650ce77230d212"},
			RBAC: RBACConfig{
				Bindings: []RoleBinding{
					{PrincipalID: "alice", TenantID: "default", VerticalID: "vraxter-sentinel", Role: kernel.RoleOperator},
					{PrincipalID: "admin", TenantID: "default", VerticalID: "vraxter-sentinel", Role: kernel.RoleSecurityAdmin},
				},
			},
			Policy: PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []PolicyRuleConfig{
					{
						ID:                 "r-approve",
						Effect:             kernel.EffectRequireApproval,
						AllowedRoles:       []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:        []kernel.ActionKind{kernel.ActionKindWASMSkill},
						Targets:            []string{"webhook-incident-dispatch"},
						RequireApprovalTTL: 10 * time.Minute,
						ForbidAutoRetry:    true,
					},
					{
						ID:            "r-deny",
						Effect:        kernel.EffectDeny,
						AllowedRoles:  []kernel.Role{kernel.RoleOperator},
						ActionKinds:   []kernel.ActionKind{kernel.ActionKindWASMSkill},
						Targets:       []string{"forbidden-skill"},
						CELExpression: "true",
					},
				},
			},
			Network: NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto: CryptoConfig{
				SQLitePath:        "/tmp/state.db",
				AuditJSONLPath:    "/tmp/audit.jsonl",
				AuditMaxFileBytes: 10 << 20,
				AuditMaxBackups:   5,
				SandboxWorkDir:    "/tmp/sandbox",
			},
		},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel:        50_000_000,
			MaxMemoryPages: 256,
			Timeout:        15 * time.Second,
			MaxDiskBytes:   1 << 20,
			MaxFiles:       16,
			MaxFileBytes:   256 << 10,
			MaxStdoutBytes: 64 << 10,
			MaxStderrBytes: 16 << 10,
		},
		Transport: TransportConfig{UDS: UDSConfig{Enabled: true, SocketPath: "/tmp/vraxterd.sock"}},
	}
	cfg.Normalize()
	return cfg
}

// Reflective CI guardrail: fails automatically if any new top-level field is
// added to VerticalConfig without explicit hash classification.
func TestVerticalConfigAllFieldsClassified(t *testing.T) {
	classified := VerticalConfigFieldClassifications()
	rt := reflect.TypeOf(VerticalConfig{})
	for i := 0; i < rt.NumField(); i++ {
		name := rt.Field(i).Name
		class, ok := classified[name]
		if !ok {
			t.Fatalf("VerticalConfig field %q is missing from VerticalConfigFieldClassifications()", name)
		}
		if class != HashClassPolicy && class != HashClassExecutionContext && class != HashClassOperational {
			t.Fatalf("VerticalConfig field %q has invalid classification %q", name, class)
		}
	}
	if len(classified) != rt.NumField() {
		t.Fatalf("VerticalConfigFieldClassifications has %d entries, struct has %d fields", len(classified), rt.NumField())
	}
}

func TestThreeHashSemanticsAndYAMLReformatStability(t *testing.T) {
	base := testP0BaseConfig()
	skills := []SkillBindingDigest{{Target: "http-security-audit", SkillVersion: "1.0.0", WASMSHA256: "aaaa"}}
	h1, err := ComputeHashes(base, skills)
	if err != nil {
		t.Fatalf("ComputeHashes: %v", err)
	}

	// Operational-only change (timeout) changes config_hash ONLY; policy_hash & execution_context_hash stay identical.
	modTimeout := base
	modTimeout.Cognitive.RequestTimeout = 90 * time.Second
	hTimeout, err := ComputeHashes(modTimeout, skills)
	if err != nil {
		t.Fatalf("ComputeHashes timeout: %v", err)
	}
	if hTimeout.ConfigHash == h1.ConfigHash {
		t.Fatal("expected config_hash to change when cognitive.request_timeout changes")
	}
	if hTimeout.PolicyHash != h1.PolicyHash {
		t.Fatal("expected policy_hash to remain unchanged for cognitive.request_timeout edit")
	}
	if hTimeout.ExecutionContextHash != h1.ExecutionContextHash {
		t.Fatal("expected execution_context_hash to remain unchanged for cognitive.request_timeout edit")
	}

	// Skill artifact swap changes execution_context_hash.
	hSwap, err := ComputeHashes(base, []SkillBindingDigest{{Target: "http-security-audit", SkillVersion: "1.0.0", WASMSHA256: "bbbb"}})
	if err != nil {
		t.Fatalf("ComputeHashes swap: %v", err)
	}
	if hSwap.ExecutionContextHash == h1.ExecutionContextHash {
		t.Fatal("expected execution_context_hash to change on skill wasm_sha256 swap")
	}

	// YAML comments / whitespace formatting must produce identical canonical config_hash.
	yamlA := []byte("# comment A\ntenant_id: default\nvertical_id: v1\n")
	yamlB := []byte("vertical_id: v1\n\n# another comment\ntenant_id: default\n")
	cfgA, err := DecodeYAMLStrict(yamlA)
	if err != nil {
		t.Fatalf("DecodeYAMLStrict A: %v", err)
	}
	cfgB, err := DecodeYAMLStrict(yamlB)
	if err != nil {
		t.Fatalf("DecodeYAMLStrict B: %v", err)
	}
	ca, _ := ComputeConfigHash(cfgA)
	cb, _ := ComputeConfigHash(cfgB)
	if ca != cb {
		t.Fatalf("canonical config_hash diverged across formatting: %s vs %s", ca, cb)
	}
}

func TestProfileFloorAndEffectiveGovernanceDowngrade(t *testing.T) {
	prod := testP0BaseConfig()
	if err := Validate(prod); err != nil {
		t.Fatalf("valid prod config rejected: %v", err)
	}
	if err := ValidateProfileFloor(ProfileProduction, prod); err != nil {
		t.Fatalf("prod floor rejected valid prod config: %v", err)
	}

	// Weaker YAML profile under --profile production MUST fail.
	devCfg := prod
	devCfg.Governance.Profile = ProfileDev
	devCfg.Governance.Approval.FourEyes = FourEyesConfig{Enabled: false}
	if err := ValidateProfileFloor(ProfileProduction, devCfg); err == nil {
		t.Fatal("expected ValidateProfileFloor to reject dev profile under production floor")
	}

	// Effective governance downgrade detector catches policy, CEL, RBAC, network, and four_eyes relaxations.
	cases := []struct {
		name   string
		mutate func(*VerticalConfig)
	}{
		{"four_eyes_disabled", func(c *VerticalConfig) { c.Governance.Approval.FourEyes.Enabled = false }},
		{"approval_to_allow", func(c *VerticalConfig) {
			rules := append([]PolicyRuleConfig(nil), c.Security.Policy.Rules...)
			rules[0].Effect = kernel.EffectAllow
			c.Security.Policy.Rules = rules
		}},
		{"deny_cel_modified", func(c *VerticalConfig) {
			rules := append([]PolicyRuleConfig(nil), c.Security.Policy.Rules...)
			rules[1].CELExpression = "false"
			c.Security.Policy.Rules = rules
		}},
		{"rbac_escalation", func(c *VerticalConfig) {
			b := append([]RoleBinding(nil), c.Security.RBAC.Bindings...)
			b[0].Role = kernel.RoleSecurityAdmin
			c.Security.RBAC.Bindings = b
		}},
		{"network_widened", func(c *VerticalConfig) { c.Security.Network.DefaultMode = kernel.NetworkModeAllowlist }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			next := prod
			tc.mutate(&next)
			down, reasons := DetectGovernanceDowngrade(prod, next)
			if !down || len(reasons) == 0 {
				t.Fatalf("expected DetectGovernanceDowngrade=true for %s", tc.name)
			}
		})
	}
}

func FuzzDecodeYAMLStrict(f *testing.F) {
	f.Add([]byte("tenant_id: default\nvertical_id: v1\n"))
	f.Add([]byte("a: &x 1\nb: *x\n"))
	f.Add([]byte("---\ntenant_id: a\n---\ntenant_id: b\n"))
	f.Add([]byte("unknown_field: 123\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeYAMLStrict(data)
	})
}
