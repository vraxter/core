package config_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

func TestYAMLConfigExamplesAndSignedVerification(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))

	t.Run("airgap_example_yaml_loads_and_validates", func(t *testing.T) {
		path := filepath.Join(root, "configs", "vraxter.airgap.example.yaml")
		cfg, err := config.LoadAndVerifyFile(path, config.LoadOptions{})
		if err != nil {
			t.Fatalf("LoadAndVerifyFile(airgap example): %v", err)
		}
		if !cfg.Security.AirgapMode || cfg.OODA.MaxParallelActions != 4 || cfg.Cognitive.Provider != config.LLMProviderVLLM {
			t.Fatalf("unexpected airgap example config: airgap=%v maxPar=%d provider=%s", cfg.Security.AirgapMode, cfg.OODA.MaxParallelActions, cfg.Cognitive.Provider)
		}
		if cfg.DefaultSandboxLimits.Timeout != 10*time.Second || cfg.Transport.UDS.FileMode != 0o600 {
			t.Fatalf("unexpected parsed duration/mode: timeout=%v mode=%o", cfg.DefaultSandboxLimits.Timeout, cfg.Transport.UDS.FileMode)
		}
	})

	t.Run("cloud_example_yaml_loads_and_validates", func(t *testing.T) {
		path := filepath.Join(root, "configs", "vraxter.cloud.example.yaml")
		cfg, err := config.LoadAndVerifyFile(path, config.LoadOptions{})
		if err != nil {
			t.Fatalf("LoadAndVerifyFile(cloud example): %v", err)
		}
		if cfg.Security.AirgapMode || cfg.OODA.MaxParallelActions != 8 || !cfg.Transport.MTLS.Enabled || cfg.Transport.UDS.FileMode != 0o660 {
			t.Fatalf("unexpected cloud example config: %+v", cfg.Transport)
		}
	})

	t.Run("signed_yaml_raw_bytes_and_adversarial_rejections", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		_, attackerPriv, _ := ed25519.GenerateKey(rand.Reader)

		dir := t.TempDir()
		rawYAML := []byte(`tenant_id: acme
vertical_id: sentinel-yaml
ooda:
  max_parallel_actions: 6
state_limits:
  max_entities: 64
  max_recent_events: 64
  max_entity_bytes: 1024
fast_path_rules:
  - id: r1
    event_kind: probe
    expression: 'event.payload.severity == "high"'
    action_kind: wasm_skill
    target: echo-skill
    parameters_template:
      host: "node-1"
      severity: "high"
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
    sqlite_path: "` + filepath.ToSlash(filepath.Join(dir, "state.db")) + `"
    audit_jsonl_path: "` + filepath.ToSlash(filepath.Join(dir, "audit.jsonl")) + `"
    audit_max_file_bytes: 1048576
    audit_max_backups: 3
    sandbox_work_dir: "` + filepath.ToSlash(filepath.Join(dir, "sandbox")) + `"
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
		cfgPath := filepath.Join(dir, "config.yaml")
		if err := os.WriteFile(cfgPath, rawYAML, 0o600); err != nil {
			t.Fatal(err)
		}
		sigHex := hex.EncodeToString(ed25519.Sign(priv, rawYAML))
		if err := os.WriteFile(cfgPath+".sig", []byte(sigHex), 0o600); err != nil {
			t.Fatal(err)
		}

		cfg, err := config.LoadAndVerifyYAML(cfgPath, config.LoadOptions{
			RequireSignedConfig:  true,
			TrustedConfigPubKeys: []ed25519.PublicKey{pub},
		})
		if err != nil {
			t.Fatalf("expected valid signed YAML config, got %v", err)
		}
		if cfg.OODA.MaxParallelActions != 6 || len(cfg.FastPathRules[0].ParametersTemplate) == 0 {
			t.Fatalf("unexpected decoded YAML fields: maxPar=%d tmpl=%s", cfg.OODA.MaxParallelActions, string(cfg.FastPathRules[0].ParametersTemplate))
		}

		// Tamper 1 byte -> ErrConfigSignatureInvalid.
		tampered := append([]byte(nil), rawYAML...)
		tampered[0] ^= 0x01
		tamperedPath := filepath.Join(dir, "tampered.yaml")
		_ = os.WriteFile(tamperedPath, tampered, 0o600)
		_ = os.WriteFile(tamperedPath+".sig", []byte(sigHex), 0o600)
		if _, err := config.LoadAndVerifyYAML(tamperedPath, config.LoadOptions{
			RequireSignedConfig:  true,
			TrustedConfigPubKeys: []ed25519.PublicKey{pub},
		}); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
			t.Fatalf("expected ErrConfigSignatureInvalid for tampered YAML, got %v", err)
		}

		// Untrusted key signature -> ErrConfigSignatureInvalid.
		untrustedPath := filepath.Join(dir, "untrusted.yaml")
		_ = os.WriteFile(untrustedPath, rawYAML, 0o600)
		_ = os.WriteFile(untrustedPath+".sig", []byte(hex.EncodeToString(ed25519.Sign(attackerPriv, rawYAML))), 0o600)
		if _, err := config.LoadAndVerifyYAML(untrustedPath, config.LoadOptions{
			RequireSignedConfig:  true,
			TrustedConfigPubKeys: []ed25519.PublicKey{pub},
		}); !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
			t.Fatalf("expected ErrConfigSignatureInvalid for untrusted key, got %v", err)
		}
	})

	t.Run("adversarial_yaml_structure_and_ooda_bounds", func(t *testing.T) {
		cases := []struct {
			name string
			body string
		}{
			{"duplicate_key", "tenant_id: a\ntenant_id: b\n"},
			{"yaml_alias_bomb", "a: &x [1,2]\nb: *x\n"},
			{"multi_doc_smuggling", "tenant_id: a\n---\ntenant_id: b\n"},
			{"unknown_field", "tenant_id: a\nrogue_field: true\n"},
		}
		for _, tc := range cases {
			if _, err := config.DecodeYAMLStrict([]byte(tc.body)); !errors.Is(err, kernel.ErrInvalidConfig) {
				t.Fatalf("%s: expected ErrInvalidConfig, got %v", tc.name, err)
			}
		}

		over := validBaseConfig()
		over.Normalize()
		over.OODA.MaxParallelActions = 33
		if err := config.Validate(over); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("MaxParallelActions=33 must fail with ErrInvalidConfig, got %v", err)
		}

		neg := validBaseConfig()
		neg.Normalize()
		neg.OODA.MaxParallelActions = -1
		if err := config.Validate(neg); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("MaxParallelActions=-1 must fail with ErrInvalidConfig, got %v", err)
		}
	})

	t.Run("impersonation_max_ttl_duration_string_in_yaml", func(t *testing.T) {
		raw := `
tenant_id: default
vertical_id: sec-ops
security:
  impersonation:
    enabled: true
    allowed_delegators: ["local-admin"]
    max_role: operator
    max_ttl: 5m
`
		cfg, err := config.DecodeYAMLStrict([]byte(raw))
		if err != nil {
			t.Fatalf("DecodeYAMLStrict impersonation max_ttl: %v", err)
		}
		if cfg.Security.Impersonation.MaxTTL != 5*time.Minute {
			t.Fatalf("MaxTTL = %v, want 5m", cfg.Security.Impersonation.MaxTTL)
		}
	})
}
