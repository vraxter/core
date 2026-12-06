// Package main demonstrates an independent external vertical ("cloud-sentinel")
// consuming exclusively pkg/kernel, pkg/config, pkg/runtime, and pkg/api/v1
// without modifying a single line of Vraxter core.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

// BuildSentinelConfig constructs the declarative Airgap-enabled, default-deny
// VerticalConfig for the minimal Cloud/Infra Sentinel vertical.
func BuildSentinelConfig(storageDir string, tenantID string, cfgPub, skillPub ed25519.PublicKey, tCfg config.TransportConfig) config.VerticalConfig {
	cfg := config.VerticalConfig{
		TenantID:    tenantID,
		VerticalID:  "cloud-sentinel",
		DisplayName: "Cloud & Infra Minimal Sentinel",
		StateLimits: config.StateLimitsConfig{
			MaxEntities: 128, MaxRecentEvents: 128, MaxEntityBytes: 2048,
		},
		FastPathRules: []config.FastPathRuleConfig{
			{
				ID:         "auto-isolate-imds-probe",
				EventKind:  "imds_probe",
				Expression: `event.payload.severity == "critical"`,
				ActionKind:         kernel.ActionKindNativeActuator,
				Target:             "isolate-workload",
				ParametersTemplate: json.RawMessage(`{"action":"isolate","reason":"imds_probe"}`),
				Priority:           100,
			},
			{
				ID:         "hitl-wasm-containment",
				EventKind:  "lateral_movement",
				Expression: `event.payload.severity == "high"`,
				ActionKind: kernel.ActionKindWASMSkill,
				Target:     "cloud-sentinel-contain",
				Priority:   90,
			},
		},
		Cognitive: config.CognitiveConfig{Enabled: false},
		Security: config.SecurityConfig{
			AirgapMode:           true,
			RequireSignedConfig:  true,
			TrustedConfigPubKeys: []string{hex.EncodeToString(cfgPub)},
			TrustedSkillPubKeys:  []string{hex.EncodeToString(skillPub)},
			RBAC: config.RBACConfig{
				Bindings: []config.RoleBinding{
					{PrincipalID: "admin", TenantID: tenantID, VerticalID: "cloud-sentinel", Role: kernel.RoleSecurityAdmin},
					{PrincipalID: "ops", TenantID: tenantID, VerticalID: "cloud-sentinel", Role: kernel.RoleOperator},
					{PrincipalID: "auditor", TenantID: tenantID, VerticalID: "cloud-sentinel", Role: kernel.RoleViewer},
				},
			},
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{
						ID:           "allow-fast-isolate",
						Description:  "immediate deterministic containment of IMDS probes",
						Effect:       kernel.EffectAllow,
						AllowedRoles: []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:  []kernel.ActionKind{kernel.ActionKindNativeActuator},
						Targets:      []string{"isolate-workload"},
					},
					{
						ID:                 "hitl-wasm-contain",
						Description:        "human approval required before WASM host containment",
						Effect:             kernel.EffectRequireApproval,
						AllowedRoles:       []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:        []kernel.ActionKind{kernel.ActionKindWASMSkill},
						Targets:            []string{"cloud-sentinel-contain"},
						RequireApprovalTTL: 5 * time.Minute,
					},
				},
			},
			Network: config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto: config.CryptoConfig{
				SQLitePath:        filepath.Join(storageDir, "sentinel.db"),
				AuditJSONLPath:    filepath.Join(storageDir, "audit.jsonl"),
				AuditMaxFileBytes: 4 << 20,
				AuditMaxBackups:   5,
				SandboxWorkDir:    filepath.Join(storageDir, "sandbox"),
			},
		},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 2_000_000, MaxMemoryPages: 64, Timeout: 5 * time.Second,
			MaxDiskBytes: 1 << 20, MaxFiles: 16, MaxFileBytes: 256 << 10,
			MaxStdoutBytes: 64 << 10, MaxStderrBytes: 16 << 10,
		},
		Transport: tCfg,
	}
	cfg.Normalize()
	return cfg
}

// BuildSignedEchoBundle signs a compiled .wasm skill binary for cloud-sentinel.
func BuildSignedEchoBundle(skillPriv ed25519.PrivateKey, tenantID string, wasmBytes []byte, limits kernel.ResourceLimits) (kernel.SkillBundle, error) {
	manifest := kernel.SkillManifest{
		Name:         "cloud-sentinel-contain",
		Version:      "1.0.0",
		TenantID:     tenantID,
		VerticalID:   "cloud-sentinel",
		TrustTier:    kernel.TrustTierCorporate,
		InputSchema:  json.RawMessage(`{"type":"object","properties":{"host":{"type":"string"},"severity":{"type":"string"}},"required":["host","severity"]}`),
		OutputSchema: json.RawMessage(`{"type":"object","properties":{"contained":{"type":"boolean"},"host":{"type":"string"},"skill":{"type":"string"}},"required":["contained","host","skill"]}`),
		Limits:       limits,
		Network:      kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
	}
	if err := runtime.SignSkillManifest(skillPriv, &manifest, wasmBytes); err != nil {
		return kernel.SkillBundle{}, err
	}
	return kernel.SkillBundle{Manifest: manifest, WasmBytes: wasmBytes}, nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	workDir, err := os.MkdirTemp("", "vraxter-minimal-vertical-*")
	if err != nil {
		log.Fatalf("tempdir: %v", err)
	}
	defer os.RemoveAll(workDir)

	cfgPub, cfgPriv, _ := ed25519.GenerateKey(rand.Reader)
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	masterKey := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, masterKey); err != nil {
		log.Fatalf("master key: %v", err)
	}

	cfg := BuildSentinelConfig(workDir, "default", cfgPub, skillPub, config.TransportConfig{})
	cfgBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		log.Fatalf("marshal config: %v", err)
	}
	cfgPath := filepath.Join(workDir, "config.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		log.Fatalf("write config: %v", err)
	}
	sig := ed25519.Sign(cfgPriv, cfgBytes)
	if err := os.WriteFile(cfgPath+".sig", []byte(hex.EncodeToString(sig)), 0o600); err != nil {
		log.Fatalf("write config.sig: %v", err)
	}

	opts := []runtime.Option{
		runtime.WithConfigFile(cfgPath),
		runtime.WithRequireSignedConfig(cfgPub),
		runtime.WithMasterKey(masterKey),
		runtime.WithSkillTrustKeys([]ed25519.PublicKey{skillPub}, nil, false),
		runtime.WithActuator(&IsolateWorkloadActuator{
			OnIsolate: func(host string) { fmt.Printf("[cloud-sentinel] isolated workload %s\n", host) },
		}),
		runtime.WithEventSource(NewSensorSource("default", "cloud-sentinel", 0, []kernel.Event{
			{
				TenantID:   "default",
				VerticalID: "cloud-sentinel",
				Source:     "cloud-sentinel-sensor",
				Kind:       "imds_probe",
				Payload:    json.RawMessage(`{"host":"worker-07","severity":"critical"}`),
			},
		})),
	}

	if wasmPath := os.Getenv("VRAXTER_SKILL_WASM"); wasmPath != "" {
		wasmBytes, readErr := os.ReadFile(wasmPath)
		if readErr != nil {
			log.Fatalf("read skill wasm: %v", readErr)
		}
		bundle, signErr := BuildSignedEchoBundle(skillPriv, "default", wasmBytes, cfg.DefaultSandboxLimits)
		if signErr != nil {
			log.Fatalf("sign skill bundle: %v", signErr)
		}
		opts = append(opts, runtime.WithSkillBundle(bundle))
	}

	k, err := runtime.NewBuilder(opts...).Build(ctx)
	if err != nil {
		log.Fatalf("runtime build: %v", err)
	}
	if err := k.Start(ctx); err != nil {
		log.Fatalf("runtime start: %v", err)
	}

	health := k.Health(ctx)
	fmt.Printf("cloud-sentinel running=%v airgap=%v audit_valid=%v\n", health.Running, health.AirgapMode, health.AuditValid)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := k.Stop(shutdownCtx); err != nil {
		log.Fatalf("runtime stop: %v", err)
	}
}
