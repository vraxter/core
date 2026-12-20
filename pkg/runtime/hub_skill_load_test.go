package runtime_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/sandbox"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

func TestKernelLoadSkillAcceptsReusableHubBundleInCustomTenant(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	cfgPub, cfgPriv, _ := ed25519.GenerateKey(rand.Reader)
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	masterKey, _ := crypto.GenerateRandomBytes(crypto.MasterKeySize)

	cfg := makeRuntimeConfig(dir, cfgPub)
	cfgBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgSig := ed25519.Sign(cfgPriv, cfgBytes)
	if err := os.WriteFile(cfgPath+".sig", []byte(hex.EncodeToString(cfgSig)), 0o600); err != nil {
		t.Fatal(err)
	}

	k, err := runtime.NewBuilder(
		runtime.WithConfigFile(cfgPath),
		runtime.WithRequireSignedConfig(cfgPub),
		runtime.WithMasterKey(masterKey),
		runtime.WithSkillTrustKeys([]ed25519.PublicKey{skillPub}, nil, false),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Builder.Build: %v", err)
	}
	if err := k.Start(ctx); err != nil {
		t.Fatalf("Kernel.Start: %v", err)
	}
	defer func() { _ = k.Stop(ctx) }()

	admin := kernel.Principal{
		ID:         "ciso-demo",
		Role:       kernel.RoleSecurityAdmin,
		TenantID:   "acme",
		VerticalID: "sentinel",
	}

	// 1. Reusable Hub bundle ("default" / "vraxter-sentinel") must load cleanly into custom tenant ("acme" / "sentinel").
	wasmBytes := buildMinimalWASIOutputWASM(`{"ok":true}`)
	hubManifest := kernel.SkillManifest{
		Name:         "k8s-cis-audit",
		Version:      "1.0.0",
		TenantID:     kernel.DefaultTenantID,
		VerticalID:   "vraxter-sentinel",
		TrustTier:    kernel.TrustTierCorporate,
		InputSchema:  json.RawMessage(`{"type":"object"}`),
		OutputSchema: json.RawMessage(`{"type":"object","properties":{"ok":{"type":"boolean"}}}`),
		Limits:       cfg.DefaultSandboxLimits,
		Network:      kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
	}
	if err := sandbox.SignManifest(skillPriv, &hubManifest, wasmBytes); err != nil {
		t.Fatalf("SignManifest(hub): %v", err)
	}
	rawHub, err := json.Marshal(hubManifest)
	if err != nil {
		t.Fatal(err)
	}
	info, err := k.LoadSkill(ctx, admin, kernel.SkillBundle{
		Manifest:    hubManifest,
		RawManifest: rawHub,
		WasmBytes:   wasmBytes,
	})
	if err != nil {
		t.Fatalf("Kernel.LoadSkill(reusable hub bundle) failed: %v", err)
	}
	if info.TenantID != "acme" || info.VerticalID != "sentinel" || info.Name != "k8s-cis-audit" {
		t.Fatalf("loaded skill bound to wrong scope: %+v", info)
	}
	skills, err := k.ListSkills(ctx, "acme", "sentinel")
	if err != nil {
		t.Fatalf("ListSkills: %v", err)
	}
	found := false
	for _, s := range skills {
		if s.Name == "k8s-cis-audit" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("k8s-cis-audit not found in ListSkills(acme, sentinel): %+v", skills)
	}

	// 2. Private cross-tenant bundle must remain fail-closed.
	privateManifest := hubManifest
	privateManifest.Name = "private-other-tenant"
	privateManifest.TenantID = "other-tenant"
	privateManifest.VerticalID = "vraxter-sentinel"
	if err := sandbox.SignManifest(skillPriv, &privateManifest, wasmBytes); err != nil {
		t.Fatalf("SignManifest(private): %v", err)
	}
	rawPrivate, _ := json.Marshal(privateManifest)
	if _, err := k.LoadSkill(ctx, admin, kernel.SkillBundle{
		Manifest:    privateManifest,
		RawManifest: rawPrivate,
		WasmBytes:   wasmBytes,
	}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("Kernel.LoadSkill(cross-tenant private) err = %v, want ErrPermissionDenied", err)
	}
}
