package sandbox

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

func TestReusableHubBundleMultiTenantIsolation(t *testing.T) {
	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	minimalWasm := []byte{
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
		0x03, 0x02, 0x01, 0x00,
		0x07, 0x07, 0x01, 0x03, 'r', 'u', 'n', 0x00, 0x00,
		0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
	}
	limits := kernel.ResourceLimits{
		MaxFuel: 100_000, MaxMemoryPages: 4, Timeout: 2 * time.Second,
		MaxDiskBytes: 4096, MaxFiles: 4, MaxFileBytes: 4096,
		MaxStdoutBytes: 4096, MaxStderrBytes: 4096,
	}
	hubManifest := kernel.SkillManifest{
		Name: "hub-k8s-audit", Version: "1.0.0",
		TenantID: kernel.DefaultTenantID, VerticalID: "vraxter-sentinel",
		TrustTier:    kernel.TrustTierCorporate,
		InputSchema:  json.RawMessage(`{"type":"object"}`),
		OutputSchema: json.RawMessage(`{"type":"object"}`),
		Limits:       limits,
		Network:      kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
	}
	if err := SignManifest(priv, &hubManifest, minimalWasm); err != nil {
		t.Fatal(err)
	}
	hubBundle := kernel.SkillBundle{Manifest: hubManifest, WasmBytes: minimalWasm}

	rt, err := NewRuntime(RuntimeConfig{
		WorkDir:  t.TempDir(),
		Verifier: VerifierConfig{CorporateKeys: []ed25519.PublicKey{pub}, AirgapMode: true, MaxLimits: limits},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Non-admin role MUST still be denied even for reusable Hub bundles.
	op := kernel.Principal{ID: "op-1", TenantID: "medcore", VerticalID: "hospital-hybrid", Role: kernel.RoleOperator}
	if _, err := rt.Load(ctx, op, hubBundle); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("operator loading Hub bundle must fail ErrPermissionDenied, got %v", err)
	}

	// 2. Enterprise tenant/vertical security_admin MUST load reusable Hub bundle cleanly.
	medAdmin := kernel.Principal{ID: "hospital-ciso", TenantID: "medcore", VerticalID: "hospital-hybrid", Role: kernel.RoleSecurityAdmin}
	info, err := rt.Load(ctx, medAdmin, hubBundle)
	if err != nil {
		t.Fatalf("enterprise admin loading Hub bundle failed: %v", err)
	}
	if info.TenantID != "medcore" || info.VerticalID != "hospital-hybrid" || info.Name != "hub-k8s-audit" {
		t.Fatalf("unexpected bound SkillInfo scope: %+v", info)
	}

	// 3. Loaded Hub bundle is strictly isolated to (medcore, hospital-hybrid).
	medList, err := rt.List(ctx, "medcore", "hospital-hybrid")
	if err != nil || len(medList) != 1 {
		t.Fatalf("expected 1 skill for medcore/hospital-hybrid, got %d (err=%v)", len(medList), err)
	}
	if _, err := rt.Inspect(ctx, "medcore", "hospital-hybrid", "hub-k8s-audit"); err != nil {
		t.Fatalf("expected Inspect to succeed in bound scope: %v", err)
	}
	otherList, err := rt.List(ctx, "globex", "hospital-hybrid")
	if err != nil || len(otherList) != 0 {
		t.Fatalf("cross-tenant List leaked Hub skill to globex: %+v", otherList)
	}
	if _, err := rt.Inspect(ctx, "globex", "hospital-hybrid", "hub-k8s-audit"); err == nil {
		t.Fatal("cross-tenant Inspect must not see medcore's bound Hub skill")
	}

	// 4. Private tenant-scoped bundle MUST remain strictly denied cross-tenant/cross-vertical.
	privManifest := hubManifest
	privManifest.Name = "private-acme-skill"
	privManifest.TenantID = "acme"
	privManifest.VerticalID = "secops"
	privManifest.Signature = ""
	if err := SignManifest(priv, &privManifest, minimalWasm); err != nil {
		t.Fatal(err)
	}
	privBundle := kernel.SkillBundle{Manifest: privManifest, WasmBytes: minimalWasm}
	if _, err := rt.Load(ctx, medAdmin, privBundle); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("private tenant bundle MUST fail ErrPermissionDenied for medcore, got %v", err)
	}
}
