package sandbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

// minimalValidStartWASM returns a valid 33-byte WASM 1.0 module exporting an empty _start function.
func minimalValidStartWASM() []byte {
	return []byte{
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
		0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type section: () -> ()
		0x03, 0x02, 0x01, 0x00, // function section: func 0 -> type 0
		0x07, 0x0a, 0x01, 0x06, '_', 's', 't', 'a', 'r', 't', 0x00, 0x00, // export "_start" -> func 0
		0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // code section: empty body
	}
}

func TestAuthenticatedAOTCacheWarmHitAndOneByteTamperFailClosed(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "aot-cache")
	workDir := filepath.Join(dir, "work")
	macKey := bytes.Repeat([]byte{0x42}, 32)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	wasmBytes := minimalValidStartWASM()
	manifest := kernel.SkillManifest{
		Name:         "aot-test-skill",
		Version:      "1.0.0",
		TenantID:     "default",
		VerticalID:   "v1",
		TrustTier:    kernel.TrustTierCorporate,
		InputSchema:  []byte(`{"type":"object"}`),
		OutputSchema: []byte(`{"type":"object"}`),
		Limits: kernel.ResourceLimits{
			MaxFuel:        1_000_000,
			MaxMemoryPages: 16,
			Timeout:        5 * time.Second,
			MaxDiskBytes:   65536,
			MaxFiles:       8,
			MaxFileBytes:   32768,
			MaxStdoutBytes: 8192,
			MaxStderrBytes: 4096,
		},
		Network: kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
	}
	if err := SignManifest(priv, &manifest, wasmBytes); err != nil {
		t.Fatalf("SignManifest: %v", err)
	}
	bundle := kernel.SkillBundle{Manifest: manifest, WasmBytes: wasmBytes}
	admin := kernel.Principal{ID: "admin", TenantID: "default", VerticalID: "v1", Role: kernel.RoleSecurityAdmin, AuthMethod: "test"}

	mkRT := func() *Runtime {
		rt, err := NewRuntime(RuntimeConfig{
			WorkDir: workDir,
			Verifier: VerifierConfig{
				CorporateKeys: []ed25519.PublicKey{pub},
				AirgapMode:    true,
				MaxLimits:     manifest.Limits,
			},
			AOTCacheDir:    cacheDir,
			AOTCacheMACKey: macKey,
		})
		if err != nil {
			t.Fatalf("NewRuntime: %v", err)
		}
		return rt
	}

	// 1. Cold boot populates and seals authenticated AOT cache.
	rtCold := mkRT()
	if rtCold.AOTCacheTampered() {
		t.Fatal("fresh AOT cache should not report tampered")
	}
	if _, err := rtCold.Load(context.Background(), admin, bundle); err != nil {
		t.Fatalf("cold Load: %v", err)
	}
	files, err := hashCacheDirFiles(cacheDir)
	if err != nil || len(files) == 0 {
		t.Fatalf("expected compiled AOT cache files on disk, got %d (err=%v)", len(files), err)
	}

	// 2. Warm boot verifies MAC cleanly with WasTampered() == false.
	rtWarm := mkRT()
	if rtWarm.AOTCacheTampered() {
		t.Fatal("authentic warm AOT cache reported tampered")
	}
	if _, err := rtWarm.Load(context.Background(), admin, bundle); err != nil {
		t.Fatalf("warm Load: %v", err)
	}

	// 3. Flip 1 byte in a cached native artifact -> next boot MUST detect tampering, wipe cache, and recompile cleanly.
	var targetFile string
	for rel := range files {
		targetFile = filepath.Join(cacheDir, filepath.FromSlash(rel))
		break
	}
	raw, err := os.ReadFile(targetFile)
	if err != nil || len(raw) == 0 {
		t.Fatalf("read cache file: %v", err)
	}
	raw[0] ^= 0xFF
	if err := os.WriteFile(targetFile, raw, 0o600); err != nil {
		t.Fatalf("tamper cache file: %v", err)
	}

	rtAfterTamper := mkRT()
	if !rtAfterTamper.AOTCacheTampered() {
		t.Fatal("expected AOTCacheTampered()==true after 1-byte tamper of cached native artifact")
	}
	if _, err := rtAfterTamper.Load(context.Background(), admin, bundle); err != nil {
		t.Fatalf("clean recompile after fail-closed wipe failed: %v", err)
	}
}

func FuzzFuelRewrite(f *testing.F) {
	f.Add(minimalValidStartWASM())
	f.Add([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})
	f.Add([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x02, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = InstrumentFuel(data, 100_000)
	})
}

func FuzzWASMCheck(f *testing.F) {
	f.Add(minimalValidStartWASM())
	f.Add([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		m := kernel.SkillManifest{
			Limits:  kernel.ResourceLimits{MaxMemoryPages: 16},
			Network: kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
		}
		_ = CheckWASM(data, m)
	})
}
