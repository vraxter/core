package bootstrap_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/bootstrap"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

func driveUI(t *testing.T, sess *bootstrap.Session, answers map[string]string) []string {
	t.Helper()
	var visited []string
	for {
		step, ok := sess.CurrentStep()
		if !ok {
			return visited
		}
		visited = append(visited, step.ID)
		ans, has := answers[step.ID]
		if !has {
			ans = step.Default
		}
		if err := sess.Submit(ans); err != nil {
			t.Fatalf("Submit(%s=%q) failed: %v", step.ID, ans, err)
		}
	}
}

func assertMode0600(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if info.Size() == 0 {
			t.Fatalf("expected non-empty file %s", p)
		}
		if goruntime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on %s, got %04o", p, info.Mode().Perm())
		}
	}
}

func TestBootstrapProgrammaticAirgapVLLMAndZeroDNSValidation(t *testing.T) {
	sess := bootstrap.NewSession()

	// Step 1: invalid profile rejected, valid airgap accepted.
	if err := sess.Submit("invalid-profile"); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid profile, got %v", err)
	}
	if err := sess.Submit("airgap"); err != nil {
		t.Fatal(err)
	}
	// Step 2: invalid tenant rejected, valid tenant accepted.
	if err := sess.Submit("../escape"); !errors.Is(err, kernel.ErrInvalidTenant) {
		t.Fatalf("expected ErrInvalidTenant for bad tenant, got %v", err)
	}
	if err := sess.Submit("acme"); err != nil {
		t.Fatal(err)
	}
	// Step 3: vertical_id.
	if err := sess.Submit("airgap-sentinel"); err != nil {
		t.Fatal(err)
	}
	// Step 4: airgap rejects remote cloud provider openai fail-closed.
	if err := sess.Submit("openai"); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("expected ErrAirgapViolation for openai in airgap profile, got %v", err)
	}
	if err := sess.Submit("vllm"); err != nil {
		t.Fatal(err)
	}
	// Step 5: model default.
	if err := sess.Submit(""); err != nil {
		t.Fatal(err)
	}
	// Step 6: base_url in airgap rejects DNS hostname and Cloud IMDS!
	if err := sess.Submit("http://localhost:8000"); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("expected ErrAirgapViolation for hostname localhost, got %v", err)
	}
	if err := sess.Submit("http://169.254.169.254:8000"); !errors.Is(err, kernel.ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked for Cloud IMDS, got %v", err)
	}
	if err := sess.Submit("http://127.0.0.1:8000"); err != nil {
		t.Fatal(err)
	}
	// Step 7: optional api_key for vllm (supply one to verify zero leakage in config.yaml).
	const secretVal = "vllm-local-token-super-secret-8888"
	if err := sess.Submit(secretVal); err != nil {
		t.Fatal(err)
	}
	// Step 8 & 9: admin_principal and uds transport.
	if err := sess.Submit("uid:1000"); err != nil {
		t.Fatal(err)
	}
	if err := sess.Submit("uds"); err != nil {
		t.Fatal(err)
	}
	if step, ok := sess.CurrentStep(); ok {
		t.Fatalf("expected completed session, got pending step %s", step.ID)
	}

	outDir := t.TempDir()
	res, err := sess.Commit(outDir)
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}
	assertMode0600(t,
		res.MasterKeyPath, res.AuditKeyPath, res.ConfigAdminKeyPath,
		res.ConfigAdminPubPath, res.ConfigPath, res.ConfigSigPath,
	)

	masterRaw, err := os.ReadFile(res.MasterKeyPath)
	if err != nil || len(masterRaw) != 32 {
		t.Fatalf("expected 32-byte CSPRNG master.key, got len=%d err=%v", len(masterRaw), err)
	}

	// Secret MUST NEVER appear in config.yaml, and require_signed_config MUST be true!
	cfgRaw, err := os.ReadFile(res.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(cfgRaw, []byte(secretVal)) {
		t.Fatal("SECURITY LEAK: literal api_key found in generated config.yaml")
	}
	if !strings.Contains(string(cfgRaw), "require_signed_config: true") {
		t.Fatalf("expected require_signed_config: true in config.yaml:\n%s", string(cfgRaw))
	}

	// Verify config.yaml.sig cryptographically using config_admin.pub.
	pubHexBytes, err := os.ReadFile(res.ConfigAdminPubPath)
	if err != nil {
		t.Fatal(err)
	}
	pubRaw, err := hex.DecodeString(strings.TrimSpace(string(pubHexBytes)))
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		t.Fatalf("invalid config_admin.pub: %v", err)
	}
	loadedCfg, err := config.LoadAndVerifyYAML(res.ConfigPath, config.LoadOptions{
		RequireSignedConfig:  true,
		TrustedConfigPubKeys: []ed25519.PublicKey{pubRaw},
	})
	if err != nil {
		t.Fatalf("LoadAndVerifyYAML failed on committed config: %v", err)
	}
	if !loadedCfg.Security.AirgapMode || !loadedCfg.Cognitive.VLLM.GuidedDecoding || loadedCfg.Cognitive.APIKeySecretRef != "LLM_API_KEY" {
		t.Fatalf("unexpected committed config: %+v", loadedCfg.Cognitive)
	}

	// Verify secret is encrypted in SQLite SecretStore (zero plaintext in DB file!).
	dbRaw, err := os.ReadFile(res.SQLitePath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(dbRaw, []byte(secretVal)) {
		t.Fatal("SECURITY LEAK: literal api_key found unencrypted in SQLite file")
	}
	ctx := context.Background()
	db, err := storage.Open(ctx, res.SQLitePath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	salt, _ := db.LoadOrInitSalt(ctx)
	kr, _ := crypto.NewKeyRing(masterRaw, salt)
	defer kr.Close()
	aead, _ := kr.DBFieldAEAD()
	fc, _ := storage.NewFieldCipher(aead, 1)
	store, _ := storage.NewSecretStore(db, fc)
	gotSecret, err := store.Get(ctx, "acme", "airgap-sentinel", "LLM_API_KEY")
	if err != nil || string(gotSecret) != secretVal {
		t.Fatalf("expected decrypted secret %q from SecretStore, got %q err=%v", secretVal, string(gotSecret), err)
	}
}

func TestBootstrapCloudMTLSAndDeterministicAndReset(t *testing.T) {
	// 1. Cloud profile enforces required API key and generates mTLS 1.3 bundle.
	sess := bootstrap.NewSession()
	driveUI(t, sess, map[string]string{
		bootstrap.StepIDProfile:        "cloud",
		bootstrap.StepIDTenantID:       "globex",
		bootstrap.StepIDVerticalID:     "cloud-ops",
		bootstrap.StepIDProvider:       "openai",
		bootstrap.StepIDModel:          "gpt-4.1-mini",
		bootstrap.StepIDBaseURL:        "",
		bootstrap.StepIDAPIKey:         "sk-cloud-secret-999999999",
		bootstrap.StepIDAdminPrincipal: "spiffe://vraxter/globex/cloud-ops/security_admin/root",
		bootstrap.StepIDTransport:      "mtls",
	})
	cloudRes, err := sess.Commit(t.TempDir())
	if err != nil {
		t.Fatalf("cloud Commit failed: %v", err)
	}
	if !cloudRes.SecretSeeded || cloudRes.MTLSAddr == "" {
		t.Fatalf("unexpected cloud CommitResult: %+v", cloudRes)
	}
	cfgRaw, _ := os.ReadFile(cloudRes.ConfigPath)
	if bytes.Contains(cfgRaw, []byte("sk-cloud-secret-999999999")) {
		t.Fatal("SECURITY LEAK: cloud api_key appeared in config.yaml")
	}

	// 2. Cloud profile rejects empty api_key.
	sess.Reset()
	_ = sess.Submit("cloud")
	_ = sess.Submit("default")
	_ = sess.Submit("v1")
	_ = sess.Submit("anthropic")
	_ = sess.Submit("claude-3-5-sonnet-latest")
	_ = sess.Submit("")
	if err := sess.Submit(""); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty cloud api_key, got %v", err)
	}

	// 3. Deterministic profile skips all 4 cognitive steps cleanly after Reset().
	sess.Reset()
	visited := driveUI(t, sess, map[string]string{
		bootstrap.StepIDProfile:        "deterministic",
		bootstrap.StepIDTenantID:       "default",
		bootstrap.StepIDVerticalID:     "det-guard",
		bootstrap.StepIDAdminPrincipal: "uid:1000",
		bootstrap.StepIDTransport:      "uds",
	})
	if len(visited) != 5 {
		t.Fatalf("deterministic profile must only visit 5 steps, visited %v", visited)
	}
	detRes, err := sess.Commit(t.TempDir())
	if err != nil {
		t.Fatalf("deterministic Commit failed: %v", err)
	}
	if detRes.SecretSeeded {
		t.Fatal("deterministic profile should not seed an LLM secret")
	}
}
