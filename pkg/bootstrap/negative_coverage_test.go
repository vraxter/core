package bootstrap

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

func completeDeterministicSession(t *testing.T, transport TransportMode) *Session {
	t.Helper()
	sess := NewSession()
	steps := []string{"deterministic", "acme", "det-guard", "local-admin", string(transport)}
	for _, ans := range steps {
		if err := sess.Submit(ans); err != nil {
			t.Fatalf("Submit(%q) failed: %v", ans, err)
		}
	}
	return sess
}

func TestSessionSubmitNegativeAndAllProviders(t *testing.T) {
	// 1. Validate all negative Submit paths across steps.
	sess := NewSession()
	if err := sess.Submit("airgap"); err != nil {
		t.Fatal(err)
	}
	if err := sess.Submit("acme"); err != nil {
		t.Fatal(err)
	}
	// Invalid vertical_id rejected.
	if err := sess.Submit("../bad-vertical"); !errors.Is(err, kernel.ErrInvalidVertical) {
		t.Fatalf("expected ErrInvalidVertical, got %v", err)
	}
	if err := sess.Submit("secops"); err != nil {
		t.Fatal(err)
	}
	// Unsupported provider rejected.
	if err := sess.Submit("bedrock"); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unsupported provider, got %v", err)
	}
	// Select Ollama in airgap mode -> hits defaultModelForProvider(ollama) & defaultBaseURLForProvider(ollama).
	if err := sess.Submit("ollama"); err != nil {
		t.Fatal(err)
	}
	step, ok := sess.CurrentStep()
	if !ok || step.ID != StepIDModel || step.Default != "llama3.2" {
		t.Fatalf("expected ollama default model llama3.2, got step=%+v ok=%v", step, ok)
	}
	if err := sess.Submit(""); err != nil {
		t.Fatal(err)
	}
	step, ok = sess.CurrentStep()
	if !ok || step.ID != StepIDBaseURL || step.Default != "http://127.0.0.1:11434" {
		t.Fatalf("expected ollama default base URL, got step=%+v ok=%v", step, ok)
	}
	if err := sess.Submit(""); err != nil {
		t.Fatal(err)
	}
	// Optional API key for local provider left empty.
	if err := sess.Submit(""); err != nil {
		t.Fatal(err)
	}
	// Invalid admin_principal (wildcard, spaces, tabs, newlines).
	for _, badAdmin := range []string{"admin*", "alice bob", "alice\tbob", "alice\nbob"} {
		if err := sess.Submit(badAdmin); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("admin_principal %q: expected ErrInvalidInput, got %v", badAdmin, err)
		}
	}
	if err := sess.Submit("uid:1000"); err != nil {
		t.Fatal(err)
	}
	// Invalid transport rejected.
	if err := sess.Submit("grpc-insecure"); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid transport, got %v", err)
	}
	if err := sess.Submit("uds"); err != nil {
		t.Fatal(err)
	}
	// Submitting again after completion must fail with ErrInvalidInput.
	if err := sess.Submit("extra"); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput after session completion, got %v", err)
	}

	// 2. Cloud Gemini flow covers defaultModelForProvider(gemini) & defaultBaseURLForProvider(gemini).
	sess.Reset()
	for _, ans := range []string{"cloud", "default", "cloud-sec", "gemini"} {
		if err := sess.Submit(ans); err != nil {
			t.Fatalf("Submit(%q): %v", ans, err)
		}
	}
	step, ok = sess.CurrentStep()
	if !ok || step.ID != StepIDModel || step.Default != "gemini-2.5-flash" {
		t.Fatalf("expected gemini default model, got %+v", step)
	}
	if err := sess.Submit(""); err != nil {
		t.Fatal(err)
	}
	step, ok = sess.CurrentStep()
	if !ok || step.ID != StepIDBaseURL || step.Default != "" {
		t.Fatalf("expected empty default base_url for gemini, got %+v", step)
	}

	// 3. Direct edge check for empty model when provider has no default model.
	sNoDefault := &Session{
		profile:     ProfileCloud,
		profileSet:  true,
		tenantID:    "default",
		tenantSet:   true,
		verticalID:  "v1",
		verticalSet: true,
		provider:    config.LLMProvider("custom"),
		providerSet: true,
	}
	if err := sNoDefault.Submit("   "); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty model, got %v", err)
	}
}

func TestProviderDefaultsAndValidateStepBaseURLAndPrivateURL(t *testing.T) {
	// defaultModelForProvider for all providers + unknown.
	wantModels := map[config.LLMProvider]string{
		config.LLMProviderVLLM:      "Qwen/Qwen2.5-7B-Instruct",
		config.LLMProviderOllama:    "llama3.2",
		config.LLMProviderOpenAI:    "gpt-4.1-mini",
		config.LLMProviderAnthropic: "claude-3-5-sonnet-latest",
		config.LLMProviderGemini:    "gemini-2.5-flash",
		config.LLMProvider("other"): "",
	}
	for prov, want := range wantModels {
		if got := defaultModelForProvider(prov); got != want {
			t.Errorf("defaultModelForProvider(%q) = %q, want %q", prov, got, want)
		}
	}

	// defaultBaseURLForProvider for all providers + unknown.
	wantURLs := map[config.LLMProvider]string{
		config.LLMProviderVLLM:      "http://127.0.0.1:8000",
		config.LLMProviderOllama:    "http://127.0.0.1:11434",
		config.LLMProviderOpenAI:    "",
		config.LLMProviderAnthropic: "",
		config.LLMProviderGemini:    "",
		config.LLMProvider("other"): "",
	}
	for prov, want := range wantURLs {
		if got := defaultBaseURLForProvider(prov); got != want {
			t.Errorf("defaultBaseURLForProvider(%q) = %q, want %q", prov, got, want)
		}
	}

	// validateStepBaseURL negative and positive matrix.
	urlCases := []struct {
		name     string
		profile  Profile
		provider config.LLMProvider
		raw      string
		expected error
	}{
		{"empty_local_vllm_rejected", ProfileAirgap, config.LLMProviderVLLM, "", kernel.ErrInvalidConfig},
		{"empty_local_ollama_rejected", ProfileCloud, config.LLMProviderOllama, "", kernel.ErrInvalidConfig},
		{"empty_cloud_openai_allowed", ProfileCloud, config.LLMProviderOpenAI, "", nil},
		{"malformed_url", ProfileCloud, config.LLMProviderOpenAI, "://bad", kernel.ErrInvalidConfig},
		{"missing_scheme", ProfileCloud, config.LLMProviderVLLM, "127.0.0.1:8000", kernel.ErrInvalidConfig},
		{"userinfo_forbidden", ProfileCloud, config.LLMProviderVLLM, "http://user:pw@127.0.0.1:8000", kernel.ErrInvalidConfig},
		{"remote_cloud_http_forbidden", ProfileCloud, config.LLMProviderOpenAI, "http://api.openai.com/v1", kernel.ErrInvalidConfig},
		{"remote_cloud_https_allowed", ProfileCloud, config.LLMProviderAnthropic, "https://api.anthropic.com", nil},
		{"local_ftp_scheme_forbidden", ProfileCloud, config.LLMProviderOllama, "ftp://127.0.0.1:11434", kernel.ErrInvalidConfig},
		{"local_missing_port_forbidden", ProfileCloud, config.LLMProviderOllama, "http://127.0.0.1", kernel.ErrInvalidConfig},
		{"local_port_zero_forbidden", ProfileCloud, config.LLMProviderVLLM, "http://127.0.0.1:0", kernel.ErrInvalidConfig},
		{"local_port_overflow_forbidden", ProfileCloud, config.LLMProviderVLLM, "http://127.0.0.1:99999", kernel.ErrInvalidConfig},
		{"airgap_dns_hostname_forbidden", ProfileAirgap, config.LLMProviderOllama, "http://ollama.local:11434", kernel.ErrAirgapViolation},
		{"airgap_imds_ipv4_forbidden", ProfileAirgap, config.LLMProviderVLLM, "http://169.254.169.254:8000", kernel.ErrSSRFBlocked},
		{"airgap_imds_ipv6_ec2_forbidden", ProfileAirgap, config.LLMProviderVLLM, "http://[fd00:ec2::254]:8000", kernel.ErrSSRFBlocked},
		{"airgap_imds_alibaba_forbidden", ProfileAirgap, config.LLMProviderVLLM, "http://100.100.100.200:8000", kernel.ErrSSRFBlocked},
		{"airgap_unspecified_forbidden", ProfileAirgap, config.LLMProviderVLLM, "http://0.0.0.0:8000", kernel.ErrSSRFBlocked},
		{"airgap_multicast_forbidden", ProfileAirgap, config.LLMProviderVLLM, "http://224.0.0.1:8000", kernel.ErrSSRFBlocked},
		{"airgap_public_ip_forbidden", ProfileAirgap, config.LLMProviderVLLM, "https://8.8.8.8:8000", kernel.ErrAirgapViolation},
		{"airgap_loopback_ipv6_allowed", ProfileAirgap, config.LLMProviderOllama, "http://[::1]:11434", nil},
		{"airgap_rfc1918_allowed", ProfileAirgap, config.LLMProviderVLLM, "https://10.20.30.40:8443", nil},
		{"cloud_ollama_lan_hostname_allowed", ProfileCloud, config.LLMProviderOllama, "http://gpu.local:11434", nil},
	}
	for _, tc := range urlCases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateStepBaseURL(tc.profile, tc.provider, tc.raw)
			if tc.expected == nil {
				if err != nil {
					t.Fatalf("expected nil, got %v", err)
				}
				return
			}
			if !errors.Is(err, tc.expected) {
				t.Fatalf("got %v, want %v", err, tc.expected)
			}
		})
	}

	// isPrivateBaseURL edge cases.
	privateCases := []struct {
		raw  string
		want bool
	}{
		{"://invalid-url", false},
		{"http://localhost:11434", true},
		{"http://gpu.local:8000", true},
		{"https://llm.internal:8443", true},
		{"http://127.0.0.1:8000", true},
		{"http://[::1]:11434", true},
		{"http://10.0.0.5:8000", true},
		{"http://192.168.1.50:8000", true},
		{"http://[::ffff:127.0.0.1]:8000", true},
		{"https://api.openai.com/v1", false},
		{"https://8.8.8.8:443", false},
	}
	for _, tc := range privateCases {
		if got := isPrivateBaseURL(tc.raw); got != tc.want {
			t.Errorf("isPrivateBaseURL(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestCommitNegativeAndFilesystemErrorPaths(t *testing.T) {
	// 1. Incomplete session rejected with ErrInvalidInput.
	incomplete := NewSession()
	if _, err := incomplete.Commit(t.TempDir()); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("incomplete session Commit: got %v, want ErrInvalidInput", err)
	}

	// 2. Empty / whitespace outDir rejected with ErrInvalidConfig.
	sess := completeDeterministicSession(t, TransportUDS)
	if _, err := sess.Commit("   "); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("empty outDir Commit: got %v, want ErrInvalidConfig", err)
	}

	// 3. outDir blocked by an existing regular file -> MkdirAll failure.
	fileBlocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(fileBlocker, []byte("blocker"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Commit(fileBlocker); err == nil {
		t.Fatal("expected Commit to fail when outDir is an existing regular file")
	}

	// 4. End-to-end Commit validation failure: cloud OpenAI pointing to https://127.0.0.1
	// passes step-level HTTPS check but fails pkg/config.Validate with ErrSSRFBlocked,
	// and Commit still zeroizes in-memory apiKey via defer.
	ssrfSess := NewSession()
	for _, ans := range []string{"cloud", "acme", "sec", "openai", "gpt-4.1-mini", "https://127.0.0.1", "sk-secret-zeroize-me", "admin", "uds"} {
		if err := ssrfSess.Submit(ans); err != nil {
			t.Fatalf("Submit(%q): %v", ans, err)
		}
	}
	if _, err := ssrfSess.Commit(t.TempDir()); !errors.Is(err, kernel.ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked from Commit config.Validate, got %v", err)
	}
	if ssrfSess.apiKey != nil {
		t.Fatal("Commit must zeroize apiKey even when validation fails")
	}

	// 5. Commit write failures when target artifact paths are pre-occupied by directories
	// (cross-platform deterministic failure on Windows & Unix).
	artifactConflicts := []string{
		"master.key",
		"audit.key",
		"config_admin.key",
		"config_admin.pub",
		"config.yaml",
		"config.yaml.sig",
	}
	for _, conflict := range artifactConflicts {
		t.Run("conflict_"+conflict, func(t *testing.T) {
			outDir := t.TempDir()
			if err := os.Mkdir(filepath.Join(outDir, conflict), 0o700); err != nil {
				t.Fatal(err)
			}
			s := completeDeterministicSession(t, TransportUDS)
			if _, err := s.Commit(outDir); err == nil {
				t.Fatalf("expected Commit to fail when %s is a directory", conflict)
			}
		})
	}

	// 6. Commit secret persistence failure when state.db is a directory.
	t.Run("conflict_state_db_with_secret", func(t *testing.T) {
		outDir := t.TempDir()
		if err := os.Mkdir(filepath.Join(outDir, "state.db"), 0o700); err != nil {
			t.Fatal(err)
		}
		s := NewSession()
		for _, ans := range []string{"cloud", "acme", "sec", "openai", "gpt-4.1-mini", "", "sk-secret-test", "admin", "uds"} {
			if err := s.Submit(ans); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.Commit(outDir); err == nil {
			t.Fatal("expected Commit to fail when state.db is a directory")
		}
	})

	// 7. Commit mTLS transport failure when certs is a regular file.
	t.Run("conflict_certs_file_for_mtls", func(t *testing.T) {
		outDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(outDir, "certs"), []byte("not-a-dir"), 0o600); err != nil {
			t.Fatal(err)
		}
		s := completeDeterministicSession(t, TransportMTLS)
		if _, err := s.Commit(outDir); err == nil {
			t.Fatal("expected Commit to fail when certs path is a regular file")
		}
	})

	// 8. Commit mTLS transport failure when certs/ca.crt is a directory.
	t.Run("conflict_certs_ca_dir_for_mtls", func(t *testing.T) {
		outDir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(outDir, "certs", "ca.crt"), 0o700); err != nil {
			t.Fatal(err)
		}
		s := completeDeterministicSession(t, TransportMTLS)
		if _, err := s.Commit(outDir); err == nil {
			t.Fatal("expected Commit to fail when certs/ca.crt is a directory")
		}
	})
}

func TestPKIGenerationWriteModeAndPersistSecretErrorPaths(t *testing.T) {
	// Valid mTLS bundle generation (CA + server + initial security_admin client cert) & verification.
	certsDir := t.TempDir()
	paths, err := generateLocalMTLSBundle(certsDir, "acme", "secops", "admin")
	if err != nil {
		t.Fatalf("generateLocalMTLSBundle failed: %v", err)
	}
	caPEM, err := os.ReadFile(paths.caPath)
	if err != nil {
		t.Fatal(err)
	}
	srvPEM, err := os.ReadFile(paths.srvCertPath)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(paths.srvKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	cliPEM, err := os.ReadFile(paths.clientCertPath)
	if err != nil {
		t.Fatal(err)
	}
	cliKeyPEM, err := os.ReadFile(paths.clientKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	caBlock, _ := pem.Decode(caPEM)
	srvBlock, _ := pem.Decode(srvPEM)
	keyBlock, _ := pem.Decode(keyPEM)
	cliBlock, _ := pem.Decode(cliPEM)
	cliKeyBlock, _ := pem.Decode(cliKeyPEM)
	if caBlock == nil || srvBlock == nil || keyBlock == nil || cliBlock == nil || cliKeyBlock == nil {
		t.Fatal("generated PKI artifacts must be valid PEM blocks")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil || !caCert.IsCA {
		t.Fatalf("invalid generated CA cert: isCA=%v err=%v", caCert != nil && caCert.IsCA, err)
	}
	srvCert, err := x509.ParseCertificate(srvBlock.Bytes)
	if err != nil {
		t.Fatalf("invalid generated server cert: %v", err)
	}
	cliCert, err := x509.ParseCertificate(cliBlock.Bytes)
	if err != nil {
		t.Fatalf("invalid generated client cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	if _, err := srvCert.Verify(x509.VerifyOptions{DNSName: "localhost", Roots: pool}); err != nil {
		t.Fatalf("server cert failed chain verification against CA: %v", err)
	}
	if _, err := cliCert.Verify(x509.VerifyOptions{KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, Roots: pool}); err != nil {
		t.Fatalf("client cert failed chain verification against CA: %v", err)
	}
	if len(cliCert.URIs) != 1 || cliCert.URIs[0].String() != "spiffe://vraxter/acme/secops/security_admin/admin" {
		t.Fatalf("unexpected client SPIFFE URI: %v", cliCert.URIs)
	}
	if _, err := x509.ParseECPrivateKey(keyBlock.Bytes); err != nil {
		t.Fatalf("invalid generated server EC private key: %v", err)
	}
	if _, err := x509.ParseECPrivateKey(cliKeyBlock.Bytes); err != nil {
		t.Fatalf("invalid generated client EC private key: %v", err)
	}

	// Failure paths for each of the 5 files written in generateLocalMTLSBundle.
	for _, blockerName := range []string{"ca.crt", "server.crt", "server.key", "client.crt", "client.key"} {
		t.Run("mtls_blocker_"+blockerName, func(t *testing.T) {
			d := t.TempDir()
			if err := os.Mkdir(filepath.Join(d, blockerName), 0o700); err != nil {
				t.Fatal(err)
			}
			if _, err := generateLocalMTLSBundle(d, "acme", "secops", "admin"); err == nil {
				t.Fatalf("expected generateLocalMTLSBundle to fail when %s is a directory", blockerName)
			}
		})
	}

	// writeFileMode0600 error when parent directory does not exist.
	if err := writeFileMode0600(filepath.Join(t.TempDir(), "nonexistent", "file.key"), []byte("x")); err == nil {
		t.Fatal("expected writeFileMode0600 to fail for missing parent dir")
	}

	// persistSecret error paths: SQLite path blocked by existing regular file & invalid masterKey length.
	fileAsParent := filepath.Join(t.TempDir(), "file-not-dir")
	if err := os.WriteFile(fileAsParent, []byte("blocker"), 0o600); err != nil {
		t.Fatal(err)
	}
	badDBCfg := config.VerticalConfig{
		TenantID:   "acme",
		VerticalID: "sec",
		Security: config.SecurityConfig{
			Crypto: config.CryptoConfig{
				SQLitePath: filepath.Join(fileAsParent, "state.db"),
			},
		},
	}
	if err := persistSecret(context.Background(), badDBCfg, make([]byte, 32), "LLM_API_KEY", []byte("val")); err == nil {
		t.Fatal("expected persistSecret to fail when SQLite parent path is a regular file")
	}

	shortKeyCfg := config.VerticalConfig{
		TenantID:   "acme",
		VerticalID: "sec",
		Security: config.SecurityConfig{
			Crypto: config.CryptoConfig{
				SQLitePath: filepath.Join(t.TempDir(), "state.db"),
			},
		},
	}
	if err := persistSecret(context.Background(), shortKeyCfg, []byte("too-short"), "LLM_API_KEY", []byte("val")); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("expected ErrCryptoFailure for short masterKey in persistSecret, got %v", err)
	}
}
