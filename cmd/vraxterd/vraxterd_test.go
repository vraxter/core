package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/bootstrap"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

func buildTestWASM() []byte {
	// Minimal valid WASI preview1 module writing {"ok":true} to stdout.
	uleb := func(v uint32) []byte {
		var out []byte
		for {
			b := byte(v & 0x7f)
			v >>= 7
			if v != 0 {
				b |= 0x80
			}
			out = append(out, b)
			if v == 0 {
				return out
			}
		}
	}
	sleb := func(v int32) []byte {
		var out []byte
		for {
			b := byte(v & 0x7f)
			v >>= 7
			done := (v == 0 && b&0x40 == 0) || (v == -1 && b&0x40 != 0)
			if !done {
				b |= 0x80
			}
			out = append(out, b)
			if done {
				return out
			}
		}
	}
	sec := func(id byte, payload []byte) []byte {
		var b bytes.Buffer
		b.WriteByte(id)
		b.Write(uleb(uint32(len(payload))))
		b.Write(payload)
		return b.Bytes()
	}
	name := func(s string) []byte { return append(uleb(uint32(len(s))), []byte(s)...) }
	outputJSON := `{"ok":true}`

	typeSec := sec(1, []byte{2, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0})
	var imp bytes.Buffer
	imp.WriteByte(1)
	imp.Write(name("wasi_snapshot_preview1"))
	imp.Write(name("fd_write"))
	imp.Write([]byte{0x00, 0x00})
	impSec := sec(2, imp.Bytes())
	funcSec := sec(3, []byte{1, 1})
	memSec := sec(5, []byte{1, 0x00, 1})
	var exp bytes.Buffer
	exp.WriteByte(2)
	exp.Write(name("memory"))
	exp.Write([]byte{0x02, 0x00})
	exp.Write(name("_start"))
	exp.Write([]byte{0x00, 0x01})
	expSec := sec(7, exp.Bytes())

	var body bytes.Buffer
	body.Write([]byte{0x00, 0x41, 0x00, 0x41})
	body.Write(sleb(64))
	body.Write([]byte{0x36, 0x02, 0x00, 0x41, 0x04, 0x41})
	body.Write(sleb(int32(len(outputJSON))))
	body.Write([]byte{0x36, 0x02, 0x00, 0x41, 0x01, 0x41, 0x00, 0x41, 0x01, 0x41, 0x10, 0x10, 0x00, 0x1a, 0x0b})
	var code bytes.Buffer
	code.WriteByte(1)
	code.Write(uleb(uint32(body.Len())))
	code.Write(body.Bytes())
	codeSec := sec(10, code.Bytes())

	var data bytes.Buffer
	data.WriteByte(1)
	data.Write([]byte{0x00, 0x41})
	data.Write(sleb(64))
	data.WriteByte(0x0b)
	data.Write(uleb(uint32(len(outputJSON))))
	data.WriteString(outputJSON)
	dataSec := sec(11, data.Bytes())

	var out bytes.Buffer
	out.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})
	for _, s := range [][]byte{typeSec, impSec, funcSec, memSec, expSec, codeSec, dataSec} {
		out.Write(s)
	}
	return out.Bytes()
}

func TestStringListFlagAndZeroBytes(t *testing.T) {
	var f stringListFlag
	if err := f.Set("   "); err == nil {
		t.Fatal("empty stringListFlag value must fail")
	}
	if err := f.Set(" a/b/k=1 "); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := f.Set("c/d/m=2"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if f.String() != "a/b/k=1,c/d/m=2" {
		t.Fatalf("unexpected String(): %q", f.String())
	}

	buf := []byte{1, 2, 3, 4}
	zeroBytes(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("byte %d not zeroed: %d", i, b)
		}
	}
}

func TestLoadMasterKeyAuditKeyAndConfigPubKey(t *testing.T) {
	dir := t.TempDir()

	// --- loadMasterKey ---
	if _, err := loadMasterKey(""); err == nil {
		t.Fatal("empty master key path must fail")
	}
	if _, err := loadMasterKey(filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("missing master key file must fail")
	}
	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	rawPath := filepath.Join(dir, "master.raw")
	_ = os.WriteFile(rawPath, rawKey, 0o600)
	gotRaw, err := loadMasterKey(rawPath)
	if err != nil || !bytes.Equal(gotRaw, rawKey) {
		t.Fatalf("loadMasterKey raw failed: err=%v", err)
	}

	hexPath := filepath.Join(dir, "master.hex")
	_ = os.WriteFile(hexPath, []byte("  "+hex.EncodeToString(rawKey)+"\n"), 0o600)
	gotHex, err := loadMasterKey(hexPath)
	if err != nil || !bytes.Equal(gotHex, rawKey) {
		t.Fatalf("loadMasterKey hex failed: err=%v", err)
	}

	badPath := filepath.Join(dir, "master.bad")
	_ = os.WriteFile(badPath, []byte("too-short"), 0o600)
	if _, err := loadMasterKey(badPath); err == nil {
		t.Fatal("short master key file must fail")
	}

	// --- loadAuditSigningKey ---
	if k, err := loadAuditSigningKey(""); err != nil || k != nil {
		t.Fatalf("empty audit key path should return (nil, nil), got k=%v err=%v", k, err)
	}
	if _, err := loadAuditSigningKey(filepath.Join(dir, "missing.audit")); err == nil {
		t.Fatal("missing audit key file must fail")
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed := priv.Seed()

	rawSeedPath := filepath.Join(dir, "audit.seed.raw")
	_ = os.WriteFile(rawSeedPath, seed, 0o600)
	if k, err := loadAuditSigningKey(rawSeedPath); err != nil || !bytes.Equal(k, priv) {
		t.Fatalf("raw 32B seed failed: err=%v", err)
	}

	hexSeedPath := filepath.Join(dir, "audit.seed.hex")
	_ = os.WriteFile(hexSeedPath, []byte(hex.EncodeToString(seed)+"\n"), 0o600)
	if k, err := loadAuditSigningKey(hexSeedPath); err != nil || !bytes.Equal(k, priv) {
		t.Fatalf("hex 64-char seed failed: err=%v", err)
	}

	rawPrivPath := filepath.Join(dir, "audit.priv.raw")
	_ = os.WriteFile(rawPrivPath, priv, 0o600)
	if k, err := loadAuditSigningKey(rawPrivPath); err != nil || !bytes.Equal(k, priv) {
		t.Fatalf("raw 64B priv failed: err=%v", err)
	}

	hexPrivPath := filepath.Join(dir, "audit.priv.hex")
	_ = os.WriteFile(hexPrivPath, []byte(hex.EncodeToString(priv)+"\n"), 0o600)
	if k, err := loadAuditSigningKey(hexPrivPath); err != nil || !bytes.Equal(k, priv) {
		t.Fatalf("hex 128-char priv failed: err=%v", err)
	}

	// Corrupted public-key half in 64-byte private key fails consistency check.
	corruptPriv := bytes.Clone(priv)
	corruptPriv[len(corruptPriv)-1] ^= 0xff
	corruptPrivPath := filepath.Join(dir, "audit.priv.corrupt")
	_ = os.WriteFile(corruptPrivPath, corruptPriv, 0o600)
	if _, err := loadAuditSigningKey(corruptPrivPath); err == nil {
		t.Fatal("corrupted 64B Ed25519 private key must fail consistency check")
	}

	badAuditPath := filepath.Join(dir, "audit.badlen")
	_ = os.WriteFile(badAuditPath, []byte("short"), 0o600)
	if _, err := loadAuditSigningKey(badAuditPath); err == nil {
		t.Fatal("invalid audit key length must fail")
	}

	// --- loadConfigPublicKey ---
	if k, err := loadConfigPublicKey(""); err != nil || k != nil {
		t.Fatalf("empty config pubkey should return (nil, nil), got k=%v err=%v", k, err)
	}
	if k, err := loadConfigPublicKey(hex.EncodeToString(pub)); err != nil || !bytes.Equal(k, pub) {
		t.Fatalf("direct hex config pubkey failed: err=%v", err)
	}
	rawPubPath := filepath.Join(dir, "cfg.pub.raw")
	_ = os.WriteFile(rawPubPath, pub, 0o600)
	if k, err := loadConfigPublicKey(rawPubPath); err != nil || !bytes.Equal(k, pub) {
		t.Fatalf("raw file config pubkey failed: err=%v", err)
	}
	hexPubPath := filepath.Join(dir, "cfg.pub.hex")
	_ = os.WriteFile(hexPubPath, []byte(hex.EncodeToString(pub)+"\n"), 0o600)
	if k, err := loadConfigPublicKey(hexPubPath); err != nil || !bytes.Equal(k, pub) {
		t.Fatalf("hex file config pubkey failed: err=%v", err)
	}
	badPubPath := filepath.Join(dir, "cfg.pub.bad")
	_ = os.WriteFile(badPubPath, []byte("not-a-key"), 0o600)
	if _, err := loadConfigPublicKey(badPubPath); err == nil {
		t.Fatal("invalid config pubkey file must fail")
	}
	if _, err := loadConfigPublicKey(filepath.Join(dir, "missing.pub")); err == nil {
		t.Fatal("missing config pubkey path must fail")
	}
}

func TestParseSeedSecretLoadSignedSkillsDirAndPeerMappings(t *testing.T) {
	// --- parseSeedSecret ---
	sec, err := parseSeedSecret("acme/sentinel/api_key=val=with=equals")
	if err != nil || sec.tenantID != "acme" || sec.verticalID != "sentinel" || sec.key != "api_key" || string(sec.value) != "val=with=equals" {
		t.Fatalf("valid parseSeedSecret failed: sec=%+v err=%v", sec, err)
	}
	for _, bad := range []string{
		"no-equals",
		"=empty-lhs",
		"acme/sentinel/key=",
		"only/two=val",
		"a/b/c/d=val",
		"BAD TENANT!/sentinel/key=val",
		"acme/BAD VERTICAL!/key=val",
		"acme/sentinel/   =val",
	} {
		if _, err := parseSeedSecret(bad); err == nil {
			t.Fatalf("expected parseSeedSecret(%q) to fail", bad)
		}
	}

	// --- loadSignedSkillsDir ---
	if b, err := loadSignedSkillsDir(""); err != nil || b != nil {
		t.Fatalf("empty skills dir should return (nil, nil), got b=%v err=%v", b, err)
	}
	if _, err := loadSignedSkillsDir(filepath.Join(t.TempDir(), "nonexistent")); err == nil {
		t.Fatal("nonexistent skills dir must fail")
	}

	dir := t.TempDir()
	_ = os.Mkdir(filepath.Join(dir, "subdir"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "README.txt"), []byte("ignore"), 0o600)

	_, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	wasm := buildTestWASM()
	m := kernel.SkillManifest{
		Name: "alpha", Version: "1.0.0", TenantID: "acme", VerticalID: "sentinel",
		TrustTier: kernel.TrustTierCorporate,
		InputSchema: json.RawMessage(`{"type":"object"}`), OutputSchema: json.RawMessage(`{"type":"object"}`),
		Limits:  kernel.ResourceLimits{MaxFuel: 50_000, MaxMemoryPages: 4, Timeout: 2 * time.Second, MaxDiskBytes: 4096, MaxFiles: 4, MaxFileBytes: 2048, MaxStdoutBytes: 4096, MaxStderrBytes: 2048},
		Network: kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
	}
	if err := runtime.SignSkillManifest(skillPriv, &m, wasm); err != nil {
		t.Fatal(err)
	}
	mfBytes, _ := json.Marshal(m)
	_ = os.WriteFile(filepath.Join(dir, "alpha.manifest.json"), mfBytes, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "alpha.wasm"), wasm, 0o600)

	bundles, err := loadSignedSkillsDir(dir)
	if err != nil || len(bundles) != 1 || bundles[0].Manifest.Name != "alpha" {
		t.Fatalf("loadSignedSkillsDir valid failed: bundles=%+v err=%v", bundles, err)
	}

	// Missing paired wasm error.
	badWasmDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(badWasmDir, "orphan.manifest.json"), mfBytes, 0o600)
	if _, err := loadSignedSkillsDir(badWasmDir); err == nil {
		t.Fatal("missing paired .wasm must fail")
	}

	// Corrupt manifest JSON error.
	corruptDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(corruptDir, "bad.manifest.json"), []byte("{not-json"), 0o600)
	if _, err := loadSignedSkillsDir(corruptDir); err == nil {
		t.Fatal("corrupt manifest JSON must fail")
	}

	// --- buildLocalPeerMappings ---
	cfg := config.VerticalConfig{TenantID: "acme", VerticalID: "sentinel"}
	if pm, err := buildLocalPeerMappings(cfg, daemonFlags{}); err != nil || pm != nil {
		t.Fatalf("UDS disabled should return (nil, nil), got pm=%+v err=%v", pm, err)
	}
	cfg.Transport.UDS.Enabled = true
	if _, err := buildLocalPeerMappings(cfg, daemonFlags{udsRole: "bogus", udsPrincipal: "op"}); err == nil {
		t.Fatal("invalid uds-role must fail")
	}
	if _, err := buildLocalPeerMappings(cfg, daemonFlags{udsRole: "operator", udsPrincipal: "   "}); err == nil {
		t.Fatal("empty uds-principal must fail")
	}
	pm, err := buildLocalPeerMappings(cfg, daemonFlags{
		udsRole:           "security_admin",
		udsPrincipal:      "local-admin",
		udsAllowedTenants: "acme, , beta",
	})
	if err != nil || len(pm) != 1 || len(pm[0].AllowedTenants) != 2 {
		t.Fatalf("buildLocalPeerMappings failed: pm=%+v err=%v", pm, err)
	}
}

func TestRunInitInteractiveNonInteractiveAndErrors(t *testing.T) {
	// 1. Flag parse error.
	var out, errBuf bytes.Buffer
	if err := runInit([]string{"--unknown-flag"}, strings.NewReader(""), &out, &errBuf); err == nil {
		t.Fatal("unknown flag must fail")
	}

	// 2. Non-interactive mode via dispatchCommand("init", ...).
	outDir1 := t.TempDir()
	out.Reset()
	errBuf.Reset()
	if err := dispatchCommand([]string{"init", "--out-dir", outDir1, "--non-interactive"}, strings.NewReader(""), &out, &errBuf); err != nil {
		t.Fatalf("dispatchCommand init --non-interactive failed: %v (stderr=%s)", err, errBuf.String())
	}
	var res bootstrap.CommitResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || res.ConfigPath == "" {
		t.Fatalf("expected JSON CommitResult on stdout, got %q (err=%v)", out.String(), err)
	}

	// 3. Interactive deterministic flow with invalid answer retry!
	outDir2 := t.TempDir()
	out.Reset()
	errBuf.Reset()
	interactiveDet := strings.Join([]string{
		"bogus-profile", // triggers invalid input retry!
		"deterministic", // profile
		"acme",          // tenant_id
		"sentinel",      // vertical_id
		"sec-admin",     // admin_principal
		"uds",           // transport
	}, "\n") + "\n"
	if err := runInit([]string{"--out-dir", outDir2}, strings.NewReader(interactiveDet), &out, &errBuf); err != nil {
		t.Fatalf("interactive deterministic runInit failed: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "invalid input") {
		t.Fatalf("expected invalid input retry message on stderr, got: %s", errBuf.String())
	}

	// 4. Interactive airgap flow (hits provider, model, base_url, StepSecret non-terminal, mtls).
	outDir3 := t.TempDir()
	out.Reset()
	errBuf.Reset()
	interactiveAirgap := strings.Join([]string{
		"airgap",                 // profile
		"acme",                   // tenant_id
		"sentinel",               // vertical_id
		"ollama",                 // provider
		"llama3",                 // model
		"http://127.0.0.1:11434", // base_url
		"",                       // api_key (optional for local ollama, StepSecret)
		"sec-admin",              // admin_principal
		"mtls",                   // transport
	}, "\n") + "\n"
	if err := runInit([]string{"--out-dir", outDir3}, strings.NewReader(interactiveAirgap), &out, &errBuf); err != nil {
		t.Fatalf("interactive airgap runInit failed: %v (stderr=%s)", err, errBuf.String())
	}

	// 5. EOF error on truncated interactive stdin.
	if err := runInit([]string{"--out-dir", t.TempDir()}, strings.NewReader("deterministic\n"), &out, &errBuf); err != io.EOF {
		t.Fatalf("expected io.EOF on truncated stdin, got %v", err)
	}

	// 6. Commit failure (out-dir is an existing regular file).
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	_ = os.WriteFile(blocker, []byte("x"), 0o600)
	if err := runInit([]string{"--out-dir", blocker, "--non-interactive"}, strings.NewReader(""), &out, &errBuf); err == nil {
		t.Fatal("commit to regular file path must fail")
	}
}

func TestDispatchAndRunNegativeAndBootstrapPaths(t *testing.T) {
	var stdout, stderr bytes.Buffer

	// 1. Flag parse error & missing --config via dispatchCommand("run", ...) and default dispatch.
	if err := dispatchCommand([]string{"run", "--bogus"}, strings.NewReader(""), &stdout, &stderr); err == nil {
		t.Fatal("unknown flag must fail")
	}
	if err := dispatchCommand([]string{}, strings.NewReader(""), &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "--config is required") {
		t.Fatalf("missing --config must fail, got %v", err)
	}

	dir := t.TempDir()
	cfgPub, cfgPriv, _ := ed25519.GenerateKey(rand.Reader)
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, auditPriv, _ := ed25519.GenerateKey(rand.Reader)
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	masterPath := filepath.Join(dir, "master.key")
	auditPath := filepath.Join(dir, "audit.key")
	_ = os.WriteFile(masterPath, []byte(hex.EncodeToString(masterKey)), 0o600)
	_ = os.WriteFile(auditPath, []byte(hex.EncodeToString(auditPriv.Seed())), 0o600)

	// Blocker file so UDS start fails deterministically without hanging on <-ctx.Done().
	udsBlocker := filepath.Join(dir, "uds-blocker")
	_ = os.WriteFile(udsBlocker, []byte("x"), 0o600)

	cfg := config.VerticalConfig{
		TenantID:   "acme",
		VerticalID: "sentinel",
		StateLimits: config.StateLimitsConfig{
			MaxEntities: 32, MaxRecentEvents: 32, MaxEntityBytes: 1024,
		},
		Security: config.SecurityConfig{
			AirgapMode:           true,
			RequireSignedConfig:  true,
			TrustedConfigPubKeys: []string{hex.EncodeToString(cfgPub)},
			TrustedSkillPubKeys:  []string{hex.EncodeToString(skillPub)},
			Policy:               config.PolicyConfig{DefaultEffect: kernel.EffectDeny},
			Network:              config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto: config.CryptoConfig{
				AuditMaxFileBytes: 1 << 20,
				AuditMaxBackups:   5,
			},
		},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 50_000, MaxMemoryPages: 4, Timeout: 2 * time.Second,
			MaxDiskBytes: 4096, MaxFiles: 4, MaxFileBytes: 2048, MaxStdoutBytes: 4096, MaxStderrBytes: 2048,
		},
		Transport: config.TransportConfig{
			UDS: config.UDSConfig{
				Enabled:    true,
				SocketPath: filepath.Join(udsBlocker, "impossible.sock"),
			},
		},
	}
	cfg.Normalize()
	cfgBytes, _ := json.MarshalIndent(cfg, "", "  ")
	cfgPath := filepath.Join(dir, "config.json")
	_ = os.WriteFile(cfgPath, cfgBytes, 0o600)
	_ = os.WriteFile(cfgPath+".sig", []byte(hex.EncodeToString(ed25519.Sign(cfgPriv, cfgBytes))), 0o600)

	// Skills directory with 1 valid signed skill.
	skillsDir := filepath.Join(dir, "skills")
	_ = os.MkdirAll(skillsDir, 0o700)
	wasm := buildTestWASM()
	m := kernel.SkillManifest{
		Name: "s1", Version: "1.0.0", TenantID: "acme", VerticalID: "sentinel",
		TrustTier: kernel.TrustTierCorporate,
		InputSchema: json.RawMessage(`{"type":"object"}`), OutputSchema: json.RawMessage(`{"type":"object"}`),
		Limits: cfg.DefaultSandboxLimits, Network: kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
	}
	if err := runtime.SignSkillManifest(skillPriv, &m, wasm); err != nil {
		t.Fatal(err)
	}
	mfBytes, _ := json.Marshal(m)
	_ = os.WriteFile(filepath.Join(skillsDir, "s1.manifest.json"), mfBytes, 0o600)
	_ = os.WriteFile(filepath.Join(skillsDir, "s1.wasm"), wasm, 0o600)

	// 2. Missing master key file.
	if err := run([]string{"--config", cfgPath}, &stdout, &stderr); err == nil {
		t.Fatal("missing --master-key-file must fail")
	}
	// 3. Invalid audit key file.
	if err := run([]string{"--config", cfgPath, "--master-key-file", masterPath, "--audit-key-file", filepath.Join(dir, "missing")}, &stdout, &stderr); err == nil {
		t.Fatal("invalid --audit-key-file must fail")
	}
	// 4. Invalid config pubkey.
	if err := run([]string{"--config", cfgPath, "--master-key-file", masterPath, "--config-pubkey", filepath.Join(dir, "missing")}, &stdout, &stderr); err == nil {
		t.Fatal("invalid --config-pubkey must fail")
	}
	// 5. Invalid skills-dir.
	if err := run([]string{"--config", cfgPath, "--master-key-file", masterPath, "--skills-dir", filepath.Join(dir, "missing-dir")}, &stdout, &stderr); err == nil {
		t.Fatal("invalid --skills-dir must fail")
	}
	// 6. Malformed --seed-secret.
	if err := run([]string{"--config", cfgPath, "--master-key-file", masterPath, "--seed-secret", "bad-format"}, &stdout, &stderr); err == nil {
		t.Fatal("malformed --seed-secret must fail")
	}
	// 7. Build kernel failure (wrong config-pubkey fails signature check).
	wrongPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := run([]string{
		"--config", cfgPath,
		"--storage-dir", t.TempDir(),
		"--master-key-file", masterPath,
		"--config-pubkey", hex.EncodeToString(wrongPub),
	}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "build kernel:") {
		t.Fatalf("expected build kernel error, got %v", err)
	}

	// 8. Full valid kernel build + start + invalid --uds-role -> exercises auditKey, configPubKey, skillsDir, seedSecret, and UDS mapping error cleanup!
	if err := run([]string{
		"--config", cfgPath,
		"--storage-dir", t.TempDir(),
		"--master-key-file", masterPath,
		"--audit-key-file", auditPath,
		"--config-pubkey", hex.EncodeToString(cfgPub),
		"--skills-dir", skillsDir,
		"--seed-secret", "acme/sentinel/token=s3cr3t",
		"--uds-role", "invalid-role",
	}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "configure UDS peer mappings:") {
		t.Fatalf("expected configure UDS peer mappings error, got %v", err)
	}

	// 9. Full valid kernel build + start + valid UDS mapping + impossible UDS path -> exercises NewGRPCServer + grpcSrv.Start failure cleanup!
	if err := run([]string{
		"--config", cfgPath,
		"--storage-dir", t.TempDir(),
		"--master-key-file", masterPath,
		"--audit-key-file", auditPath,
		"--config-pubkey", hex.EncodeToString(cfgPub),
		"--skills-dir", skillsDir,
		"--seed-secret", "acme/sentinel/token=s3cr3t",
		"--uds-role", "security_admin",
		"--uds-principal", "local-admin",
		"--uds-allowed-tenants", "acme",
	}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "start gRPC server:") {
		t.Fatalf("expected start gRPC server error, got %v", err)
	}

	// 10. parseSeedSecret error messages MUST NEVER leak the secret value after '='.
	if _, err := parseSeedSecret("badprefix=SUPER_SECRET_VALUE_999"); err == nil || strings.Contains(err.Error(), "SUPER_SECRET_VALUE_999") {
		t.Fatalf("SECURITY FAILURE: parseSeedSecret leaked secret value in error: %v", err)
	}
}
