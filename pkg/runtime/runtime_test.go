package runtime_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vraxter/core/internal/audit"
	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/sandbox"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

type memoryTelemetrySink struct {
	mu     sync.Mutex
	events []kernel.TelemetryEvent
}

func (s *memoryTelemetrySink) Publish(_ context.Context, ev kernel.TelemetryEvent) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *memoryTelemetrySink) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.events)
}

// buildMinimalWASIOutputWASM produces a valid WASI preview1 binary writing outputJSON to stdout.
func buildMinimalWASIOutputWASM(outputJSON string) []byte {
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

func makeRuntimeConfig(storageDir string, cfgPub ed25519.PublicKey) config.VerticalConfig {
	cfg := config.VerticalConfig{
		TenantID:   "acme",
		VerticalID: "sentinel",
		StateLimits: config.StateLimitsConfig{
			MaxEntities: 64, MaxRecentEvents: 64, MaxEntityBytes: 1024,
		},
		FastPathRules: []config.FastPathRuleConfig{
			{
				ID:         "quarantine-on-alert",
				EventKind:  "alert",
				Expression: `event.payload.severity == "high"`,
				ActionKind: kernel.ActionKindWASMSkill,
				Target:     "wasm-quarantine",
			},
		},
		Cognitive: config.CognitiveConfig{Enabled: false},
		Security: config.SecurityConfig{
			AirgapMode:           true,
			RequireSignedConfig:  true,
			TrustedConfigPubKeys: []string{hex.EncodeToString(cfgPub)},
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{
						ID:                 "hitl-wasm-quarantine",
						Description:        "require human approval before quarantine",
						Effect:             kernel.EffectRequireApproval,
						AllowedRoles:       []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:        []kernel.ActionKind{kernel.ActionKindWASMSkill},
						Targets:            []string{"wasm-quarantine"},
						RequireApprovalTTL: 5 * time.Minute,
					},
				},
			},
			Network: config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto: config.CryptoConfig{
				SQLitePath:        filepath.Join(storageDir, "state.db"),
				AuditJSONLPath:    filepath.Join(storageDir, "audit.jsonl"),
				AuditMaxFileBytes: 1 << 20,
				AuditMaxBackups:   5,
				SandboxWorkDir:    filepath.Join(storageDir, "sandbox"),
			},
		},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 50_000, MaxMemoryPages: 4, Timeout: 5 * time.Second,
			MaxDiskBytes: 4096, MaxFiles: 4, MaxFileBytes: 2048, MaxStdoutBytes: 4096, MaxStderrBytes: 2048,
		},
	}
	cfg.Normalize()
	return cfg
}

func TestEndToEndRuntimeLifecycleHITLWASMAndOfflineAudit(t *testing.T) {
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

	// Signed corporate WASM skill bundle.
	wasmBytes := buildMinimalWASIOutputWASM(`{"ok":true}`)
	manifest := kernel.SkillManifest{
		Name:         "wasm-quarantine",
		Version:      "1.0.0",
		TenantID:     "acme",
		VerticalID:   "sentinel",
		TrustTier:    kernel.TrustTierCorporate,
		InputSchema:  json.RawMessage(`{"type":"object","properties":{"severity":{"type":"string"}},"required":["severity"]}`),
		OutputSchema: json.RawMessage(`{"type":"object","properties":{"ok":{"type":"boolean"}},"required":["ok"]}`),
		Limits:       cfg.DefaultSandboxLimits,
		Network:      kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
	}
	if err := sandbox.SignManifest(skillPriv, &manifest, wasmBytes); err != nil {
		t.Fatalf("SignManifest: %v", err)
	}
	bundle := kernel.SkillBundle{Manifest: manifest, WasmBytes: wasmBytes}

	sink := &memoryTelemetrySink{}
	k, err := runtime.NewBuilder(
		runtime.WithConfigFile(cfgPath),
		runtime.WithRequireSignedConfig(cfgPub),
		runtime.WithMasterKey(masterKey),
		runtime.WithSkillTrustKeys([]ed25519.PublicKey{skillPub}, nil, false),
		runtime.WithSkillBundle(bundle),
		runtime.WithTelemetrySink(sink),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Builder.Build: %v", err)
	}

	if err := k.Start(ctx); err != nil {
		t.Fatalf("Kernel.Start: %v", err)
	}

	health := k.Health(ctx)
	if !health.Running || !health.AirgapMode || !health.AuditValid {
		t.Fatalf("unexpected initial Health: %+v", health)
	}

	// 1. Trigger Fast-Path HITL rule via ProcessEventSync.
	ev := kernel.Event{
		ID:         "01937000-0000-7000-8000-000000000555",
		TenantID:   "acme",
		VerticalID: "sentinel",
		Source:     "edr",
		Kind:       "alert",
		Timestamp:  time.Now().UTC(),
		Payload:    json.RawMessage(`{"severity":"high"}`),
	}
	fpOut, _, err := k.ProcessEventSync(ctx, ev, false)
	if err != nil {
		t.Fatalf("ProcessEventSync: %v", err)
	}
	if len(fpOut.ActionResults) != 1 || fpOut.ActionResults[0].Status != kernel.ActionStatusPendingApproval {
		t.Fatalf("expected pending HITL approval, got %+v", fpOut)
	}

	// 2. List and resolve pending HITL ticket -> executes signed WASM skill!
	op := kernel.Principal{ID: "ops-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleOperator}
	pending, err := k.ListPendingApprovals(ctx, op, "acme", "sentinel")
	if err != nil || len(pending) != 1 {
		t.Fatalf("expected 1 pending ticket, got %d (err=%v)", len(pending), err)
	}
	ticket := pending[0]
	res, actRes, err := k.ResolveApproval(ctx, kernel.ApprovalResolution{
		ApprovalID: ticket.ApprovalID,
		TenantID:   "acme",
		VerticalID: "sentinel",
		Nonce:      ticket.Nonce,
		Decision:   kernel.ApprovalApprove,
		Approver:   op,
		Reason:     "verified incident",
	})
	if err != nil {
		t.Fatalf("ResolveApproval: %v", err)
	}
	if res.Ticket.State != kernel.ApprovalStateConsumed || actRes == nil || actRes.Status != kernel.ActionStatusSucceeded || string(actRes.Output) != `{"ok":true}` {
		t.Fatalf("unexpected approved WASM execution result: res=%+v actRes=%+v", res, actRes)
	}
	if actRes.Usage.FuelConsumed == 0 {
		t.Fatalf("expected non-zero WASM FuelConsumed, got %+v", actRes.Usage)
	}

	// 3. Anti-downgrade UpdateConfig: operator rejected, security_admin allowed + AUDIT_AIRGAP_DOWNGRADE written.
	nextCfg := k.Config()
	nextCfg.Security.AirgapMode = false
	if err := k.UpdateConfig(ctx, op, nextCfg); !errors.Is(err, kernel.ErrDenied) {
		t.Fatalf("operator disabling AirgapMode must fail with ErrDenied, got %v", err)
	}
	if !k.Config().Security.AirgapMode {
		t.Fatal("AirgapMode must remain true after denied operator downgrade")
	}

	admin := kernel.Principal{ID: "sec-admin", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleSecurityAdmin}
	if err := k.UpdateConfig(ctx, admin, nextCfg); err != nil {
		t.Fatalf("security_admin UpdateConfig failed: %v", err)
	}
	if k.Config().Security.AirgapMode {
		t.Fatal("AirgapMode should have transitioned to false after security_admin authorization")
	}

	downgradeEntries, err := k.QueryAudit(ctx, kernel.AuditFilter{TenantID: "acme", VerticalID: "sentinel", Kind: kernel.AuditAirgapDowngrade})
	if err != nil || len(downgradeEntries) != 1 {
		t.Fatalf("expected 1 AUDIT_AIRGAP_DOWNGRADE forensic record, got %d (err=%v)", len(downgradeEntries), err)
	}

	auditPubKey := k.AuditPublicKey()
	if sink.Count() == 0 {
		t.Fatal("expected structured telemetry events published")
	}

	// 4. Graceful stop and standalone offline cryptographic verification (using only Ed25519 public key).
	stopCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := k.Stop(stopCtx); err != nil {
		t.Fatalf("Kernel.Stop: %v", err)
	}

	offlineReport, err := audit.VerifyOffline(ctx, cfg.Security.Crypto.SQLitePath, cfg.Security.Crypto.AuditJSONLPath, cfg.Security.Crypto.AuditMaxBackups, auditPubKey)
	if err != nil || !offlineReport.Valid || !offlineReport.DualSinkConsistent || offlineReport.EntriesChecked < 5 {
		t.Fatalf("standalone VerifyOffline failed: report=%+v err=%v", offlineReport, err)
	}
}

func TestAdversarialRuntimeRejectsTamperedSignedConfig(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfgPub, cfgPriv, _ := ed25519.GenerateKey(rand.Reader)
	masterKey, _ := crypto.GenerateRandomBytes(crypto.MasterKeySize)

	cfg := makeRuntimeConfig(dir, cfgPub)
	cfgBytes, _ := json.MarshalIndent(cfg, "", "  ")
	sig := ed25519.Sign(cfgPriv, cfgBytes)

	// Attacker edits config.json on disk to disable AirgapMode.
	tampered := strings.ReplaceAll(string(cfgBytes), `"airgap_mode": true`, `"airgap_mode": false`)
	cfgPath := filepath.Join(dir, "config.json")
	_ = os.WriteFile(cfgPath, []byte(tampered), 0o600)
	_ = os.WriteFile(cfgPath+".sig", []byte(hex.EncodeToString(sig)), 0o600)

	_, err := runtime.NewBuilder(
		runtime.WithConfigFile(cfgPath),
		runtime.WithRequireSignedConfig(cfgPub),
		runtime.WithMasterKey(masterKey),
	).Build(ctx)
	if !errors.Is(err, kernel.ErrConfigSignatureInvalid) {
		t.Fatalf("tampered signed config must fail closed with ErrConfigSignatureInvalid, got %v", err)
	}
}
