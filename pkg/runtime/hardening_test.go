package runtime_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

func buildHardeningTestKernel(t *testing.T, buildCtx context.Context, ephPub ed25519.PublicKey) (*runtime.Kernel, config.VerticalConfig, ed25519.PrivateKey) {
	t.Helper()
	corpPub, corpPriv, _ := ed25519.GenerateKey(rand.Reader)
	mk := make([]byte, 32)
	_, _ = rand.Read(mk)

	cfg := config.VerticalConfig{
		TenantID:    "acme",
		VerticalID:  "secops",
		OODA:        config.OODAConfig{MaxParallelActions: 4},
		StateLimits: config.StateLimitsConfig{MaxEntities: 32, MaxRecentEvents: 32, MaxEntityBytes: 1024},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 1_000_000, MaxMemoryPages: 32, Timeout: 5 * time.Second,
			MaxDiskBytes: 1 << 20, MaxFiles: 8, MaxFileBytes: 256 << 10,
			MaxStdoutBytes: 64 << 10, MaxStderrBytes: 16 << 10,
		},
		Security: config.SecurityConfig{
			AirgapMode:          true,
			TrustedSkillPubKeys: []string{hex.EncodeToString(corpPub)},
			Network:             config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto:              config.CryptoConfig{AuditMaxFileBytes: 4 << 20, AuditMaxBackups: 5},
			RBAC: config.RBACConfig{
				Bindings: []config.RoleBinding{
					{PrincipalID: "admin", TenantID: "acme", VerticalID: "secops", Role: kernel.RoleSecurityAdmin},
					{PrincipalID: "alice", TenantID: "acme", VerticalID: "secops", Role: kernel.RoleOperator},
				},
			},
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{{
					ID:           "allow-wasm",
					Effect:       kernel.EffectAllow,
					AllowedRoles: []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
					ActionKinds:  []kernel.ActionKind{kernel.ActionKindWASMSkill},
					Targets:      []string{"eph-skill"},
				}},
			},
		},
	}

	opts := []runtime.Option{
		runtime.WithVerticalConfig(cfg),
		runtime.WithStorageDir(t.TempDir()),
		runtime.WithMasterKey(mk),
	}
	if len(ephPub) > 0 {
		opts = append(opts, runtime.WithSkillTrustKeys(nil, []ed25519.PublicKey{ephPub}, true))
	}
	k, err := runtime.NewBuilder(opts...).Build(buildCtx)
	if err != nil {
		t.Fatalf("Builder.Build: %v", err)
	}
	return k, k.Config(), corpPriv
}

func TestHardeningTrustTierLookupSurvivesCanceledBuildCtxAndHotReload(t *testing.T) {
	ephPub, ephPriv, _ := ed25519.GenerateKey(rand.Reader)
	buildCtx, cancelBuild := context.WithCancel(context.Background())

	k, cfg, _ := buildHardeningTestKernel(t, buildCtx, ephPub)
	defer func() { _ = k.Stop(context.Background()) }()

	// Cancel the startup Build context immediately; TrustTierLookup MUST keep working!
	cancelBuild()

	ctx := context.Background()
	admin := kernel.Principal{ID: "admin", TenantID: "acme", VerticalID: "secops", Role: kernel.RoleSecurityAdmin, AuthMethod: "mtls"}
	alice := kernel.Principal{ID: "alice", TenantID: "acme", VerticalID: "secops", Role: kernel.RoleOperator, AuthMethod: "mtls"}

	// Load an ephemeral WASM skill and confirm PolicyGate quarantines it via TrustTierLookup despite canceled buildCtx.
	minimalWasm := []byte{
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
		0x03, 0x02, 0x01, 0x00,
		0x07, 0x07, 0x01, 0x03, 'r', 'u', 'n', 0x00, 0x00,
		0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
	}
	m := kernel.SkillManifest{
		Name: "eph-skill", Version: "1.0.0", TenantID: "acme", VerticalID: "secops",
		TrustTier:   kernel.TrustTierEphemeral,
		InputSchema: json.RawMessage(`{"type":"object"}`), OutputSchema: json.RawMessage(`{"type":"object"}`),
		Limits: cfg.DefaultSandboxLimits, Network: kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
	}
	if err := runtime.SignSkillManifest(ephPriv, &m, minimalWasm); err != nil {
		t.Fatal(err)
	}
	if _, err := k.LoadSkill(ctx, admin, kernel.SkillBundle{Manifest: m, WasmBytes: minimalWasm}); err != nil {
		t.Fatalf("LoadSkill ephemeral: %v", err)
	}

	// Trigger fast-path rule -> ephemeral skill MUST park for HITL instead of auto-executing!
	cfgWithRule := cfg
	cfgWithRule.FastPathRules = []config.FastPathRuleConfig{{
		ID: "run-eph", EventKind: "probe", Expression: `true`,
		ActionKind: kernel.ActionKindWASMSkill, Target: "eph-skill", Priority: 10,
	}}
	// Also hot-reload RBAC binding adding bob as RoleViewer and lowering sandbox MaxFuel ceiling.
	cfgWithRule.Security.RBAC.Bindings = append(append([]config.RoleBinding(nil), cfg.Security.RBAC.Bindings...),
		config.RoleBinding{PrincipalID: "bob", TenantID: "acme", VerticalID: "secops", Role: kernel.RoleViewer},
	)
	cfgWithRule.DefaultSandboxLimits.MaxFuel = 500_000
	if err := k.UpdateConfig(ctx, admin, cfgWithRule); err != nil {
		t.Fatalf("hot-reload UpdateConfig failed: %v", err)
	}

	fpOut, _, err := k.ProcessEventSync(runtime.WithCallerPrincipal(ctx, alice), kernel.Event{
		ID: "ev-1", TenantID: "acme", VerticalID: "secops", Source: "test", Kind: "probe", Timestamp: time.Now().UTC(),
	}, false)
	if err != nil || len(fpOut.ActionResults) != 1 || fpOut.ActionResults[0].Status != kernel.ActionStatusPendingApproval {
		t.Fatalf("expected ephemeral skill quarantined to PendingApproval after canceled buildCtx, got %+v err=%v", fpOut, err)
	}

	// Verify hot-reloaded RBAC lookup blocks escalating newly-added viewer "bob" to collaborator!
	sess, err := k.CreateSession(ctx, alice, kernel.CreateSessionInput{TenantID: "acme", VerticalID: "secops", Title: "rbac-reload"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.ShareSession(ctx, alice, kernel.ShareSessionInput{
		SessionID: sess.SessionID, TargetPrincipal: "bob", AccessLevel: kernel.SessionAccessCollaborator,
	}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("expected hot-reloaded RBAC viewer binding to deny collaborator escalation, got %v", err)
	}

	// Verify hot-reloaded wasmRuntime MaxFuel ceiling (500_000) rejects a bundle requesting 900_000 fuel!
	mOver := m
	mOver.Name = "over-fuel"
	mOver.Limits.MaxFuel = 900_000
	if err := runtime.SignSkillManifest(ephPriv, &mOver, minimalWasm); err != nil {
		t.Fatal(err)
	}
	if _, err := k.LoadSkill(ctx, admin, kernel.SkillBundle{Manifest: mOver, WasmBytes: minimalWasm}); !errors.Is(err, kernel.ErrPolicyDenied) {
		t.Fatalf("expected hot-reloaded wasmRuntime MaxFuel ceiling to reject 900k fuel, got %v", err)
	}

	// Verify non-hot-reloadable structural fields are explicitly rejected and audited!
	for name, mutate := range map[string]func(*config.VerticalConfig){
		"tenant_id":    func(c *config.VerticalConfig) { c.TenantID = "other" },
		"crypto":       func(c *config.VerticalConfig) { c.Security.Crypto.AuditMaxBackups = 99 },
		"transport":    func(c *config.VerticalConfig) { c.Transport.MaxRecvMsgBytes = 1234 },
		"state_limits": func(c *config.VerticalConfig) { c.StateLimits.MaxEntities = 999 },
		"schedules": func(c *config.VerticalConfig) {
			c.Schedules = []config.ScheduleConfig{{ID: "s1", Interval: time.Minute, Enabled: true}}
		},
	} {
		bad := cfgWithRule
		mutate(&bad)
		if err := k.UpdateConfig(ctx, admin, bad); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("non-hot-reloadable change %s expected ErrInvalidConfig, got %v", name, err)
		}
	}

	// Verify Audit-Before-Act: closing the kernel's ledger (via Stop) prevents any further control mutations!
	if err := k.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := k.CreateSession(ctx, alice, kernel.CreateSessionInput{TenantID: "acme", VerticalID: "secops", Title: "after-close"}); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("CreateSession after ledger close must fail closed with ErrAuditFailure, got %v", err)
	}
	if _, err := k.SavePlaybook(ctx, alice, kernel.SavePlaybookInput{Title: "p", Resolution: "r"}); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("SavePlaybook after ledger close must fail closed with ErrAuditFailure, got %v", err)
	}
}

func TestHardeningV1BlockersHealthRaceLoadSkillReloadAndPinnedLocal(t *testing.T) {
	ctx := context.Background()
	k, cfg, corpPriv := buildHardeningTestKernel(t, ctx, nil)
	defer func() { _ = k.Stop(ctx) }()

	admin := kernel.Principal{ID: "admin", TenantID: "acme", VerticalID: "secops", Role: kernel.RoleSecurityAdmin, AuthMethod: "mtls"}
	otherAdmin := kernel.Principal{ID: "admin", TenantID: "other", VerticalID: "secops", Role: kernel.RoleSecurityAdmin, AuthMethod: "mtls"}

	minimalWasm := []byte{
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
		0x03, 0x02, 0x01, 0x00,
		0x07, 0x07, 0x01, 0x03, 'r', 'u', 'n', 0x00, 0x00,
		0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
	}
	m := kernel.SkillManifest{
		Name: "raw-skill", Version: "1.2.3", TenantID: "acme", VerticalID: "secops",
		TrustTier:   kernel.TrustTierCorporate,
		InputSchema: json.RawMessage(`{"type":"object"}`), OutputSchema: json.RawMessage(`{"type":"object"}`),
		Limits: cfg.DefaultSandboxLimits, Network: kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
	}
	if err := runtime.SignSkillManifest(corpPriv, &m, minimalWasm); err != nil {
		t.Fatal(err)
	}
	rawManifest, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Cross-tenant security_admin LoadSkill MUST fail closed with ErrPermissionDenied + AUDIT_ACCESS_DENIED.
	if _, err := k.LoadSkill(ctx, otherAdmin, kernel.SkillBundle{RawManifest: rawManifest, WasmBytes: minimalWasm}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("cross-tenant LoadSkill expected ErrPermissionDenied, got %v", err)
	}
	if _, err := k.LoadSkill(ctx, kernel.Principal{ID: "", TenantID: "acme", VerticalID: "secops", Role: kernel.RoleSecurityAdmin}, kernel.SkillBundle{RawManifest: rawManifest, WasmBytes: minimalWasm}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("invalid principal LoadSkill expected ErrPermissionDenied, got %v", err)
	}
	if _, err := k.LoadSkill(ctx, admin, kernel.SkillBundle{RawManifest: []byte("{bad-json"), WasmBytes: minimalWasm}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("invalid RawManifest JSON expected ErrInvalidInput, got %v", err)
	}

	// 2. Same-tenant RawManifest-only bundle succeeds and logs full skill metadata in AUDIT_SKILL_LOADED.
	info, err := k.LoadSkill(ctx, admin, kernel.SkillBundle{RawManifest: rawManifest, WasmBytes: minimalWasm})
	if err != nil || info.Name != "raw-skill" {
		t.Fatalf("RawManifest-only LoadSkill failed: info=%+v err=%v", info, err)
	}
	loadedEntries, err := k.QueryAudit(ctx, kernel.AuditFilter{TenantID: "acme", VerticalID: "secops", Kind: kernel.AuditSkillLoaded})
	if err != nil || len(loadedEntries) != 1 || !strings.Contains(loadedEntries[0].Summary, "raw-skill@1.2.3 (corporate)") {
		t.Fatalf("expected AUDIT_SKILL_LOADED with full RawManifest metadata, got %+v err=%v", loadedEntries, err)
	}

	// 3. Invalid CEL in Policy or FastPathRules during UpdateConfig MUST NOT leave a false AUDIT_CONFIG_CHANGED entry!
	beforeCfgAudits, err := k.QueryAudit(ctx, kernel.AuditFilter{TenantID: "acme", VerticalID: "secops", Kind: kernel.AuditConfigChanged})
	if err != nil {
		t.Fatal(err)
	}

	badFastPath := cfg
	badFastPath.FastPathRules = []config.FastPathRuleConfig{{
		ID: "bad-fp", EventKind: "ev", Expression: "invalid_var >>> ???",
		ActionKind: kernel.ActionKindWASMSkill, Target: "raw-skill",
	}}
	if err := k.UpdateConfig(ctx, admin, badFastPath); err == nil {
		t.Fatal("expected invalid FastPathRules CEL to fail UpdateConfig")
	}

	badPolicy := cfg
	badPolicy.Security.Policy.Rules = append(append([]config.PolicyRuleConfig(nil), cfg.Security.Policy.Rules...), config.PolicyRuleConfig{
		ID: "bad-pol", Effect: kernel.EffectAllow, AllowedRoles: []kernel.Role{kernel.RoleOperator},
		ActionKinds: []kernel.ActionKind{kernel.ActionKindWASMSkill}, Targets: []string{"raw-skill"},
		CELExpression: "not_a_valid_cel(((",
	})
	if err := k.UpdateConfig(ctx, admin, badPolicy); err == nil {
		t.Fatal("expected invalid Policy CEL to fail UpdateConfig")
	}

	afterBadAudits, err := k.QueryAudit(ctx, kernel.AuditFilter{TenantID: "acme", VerticalID: "secops", Kind: kernel.AuditConfigChanged})
	if err != nil || len(afterBadAudits) != len(beforeCfgAudits) {
		t.Fatalf("failed CEL UpdateConfig must NOT emit AUDIT_CONFIG_CHANGED: before=%d after=%d", len(beforeCfgAudits), len(afterBadAudits))
	}

	// 4. Explicit empty JSON slice Schedules: [] vs nil must be treated as equal and hot-reload PinnedLocal cleanly.
	withEmptySchedulesAndPin := cfg
	withEmptySchedulesAndPin.Schedules = []config.ScheduleConfig{}
	withEmptySchedulesAndPin.Security.Network.PinnedLocal = []config.ExplicitEndpointConfig{
		{Scheme: "http", Host: "127.0.0.1", Port: 11434},
	}
	if err := k.UpdateConfig(ctx, admin, withEmptySchedulesAndPin); err != nil {
		t.Fatalf("UpdateConfig with empty []Schedules and PinnedLocal failed: %v", err)
	}
	if got := k.Config().Security.Network.PinnedLocal; len(got) != 1 || got[0].Port != 11434 {
		t.Fatalf("expected PinnedLocal preserved in live config, got %+v", got)
	}

	// 5. Concurrent Kernel.Health() + Kernel.UpdateConfig() must never race or panic.
	var wg sync.WaitGroup
	stopReaders := make(chan struct{})
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopReaders:
					return
				default:
					st := k.Health(ctx)
					if st.TenantID != "acme" || st.VerticalID != "secops" {
						t.Errorf("unexpected health snapshot: %+v", st)
						return
					}
				}
			}
		}()
	}
	for i := 0; i < 6; i++ {
		toggle := withEmptySchedulesAndPin
		toggle.OODA.MaxParallelActions = 2 + (i % 4)
		if err := k.UpdateConfig(ctx, admin, toggle); err != nil {
			t.Errorf("concurrent UpdateConfig #%d failed: %v", i, err)
			break
		}
	}
	close(stopReaders)
	wg.Wait()
}
