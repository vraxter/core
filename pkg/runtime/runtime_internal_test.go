package runtime

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

func TestAuditSessionDenialDefaultScopeFallback(t *testing.T) {
	dir := t.TempDir()
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	cfg := config.VerticalConfig{
		TenantID:   "acme",
		VerticalID: "sentinel",
		StateLimits: config.StateLimitsConfig{
			MaxEntities: 16, MaxRecentEvents: 16, MaxEntityBytes: 512,
		},
		Security: config.SecurityConfig{
			AirgapMode: true,
			Policy:     config.PolicyConfig{DefaultEffect: kernel.EffectDeny},
			Network:    config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto: config.CryptoConfig{
				AuditMaxFileBytes: 1 << 20,
				AuditMaxBackups:   5,
			},
		},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 50_000, MaxMemoryPages: 4, Timeout: 2 * time.Second,
			MaxDiskBytes: 4096, MaxFiles: 4, MaxFileBytes: 2048, MaxStdoutBytes: 4096, MaxStderrBytes: 2048,
		},
	}

	ctx := context.Background()
	k, err := NewBuilder(
		WithVerticalConfig(cfg),
		WithStorageDir(dir),
		WithMasterKey(masterKey),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer func() { _ = k.Stop(ctx) }()

	// Empty TenantID & VerticalID on principal falls back to kernel cfg scope.
	errOut := k.auditSessionDenialIfNeeded(ctx, kernel.Principal{ID: "anon", Role: kernel.RoleViewer}, "TestOp", kernel.ErrPermissionDenied)
	if !errors.Is(errOut, kernel.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied, got %v", errOut)
	}
	entries, err := k.QueryAudit(ctx, kernel.AuditFilter{TenantID: "acme", VerticalID: "sentinel", Kind: kernel.AuditAccessDenied})
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 AuditAccessDenied entry, got %d (err=%v)", len(entries), err)
	}

	// Non-permission error is returned untouched without writing audit.
	if got := k.auditSessionDenialIfNeeded(ctx, kernel.Principal{ID: "anon"}, "TestOp", kernel.ErrSessionNotFound); !errors.Is(got, kernel.ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound passthrough, got %v", got)
	}
}
