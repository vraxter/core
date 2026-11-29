package config_test

import (
	"errors"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

func TestValidateSchedulesRules(t *testing.T) {
	base := config.VerticalConfig{
		TenantID:    "acme",
		VerticalID:  "secops",
		StateLimits: config.StateLimitsConfig{MaxEntities: 16, MaxRecentEvents: 16, MaxEntityBytes: 1024},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 1000, MaxMemoryPages: 16, Timeout: time.Second,
			MaxDiskBytes: 1024, MaxFiles: 4, MaxFileBytes: 1024,
			MaxStdoutBytes: 1024, MaxStderrBytes: 1024,
		},
		Security: config.SecurityConfig{
			AirgapMode: true,
			Network:    config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Policy:     config.PolicyConfig{DefaultEffect: kernel.EffectDeny},
			Crypto: config.CryptoConfig{
				SQLitePath: "state.db", AuditJSONLPath: "audit.jsonl", SandboxWorkDir: "sandbox",
				AuditMaxFileBytes: 4 << 20, AuditMaxBackups: 5,
			},
		},
	}
	base.Normalize()

	// Valid interval + daily UTC schedules.
	okCfg := base
	okCfg.Schedules = []config.ScheduleConfig{
		{ID: "every-5m", Interval: 5 * time.Minute, Jitter: 10 * time.Second, Enabled: true},
		{ID: "daily-brief", DailyUTC: "08:00", TargetSessionID: "sess-1", Enabled: true},
	}
	if err := config.Validate(okCfg); err != nil {
		t.Fatalf("expected valid schedules, got: %v", err)
	}

	cases := map[string][]config.ScheduleConfig{
		"duplicate_id":    {{ID: "dup", Interval: time.Minute, Enabled: true}, {ID: "dup", Interval: time.Minute, Enabled: true}},
		"invalid_daily":   {{ID: "bad-time", DailyUTC: "25:99", Enabled: true}},
		"jitter_ge_int":   {{ID: "bad-jit", Interval: time.Second, Jitter: time.Second, Enabled: true}},
		"missing_trigger": {{ID: "empty", Enabled: true}},
	}
	for name, scheds := range cases {
		c := base
		c.Schedules = scheds
		if err := config.Validate(c); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("case %s expected ErrInvalidConfig, got: %v", name, err)
		}
	}
}
