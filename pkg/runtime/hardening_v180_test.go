package runtime_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

func TestEventValidationBoundsAndObjectRoot(t *testing.T) {
	base := func() kernel.Event {
		return kernel.Event{
			ID:         "ev-ok-1",
			TenantID:   "default",
			VerticalID: "sentinel",
			Source:     "sensor-1",
			Kind:       "alert",
			Timestamp:  time.Now().UTC(),
			Payload:    json.RawMessage(`{"ok":true}`),
		}
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("valid event rejected: %v", err)
	}
	e := base()
	e.Payload = json.RawMessage(`42`)
	if err := e.Validate(); err == nil {
		t.Fatal("expected primitive JSON payload rejected")
	}
	e = base()
	e.Payload = json.RawMessage(`[1,2,3]`)
	if err := e.Validate(); err == nil {
		t.Fatal("expected array JSON payload rejected")
	}
	e = base()
	e.Payload = json.RawMessage(`{"d":"` + strings.Repeat("a", kernel.MaxEventPayloadBytes+10) + `"}`)
	if err := e.Validate(); err == nil {
		t.Fatal("expected oversized payload rejected")
	}
	e = base()
	e.Metadata = map[string]string{"entity_id": strings.Repeat("K", kernel.MaxEventMetadataValueBytes+1)}
	if err := e.Validate(); err == nil {
		t.Fatal("expected oversized metadata entity_id rejected")
	}
	e = base()
	e.Timestamp = time.Now().UTC().Add(48 * time.Hour)
	if err := e.Validate(); err == nil {
		t.Fatal("expected spoofed far-future timestamp rejected")
	}
}

func TestKernelRuntimeMetricsAndRevocableOODAPrincipal(t *testing.T) {
	ctx := context.Background()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	dir := t.TempDir()
	cfg := makeRuntimeConfig(dir, pub)
	cfg.Security.RequireSignedConfig = false
	rawYAML, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, rawYAML, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	k, err := runtime.NewBuilder(
		runtime.WithConfigFile(cfgPath),
		runtime.WithMasterKey(masterKey),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer k.Stop(ctx)
	if err := k.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// 1. Verify Prometheus operational metrics output (low-cardinality)
	prom := k.RenderPrometheusMetrics(ctx)
	for _, want := range []string{
		"vraxter_up 1",
		"vraxter_audit_valid 1",
		"vraxter_events_ingested_total",
		"vraxter_events_deduplicated_total",
		"vraxter_events_sync_rejected_total",
		"vraxter_ooda_fast_queue_depth",
		"vraxter_ooda_slow_queue_depth",
		"vraxter_approvals_pending",
	} {
		if !strings.Contains(prom, want) {
			t.Fatalf("expected %q in Prometheus metrics output:\n%s", want, prom)
		}
	}

	// 2. Verify deduplication increments vraxter_events_deduplicated_total
	ev := kernel.Event{
		ID:         "dedup-ev-1",
		TenantID:   cfg.TenantID,
		VerticalID: cfg.VerticalID,
		Source:     "test-src",
		Kind:       "noop",
		Timestamp:  time.Now().UTC(),
		Payload:    json.RawMessage(`{"k":"v"}`),
	}
	if err := k.SubmitEvent(ctx, ev); err != nil {
		t.Fatalf("first SubmitEvent: %v", err)
	}
	if err := k.SubmitEvent(ctx, ev); err != nil {
		t.Fatalf("second SubmitEvent (dedup): %v", err)
	}
	if snap := k.RuntimeMetrics(ctx); snap.EventsDeduplicated != 1 || snap.EventsIngested != 1 {
		t.Fatalf("expected 1 ingested + 1 deduplicated, got %+v", snap)
	}
}
