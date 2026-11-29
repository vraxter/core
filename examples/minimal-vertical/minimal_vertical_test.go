package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

func buildValidContainWASM() []byte {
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
	outputJSON := `{"contained":true,"host":"worker-07","skill":"cloud-sentinel-contain"}`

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

func TestSensorSourcePositiveAndNegative(t *testing.T) {
	src := NewSensorSource("acme", "cloud-sentinel", 5*time.Millisecond, []kernel.Event{
		{TenantID: "acme", VerticalID: "cloud-sentinel", Source: "s", Kind: "imds_probe", Payload: json.RawMessage(`{}`)},
		{ID: "explicit-id", TenantID: "acme", VerticalID: "cloud-sentinel", Source: "s", Kind: "imds_probe", Timestamp: time.Now().UTC(), Payload: json.RawMessage(`{}`)},
	})
	if src.Name() != "cloud-sentinel-sensor" || src.TenantID() != "acme" || src.VerticalID() != "cloud-sentinel" {
		t.Fatalf("unexpected source metadata: name=%s t=%s v=%s", src.Name(), src.TenantID(), src.VerticalID())
	}

	// 1. Happy path with interval and context cancellation after events emitted.
	ctx, cancel := context.WithCancel(context.Background())
	var received []kernel.Event
	var mu sync.Mutex
	errCh := make(chan error, 1)
	go func() {
		errCh <- src.Start(ctx, func(ev kernel.Event) error {
			mu.Lock()
			received = append(received, ev)
			n := len(received)
			mu.Unlock()
			if n == 2 {
				cancel()
			}
			return nil
		})
	}()
	if err := <-errCh; err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if len(received) != 2 || received[0].ID != "sentinel-ev-0001" || received[0].Timestamp.IsZero() || received[1].ID != "explicit-id" {
		t.Fatalf("unexpected emitted events: %+v", received)
	}

	// 2. Context already cancelled before first event.
	canceledCtx, c2 := context.WithCancel(context.Background())
	c2()
	if err := src.Start(canceledCtx, func(kernel.Event) error {
		t.Fatal("emit must not be called when ctx already done")
		return nil
	}); err != nil {
		t.Fatalf("expected nil on canceled ctx, got %v", err)
	}

	// 3. Cancel while sleeping on interval between events.
	slowSrc := NewSensorSource("acme", "cloud-sentinel", 10*time.Second, []kernel.Event{
		{TenantID: "acme", VerticalID: "cloud-sentinel", Source: "s", Kind: "k"},
		{TenantID: "acme", VerticalID: "cloud-sentinel", Source: "s", Kind: "k"},
	})
	sleepCtx, sleepCancel := context.WithCancel(context.Background())
	errCh2 := make(chan error, 1)
	go func() {
		errCh2 <- slowSrc.Start(sleepCtx, func(kernel.Event) error {
			sleepCancel()
			return nil
		})
	}()
	if err := <-errCh2; err != nil {
		t.Fatalf("cancel during interval wait failed: %v", err)
	}

	// 4. Emit error propagates immediately.
	boom := errors.New("emit failed")
	if err := src.Start(context.Background(), func(kernel.Event) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("expected emit error propagation, got %v", err)
	}

	// 5. No-interval completion waits for ctx.Done().
	noIntSrc := NewSensorSource("acme", "cloud-sentinel", 0, nil)
	ctx3, cancel3 := context.WithCancel(context.Background())
	cancel3()
	if err := noIntSrc.Start(ctx3, func(kernel.Event) error { return nil }); err != nil {
		t.Fatalf("empty source Start failed: %v", err)
	}
}

func TestIsolateWorkloadActuatorPositiveAndNegative(t *testing.T) {
	var isolatedHost string
	act := &IsolateWorkloadActuator{
		OnIsolate: func(host string) { isolatedHost = host },
	}
	if act.Name() != "isolate-workload" {
		t.Fatalf("unexpected Name: %s", act.Name())
	}

	// Denied when Allowed==false or DecisionID=="".
	if _, err := act.Execute(context.Background(), kernel.PolicyDecision{Allowed: false, DecisionID: "d1"}, json.RawMessage(`{"host":"h1"}`)); !errors.Is(err, kernel.ErrDenied) {
		t.Fatalf("Allowed=false must fail ErrDenied, got %v", err)
	}
	if _, err := act.Execute(context.Background(), kernel.PolicyDecision{Allowed: true, DecisionID: ""}, json.RawMessage(`{"host":"h1"}`)); !errors.Is(err, kernel.ErrDenied) {
		t.Fatalf("empty DecisionID must fail ErrDenied, got %v", err)
	}

	// Invalid JSON or missing host -> ErrInvalidInput.
	validDec := kernel.PolicyDecision{Allowed: true, DecisionID: "dec-99"}
	if _, err := act.Execute(context.Background(), validDec, json.RawMessage(`{bad`)); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("invalid JSON must fail ErrInvalidInput, got %v", err)
	}
	if _, err := act.Execute(context.Background(), validDec, json.RawMessage(`{"host":""}`)); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("empty host must fail ErrInvalidInput, got %v", err)
	}

	// Valid execution invokes OnIsolate and returns JSON.
	out, err := act.Execute(context.Background(), validDec, json.RawMessage(`{"host":"worker-07"}`))
	if err != nil || isolatedHost != "worker-07" {
		t.Fatalf("valid Execute failed: out=%s host=%s err=%v", out, isolatedHost, err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil || parsed["isolated"] != true || parsed["decision_id"] != "dec-99" {
		t.Fatalf("unexpected output JSON: %s", out)
	}
}

func TestBuildSentinelConfigBundleAndMainExecution(t *testing.T) {
	cfgPub, _, _ := ed25519.GenerateKey(rand.Reader)
	skillPub, skillPriv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()

	cfg := BuildSentinelConfig(dir, "acme", cfgPub, skillPub, config.TransportConfig{})
	if err := config.Validate(cfg); err != nil {
		t.Fatalf("BuildSentinelConfig produced invalid config: %v", err)
	}
	if !cfg.Security.AirgapMode || !cfg.Security.RequireSignedConfig || cfg.VerticalID != "cloud-sentinel" {
		t.Fatalf("unexpected sentinel config: %+v", cfg)
	}

	// BuildSignedEchoBundle: negative (invalid key) & positive (verifies in runtime.Kernel).
	wasm := buildValidContainWASM()
	if _, err := BuildSignedEchoBundle(ed25519.PrivateKey("bad"), "acme", wasm, cfg.DefaultSandboxLimits); err == nil {
		t.Fatal("invalid signing key must fail BuildSignedEchoBundle")
	}
	bundle, err := BuildSignedEchoBundle(skillPriv, "acme", wasm, cfg.DefaultSandboxLimits)
	if err != nil || bundle.Manifest.Signature == "" || bundle.Manifest.WasmSHA256 == "" {
		t.Fatalf("BuildSignedEchoBundle failed: bundle=%+v err=%v", bundle, err)
	}

	// Verify signed bundle inside real runtime.Kernel.
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	k, err := runtime.NewBuilder(
		runtime.WithVerticalConfig(cfg),
		runtime.WithMasterKey(masterKey),
		runtime.WithSkillTrustKeys([]ed25519.PublicKey{skillPub}, nil, false),
		runtime.WithSkillBundle(bundle),
	).Build(context.Background())
	if err != nil {
		t.Fatalf("Kernel build with BuildSignedEchoBundle failed: %v", err)
	}
	_ = k.Stop(context.Background())

	// Execute main() directly without and with VRAXTER_SKILL_WASM set!
	t.Setenv("VRAXTER_SKILL_WASM", "")
	main()

	wasmFile := filepath.Join(t.TempDir(), "contain.wasm")
	if err := os.WriteFile(wasmFile, wasm, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VRAXTER_SKILL_WASM", wasmFile)
	main()
}
