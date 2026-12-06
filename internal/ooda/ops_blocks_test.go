package ooda_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vraxter/core/internal/audit"
	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/ooda"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type spyTelemetrySink struct {
	mu     sync.Mutex
	events []kernel.TelemetryEvent
}

func (s *spyTelemetrySink) Publish(_ context.Context, ev kernel.TelemetryEvent) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *spyTelemetrySink) countKind(k kernel.TelemetryKind) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, ev := range s.events {
		if ev.Kind == k {
			n++
		}
	}
	return n
}

type failingAuditLedger struct{}

func (f failingAuditLedger) Append(context.Context, kernel.AuditEntryInput) (kernel.AuditEntry, error) {
	return kernel.AuditEntry{}, errors.New("simulated audit disk failure")
}
func (f failingAuditLedger) Verify(context.Context) (kernel.VerificationReport, error) {
	return kernel.VerificationReport{}, nil
}
func (f failingAuditLedger) Query(context.Context, kernel.AuditFilter) ([]kernel.AuditEntry, error) {
	return nil, nil
}

func TestRuleEngineTopologyCELFunctionsSubMillisecond(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "cel_topo.db")
	db, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	salt, _ := db.LoadOrInitSalt(ctx)
	mk := make([]byte, 32)
	_, _ = rand.Read(mk)
	kr, err := crypto.NewKeyRing(mk, salt)
	if err != nil {
		t.Fatal(err)
	}
	defer kr.Close()
	aead, _ := kr.DBFieldAEAD()
	fc, _ := storage.NewFieldCipher(aead, 1)
	topo, err := storage.NewTopologyStore(ctx, db, fc, nil)
	if err != nil {
		t.Fatal(err)
	}

	re := ooda.NewRuleEngine()
	re.SetTopologyOracle(topo)
	err = re.RegisterVertical("acme", "secops", []config.FastPathRuleConfig{
		{
			ID:         "quarantine-drifted-public-sg",
			EventKind:  "topology.check",
			Expression: `has_drifted(event.payload.node_id) && is_public(event.payload.node_id)`,
			ActionKind:         kernel.ActionKindNativeActuator,
			Target:             "lock-sg",
			ParametersTemplate: json.RawMessage(`{"action":"lock"}`),
			Priority:           100,
		},
	})
	if err != nil {
		t.Fatalf("RegisterVertical with topology CEL funcs failed: %v", err)
	}

	// Baseline snapshot: not drifted, not public -> must NOT match.
	if _, err := topo.UpsertSnapshot(ctx, kernel.TopologySnapshot{
		TenantID: "acme", VerticalID: "secops",
		Nodes: []kernel.AssetNode{{NodeID: "sg-01", Kind: "sg", Attributes: json.RawMessage(`{"cidr":"10.0.0.0/8"}`), ExposedPublic: false}},
	}); err != nil {
		t.Fatal(err)
	}

	ev := kernel.Event{
		ID: "ev-1", TenantID: "acme", VerticalID: "secops", Source: "discovery", Kind: "topology.check",
		Timestamp: time.Now().UTC(), Payload: json.RawMessage(`{"node_id":"sg-01"}`),
	}
	snap := kernel.StateSnapshot{TenantID: "acme", VerticalID: "secops"}
	out, err := re.Evaluate(ctx, ev, snap)
	if err != nil || len(out.MatchedRuleIDs) != 0 {
		t.Fatalf("expected 0 matches before drift, got matched=%v err=%v", out.MatchedRuleIDs, err)
	}

	// Drift sg-01 to public -> must match in <1ms average (0 LLM tokens).
	if _, err := topo.UpsertSnapshot(ctx, kernel.TopologySnapshot{
		TenantID: "acme", VerticalID: "secops",
		Nodes: []kernel.AssetNode{{NodeID: "sg-01", Kind: "sg", Attributes: json.RawMessage(`{"cidr":"0.0.0.0/0"}`), ExposedPublic: true}},
	}); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	const runs = 100
	for i := 0; i < runs; i++ {
		out, err = re.Evaluate(ctx, ev, snap)
		if err != nil || len(out.MatchedRuleIDs) != 1 || out.MatchedRuleIDs[0] != "quarantine-drifted-public-sg" {
			t.Fatalf("expected topology CEL match on run %d, got matched=%v err=%v", i, out.MatchedRuleIDs, err)
		}
	}
	avg := time.Since(start) / runs
	if avg >= time.Millisecond {
		t.Fatalf("expected <1ms CEL evaluation average, got %v", avg)
	}
}

func TestScheduledEventSourceIntervalOverlapGuardAndCleanStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sink := &spyTelemetrySink{}
	sched := ooda.NewScheduledEventSource("acme", "secops", []config.ScheduleConfig{
		{
			ID:               "drift-audit-tick",
			Interval:         25 * time.Millisecond,
			PromptOrRuleHint: "check-public-sg",
			TargetSessionID:  "sess-daily-1",
			Enabled:          true,
		},
	}, sink, nil)

	var delivered atomic.Int32
	var receivedEv atomic.Value
	sched.SetTickHandler(func(runCtx context.Context, _ config.ScheduleConfig, ev kernel.Event, emit func(kernel.Event) error) error {
		receivedEv.Store(ev)
		delivered.Add(1)
		_ = emit(ev)
		// Hold execution longer than 25ms interval so subsequent ticks overlap and are skipped!
		select {
		case <-runCtx.Done():
		case <-time.After(90 * time.Millisecond):
		}
		return nil
	})

	done := make(chan error, 1)
	go func() {
		done <- sched.Start(ctx, func(kernel.Event) error { return nil })
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if delivered.Load() >= 1 && sink.countKind(kernel.TelemetryScheduleSkipped) >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if delivered.Load() < 1 {
		t.Fatal("scheduled event source never fired a tick")
	}
	if sink.countKind(kernel.TelemetryScheduleSkipped) < 1 {
		t.Fatalf("expected overlap guard to emit TelemetryScheduleSkipped, got 0")
	}
	ev, ok := receivedEv.Load().(kernel.Event)
	if !ok || ev.Kind != ooda.ScheduleEventKind || ev.SessionID != "sess-daily-1" {
		t.Fatalf("unexpected scheduled event: %+v", ev)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ScheduledEventSource.Start returned error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ScheduledEventSource did not stop cleanly on context cancellation")
	}
}

func TestArtifactWriterEmitAuditSHA256QuotasAndPathTraversalFailClosed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := storage.Open(ctx, filepath.Join(dir, "art.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	salt, _ := db.LoadOrInitSalt(ctx)
	mk := make([]byte, 32)
	_, _ = rand.Read(mk)
	kr, err := crypto.NewKeyRing(mk, salt)
	if err != nil {
		t.Fatal(err)
	}
	defer kr.Close()
	jsonl, err := audit.OpenJSONLSink(filepath.Join(dir, "audit.jsonl"), 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = jsonl.Close() }()
	ledger, err := audit.NewLedger(ctx, db, jsonl, kr.AuditSigningKey(), audit.NewRedactor())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ledger.Close() }()

	artDir := filepath.Join(dir, "artifacts")
	writer, err := ooda.NewArtifactWriter(ooda.ArtifactWriterConfig{
		BaseDir:          artDir,
		Audit:            ledger,
		MaxArtifactBytes: 256,
		MaxSessionBytes:  400,
	})
	if err != nil {
		t.Fatal(err)
	}

	actor := kernel.Principal{ID: "alice", TenantID: "acme", VerticalID: "secops", Role: kernel.RoleOperator, AuthMethod: "mtls"}
	tfBody := `resource "aws_security_group_rule" "deny_all" { cidr_blocks = ["10.0.0.0/8"] }`
	out, err := writer.Emit(ctx, actor, "sess-art-1", "corr-1", kernel.ArtifactSpec{
		Filename:  "remediate_sg.tf",
		MediaType: "text/x-hcl",
		Content:   tfBody,
	})
	if err != nil {
		t.Fatalf("Emit .tf artifact failed: %v", err)
	}
	raw, err := os.ReadFile(out.StoragePath)
	if err != nil || string(raw) != tfBody {
		t.Fatalf("written artifact mismatch: err=%v content=%q", err, string(raw))
	}
	expectedSum := sha256.Sum256([]byte(tfBody))
	if out.SHA256 != hex.EncodeToString(expectedSum[:]) {
		t.Fatalf("SHA256 mismatch: got %s want %s", out.SHA256, hex.EncodeToString(expectedSum[:]))
	}

	// Verify AUDIT_ARTIFACT_EMITTED carries exact SHA-256.
	entries, err := ledger.Query(ctx, kernel.AuditFilter{TenantID: "acme", VerticalID: "secops", Kind: kernel.AuditArtifactEmitted})
	if err != nil || len(entries) != 1 || !strings.Contains(string(entries[0].Payload), out.SHA256) {
		t.Fatalf("expected AUDIT_ARTIFACT_EMITTED with SHA-256, got: %+v err=%v", entries, err)
	}

	// Adversarial path traversal cases MUST be blocked fail-closed + audited as ACCESS_DENIED.
	for _, bad := range []string{"../../etc/passwd", `..\win.ini`, "sub/patch.tf", ".hidden.tf", "C:evil.tf", "a\x00b.tf"} {
		if _, err := writer.Emit(ctx, actor, "sess-art-1", "corr-1", kernel.ArtifactSpec{
			Filename: bad, Content: "pwned",
		}); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("SECURITY FAILURE: path traversal %q was not rejected: %v", bad, err)
		}
	}
	denied, err := ledger.Query(ctx, kernel.AuditFilter{TenantID: "acme", VerticalID: "secops", Kind: kernel.AuditAccessDenied})
	if err != nil || len(denied) != 6 {
		t.Fatalf("expected 6 AUDIT_ACCESS_DENIED entries for traversal attempts, got %d (err=%v)", len(denied), err)
	}

	// Quotas: single-artifact cap (256B) and session cap (400B).
	if _, err := writer.Emit(ctx, actor, "sess-art-1", "corr-1", kernel.ArtifactSpec{
		Filename: "too_big.txt", Content: strings.Repeat("A", 300),
	}); !errors.Is(err, kernel.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on oversized artifact, got: %v", err)
	}
	if _, err := writer.Emit(ctx, actor, "sess-art-1", "corr-1", kernel.ArtifactSpec{
		Filename: "chunk1.txt", Content: strings.Repeat("B", 200),
	}); err != nil {
		t.Fatalf("expected chunk1 within quota, got: %v", err)
	}
	if _, err := writer.Emit(ctx, actor, "sess-art-1", "corr-1", kernel.ArtifactSpec{
		Filename: "chunk2.txt", Content: strings.Repeat("C", 200),
	}); !errors.Is(err, kernel.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on session total quota, got: %v", err)
	}

	// Fail-closed audit failure MUST delete the written file!
	failWriter, err := ooda.NewArtifactWriter(ooda.ArtifactWriterConfig{BaseDir: artDir, Audit: failingAuditLedger{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := failWriter.Emit(ctx, actor, "sess-fail", "corr-f", kernel.ArtifactSpec{
		Filename: "orphan.tf", Content: "must-be-rolled-back",
	}); !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("expected ErrAuditFailure when ledger fails, got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(artDir, "acme", "secops", "sess-fail", "orphan.tf")); !os.IsNotExist(statErr) {
		t.Fatal("FAIL-CLOSED VIOLATION: artifact file remained on disk after AuditLedger failure")
	}
}
