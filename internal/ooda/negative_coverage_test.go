package ooda

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// --- Lightweight thread-safe test doubles (package ooda white-box) ---

type mockAuditLedger struct {
	mu          sync.Mutex
	entries     []kernel.AuditEntryInput
	failOnKinds map[kernel.AuditEventKind]error
	failAll     error
	failOnCall  int // 1-indexed call number to fail; 0 = disabled
	calls       int
}

func (m *mockAuditLedger) Append(_ context.Context, in kernel.AuditEntryInput) (kernel.AuditEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if m.failAll != nil {
		return kernel.AuditEntry{}, m.failAll
	}
	if m.failOnCall > 0 && m.calls == m.failOnCall {
		return kernel.AuditEntry{}, errors.New("audit failure on specific call")
	}
	if err, ok := m.failOnKinds[in.Kind]; ok && err != nil {
		return kernel.AuditEntry{}, err
	}
	m.entries = append(m.entries, in)
	return kernel.AuditEntry{
		Seq:           uint64(len(m.entries)),
		TenantID:      in.TenantID,
		VerticalID:    in.VerticalID,
		PrincipalID:   in.PrincipalID,
		PrincipalRole: in.PrincipalRole,
		Kind:          in.Kind,
		DecisionID:    in.DecisionID,
		ApprovalID:    in.ApprovalID,
		ActionHash:    in.ActionHash,
		ParentEventID: in.ParentEventID,
		CorrelationID: in.CorrelationID,
		Summary:       in.Summary,
		Payload:       in.Payload,
	}, nil
}

func (m *mockAuditLedger) Verify(context.Context) (kernel.VerificationReport, error) {
	return kernel.VerificationReport{Valid: true}, nil
}

func (m *mockAuditLedger) Query(context.Context, kernel.AuditFilter) ([]kernel.AuditEntry, error) {
	return nil, nil
}

func (m *mockAuditLedger) countKind(k kernel.AuditEventKind) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, e := range m.entries {
		if e.Kind == k {
			n++
		}
	}
	return n
}

func (m *mockAuditLedger) snapshotEntries() []kernel.AuditEntryInput {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]kernel.AuditEntryInput(nil), m.entries...)
}

type mockPolicyGate struct {
	mu       sync.Mutex
	evalFn   func(ctx context.Context, p kernel.Principal, prop kernel.ActionProposal, hash string) (kernel.PolicyDecision, error)
	calls    int
	lastHash string
	lastCtx  context.Context
}

func (g *mockPolicyGate) Evaluate(ctx context.Context, p kernel.Principal, prop kernel.ActionProposal, hash string) (kernel.PolicyDecision, error) {
	g.mu.Lock()
	g.calls++
	g.lastHash = hash
	g.lastCtx = ctx
	fn := g.evalFn
	g.mu.Unlock()
	if fn != nil {
		return fn(ctx, p, prop, hash)
	}
	return kernel.PolicyDecision{
		DecisionID:  "dec-default",
		TenantID:    prop.TenantID,
		VerticalID:  prop.VerticalID,
		PrincipalID: p.ID,
		Effect:      kernel.EffectAllow,
		Allowed:     true,
		ActionHash:  hash,
	}, nil
}

func (g *mockPolicyGate) ResolveApproval(context.Context, kernel.ApprovalResolution) (kernel.ApprovalResolutionResult, error) {
	return kernel.ApprovalResolutionResult{}, nil
}

func (g *mockPolicyGate) GetApproval(context.Context, kernel.Principal, string) (kernel.ApprovalTicket, error) {
	return kernel.ApprovalTicket{}, kernel.ErrApprovalNotFound
}

func (g *mockPolicyGate) ListPendingApprovals(context.Context, kernel.Principal, string, string) ([]kernel.ApprovalTicket, error) {
	return nil, nil
}

type mockActuator struct {
	name  string
	fn    func(ctx context.Context, dec kernel.PolicyDecision, params json.RawMessage) (json.RawMessage, error)
	calls atomic.Int32
}

func (a *mockActuator) Name() string { return a.name }

func (a *mockActuator) Execute(ctx context.Context, dec kernel.PolicyDecision, params json.RawMessage) (json.RawMessage, error) {
	a.calls.Add(1)
	if a.fn != nil {
		return a.fn(ctx, dec, params)
	}
	return json.RawMessage(`{"ok":true}`), nil
}

type mockWASMExecutor struct {
	fn    func(ctx context.Context, dec kernel.PolicyDecision, prop kernel.ActionProposal) (kernel.ActionResult, error)
	calls atomic.Int32
}

func (e *mockWASMExecutor) Kind() kernel.ActionKind { return kernel.ActionKindWASMSkill }

func (e *mockWASMExecutor) Execute(ctx context.Context, dec kernel.PolicyDecision, prop kernel.ActionProposal) (kernel.ActionResult, error) {
	e.calls.Add(1)
	if e.fn != nil {
		return e.fn(ctx, dec, prop)
	}
	return kernel.ActionResult{Output: json.RawMessage(`{"wasm":true}`)}, nil
}

type mockTelemetrySink struct {
	mu     sync.Mutex
	events []kernel.TelemetryEvent
}

func (s *mockTelemetrySink) Publish(_ context.Context, ev kernel.TelemetryEvent) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *mockTelemetrySink) countKind(k kernel.TelemetryKind) int {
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

func (s *mockTelemetrySink) snapshot() []kernel.TelemetryEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]kernel.TelemetryEvent(nil), s.events...)
}

type mockProjector struct {
	fn func(ctx context.Context, current kernel.StateSnapshot, ev kernel.Event) (kernel.StateSnapshot, error)
}

func (p *mockProjector) Project(ctx context.Context, current kernel.StateSnapshot, ev kernel.Event) (kernel.StateSnapshot, error) {
	return p.fn(ctx, current, ev)
}

type mockPlaybookStore struct {
	mu        sync.Mutex
	playbooks []kernel.Playbook
	searchErr error
	queries   []string
}

func (s *mockPlaybookStore) SavePlaybook(context.Context, kernel.Principal, kernel.SavePlaybookInput) (kernel.Playbook, error) {
	return kernel.Playbook{}, nil
}

func (s *mockPlaybookStore) SearchPlaybooks(_ context.Context, _, _, query string, _ int) ([]kernel.Playbook, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queries = append(s.queries, query)
	if s.searchErr != nil {
		return nil, s.searchErr
	}
	return append([]kernel.Playbook(nil), s.playbooks...), nil
}

type mockDecider struct {
	mu       sync.Mutex
	requests []kernel.CognitiveRequest
	fn       func(ctx context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error)
}

func (d *mockDecider) Decide(ctx context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	d.mu.Lock()
	d.requests = append(d.requests, req)
	fn := d.fn
	d.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return kernel.CognitiveResponse{Provider: "mock", Model: "m1"}, nil
}

type mockEventSource struct {
	name       string
	tenantID   string
	verticalID string
	startFn    func(ctx context.Context, emit func(kernel.Event) error) error
}

func (s *mockEventSource) Name() string       { return s.name }
func (s *mockEventSource) TenantID() string   { return s.tenantID }
func (s *mockEventSource) VerticalID() string { return s.verticalID }
func (s *mockEventSource) Start(ctx context.Context, emit func(kernel.Event) error) error {
	if s.startFn != nil {
		return s.startFn(ctx, emit)
	}
	<-ctx.Done()
	return nil
}

type mockSessionStore struct {
	mu           sync.Mutex
	sessions     map[string]kernel.Session
	createErr    error
	getErr       error
	getErrOnCall int
	getCalls     int
	appendErr    error
	appendOnCall int
	appendCalls  int
	lastCreateIn kernel.CreateSessionInput
	appended     []kernel.AppendTurnInput
}

func newMockSessionStore() *mockSessionStore {
	return &mockSessionStore{sessions: make(map[string]kernel.Session)}
}

func (s *mockSessionStore) CreateSession(_ context.Context, creator kernel.Principal, in kernel.CreateSessionInput) (kernel.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastCreateIn = in
	if s.createErr != nil {
		return kernel.Session{}, s.createErr
	}
	id := fmt.Sprintf("sess-%d", len(s.sessions)+1)
	sess := kernel.Session{
		SessionID:      id,
		TenantID:       in.TenantID,
		VerticalID:     in.VerticalID,
		CorrelationID:  "corr-" + id,
		Title:          in.Title,
		OwnerPrincipal: creator.ID,
		Status:         kernel.SessionStatusOpen,
	}
	s.sessions[id] = sess
	return sess, nil
}

func (s *mockSessionStore) GetSession(_ context.Context, _ kernel.Principal, sessionID string, _ int) (kernel.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getCalls++
	if s.getErr != nil && (s.getErrOnCall == 0 || s.getCalls == s.getErrOnCall) {
		return kernel.Session{}, s.getErr
	}
	sess, ok := s.sessions[sessionID]
	if !ok {
		return kernel.Session{}, kernel.ErrSessionNotFound
	}
	return sess, nil
}

func (s *mockSessionStore) ListSessions(context.Context, kernel.Principal, string, string) ([]kernel.Session, error) {
	return nil, nil
}

func (s *mockSessionStore) AppendTurn(_ context.Context, actor kernel.Principal, in kernel.AppendTurnInput) (kernel.SessionTurn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.appendCalls++
	s.appended = append(s.appended, in)
	if s.appendErr != nil && (s.appendOnCall == 0 || s.appendCalls == s.appendOnCall) {
		return kernel.SessionTurn{}, s.appendErr
	}
	sess, ok := s.sessions[in.SessionID]
	if !ok {
		return kernel.SessionTurn{}, kernel.ErrSessionNotFound
	}
	sess.NextSeq++
	author := actor.ID
	if in.AuthorOverride != "" {
		author = in.AuthorOverride
	}
	turn := kernel.SessionTurn{
		SessionID:       in.SessionID,
		TurnSeq:         sess.NextSeq,
		AuthorPrincipal: author,
		AuthorRole:      actor.Role,
		Kind:            in.Kind,
		Content:         in.Content,
	}
	sess.Turns = append(sess.Turns, turn)
	s.sessions[in.SessionID] = sess
	return turn, nil
}

func (s *mockSessionStore) ShareSession(context.Context, kernel.Principal, kernel.ShareSessionInput) (kernel.SessionParticipant, error) {
	return kernel.SessionParticipant{}, nil
}

func (s *mockSessionStore) RevokeParticipant(context.Context, kernel.Principal, kernel.RevokeParticipantInput) error {
	return nil
}

func (s *mockSessionStore) CloseSession(context.Context, kernel.Principal, string) (kernel.Session, error) {
	return kernel.Session{}, nil
}

func validTestEvent(id string) kernel.Event {
	return kernel.Event{
		ID:         id,
		TenantID:   "acme",
		VerticalID: "secops",
		Source:     "sensor",
		Kind:       "alert",
		Timestamp:  time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC),
		Payload:    json.RawMessage(`{"severity":"high"}`),
	}
}

func validTestProposal(id, target string, kind kernel.ActionKind) kernel.ActionProposal {
	return kernel.ActionProposal{
		ProposalID: id,
		TenantID:   "acme",
		VerticalID: "secops",
		EventID:    "ev-1",
		Origin:     kernel.OriginFastPath,
		ActionKind: kind,
		Target:     target,
		Parameters: json.RawMessage(`{"x":1}`),
	}
}

func validTestPrincipal() kernel.Principal {
	return kernel.Principal{
		ID:         "alice",
		TenantID:   "acme",
		VerticalID: "secops",
		Role:       kernel.RoleOperator,
		AuthMethod: "mtls",
	}
}

// ============================================================================
// 1. BoundedProjector negative, boundary, eviction & truncation tests
// ============================================================================

func TestBoundedProjectorNegativeAndEdgeCases(t *testing.T) {
	// Invalid limits fail closed with ErrInvalidConfig.
	invalidLimits := []config.StateLimitsConfig{
		{MaxEntities: 0, MaxRecentEvents: 10, MaxEntityBytes: 64},
		{MaxEntities: -1, MaxRecentEvents: 10, MaxEntityBytes: 64},
		{MaxEntities: 10, MaxRecentEvents: 0, MaxEntityBytes: 64},
		{MaxEntities: 10, MaxRecentEvents: 10, MaxEntityBytes: 0},
		{MaxEntities: 10, MaxRecentEvents: 10, MaxEntityBytes: -5},
	}
	for i, lim := range invalidLimits {
		if _, err := NewBoundedProjector(lim); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("case %d: expected ErrInvalidConfig for %+v, got %v", i, lim, err)
		}
	}

	proj, err := NewBoundedProjector(config.StateLimitsConfig{
		MaxEntities:     2,
		MaxRecentEvents: 2,
		MaxEntityBytes:  25, // intentionally tiny so full truncation stub exceeds maxBytes
	})
	if err != nil {
		t.Fatal(err)
	}

	// Canceled context must fail immediately.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := proj.Project(canceledCtx, kernel.StateSnapshot{}, validTestEvent("e1")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Invalid events (missing ID, invalid vertical, malformed JSON payload) fail validation.
	ctx := context.Background()
	badEvents := []struct {
		name string
		ev   kernel.Event
		want error
	}{
		{"missing_id", kernel.Event{TenantID: "acme", VerticalID: "secops", Source: "s", Kind: "k", Timestamp: time.Now()}, kernel.ErrInvalidInput},
		{"bad_tenant", kernel.Event{ID: "e1", TenantID: "BAD!TENANT", VerticalID: "secops", Source: "s", Kind: "k", Timestamp: time.Now()}, kernel.ErrInvalidTenant},
		{"bad_vertical", kernel.Event{ID: "e1", TenantID: "acme", VerticalID: "../escape", Source: "s", Kind: "k", Timestamp: time.Now()}, kernel.ErrInvalidVertical},
		{"malformed_payload", kernel.Event{ID: "e1", TenantID: "acme", VerticalID: "secops", Source: "s", Kind: "k", Timestamp: time.Now(), Payload: json.RawMessage(`{bad json`)}, kernel.ErrInvalidInput},
	}
	for _, tc := range badEvents {
		if _, err := proj.Project(ctx, kernel.StateSnapshot{}, tc.ev); !errors.Is(err, tc.want) {
			t.Fatalf("%s: expected %v, got %v", tc.name, tc.want, err)
		}
	}

	// Nil/empty payload maps to "{}" and missing entity_id metadata uses "source:kind".
	evEmpty := validTestEvent("e-empty")
	evEmpty.Payload = nil
	evEmpty.Metadata = map[string]string{"entity_id": "   "}
	snap, err := proj.Project(ctx, kernel.StateSnapshot{}, evEmpty)
	if err != nil {
		t.Fatalf("empty payload projection failed: %v", err)
	}
	if string(snap.Entities["sensor:alert"]) != `{}` {
		t.Fatalf("expected '{}' for nil payload at derived key sensor:alert, got %q", string(snap.Entities["sensor:alert"]))
	}

	// Oversized payload with tiny MaxEntityBytes=25 falls back to minimal `{"truncated":true}`.
	evHuge := validTestEvent("e-huge-event-id-0123456789")
	evHuge.Payload = json.RawMessage(`{"data":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`)
	evHuge.Metadata = map[string]string{"entity_id": "host-huge"}
	snap, err = proj.Project(ctx, snap, evHuge)
	if err != nil {
		t.Fatal(err)
	}
	if string(snap.Entities["host-huge"]) != `{"truncated":true}` {
		t.Fatalf("expected minimal truncation stub, got %q", string(snap.Entities["host-huge"]))
	}

	// External snapshot reconciliation when a fresh projector receives pre-populated entities exceeding MaxEntities,
	// AND updating an entity that lands at the front of FIFO exercises `oldest == entityKey` skip.
	freshProj, err := NewBoundedProjector(config.StateLimitsConfig{MaxEntities: 2, MaxRecentEvents: 2, MaxEntityBytes: 128})
	if err != nil {
		t.Fatal(err)
	}
	restored := kernel.StateSnapshot{
		TenantID:   "acme",
		VerticalID: "secops",
		Entities: map[string]json.RawMessage{
			"k1": json.RawMessage(`{"v":1}`),
			"k2": json.RawMessage(`{"v":2}`),
			"k3": json.RawMessage(`{"v":3}`),
			"k4": json.RawMessage(`{"v":4}`),
		},
	}
	evUpdateK1 := validTestEvent("e-upd-k1")
	evUpdateK1.Metadata = map[string]string{"entity_id": "k1"}
	evUpdateK1.Payload = json.RawMessage(`{"v":99}`)
	nextRestored, err := freshProj.Project(ctx, restored, evUpdateK1)
	if err != nil {
		t.Fatal(err)
	}
	if len(nextRestored.Entities) != 2 {
		t.Fatalf("expected reconciliation eviction down to MaxEntities=2, got %d", len(nextRestored.Entities))
	}
	if string(nextRestored.Entities["k1"]) != `{"v":99}` {
		t.Fatalf("updated entity k1 must survive eviction, got %q", string(nextRestored.Entities["k1"]))
	}

	// Safety cap loop: FIFO already non-empty, caller externally injects extra untracked keys.
	injected := nextRestored.Clone()
	injected.Entities["untracked-1"] = json.RawMessage(`{"x":1}`)
	injected.Entities["untracked-2"] = json.RawMessage(`{"x":2}`)
	injected.Entities["untracked-3"] = json.RawMessage(`{"x":3}`)
	evKeep := validTestEvent("e-keep")
	evKeep.Metadata = map[string]string{"entity_id": "k-new"}
	evKeep.Payload = json.RawMessage(`{"fresh":true}`)
	cappedSnap, err := freshProj.Project(ctx, injected, evKeep)
	if err != nil {
		t.Fatal(err)
	}
	if len(cappedSnap.Entities) != 2 {
		t.Fatalf("safety cap must bound entities to MaxEntities=2, got %d", len(cappedSnap.Entities))
	}
	if _, ok := cappedSnap.Entities["k-new"]; !ok {
		t.Fatal("newly projected entity k-new must never be evicted by safety cap")
	}

	// Counter cap (maxCounterEntries = 256): distinct event kinds must not grow Counters unboundedly.
	counterProj, _ := NewBoundedProjector(config.StateLimitsConfig{MaxEntities: 4, MaxRecentEvents: 4, MaxEntityBytes: 64})
	cSnap := kernel.StateSnapshot{TenantID: "acme", VerticalID: "secops"}
	for i := 0; i < maxCounterEntries+20; i++ {
		ev := validTestEvent(fmt.Sprintf("ev-c-%d", i))
		ev.Kind = fmt.Sprintf("kind_%03d", i)
		cSnap, err = counterProj.Project(ctx, cSnap, ev)
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(cSnap.Counters) > maxCounterEntries {
		t.Fatalf("Counters exceeded maxCounterEntries=%d: got %d", maxCounterEntries, len(cSnap.Counters))
	}
	// Existing counter must still increment even when cap is full.
	evRepeat := validTestEvent("ev-c-repeat")
	evRepeat.Kind = "kind_000"
	cSnap, err = counterProj.Project(ctx, cSnap, evRepeat)
	if err != nil {
		t.Fatal(err)
	}
	if cSnap.Counters["kind:kind_000"] != 2 {
		t.Fatalf("expected existing counter kind:kind_000 to increment to 2, got %d", cSnap.Counters["kind:kind_000"])
	}
}

// ============================================================================
// 2. RuleEngine negative, boundary, CEL error & nil-oracle tests
// ============================================================================

func TestRuleEngineNegativeAndEdgeCases(t *testing.T) {
	ctx := context.Background()
	re := NewRuleEngine()

	// Invalid tenant / vertical ID rejected.
	if err := re.RegisterVertical("BAD!TENANT", "secops", nil); !errors.Is(err, kernel.ErrInvalidTenant) {
		t.Fatalf("expected ErrInvalidTenant, got %v", err)
	}
	if err := re.RegisterVertical("acme", "../bad", nil); !errors.Is(err, kernel.ErrInvalidVertical) {
		t.Fatalf("expected ErrInvalidVertical, got %v", err)
	}

	// Invalid CEL syntax compile failure.
	if err := re.RegisterVertical("acme", "secops", []config.FastPathRuleConfig{
		{ID: "syntax-bad", EventKind: "alert", Expression: `event.payload.x == (`},
	}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for syntax error, got %v", err)
	}

	// Non-bool CEL return expression.
	if err := re.RegisterVertical("acme", "secops", []config.FastPathRuleConfig{
		{ID: "non-bool", EventKind: "alert", Expression: `"not-a-bool"`},
	}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for string return, got %v", err)
	}

	// Canceled context & invalid event in Evaluate.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := re.Evaluate(canceledCtx, validTestEvent("e1"), kernel.StateSnapshot{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if _, err := re.Evaluate(ctx, kernel.Event{}, kernel.StateSnapshot{}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid event, got %v", err)
	}

	// Missing vertical returns empty result and nil error.
	resMissing, err := re.Evaluate(ctx, validTestEvent("e-missing"), kernel.StateSnapshot{})
	if err != nil || len(resMissing.MatchedRuleIDs) != 0 || len(resMissing.Proposals) != 0 {
		t.Fatalf("expected empty result for unregistered vertical, got res=%+v err=%v", resMissing, err)
	}

	// Register rules testing:
	// - nil topology oracle returns false for has_drifted and is_public
	// - equal-priority tie-break by ID (and duplicate rule IDs deterministic order)
	// - ParametersTemplate override & empty payload fallback to "{}"
	// - correlation_id metadata propagation
	err = re.RegisterVertical("acme", "secops", []config.FastPathRuleConfig{
		{
			ID:         "rule-b",
			EventKind:  "alert",
			Expression: `true`,
			ActionKind: kernel.ActionKindWASMSkill,
			Target:     "act-b",
			Priority:   10,
		},
		{
			ID:                 "rule-a",
			EventKind:          "alert",
			Expression:         `!has_drifted("node-1") && !is_public("node-1")`,
			ActionKind:         kernel.ActionKindNativeActuator,
			Target:             "act-a",
			ParametersTemplate: json.RawMessage(`{"templated":true}`),
			Priority:           10,
		},
		{
			ID:         "rule-a", // duplicate ID with same priority still compiles deterministically
			EventKind:  "alert",
			Expression: `has_drifted("node-1") || is_public("node-1")`, // false with nil topology oracle
			Priority:   10,
		},
		{
			ID:         "runtime-div-zero",
			EventKind:  "boom",
			Expression: `(10 / int(event.payload.denom)) == 1`,
			Priority:   1,
		},
	})
	if err != nil {
		t.Fatalf("RegisterVertical valid rules failed: %v", err)
	}

	// Unmatched EventKind on registered vertical returns empty result.
	evOther := validTestEvent("e-other")
	evOther.Kind = "unmatched_kind"
	resOther, err := re.Evaluate(ctx, evOther, kernel.StateSnapshot{})
	if err != nil || len(resOther.MatchedRuleIDs) != 0 {
		t.Fatalf("expected 0 matches for unmatched kind, got res=%+v err=%v", resOther, err)
	}

	// Evaluate alert with empty payload and explicit correlation_id:
	// nil topology oracle causes has_drifted/is_public to return false -> rule-a matches before rule-b!
	evAlert := validTestEvent("e-alert-1")
	evAlert.Payload = nil
	evAlert.Metadata = map[string]string{"correlation_id": "corr-custom-99"}
	snap := kernel.StateSnapshot{
		TenantID:   "acme",
		VerticalID: "secops",
		Entities: map[string]json.RawMessage{
			"empty":     nil,
			"malformed": json.RawMessage(`{invalid`),
			"nullval":   json.RawMessage(`null`),
			"valid":     json.RawMessage(`{"ok":true}`),
		},
	}
	resAlert, err := re.Evaluate(ctx, evAlert, snap)
	if err != nil {
		t.Fatalf("Evaluate alert failed: %v", err)
	}
	if len(resAlert.MatchedRuleIDs) != 2 || resAlert.MatchedRuleIDs[0] != "rule-a" || resAlert.MatchedRuleIDs[1] != "rule-b" {
		t.Fatalf("expected deterministic tie-broken matches [rule-a rule-b], got %v", resAlert.MatchedRuleIDs)
	}
	if len(resAlert.Proposals) != 2 {
		t.Fatalf("expected 2 proposals, got %d", len(resAlert.Proposals))
	}
	if string(resAlert.Proposals[0].Parameters) != `{"templated":true}` {
		t.Fatalf("expected ParametersTemplate override on rule-a, got %s", string(resAlert.Proposals[0].Parameters))
	}
	if string(resAlert.Proposals[1].Parameters) != `{}` {
		t.Fatalf("expected empty payload fallback '{}' on rule-b, got %s", string(resAlert.Proposals[1].Parameters))
	}
	if resAlert.Proposals[0].CorrelationID != "corr-custom-99" {
		t.Fatalf("expected correlation_id propagation, got %q", resAlert.Proposals[0].CorrelationID)
	}

	// Runtime CEL evaluation error (division by zero) returns ErrInvalidInput.
	evBoom := validTestEvent("e-boom")
	evBoom.Kind = "boom"
	evBoom.Payload = json.RawMessage(`{"denom":0}`)
	if _, err := re.Evaluate(ctx, evBoom, snap); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on CEL runtime error, got %v", err)
	}

	// Direct unit check on decodeJSONMap edge cases.
	for _, raw := range []json.RawMessage{nil, json.RawMessage(``), json.RawMessage(`{bad`), json.RawMessage(`null`)} {
		m, ok := decodeJSONMap(raw).(map[string]any)
		if !ok || len(m) != 0 {
			t.Fatalf("expected empty map for decodeJSONMap(%q), got %#v", string(raw), m)
		}
	}
}

// ============================================================================
// 3. ExecutionPipeline & batch.go negative, fail-closed & concurrency tests
// ============================================================================

func TestExecutionPipelineConfigAndRegistrationNegative(t *testing.T) {
	gate := &mockPolicyGate{}
	auditL := &mockAuditLedger{}

	if _, err := NewExecutionPipeline(PipelineConfig{AuditLedger: auditL}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil PolicyGate, got %v", err)
	}
	if _, err := NewExecutionPipeline(PipelineConfig{PolicyGate: gate}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil AuditLedger, got %v", err)
	}
	if _, err := NewExecutionPipeline(PipelineConfig{PolicyGate: gate, AuditLedger: auditL, MaxParallelActions: -1}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for MaxParallelActions=-1, got %v", err)
	}
	if _, err := NewExecutionPipeline(PipelineConfig{PolicyGate: gate, AuditLedger: auditL, MaxParallelActions: config.MaxAllowedParallelActions + 1}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for MaxParallelActions>32, got %v", err)
	}

	// Nil/empty actuators & nil telemetry sinks ignored cleanly; MaxParallelActions=0 applies default.
	sink := &mockTelemetrySink{}
	pipe, err := NewExecutionPipeline(PipelineConfig{
		PolicyGate:         gate,
		AuditLedger:        auditL,
		Actuators:          []kernel.Actuator{nil, &mockActuator{name: "   "}, &mockActuator{name: "ok-act"}},
		TelemetrySinks:     []kernel.TelemetrySink{nil, sink},
		MaxParallelActions: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if pipe.MaxParallelActions() != config.DefaultMaxParallelActions {
		t.Fatalf("expected default MaxParallelActions=%d, got %d", config.DefaultMaxParallelActions, pipe.MaxParallelActions())
	}

	// SetMaxParallelActions boundary checks.
	if err := pipe.SetMaxParallelActions(-5); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for -5, got %v", err)
	}
	if err := pipe.SetMaxParallelActions(config.MaxAllowedParallelActions + 1); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for >max, got %v", err)
	}
	if err := pipe.SetMaxParallelActions(1); err != nil || pipe.MaxParallelActions() != 1 {
		t.Fatalf("expected MaxParallelActions=1, got %d (err=%v)", pipe.MaxParallelActions(), err)
	}
	if err := pipe.SetMaxParallelActions(config.MaxAllowedParallelActions); err != nil || pipe.MaxParallelActions() != config.MaxAllowedParallelActions {
		t.Fatalf("expected MaxParallelActions=%d, got %d (err=%v)", config.MaxAllowedParallelActions, pipe.MaxParallelActions(), err)
	}
	if err := pipe.SetMaxParallelActions(0); err != nil || pipe.MaxParallelActions() != config.DefaultMaxParallelActions {
		t.Fatalf("expected SetMaxParallelActions(0) -> default %d, got %d (err=%v)", config.DefaultMaxParallelActions, pipe.MaxParallelActions(), err)
	}
	// Defensive check when maxParallel <= 0 internally.
	pipe.maxParallel = 0
	if pipe.MaxParallelActions() != config.DefaultMaxParallelActions {
		t.Fatalf("expected fallback default when maxParallel<=0, got %d", pipe.MaxParallelActions())
	}

	// RegisterActuator negative & positive.
	if err := pipe.RegisterActuator(nil); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for nil actuator, got %v", err)
	}
	if err := pipe.RegisterActuator(&mockActuator{name: "  "}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for blank actuator name, got %v", err)
	}
	dynAct := &mockActuator{name: "dyn-act"}
	if err := pipe.RegisterActuator(dynAct); err != nil {
		t.Fatalf("RegisterActuator failed: %v", err)
	}

	// AddTelemetrySink ignores nil and registers valid sink.
	pipe.AddTelemetrySink(nil)
	extraSink := &mockTelemetrySink{}
	pipe.AddTelemetrySink(extraSink)
	res, err := pipe.ExecuteProposal(context.Background(), validTestPrincipal(), validTestProposal("p1", "dyn-act", kernel.ActionKindNativeActuator), nil, nil)
	if err != nil || res.Status != kernel.ActionStatusSucceeded || dynAct.calls.Load() != 1 {
		t.Fatalf("expected registered actuator execution to succeed: res=%+v err=%v", res, err)
	}
	if sink.countKind(kernel.TelemetryActionCompleted) != 1 || extraSink.countKind(kernel.TelemetryActionCompleted) != 1 {
		t.Fatalf("expected both telemetry sinks to receive completion event")
	}

	// mustMarshalJSON fallback on unmarshalable value.
	if got := string(mustMarshalJSON(make(chan int))); got != `{}` {
		t.Fatalf("expected '{}' fallback from mustMarshalJSON, got %q", got)
	}
}

func TestExecutionPipelineFailClosedPathsAndExecuteApproved(t *testing.T) {
	ctx := context.Background()
	op := validTestPrincipal()

	t.Run("invalid_proposal_and_hash_failure", func(t *testing.T) {
		pipe, _ := NewExecutionPipeline(PipelineConfig{
			PolicyGate:  &mockPolicyGate{},
			AuditLedger: &mockAuditLedger{},
			HashAction:  func(kernel.ActionProposal) (string, error) { return "", errors.New("hash boom") },
		})
		res, err := pipe.ExecuteProposal(ctx, op, kernel.ActionProposal{}, nil, nil)
		if !errors.Is(err, kernel.ErrInvalidInput) || res.Status != kernel.ActionStatusAborted {
			t.Fatalf("expected aborted+ErrInvalidInput, got res=%+v err=%v", res, err)
		}
		res, err = pipe.ExecuteProposal(ctx, op, validTestProposal("p1", "t", kernel.ActionKindNativeActuator), nil, nil)
		if err == nil || !strings.Contains(err.Error(), "hash boom") || res.Status != kernel.ActionStatusAborted {
			t.Fatalf("expected aborted+hash boom, got res=%+v err=%v", res, err)
		}
	})

	t.Run("policy_denial_and_audit_fail_closed", func(t *testing.T) {
		auditL := &mockAuditLedger{}
		gate := &mockPolicyGate{
			evalFn: func(_ context.Context, _ kernel.Principal, prop kernel.ActionProposal, hash string) (kernel.PolicyDecision, error) {
				return kernel.PolicyDecision{DecisionID: "d-deny", Allowed: false, Reason: "blocked", RuleID: "r-deny", ActionHash: hash}, nil
			},
		}
		pipe, _ := NewExecutionPipeline(PipelineConfig{PolicyGate: gate, AuditLedger: auditL})
		res, err := pipe.ExecuteProposal(ctx, op, validTestProposal("p-deny", "t", kernel.ActionKindNativeActuator), nil, nil)
		if !errors.Is(err, kernel.ErrDenied) || res.Status != kernel.ActionStatusDenied || auditL.countKind(kernel.AuditPolicyDenied) != 1 {
			t.Fatalf("expected denied + ErrDenied + AuditPolicyDenied, got res=%+v err=%v", res, err)
		}

		// Policy denial audit failure -> fail-closed ErrAuditFailure + Aborted.
		auditL.failOnKinds = map[kernel.AuditEventKind]error{kernel.AuditPolicyDenied: errors.New("disk full")}
		res, err = pipe.ExecuteProposal(ctx, op, validTestProposal("p-deny2", "t", kernel.ActionKindNativeActuator), nil, nil)
		if !errors.Is(err, kernel.ErrAuditFailure) || res.Status != kernel.ActionStatusAborted {
			t.Fatalf("expected ErrAuditFailure + Aborted when denial audit fails, got res=%+v err=%v", res, err)
		}
	})

	t.Run("hitl_pending_and_audit_fail_closed", func(t *testing.T) {
		auditL := &mockAuditLedger{}
		sink := &mockTelemetrySink{}
		gate := &mockPolicyGate{
			evalFn: func(_ context.Context, _ kernel.Principal, prop kernel.ActionProposal, hash string) (kernel.PolicyDecision, error) {
				return kernel.PolicyDecision{
					DecisionID: "d-hitl", ApprovalID: "appr-1", RequiresApproval: true, Reason: "needs human", ActionHash: hash,
				}, kernel.ErrApprovalRequired
			},
		}
		pipe, _ := NewExecutionPipeline(PipelineConfig{PolicyGate: gate, AuditLedger: auditL, TelemetrySinks: []kernel.TelemetrySink{sink}})
		res, err := pipe.ExecuteProposal(ctx, op, validTestProposal("p-hitl", "t", kernel.ActionKindNativeActuator), nil, nil)
		if !errors.Is(err, kernel.ErrApprovalRequired) || res.Status != kernel.ActionStatusPendingApproval || res.ApprovalID != "appr-1" {
			t.Fatalf("expected pending approval, got res=%+v err=%v", res, err)
		}
		if sink.countKind(kernel.TelemetryApprovalPending) != 1 || auditL.countKind(kernel.AuditApprovalRequested) != 1 {
			t.Fatalf("expected approval telemetry & audit entry")
		}

		// HITL audit failure -> fail-closed ErrAuditFailure + Aborted.
		auditL.failOnKinds = map[kernel.AuditEventKind]error{kernel.AuditApprovalRequested: errors.New("audit down")}
		res, err = pipe.ExecuteProposal(ctx, op, validTestProposal("p-hitl2", "t", kernel.ActionKindNativeActuator), nil, nil)
		if !errors.Is(err, kernel.ErrAuditFailure) || res.Status != kernel.ActionStatusAborted {
			t.Fatalf("expected ErrAuditFailure + Aborted when HITL audit fails, got res=%+v err=%v", res, err)
		}
	})

	t.Run("concurrency_slot_denial_and_audit_fail_closed", func(t *testing.T) {
		auditL := &mockAuditLedger{}
		act := &mockActuator{name: "act"}
		pipe, _ := NewExecutionPipeline(PipelineConfig{
			PolicyGate:  &mockPolicyGate{},
			AuditLedger: auditL,
			Actuators:   []kernel.Actuator{act},
			AcquireConcurrency: func(kernel.PolicyDecision, kernel.ActionProposal) (func(), error) {
				return nil, kernel.WrapError(kernel.ErrConcurrencyLimit, "limiter", "slots full")
			},
		})
		res, err := pipe.ExecuteProposal(ctx, op, validTestProposal("p-slot", "act", kernel.ActionKindNativeActuator), nil, nil)
		if !errors.Is(err, kernel.ErrConcurrencyLimit) || res.Status != kernel.ActionStatusDenied || res.ErrorCode != "concurrency_limit" {
			t.Fatalf("expected concurrency denial, got res=%+v err=%v", res, err)
		}
		if act.calls.Load() != 0 {
			t.Fatal("actuator must NOT execute when concurrency slot denied")
		}

		// Concurrency denial audit failure -> fail-closed ErrAuditFailure.
		auditL.failOnKinds = map[kernel.AuditEventKind]error{kernel.AuditPolicyDenied: errors.New("disk err")}
		res, err = pipe.ExecuteProposal(ctx, op, validTestProposal("p-slot2", "act", kernel.ActionKindNativeActuator), nil, nil)
		if !errors.Is(err, kernel.ErrAuditFailure) || res.Status != kernel.ActionStatusAborted {
			t.Fatalf("expected ErrAuditFailure when slot denial audit fails, got res=%+v err=%v", res, err)
		}
	})

	t.Run("dispatch_errors_wasm_native_and_outcome_audit_failure", func(t *testing.T) {
		auditL := &mockAuditLedger{}
		wasmErr := errors.New("wasm trap")
		wasmExec := &mockWASMExecutor{
			fn: func(context.Context, kernel.PolicyDecision, kernel.ActionProposal) (kernel.ActionResult, error) {
				return kernel.ActionResult{}, wasmErr
			},
		}
		failAct := &mockActuator{
			name: "fail-act",
			fn:   func(context.Context, kernel.PolicyDecision, json.RawMessage) (json.RawMessage, error) { return nil, errors.New("act boom") },
		}

		// 1. Nil WASM executor.
		pipeNoWasm, _ := NewExecutionPipeline(PipelineConfig{PolicyGate: &mockPolicyGate{}, AuditLedger: auditL})
		res, err := pipeNoWasm.ExecuteProposal(ctx, op, validTestProposal("p-nowasm", "s1", kernel.ActionKindWASMSkill), nil, nil)
		if !errors.Is(err, kernel.ErrInvalidConfig) || res.Status != kernel.ActionStatusFailed {
			t.Fatalf("expected ErrInvalidConfig + Failed for nil WASMExecutor, got res=%+v err=%v", res, err)
		}

		// 2. Unknown native actuator.
		res, err = pipeNoWasm.ExecuteProposal(ctx, op, validTestProposal("p-unknown", "missing-act", kernel.ActionKindNativeActuator), nil, nil)
		if !errors.Is(err, kernel.ErrInvalidInput) || res.Status != kernel.ActionStatusFailed {
			t.Fatalf("expected ErrInvalidInput + Failed for unknown native actuator, got res=%+v err=%v", res, err)
		}

		// 3. Direct dispatch with unsupported ActionKind.
		if _, err := pipeNoWasm.dispatch(ctx, kernel.PolicyDecision{Allowed: true, DecisionID: "d1"}, kernel.ActionProposal{ActionKind: "bogus_kind"}); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for unsupported action_kind, got %v", err)
		}

		// 4. WASM executor failure + native actuator failure.
		pipe, _ := NewExecutionPipeline(PipelineConfig{
			PolicyGate:   &mockPolicyGate{},
			AuditLedger:  auditL,
			WASMExecutor: wasmExec,
			Actuators:    []kernel.Actuator{failAct},
		})
		res, err = pipe.ExecuteProposal(ctx, op, validTestProposal("p-wasm-fail", "s1", kernel.ActionKindWASMSkill), nil, nil)
		if !errors.Is(err, wasmErr) || res.Status != kernel.ActionStatusFailed || res.CompletedAt.IsZero() {
			t.Fatalf("expected wasmErr + Failed + CompletedAt populated, got res=%+v err=%v", res, err)
		}
		res, err = pipe.ExecuteProposal(ctx, op, validTestProposal("p-act-fail", "fail-act", kernel.ActionKindNativeActuator), nil, nil)
		if err == nil || !strings.Contains(err.Error(), "act boom") || res.Status != kernel.ActionStatusFailed {
			t.Fatalf("expected act boom + Failed, got res=%+v err=%v", res, err)
		}

		// 5. WASM executor success + outcome audit failure returns ErrAuditFailure.
		wasmExec.fn = func(context.Context, kernel.PolicyDecision, kernel.ActionProposal) (kernel.ActionResult, error) {
			return kernel.ActionResult{Output: json.RawMessage(`{"ok":1}`)}, nil
		}
		auditL.failOnKinds = map[kernel.AuditEventKind]error{kernel.AuditActionOutcome: errors.New("outcome write failed")}
		res, err = pipe.ExecuteProposal(ctx, op, validTestProposal("p-out-audit", "s1", kernel.ActionKindWASMSkill), nil, nil)
		if !errors.Is(err, kernel.ErrAuditFailure) || res.Status != kernel.ActionStatusSucceeded {
			t.Fatalf("expected ErrAuditFailure when outcome audit fails, got res=%+v err=%v", res, err)
		}
	})

	t.Run("execute_approved_negative_and_positive", func(t *testing.T) {
		auditL := &mockAuditLedger{}
		act := &mockActuator{name: "approved-act"}
		hashVal := "sha256-expected"
		var hashErr error
		pipe, _ := NewExecutionPipeline(PipelineConfig{
			PolicyGate:  &mockPolicyGate{},
			AuditLedger: auditL,
			Actuators:   []kernel.Actuator{act},
			HashAction:  func(kernel.ActionProposal) (string, error) { return hashVal, hashErr },
		})

		prop := validTestProposal("p-appr", "approved-act", kernel.ActionKindNativeActuator)
		validDec := kernel.PolicyDecision{
			DecisionID: "dec-1", ApprovalID: "appr-1", TenantID: "acme", VerticalID: "secops",
			Allowed: true, ActionHash: "sha256-expected",
		}

		// Invalid proposal.
		if res, err := pipe.ExecuteApproved(ctx, op, validDec, kernel.ActionProposal{}); !errors.Is(err, kernel.ErrInvalidInput) || res.Status != kernel.ActionStatusAborted {
			t.Fatalf("expected ErrInvalidInput + Aborted, got res=%+v err=%v", res, err)
		}

		// Invalid / mismatched PolicyDecision variants.
		badDecs := []kernel.PolicyDecision{
			{DecisionID: "d1", TenantID: "acme", VerticalID: "secops", Allowed: false},
			{DecisionID: "  ", TenantID: "acme", VerticalID: "secops", Allowed: true},
			{DecisionID: "d1", TenantID: "other", VerticalID: "secops", Allowed: true},
			{DecisionID: "d1", TenantID: "acme", VerticalID: "other", Allowed: true},
		}
		for i, dec := range badDecs {
			if res, err := pipe.ExecuteApproved(ctx, op, dec, prop); !errors.Is(err, kernel.ErrDenied) || res.Status != kernel.ActionStatusDenied {
				t.Fatalf("badDec[%d]: expected ErrDenied + Denied, got res=%+v err=%v", i, res, err)
			}
		}

		// Tampered ActionHash -> ErrApprovalTampered, 0 executions.
		tamperedDec := validDec
		tamperedDec.ActionHash = "sha256-tampered"
		if res, err := pipe.ExecuteApproved(ctx, op, tamperedDec, prop); !errors.Is(err, kernel.ErrApprovalTampered) || res.Status != kernel.ActionStatusAborted {
			t.Fatalf("expected ErrApprovalTampered, got res=%+v err=%v", res, err)
		}

		// Hasher error -> ErrApprovalTampered.
		hashErr = errors.New("canonicalize failed")
		if res, err := pipe.ExecuteApproved(ctx, op, validDec, prop); !errors.Is(err, kernel.ErrApprovalTampered) || res.Status != kernel.ActionStatusAborted {
			t.Fatalf("expected ErrApprovalTampered on hash error, got res=%+v err=%v", res, err)
		}
		hashErr = nil

		// Audit intent failure -> fail-closed ErrAuditFailure, 0 executions.
		auditL.failOnKinds = map[kernel.AuditEventKind]error{kernel.AuditActionIntent: errors.New("wal corrupted")}
		if res, err := pipe.ExecuteApproved(ctx, op, validDec, prop); !errors.Is(err, kernel.ErrAuditFailure) || res.Status != kernel.ActionStatusAborted {
			t.Fatalf("expected ErrAuditFailure, got res=%+v err=%v", res, err)
		}
		if act.calls.Load() != 0 {
			t.Fatal("actuator must never execute on rejected/tampered/unaudited ExecuteApproved")
		}

		// Valid ExecuteApproved succeeds.
		auditL.failOnKinds = nil
		res, err := pipe.ExecuteApproved(ctx, op, validDec, prop)
		if err != nil || res.Status != kernel.ActionStatusSucceeded || res.ApprovalID != "appr-1" || act.calls.Load() != 1 {
			t.Fatalf("expected valid ExecuteApproved to succeed, got res=%+v err=%v calls=%d", res, err, act.calls.Load())
		}
	})
}

func TestExecuteBatchEmptySinglePartialFailureAndCtxCancel(t *testing.T) {
	op := validTestPrincipal()
	auditL := &mockAuditLedger{}
	okAct := &mockActuator{name: "ok-act"}
	ctxAct := &mockActuator{
		name: "ctx-act",
		fn: func(ctx context.Context, _ kernel.PolicyDecision, _ json.RawMessage) (json.RawMessage, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return json.RawMessage(`{"ctx":"ok"}`), nil
		},
	}
	gate := &mockPolicyGate{
		evalFn: func(_ context.Context, _ kernel.Principal, prop kernel.ActionProposal, hash string) (kernel.PolicyDecision, error) {
			if prop.Target == "denied-act" {
				return kernel.PolicyDecision{DecisionID: "d-deny", Allowed: false, Reason: "no"}, kernel.ErrDenied
			}
			return kernel.PolicyDecision{DecisionID: "d-ok", TenantID: prop.TenantID, VerticalID: prop.VerticalID, Allowed: true, ActionHash: hash}, nil
		},
	}
	pipe, err := NewExecutionPipeline(PipelineConfig{
		PolicyGate:         gate,
		AuditLedger:        auditL,
		Actuators:          []kernel.Actuator{okAct, ctxAct},
		MaxParallelActions: 8, // > total for partial-failure test -> hits workers > total branch
	})
	if err != nil {
		t.Fatal(err)
	}

	// Empty batch returns nil, nil.
	res, errs := pipe.ExecuteBatch(context.Background(), op, nil, nil, nil)
	if res != nil || errs != nil {
		t.Fatalf("expected nil, nil for empty batch, got %+v %+v", res, errs)
	}

	// Single item batch with observer callbacks and ev == nil lineage fallback.
	var starts, dones atomic.Int32
	singleProp := validTestProposal("p-single", "ok-act", kernel.ActionKindNativeActuator)
	singleProp.EventID = "ev-standalone"
	res, errs = pipe.ExecuteBatchObserved(context.Background(), op, []kernel.ActionProposal{singleProp}, nil, nil, &BatchObserver{
		OnStart: func(idx int, prop kernel.ActionProposal) {
			if idx == 0 && prop.ParentEventID == "ev-standalone" && prop.CorrelationID == "ev-standalone" {
				starts.Add(1)
			}
		},
		OnDone: func(idx int, _ kernel.ActionProposal, r kernel.ActionResult, err error, _ time.Duration) {
			if idx == 0 && err == nil && r.Status == kernel.ActionStatusSucceeded {
				dones.Add(1)
			}
		},
	})
	if len(res) != 1 || errs[0] != nil || starts.Load() != 1 || dones.Load() != 1 {
		t.Fatalf("single observed batch failed: res=%+v errs=%+v starts=%d dones=%d", res, errs, starts.Load(), dones.Load())
	}

	// Multi-branch partial failure + canceled ctx: preserves exact index correspondence.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	evNoCorr := validTestEvent("ev-nocorr")
	props := []kernel.ActionProposal{
		validTestProposal("p-0", "ok-act", kernel.ActionKindNativeActuator),
		validTestProposal("p-1", "denied-act", kernel.ActionKindNativeActuator),
		validTestProposal("p-2", "unknown-act", kernel.ActionKindNativeActuator),
		validTestProposal("p-3", "ctx-act", kernel.ActionKindNativeActuator),
	}
	res, errs = pipe.ExecuteBatch(canceledCtx, op, props, &evNoCorr, nil)
	if len(res) != 4 || len(errs) != 4 {
		t.Fatalf("expected 4 results/errs, got %d/%d", len(res), len(errs))
	}
	if errs[0] != nil || res[0].Status != kernel.ActionStatusSucceeded {
		t.Fatalf("branch 0 expected success, got res=%+v err=%v", res[0], errs[0])
	}
	if !errors.Is(errs[1], kernel.ErrDenied) || res[1].Status != kernel.ActionStatusDenied {
		t.Fatalf("branch 1 expected ErrDenied, got res=%+v err=%v", res[1], errs[1])
	}
	if !errors.Is(errs[2], kernel.ErrInvalidInput) || res[2].Status != kernel.ActionStatusFailed {
		t.Fatalf("branch 2 expected ErrInvalidInput, got res=%+v err=%v", res[2], errs[2])
	}
	if !errors.Is(errs[3], context.Canceled) || res[3].Status != kernel.ActionStatusFailed {
		t.Fatalf("branch 3 expected context.Canceled, got res=%+v err=%v", res[3], errs[3])
	}
}

// ============================================================================
// 4. DualPathRouter & Engine negative, backpressure, slow-path & lifecycle tests
// ============================================================================

func TestDualPathRouterNegativePlaybooksSessionsAndSlowPath(t *testing.T) {
	ctx := context.Background()

	// CallerPrincipalFromContext(nil) returns false.
	if _, ok := CallerPrincipalFromContext(nil); ok {
		t.Fatal("expected CallerPrincipalFromContext(nil) == false")
	}

	proj, _ := NewBoundedProjector(config.StateLimitsConfig{MaxEntities: 8, MaxRecentEvents: 8, MaxEntityBytes: 128})
	re := NewRuleEngine()
	auditL := &mockAuditLedger{}
	sink := &mockTelemetrySink{}
	pipe, _ := NewExecutionPipeline(PipelineConfig{
		PolicyGate:     &mockPolicyGate{},
		AuditLedger:    auditL,
		TelemetrySinks: []kernel.TelemetrySink{sink},
	})

	// NewDualPathRouter nil dependency checks.
	if _, err := NewDualPathRouter(nil, re, pipe); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil projector, got %v", err)
	}
	if _, err := NewDualPathRouter(proj, nil, pipe); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil rule engine, got %v", err)
	}
	if _, err := NewDualPathRouter(proj, re, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil pipeline, got %v", err)
	}

	// Projector error propagates cleanly without corrupting snapshot.
	projErr := errors.New("projector boom")
	failRouter, _ := NewDualPathRouter(&mockProjector{
		fn: func(context.Context, kernel.StateSnapshot, kernel.Event) (kernel.StateSnapshot, error) {
			return kernel.StateSnapshot{}, projErr
		},
	}, re, pipe)
	if _, _, err := failRouter.HandleFastPath(ctx, validTestEvent("e-proj")); !errors.Is(err, projErr) {
		t.Fatalf("expected projector error, got %v", err)
	}

	router, err := NewDualPathRouter(proj, re, pipe)
	if err != nil {
		t.Fatal(err)
	}

	// Invalid event fails validation.
	if _, _, err := router.HandleFastPath(ctx, kernel.Event{}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid event, got %v", err)
	}

	// Custom vertical principal is picked up by principalFor.
	customP := kernel.Principal{ID: "svc-bot", TenantID: "acme", VerticalID: "secops", Role: kernel.RoleOperator, AuthMethod: "svc"}
	router.SetVerticalPrincipal("acme", "secops", customP)
	if got := router.principalFor("acme", "secops"); got.ID != "svc-bot" {
		t.Fatalf("expected custom vertical principal svc-bot, got %+v", got)
	}

	// Register rules: one triggers CEL runtime error, one triggers missing actuator + cognitive escalation.
	_ = re.RegisterVertical("acme", "secops", []config.FastPathRuleConfig{
		{ID: "cel-err", EventKind: "bad_cel", Expression: `(1 / int(event.payload.z)) == 1`},
		{
			ID: "esc-rule", EventKind: "alert", Expression: `true`,
			ActionKind: kernel.ActionKindNativeActuator, Target: "missing-fast-act",
			ParametersTemplate: json.RawMessage(`{"op":"esc"}`),
			EscalateCognitive:  true,
		},
	})

	// RuleEngine evaluation error returns snapshot + error.
	evBadCEL := validTestEvent("e-cel")
	evBadCEL.Kind = "bad_cel"
	evBadCEL.Payload = json.RawMessage(`{"z":0}`)
	outCEL, _, err := router.HandleFastPath(ctx, evBadCEL)
	if !errors.Is(err, kernel.ErrInvalidInput) || outCEL.Snapshot.Version != 1 {
		t.Fatalf("expected ErrInvalidInput with updated snapshot, got out=%+v err=%v", outCEL, err)
	}

	// SessionID without SessionStore configured fails closed with ErrInvalidConfig.
	evWithSess := validTestEvent("e-nosess")
	evWithSess.SessionID = "sess-1"
	if _, _, err := router.HandleFastPath(ctx, evWithSess); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig when SessionID set without SessionStore, got %v", err)
	}

	// Slow-path disabled (no cognitive route): fast-path action error captured, EscalatedToSlow == false, job == nil.
	outNoCog, jobNoCog, err := router.HandleFastPath(ctx, validTestEvent("e-nocog"))
	if err != nil || outNoCog.EscalatedToSlow || jobNoCog != nil || len(outNoCog.ActionErrors) != 1 {
		t.Fatalf("expected no slow-path job and 1 fast-path action error, got out=%+v job=%+v err=%v", outNoCog, jobNoCog, err)
	}

	// Enable cognitive route then remove it with Decider == nil.
	decider := &mockDecider{}
	router.SetCognitiveRoute("acme", "secops", CognitiveRoute{Decider: decider, MaxTokens: 256})
	router.SetCognitiveRoute("acme", "secops", CognitiveRoute{Decider: nil})
	if _, jobCleared, err := router.HandleFastPath(ctx, validTestEvent("e-cleared")); err != nil || jobCleared != nil {
		t.Fatalf("expected nil job after clearing cognitive route, got job=%+v err=%v", jobCleared, err)
	}

	// HandleSlowPath with nil decider returns nil, nil.
	if res, err := router.HandleSlowPath(ctx, slowPathJob{}); res != nil || err != nil {
		t.Fatalf("expected nil, nil for nil decider job, got res=%+v err=%v", res, err)
	}

	// Re-enable cognitive route + attach PlaybookStore (both recall success and recall error handling) + SessionStore.
	sessStore := newMockSessionStore()
	sess, _ := sessStore.CreateSession(ctx, customP, kernel.CreateSessionInput{TenantID: "acme", VerticalID: "secops", Title: "Triage"})
	_, _ = sessStore.AppendTurn(ctx, customP, kernel.AppendTurnInput{SessionID: sess.SessionID, Kind: kernel.TurnKindUser, Content: "hello"})
	router.SetSessionStore(sessStore)

	pbStore := &mockPlaybookStore{
		playbooks: []kernel.Playbook{{PlaybookID: "pb-1", Title: "Reset SG", Resolution: "apply patch"}},
	}
	router.SetPlaybookStore(pbStore)

	decider.fn = func(_ context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
		return kernel.CognitiveResponse{
			Provider: "mock", Model: "m1",
			Proposals: []kernel.ActionProposal{
				validTestProposal("cog-p1", "missing-cog-act", kernel.ActionKindNativeActuator),
			},
		}, nil
	}
	router.SetCognitiveRoute("acme", "secops", CognitiveRoute{Decider: decider, MaxTokens: 128})

	evSess := validTestEvent("e-sess-ok")
	evSess.SessionID = sess.SessionID
	outEsc, jobEsc, err := router.HandleFastPath(ctx, evSess)
	if err != nil || !outEsc.EscalatedToSlow || jobEsc == nil || len(jobEsc.sessionHistory) != 1 {
		t.Fatalf("expected escalated slow-path job with 1 history turn, got out=%+v job=%+v err=%v", outEsc, jobEsc, err)
	}

	// Playbook recall succeeds; cognitive proposal fails in pipeline -> returns results + firstErr!
	cogRes, cogErr := router.HandleSlowPath(ctx, *jobEsc)
	if len(cogRes) != 1 || !errors.Is(cogErr, kernel.ErrInvalidInput) {
		t.Fatalf("expected 1 failed cognitive result + ErrInvalidInput, got res=%+v err=%v", cogRes, cogErr)
	}
	if len(decider.requests) != 1 || len(decider.requests[0].RelevantPlaybooks) != 1 || decider.requests[0].RelevantPlaybooks[0].PlaybookID != "pb-1" {
		t.Fatalf("expected recalled playbook pb-1 passed to decider, got %+v", decider.requests)
	}

	// Playbook recall error is non-fatal; SessionStore.AppendTurn error propagates cleanly.
	pbStore.searchErr = errors.New("fts5 index unavailable")
	sessStore.appendErr = kernel.ErrSessionClosed
	if _, err := router.HandleSlowPath(ctx, *jobEsc); !errors.Is(err, kernel.ErrSessionClosed) {
		t.Fatalf("expected ErrSessionClosed when assistant AppendTurn fails, got %v", err)
	}
	sessStore.appendErr = nil

	// Cognitive decider error publishes TelemetryError and returns error.
	cogBoom := errors.New("llm upstream timeout")
	decider.fn = func(context.Context, kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
		return kernel.CognitiveResponse{}, cogBoom
	}
	if _, err := router.HandleSlowPath(ctx, *jobEsc); !errors.Is(err, cogBoom) {
		t.Fatalf("expected cogBoom, got %v", err)
	}
	if sink.countKind(kernel.TelemetryError) == 0 {
		t.Fatal("expected TelemetryError on cognitive decider failure")
	}
}

func TestEngineLifecycleBackpressureSyncAsyncAndWorkerErrors(t *testing.T) {
	ctx := context.Background()

	// NewEngine nil router fails closed.
	if _, err := NewEngine(nil, EngineConfig{}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil router, got %v", err)
	}

	sink := &mockTelemetrySink{}
	auditL := &mockAuditLedger{}
	pipe, _ := NewExecutionPipeline(PipelineConfig{
		PolicyGate:     &mockPolicyGate{},
		AuditLedger:    auditL,
		TelemetrySinks: []kernel.TelemetrySink{sink},
	})
	re := NewRuleEngine()
	_ = re.RegisterVertical("acme", "secops", []config.FastPathRuleConfig{
		{ID: "esc", EventKind: "alert", Expression: `true`, EscalateCognitive: true},
	})

	// Blockers for deterministic queue-full backpressure and slow-path queue saturation.
	blockFast := make(chan struct{})
	inFast := make(chan struct{}, 4)
	blockSlow := make(chan struct{})
	inSlow := make(chan struct{}, 4)
	fastErrDone := make(chan struct{}, 1)
	fastEscDone := make(chan struct{}, 1)
	var failProjOnce atomic.Bool

	proj := &mockProjector{
		fn: func(_ context.Context, cur kernel.StateSnapshot, ev kernel.Event) (kernel.StateSnapshot, error) {
			if ev.Kind == "block_fast" {
				select {
				case inFast <- struct{}{}:
				default:
				}
				<-blockFast
			}
			if failProjOnce.CompareAndSwap(true, false) {
				select {
				case fastErrDone <- struct{}{}:
				default:
				}
				return kernel.StateSnapshot{}, errors.New("transient projector error")
			}
			next := cur.Clone()
			next.Version++
			return next, nil
		},
	}

	slowDecider := &mockDecider{
		fn: func(_ context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
			if req.Event.ID == "e-fast-to-slow" {
				select {
				case fastEscDone <- struct{}{}:
				default:
				}
				return kernel.CognitiveResponse{Provider: "mock", Model: "m1"}, nil
			}
			if req.Event.ID == "slow-block" {
				select {
				case inSlow <- struct{}{}:
				default:
				}
				<-blockSlow
			}
			return kernel.CognitiveResponse{Provider: "mock", Model: "m1"}, nil
		},
	}

	router, _ := NewDualPathRouter(proj, re, pipe)
	router.SetCognitiveRoute("acme", "secops", CognitiveRoute{Decider: slowDecider})

	engine, err := NewEngine(router, EngineConfig{FastQueueSize: 1, SlowQueueSize: 1, FastWorkers: 1, SlowWorkers: 1})
	if err != nil {
		t.Fatal(err)
	}

	// Before Start: Running()==false, Stop() is idempotent no-op, SubmitEvent returns ErrNotRunning.
	if engine.Running() {
		t.Fatal("engine should not be running before Start")
	}
	if err := engine.Stop(ctx); err != nil {
		t.Fatalf("Stop before Start must return nil, got %v", err)
	}
	if err := engine.SubmitEvent(ctx, kernel.Event{}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid event, got %v", err)
	}
	if err := engine.SubmitEvent(ctx, validTestEvent("e-before")); !errors.Is(err, kernel.ErrNotRunning) {
		t.Fatalf("expected ErrNotRunning before Start, got %v", err)
	}

	// RegisterEventSource nil fails; failing source publishes TelemetryError on Start.
	if err := engine.RegisterEventSource(nil); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for nil EventSource, got %v", err)
	}
	srcDone := make(chan struct{})
	if err := engine.RegisterEventSource(&mockEventSource{
		name: "flaky-src", tenantID: "acme", verticalID: "secops",
		startFn: func(context.Context, func(kernel.Event) error) error {
			defer close(srcDone)
			return errors.New("source socket broken")
		},
	}); err != nil {
		t.Fatal(err)
	}

	// enqueueSlowNonBlocking before Start (slowQueue == nil) must be a safe no-op.
	engine.enqueueSlowNonBlocking(ctx, slowPathJob{event: validTestEvent("e-noop")})

	// Start engine; double-Start and RegisterEventSource after Start fail with ErrAlreadyRunning.
	if err := engine.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if !engine.Running() {
		t.Fatal("expected Running() == true after Start")
	}
	if err := engine.Start(ctx); !errors.Is(err, kernel.ErrAlreadyRunning) {
		t.Fatalf("expected ErrAlreadyRunning on double Start, got %v", err)
	}
	if err := engine.RegisterEventSource(&mockEventSource{name: "late"}); !errors.Is(err, kernel.ErrAlreadyRunning) {
		t.Fatalf("expected ErrAlreadyRunning on RegisterEventSource after Start, got %v", err)
	}

	// Wait for flaky source error telemetry.
	<-srcDone

	// 1. Trigger fast-worker error telemetry path (runFastWorker err != nil) and wait for dequeue.
	failProjOnce.Store(true)
	if err := engine.SubmitEvent(ctx, validTestEvent("e-fast-err")); err != nil {
		t.Fatalf("SubmitEvent failed: %v", err)
	}
	<-fastErrDone

	// 1b. Verify async SubmitEvent -> runFastWorker -> enqueueSlowNonBlocking -> runSlowWorker.
	if err := engine.SubmitEvent(ctx, validTestEvent("e-fast-to-slow")); err != nil {
		t.Fatalf("SubmitEvent e-fast-to-slow failed: %v", err)
	}
	<-fastEscDone

	// 2. Saturate fast queue (1 worker blocked + 1 buffered item) -> next SubmitEvent hits ErrRateLimited backpressure!
	evBlockFast := validTestEvent("e-bf-1")
	evBlockFast.Kind = "block_fast"
	if err := engine.SubmitEvent(ctx, evBlockFast); err != nil {
		t.Fatalf("submit blocker event failed: %v", err)
	}
	<-inFast // worker is now actively blocked inside projector

	// Fill the 1-slot buffer.
	evBuf := validTestEvent("e-bf-2")
	evBuf.Kind = "noop"
	if err := engine.SubmitEvent(ctx, evBuf); err != nil {
		t.Fatalf("submit buffer-filling event failed: %v", err)
	}
	// Next submission MUST fail immediately with ErrRateLimited (queue full).
	if err := engine.SubmitEvent(ctx, validTestEvent("e-overflow")); !errors.Is(err, kernel.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited on full fastQueue, got %v", err)
	}
	close(blockFast)

	// 3. ProcessEventSync with waitCognitive=false routes through enqueueSlowNonBlocking and runSlowWorker,
	//    and saturating slowQueue drops cleanly without blocking fast-path and publishes TelemetryError!
	if _, _, err := engine.ProcessEventSync(ctx, validTestEvent("slow-block"), false); err != nil {
		t.Fatalf("ProcessEventSync(waitCognitive=false) failed: %v", err)
	}
	<-inSlow // slow worker is now blocked on slow-block

	// Fill the 1-slot slowQueue buffer.
	if _, _, err := engine.ProcessEventSync(ctx, validTestEvent("slow-buf"), false); err != nil {
		t.Fatalf("ProcessEventSync(waitCognitive=false) buffer fill failed: %v", err)
	}
	// Overflow slowQueue -> must NOT block and must publish TelemetryError!
	beforeErrs := sink.countKind(kernel.TelemetryError)
	if _, _, err := engine.ProcessEventSync(ctx, validTestEvent("slow-drop"), false); err != nil {
		t.Fatalf("ProcessEventSync(waitCognitive=false) overflow must not fail fast-path, got %v", err)
	}
	if sink.countKind(kernel.TelemetryError) <= beforeErrs {
		t.Fatal("expected TelemetryError when slowQueue drops overflow job")
	}

	// ProcessEventSync with no escalation (job == nil) and with fast-path error.
	evNoEsc := validTestEvent("e-noesc")
	evNoEsc.Kind = "unmatched"
	if out, cogRes, err := engine.ProcessEventSync(ctx, evNoEsc, true); err != nil || cogRes != nil || out.EscalatedToSlow {
		t.Fatalf("expected clean non-escalated sync result, got out=%+v cog=%+v err=%v", out, cogRes, err)
	}
	if _, _, err := engine.ProcessEventSync(ctx, kernel.Event{}, true); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput from ProcessEventSync on invalid event, got %v", err)
	}

	// Stop with a short timeout while slow worker is still blocked -> returns DeadlineExceeded,
	// and while stopping, SubmitEvent sees ErrShuttingDown.
	shortCtx, shortCancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer shortCancel()
	stopDone := make(chan error, 1)
	go func() {
		stopDone <- engine.Stop(shortCtx)
	}()

	// Wait briefly for stopping flag to flip, then verify SubmitEvent rejects with ErrShuttingDown or ErrNotRunning.
	deadline := time.Now().Add(time.Second)
	for !engine.stopping.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if subErr := engine.SubmitEvent(ctx, validTestEvent("e-stopping")); !errors.Is(subErr, kernel.ErrShuttingDown) && !errors.Is(subErr, kernel.ErrNotRunning) {
		t.Fatalf("expected ErrShuttingDown or ErrNotRunning during Stop, got %v", subErr)
	}

	stopErr := <-stopDone
	if !errors.Is(stopErr, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded when worker blocks past Stop timeout, got %v", stopErr)
	}
	close(blockSlow) // unblock lingering slow worker goroutine cleanly

	// Second Stop call is idempotent and returns nil.
	if err := engine.Stop(ctx); err != nil {
		t.Fatalf("idempotent second Stop must return nil, got %v", err)
	}
	if engine.Running() {
		t.Fatal("expected Running() == false after Stop")
	}
}

// ============================================================================
// 5. ScheduledEventSource negative, DailyUTC, jitter & nil-telemetry tests
// ============================================================================

func TestScheduledEventSourceNegativeDailyUTCAndJitter(t *testing.T) {
	// Metadata methods + disabled schedule filtering + empty schedules exit on ctx cancel.
	empty := NewScheduledEventSource("  ", " secops ", []config.ScheduleConfig{
		{ID: "disabled-1", Interval: 10 * time.Millisecond, Enabled: false},
	}, nil, nil)
	if empty.Name() != "vraxter-scheduler" || empty.TenantID() != kernel.DefaultTenantID || empty.VerticalID() != "secops" {
		t.Fatalf("unexpected scheduler identity: name=%q tenant=%q vertical=%q", empty.Name(), empty.TenantID(), empty.VerticalID())
	}

	emptyCtx, emptyCancel := context.WithCancel(context.Background())
	doneEmpty := make(chan error, 1)
	go func() {
		doneEmpty <- empty.Start(emptyCtx, func(kernel.Event) error { return nil })
	}()
	emptyCancel()
	select {
	case err := <-doneEmpty:
		if err != nil {
			t.Fatalf("empty scheduler Start returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("empty scheduler did not exit on ctx cancel")
	}

	// Unit tests for randomDuration.
	if d := randomDuration(0); d != 0 {
		t.Fatalf("expected 0 for max=0, got %v", d)
	}
	if d := randomDuration(-10 * time.Millisecond); d != 0 {
		t.Fatalf("expected 0 for negative max, got %v", d)
	}
	if d := randomDuration(time.Second); d < 0 || d >= time.Second {
		t.Fatalf("randomDuration out of range [0, 1s): %v", d)
	}

	// Unit tests for parseScheduleDailyMinutes.
	validSpecs := map[string]int{"00:00": 0, "08:30": 510, " 23:59 ": 1439}
	for spec, want := range validSpecs {
		got, err := parseScheduleDailyMinutes(spec)
		if err != nil || got != want {
			t.Fatalf("parseScheduleDailyMinutes(%q) = (%d, %v), want (%d, nil)", spec, got, err, want)
		}
	}
	for _, bad := range []string{"", "24:00", "12:60", "-1:00", "abc", "08"} {
		if _, err := parseScheduleDailyMinutes(bad); err == nil {
			t.Fatalf("expected error for invalid daily_utc %q", bad)
		}
	}

	// Unit tests for durationUntilNextDailyUTC: before, exact, and after today's target time.
	target0800 := 8 * 60
	beforeNow := time.Date(2026, 11, 28, 7, 30, 0, 0, time.UTC)
	if got := durationUntilNextDailyUTC(beforeNow, target0800); got != 30*time.Minute {
		t.Fatalf("before target: expected 30m, got %v", got)
	}
	exactNow := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	if got := durationUntilNextDailyUTC(exactNow, target0800); got != 24*time.Hour {
		t.Fatalf("exact target: expected 24h, got %v", got)
	}
	afterNow := time.Date(2026, 11, 28, 9, 30, 0, 0, time.UTC)
	if got := durationUntilNextDailyUTC(afterNow, target0800); got != 22*time.Hour+30*time.Minute {
		t.Fatalf("after target: expected 22h30m, got %v", got)
	}

	// Invalid daily_utc in runSchedule exits immediately without panic or hang.
	invalidDaily := NewScheduledEventSource("acme", "secops", []config.ScheduleConfig{
		{ID: "bad-daily", DailyUTC: "99:99", Enabled: true},
	}, nil, nil)
	if err := invalidDaily.Start(context.Background(), func(kernel.Event) error { return nil }); err != nil {
		t.Fatalf("invalid daily_utc scheduler returned error: %v", err)
	}

	// Valid daily_utc fires deterministically with custom clock just before 08:00 UTC,
	// AND then cancels cleanly waiting for next day's tick!
	var clockCall atomic.Int32
	dailyClock := func() time.Time {
		if clockCall.Add(1) == 1 {
			return time.Date(2026, 11, 28, 7, 59, 59, int(985*time.Millisecond), time.UTC)
		}
		return time.Date(2026, 11, 28, 8, 0, 1, 0, time.UTC)
	}
	dailySrc := NewScheduledEventSource("acme", "secops", []config.ScheduleConfig{
		{ID: "morning-brief", DailyUTC: "08:00", Enabled: true},
	}, nil, dailyClock)

	dailyCtx, dailyCancel := context.WithCancel(context.Background())
	fired := make(chan kernel.Event, 1)
	dailyDone := make(chan error, 1)
	go func() {
		dailyDone <- dailySrc.Start(dailyCtx, func(ev kernel.Event) error {
			select {
			case fired <- ev:
			default:
			}
			return nil
		})
	}()
	select {
	case ev := <-fired:
		if ev.Kind != ScheduleEventKind || ev.Metadata["schedule_id"] != "morning-brief" {
			t.Fatalf("unexpected daily tick event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("daily_utc schedule did not fire")
	}
	dailyCancel()
	if err := <-dailyDone; err != nil {
		t.Fatalf("daily_utc scheduler failed on cancel: %v", err)
	}

	// Jitter > 0 completion path (default emit without overlapRun) + overlap with nil telemetry sink.
	jitterSrc := NewScheduledEventSource("acme", "secops", []config.ScheduleConfig{
		{ID: "jitter-ok", Interval: 10 * time.Millisecond, Jitter: 2 * time.Millisecond, Enabled: true},
	}, nil, nil)
	jCtx, jCancel := context.WithCancel(context.Background())
	jFired := make(chan struct{}, 1)
	jDone := make(chan error, 1)
	go func() {
		jDone <- jitterSrc.Start(jCtx, func(kernel.Event) error {
			select {
			case jFired <- struct{}{}:
			default:
			}
			return nil
		})
	}()
	select {
	case <-jFired:
	case <-time.After(2 * time.Second):
		t.Fatal("jittered schedule never emitted")
	}
	jCancel()
	<-jDone

	// Jitter > 0 cancel during long jitter delay + overlap skip with nil telemetry sink.
	longJitter := NewScheduledEventSource("acme", "secops", []config.ScheduleConfig{
		{ID: "jitter-cancel", Interval: 5 * time.Millisecond, Jitter: time.Hour, Enabled: true},
	}, nil, nil)
	ljCtx, ljCancel := context.WithCancel(context.Background())
	ljDone := make(chan error, 1)
	var emittedDuringCancel atomic.Int32
	go func() {
		ljDone <- longJitter.Start(ljCtx, func(kernel.Event) error {
			emittedDuringCancel.Add(1)
			return nil
		})
	}()
	// Wait >2 intervals so first tick enters long jitter AND second tick hits overlap guard with telemetry==nil!
	time.Sleep(25 * time.Millisecond)
	ljCancel()
	select {
	case err := <-ljDone:
		if err != nil {
			t.Fatalf("jitter cancel returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not cancel cleanly during jitter sleep")
	}
	if emittedDuringCancel.Load() != 0 {
		t.Fatalf("expected 0 emissions when canceled during 5s jitter, got %d", emittedDuringCancel.Load())
	}
}

// ============================================================================
// 6. ArtifactWriter negative, traversal, mediaType & FS error tests
// ============================================================================

func TestArtifactWriterNegativeBoundaryAndFSErrors(t *testing.T) {
	ctx := context.Background()
	auditL := &mockAuditLedger{}
	dir := t.TempDir()

	// Config validation: empty BaseDir & nil AuditLedger fail closed.
	if _, err := NewArtifactWriter(ArtifactWriterConfig{BaseDir: "   ", Audit: auditL}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for empty BaseDir, got %v", err)
	}
	if _, err := NewArtifactWriter(ArtifactWriterConfig{BaseDir: dir, Audit: nil}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil AuditLedger, got %v", err)
	}

	fixedClock := func() time.Time { return time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC) }
	w, err := NewArtifactWriter(ArtifactWriterConfig{
		BaseDir: dir,
		Audit:   auditL,
		Clock:   fixedClock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if w.maxArtifactBytes != defaultMaxArtifactBytes || w.maxSessionBytes != defaultMaxSessionBytes {
		t.Fatalf("expected default quotas, got art=%d sess=%d", w.maxArtifactBytes, w.maxSessionBytes)
	}

	op := validTestPrincipal()

	// Invalid principal rejected.
	if _, err := w.Emit(ctx, kernel.Principal{}, "sess-1", "c1", kernel.ArtifactSpec{Filename: "a.txt", Content: "hi"}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for empty principal, got %v", err)
	}

	// Invalid sessionID traversal / empty / forbidden characters rejected.
	for _, badSess := range []string{"", "   ", "../evil", `a\b`, "a/b", "C:sess", "bad\x00id"} {
		if _, err := w.Emit(ctx, op, badSess, "c1", kernel.ArtifactSpec{Filename: "a.txt", Content: "hi"}); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for bad sessionID %q, got %v", badSess, err)
		}
	}

	// Filename boundary cases: empty, oversized (>128 chars), disallowed characters.
	badNames := []string{"", "   ", strings.Repeat("a", 129), "bad name.txt", "evil$1.tf", "patch;rm.tf", "report@.md"}
	for _, name := range badNames {
		if _, err := w.Emit(ctx, op, "sess-1", "c1", kernel.ArtifactSpec{Filename: name, Content: "x"}); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for bad filename %q, got %v", name, err)
		}
	}

	// Unsafe filename when AuditLedger ALSO fails -> joined ErrInvalidInput + ErrAuditFailure!
	failAudit := &mockAuditLedger{failAll: errors.New("audit unavailable")}
	wFailAudit, _ := NewArtifactWriter(ArtifactWriterConfig{BaseDir: dir, Audit: failAudit})
	if _, err := wFailAudit.Emit(ctx, op, "sess-1", "c1", kernel.ArtifactSpec{Filename: "../escape.tf", Content: "x"}); !errors.Is(err, kernel.ErrInvalidInput) || !errors.Is(err, kernel.ErrAuditFailure) {
		t.Fatalf("expected joined ErrInvalidInput+ErrAuditFailure, got %v", err)
	}

	// MediaType empty/whitespace falls back to "text/plain; charset=utf-8" and custom Clock is used.
	out, err := w.Emit(ctx, op, "sess-media", "c1", kernel.ArtifactSpec{
		Filename:  "notes.txt",
		MediaType: "   ",
		Content:   "hello world",
	})
	if err != nil {
		t.Fatalf("Emit with empty MediaType failed: %v", err)
	}
	if out.MediaType != "text/plain; charset=utf-8" || !out.CreatedAt.Equal(fixedClock()) {
		t.Fatalf("expected default mediaType and fixed clock timestamp, got %+v", out)
	}

	// NewArtifactWriter fails closed when BaseDir is an existing regular file.
	blockingFile := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blockingFile, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewArtifactWriter(ArtifactWriterConfig{BaseDir: blockingFile, Audit: auditL, MaxSessionBytes: 10}); err == nil {
		t.Fatal("expected NewArtifactWriter error when BaseDir is a regular file")
	}
	// os.MkdirAll failure during Emit (tenant path blocked by regular file) refunds quota cleanly.
	mkDirRoot := t.TempDir()
	wBadDir, err := NewArtifactWriter(ArtifactWriterConfig{BaseDir: mkDirRoot, Audit: auditL, MaxSessionBytes: 10})
	if err != nil {
		t.Fatalf("NewArtifactWriter(mkDirRoot): %v", err)
	}
	if err := os.WriteFile(filepath.Join(mkDirRoot, "acme"), []byte("blocker"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := wBadDir.Emit(ctx, op, "sess-mkdir", "c1", kernel.ArtifactSpec{Filename: "a.txt", Content: "123456"}); err == nil {
		t.Fatal("expected MkdirAll error when tenant path is a regular file")
	}
	if wBadDir.sessionBytes["acme|secops|sess-mkdir"] != 0 {
		t.Fatalf("expected quota refunded to 0 after MkdirAll failure, got %d", wBadDir.sessionBytes["acme|secops|sess-mkdir"])
	}

	// os.WriteFile failure (target filename is an existing directory) refunds quota cleanly.
	collisionDir := filepath.Join(dir, "acme", "secops", "sess-writefail", "dir_collision.txt")
	if err := os.MkdirAll(collisionDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Emit(ctx, op, "sess-writefail", "c1", kernel.ArtifactSpec{Filename: "dir_collision.txt", Content: "payload"}); err == nil {
		t.Fatal("expected WriteFile error when target path is a directory")
	}
	if w.sessionBytes["acme|secops|sess-writefail"] != 0 {
		t.Fatalf("expected quota refunded to 0 after WriteFile failure, got %d", w.sessionBytes["acme|secops|sess-writefail"])
	}
}
