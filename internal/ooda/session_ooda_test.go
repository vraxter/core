package ooda_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vraxter/core/internal/audit"
	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/ooda"
	"github.com/vraxter/core/internal/policy"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type recordingDecider struct {
	mu       sync.Mutex
	requests []kernel.CognitiveRequest
}

func (d *recordingDecider) Decide(_ context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	d.mu.Lock()
	d.requests = append(d.requests, req)
	d.mu.Unlock()
	return kernel.CognitiveResponse{
		Provider: "mock-llm",
		Model:    "deterministic-test",
		Proposals: []kernel.ActionProposal{
			{
				ProposalID: "cog-prop-1",
				TenantID:   req.TenantID,
				VerticalID: req.VerticalID,
				EventID:    req.Event.ID,
				Origin:     kernel.OriginCognitive,
				ActionKind: kernel.ActionKindNativeActuator,
				Target:     "noop-act",
				Parameters: json.RawMessage(`{"action":"acknowledged"}`),
			},
		},
	}, nil
}

type noopActuator struct{}

func (noopActuator) Name() string { return "noop-act" }
func (noopActuator) Execute(_ context.Context, dec kernel.PolicyDecision, _ json.RawMessage) (json.RawMessage, error) {
	if !dec.Allowed {
		return nil, kernel.ErrDenied
	}
	return json.RawMessage(`{"done":true}`), nil
}

func TestOODASessionMultiEngineerAttributionAndAssistantPersistence(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	db, err := storage.Open(ctx, filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	salt, _ := db.LoadOrInitSalt(ctx)
	kr, _ := crypto.NewKeyRing(masterKey, salt)
	defer kr.Close()
	aead, _ := kr.DBFieldAEAD()
	fc, _ := storage.NewFieldCipher(aead, 1)
	approvalStore, _ := storage.NewApprovalStore(db, fc)
	redactor := audit.NewRedactor()
	sessionStore, _ := storage.NewSessionStore(storage.SessionStoreConfig{
		DB: db, Cipher: fc, Redact: redactor.RedactString,
	})
	jsonlSink, _ := audit.OpenJSONLSink(filepath.Join(dir, "audit.jsonl"), 4<<20, 3)
	ledger, _ := audit.NewLedger(ctx, db, jsonlSink, kr.AuditSigningKey(), redactor)
	defer ledger.Close()

	hitlMgr, _ := policy.NewHITLManager(approvalStore, nil)
	gate := policy.NewGate(policy.GateConfig{HITL: hitlMgr, Limiter: policy.NewLimiter(nil)})
	cfg := config.VerticalConfig{
		TenantID: "acme", VerticalID: "war-room",
		StateLimits: config.StateLimitsConfig{MaxEntities: 32, MaxRecentEvents: 32, MaxEntityBytes: 1024},
		FastPathRules: []config.FastPathRuleConfig{
			{ID: "escalate-session", EventKind: "investigate", Expression: `true`, EscalateCognitive: true},
		},
		Security: config.SecurityConfig{
			AirgapMode: true,
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{
						ID:           "allow-noop",
						Effect:       kernel.EffectAllow,
						AllowedRoles: []kernel.Role{kernel.RoleOperator},
						ActionKinds:  []kernel.ActionKind{kernel.ActionKindNativeActuator},
						Targets:      []string{"noop-act"},
					},
				},
			},
		},
	}
	cfg.Normalize()
	if err := gate.RegisterVertical(cfg); err != nil {
		t.Fatal(err)
	}

	projector, _ := ooda.NewBoundedProjector(cfg.StateLimits)
	rules := ooda.NewRuleEngine()
	_ = rules.RegisterVertical("acme", "war-room", cfg.FastPathRules)
	pipe, _ := ooda.NewExecutionPipeline(ooda.PipelineConfig{
		PolicyGate: gate, AuditLedger: ledger, Actuators: []kernel.Actuator{noopActuator{}},
		HashAction: policy.ComputeActionHash, AttachEvalContext: policy.WithEvalContext,
	})
	router, _ := ooda.NewDualPathRouter(projector, rules, pipe)
	router.SetSessionStore(sessionStore)
	decider := &recordingDecider{}
	router.SetCognitiveRoute("acme", "war-room", ooda.CognitiveRoute{Decider: decider, MaxTokens: 512})
	engine, _ := ooda.NewEngine(router, ooda.EngineConfig{})

	alice := kernel.Principal{ID: "uid:1000", TenantID: "acme", VerticalID: "war-room", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	bob := kernel.Principal{ID: "uid:1001", TenantID: "acme", VerticalID: "war-room", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}
	mallory := kernel.Principal{ID: "uid:9999", TenantID: "acme", VerticalID: "war-room", Role: kernel.RoleOperator, AuthMethod: "uds_peercred"}

	sess, err := sessionStore.CreateSession(ctx, alice, kernel.CreateSessionInput{TenantID: "acme", VerticalID: "war-room", Title: "Shared Triage"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sessionStore.ShareSession(ctx, alice, kernel.ShareSessionInput{
		SessionID: sess.SessionID, TargetPrincipal: bob.ID, AccessLevel: kernel.SessionAccessCollaborator,
	}); err != nil {
		t.Fatal(err)
	}
	_, _ = sessionStore.AppendTurn(ctx, alice, kernel.AppendTurnInput{SessionID: sess.SessionID, Kind: kernel.TurnKindUser, Content: "Observed suspicious egress on prod-01"})
	_, _ = sessionStore.AppendTurn(ctx, bob, kernel.AppendTurnInput{SessionID: sess.SessionID, Kind: kernel.TurnKindHandoff, Content: "Confirmed lateral movement from bastion-02"})

	// 1. Unauthorized caller referencing SessionID MUST be blocked fail-closed (LLM never invoked!).
	unauthCtx := ooda.WithCallerPrincipal(ctx, mallory)
	if _, _, err := engine.ProcessEventSync(unauthCtx, kernel.Event{
		ID: "ev-mallory", TenantID: "acme", VerticalID: "war-room", SessionID: sess.SessionID,
		Source: "cli", Kind: "investigate", Timestamp: time.Now().UTC(), Payload: json.RawMessage(`{}`),
	}, true); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("uninvited caller with SessionID must fail with ErrPermissionDenied, got %v", err)
	}
	if len(decider.requests) != 0 {
		t.Fatal("LLM should never have been invoked for unauthorized session caller")
	}

	// 2. Authorized collaborator bob triggers cognitive escalation -> receives attributed turns and saves assistant reply!
	bobCtx := ooda.WithCallerPrincipal(ctx, bob)
	_, cogRes, err := engine.ProcessEventSync(bobCtx, kernel.Event{
		ID: "ev-bob-1", TenantID: "acme", VerticalID: "war-room", SessionID: sess.SessionID,
		Source: "cli", Kind: "investigate", Timestamp: time.Now().UTC(), Payload: json.RawMessage(`{"step":1}`),
	}, true)
	if err != nil || len(cogRes) != 1 || cogRes[0].Status != kernel.ActionStatusSucceeded {
		t.Fatalf("collaborator cognitive session cycle failed: res=%+v err=%v", cogRes, err)
	}

	if len(decider.requests) != 1 || decider.requests[0].SessionID != sess.SessionID {
		t.Fatalf("expected 1 cognitive request with session_id=%s, got %+v", sess.SessionID, decider.requests)
	}
	hist := decider.requests[0].SessionHistory
	wantAlice := "[uid:1000 (user)]: Observed suspicious egress on prod-01"
	wantBob := "[uid:1001 (handoff)]: Confirmed lateral movement from bastion-02"
	if !slices.Contains(hist, wantAlice) || !slices.Contains(hist, wantBob) {
		t.Fatalf("missing multi-engineer turn attribution in CognitiveRequest.SessionHistory: %v", hist)
	}

	// Verify LLM response was persisted as an assistant turn inside the same session!
	updated, err := sessionStore.GetSession(ctx, alice, sess.SessionID, 10)
	if err != nil || len(updated.Turns) != 3 {
		t.Fatalf("expected 3 turns (user + handoff + assistant), got %d (err=%v)", len(updated.Turns), err)
	}
	last := updated.Turns[2]
	if last.Kind != kernel.TurnKindAssistant || last.AuthorPrincipal != "assistant" || !strings.Contains(last.Content, "noop-act") {
		t.Fatalf("unexpected persisted assistant turn: %+v", last)
	}
}
