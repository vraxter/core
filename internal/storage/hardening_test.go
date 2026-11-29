package storage

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

func TestHardeningAADTableDiscriminatorKeyVersionAndDelimiter(t *testing.T) {
	ctx := context.Background()
	db, fc, _ := newWhiteboxTestStorage(t)

	// 1. FieldCipher.EncryptWithAAD binds keyVersion into GCM AAD.
	ct, ver, err := fc.EncryptWithAAD([]byte("custom|scope"), []byte("secret-data"))
	if err != nil || ver != 1 {
		t.Fatalf("EncryptWithAAD: ver=%d err=%v", ver, err)
	}
	if _, err := fc.DecryptWithAAD([]byte("custom|scope"), ver+1, ct); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("DecryptWithAAD with wrong keyVersion must fail with ErrCryptoFailure, got %v", err)
	}

	// 2. SessionStore vs PlanStore AAD table discriminator prevents cross-table ciphertext transplant.
	sessStore, err := NewSessionStore(SessionStoreConfig{DB: db, Cipher: fc})
	if err != nil {
		t.Fatal(err)
	}
	planStore, err := NewPlanStore(db, fc, nil)
	if err != nil {
		t.Fatal(err)
	}
	op := kernel.Principal{ID: "alice", TenantID: "acme", VerticalID: "secops", Role: kernel.RoleOperator, AuthMethod: "mtls"}
	sess, err := sessStore.CreateSession(ctx, op, kernel.CreateSessionInput{TenantID: "acme", VerticalID: "secops", Title: "t"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sessStore.AppendTurn(ctx, op, kernel.AppendTurnInput{
		SessionID: sess.SessionID, Kind: kernel.TurnKindUser, Content: "turn-one",
	}); err != nil {
		t.Fatal(err)
	}
	// Save a plan with numeric ID "1" matching turn_seq=1.
	plan := kernel.ExecutionPlan{
		PlanID:     "1",
		TenantID:   "acme",
		VerticalID: "secops",
		SessionID:  sess.SessionID,
		TurnSeq:    1,
		Steps:      []kernel.PlannedStep{{StepIndex: 1, Kind: kernel.ActionKindNativeActuator, Target: "noop"}},
	}
	if err := planStore.SavePlan(ctx, op, plan); err != nil {
		t.Fatal(err)
	}
	var planCT []byte
	if err := db.SQL().QueryRowContext(ctx, `SELECT plan_ciphertext FROM execution_plans WHERE plan_id = '1'`).Scan(&planCT); err != nil {
		t.Fatal(err)
	}
	// Transplant plan ciphertext into session_turns row with identical tenant|vertical|session|1!
	if _, err := db.SQL().ExecContext(ctx, `UPDATE session_turns SET content_ciphertext = ? WHERE session_id = ? AND turn_seq = 1`, planCT, sess.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := sessStore.GetSession(ctx, op, sess.SessionID, 10); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("cross-table ciphertext transplant must fail AAD authentication, got %v", err)
	}

	// 3. Reject '|' delimiter across IDs.
	if _, err := sessStore.AppendTurn(ctx, op, kernel.AppendTurnInput{
		SessionID: "bad|sess", Kind: kernel.TurnKindUser, Content: "x",
	}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("session_id with '|' expected ErrInvalidInput, got %v", err)
	}
	badPlan := plan
	badPlan.PlanID = "bad|plan"
	if err := planStore.SavePlan(ctx, op, badPlan); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("plan_id with '|' expected ErrInvalidInput, got %v", err)
	}
	if _, err := planStore.GetPlan(ctx, op, sess.SessionID, "bad|plan"); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("GetPlan with '|' expected ErrInvalidInput, got %v", err)
	}
	if _, err := planStore.ResolvePlan(ctx, op, sess.SessionID, "bad|plan", true); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("ResolvePlan with '|' expected ErrInvalidInput, got %v", err)
	}

	topo, err := NewTopologyStore(ctx, db, fc, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := topo.UpsertSnapshot(ctx, kernel.TopologySnapshot{
		TenantID: "acme", VerticalID: "secops",
		Nodes: []kernel.AssetNode{{NodeID: "bad|node", Kind: "sg", Attributes: json.RawMessage(`{}`)}},
	}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("node_id with '|' expected ErrInvalidInput, got %v", err)
	}

	// 4. PlanStore plaintext status tamper detection.
	if _, err := db.SQL().ExecContext(ctx, `UPDATE execution_plans SET status = 'approved' WHERE plan_id = '1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := planStore.GetPlan(ctx, op, sess.SessionID, "1"); !errors.Is(err, kernel.ErrPlanTampered) {
		t.Fatalf("tampered execution_plans.status must return ErrPlanTampered, got %v", err)
	}

	// 5. ApprovalStore AAD binds tenant_id and vertical_id (direct scope tamper fails decryption).
	appStore, err := NewApprovalStore(db, fc)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := appStore.Create(ctx, kernel.ApprovalTicket{
		ApprovalID: "apr-aad-1", TenantID: "acme", VerticalID: "secops",
		DecisionID: "d-1", ActionHash: "abc", Nonce: "nonce-1",
		State: kernel.ApprovalStatePending, RequestedBy: "alice",
		CreatedAt: now, ExpiresAt: now.Add(time.Minute),
		Proposal: kernel.ActionProposal{
			ProposalID: "p-1", TenantID: "acme", VerticalID: "secops",
			Origin: kernel.OriginFastPath, ActionKind: kernel.ActionKindNativeActuator, Target: "act",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE approvals SET tenant_id = 'rival' WHERE approval_id = 'apr-aad-1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := appStore.Get(ctx, "rival", "secops", "apr-aad-1"); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("cross-tenant approvals row tamper must fail AEAD auth, got %v", err)
	}
}
