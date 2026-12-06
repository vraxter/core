package adversarial_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

type spyOpsActuator struct {
	name  string
	count atomic.Int32
}

func (a *spyOpsActuator) Name() string { return a.name }
func (a *spyOpsActuator) Execute(_ context.Context, _ kernel.PolicyDecision, _ json.RawMessage) (json.RawMessage, error) {
	a.count.Add(1)
	return json.RawMessage(`{"executed":true}`), nil
}

type spyOpsDecider struct {
	mu               sync.Mutex
	calls            int
	seenPlaybooks    []kernel.Playbook
	emitTraversalArt bool
}

func (d *spyOpsDecider) Decide(_ context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls++
	d.seenPlaybooks = append([]kernel.Playbook(nil), req.RelevantPlaybooks...)

	if d.emitTraversalArt {
		return kernel.CognitiveResponse{
			Provider:         "local-vllm",
			Model:            "qwen-7b",
			AssistantMessage: "Attempting unsafe artifact write",
			Artifacts: []kernel.ArtifactSpec{
				{Filename: "../../etc/passwd", MediaType: "text/plain", Content: "root:x:0:0"},
			},
			Usage: kernel.TokenUsage{PromptTokens: 20, CompletionTokens: 10, TotalTokens: 30},
		}, nil
	}
	return kernel.CognitiveResponse{
		Provider:         "local-vllm",
		Model:            "qwen-7b",
		AssistantMessage: "Generated OpenTofu patch based on verified episodic playbook.",
		Artifacts: []kernel.ArtifactSpec{
			{
				Filename:    "fix_sg_edge_01.tf",
				MediaType:   "text/x-hcl",
				Content:     "resource \"aws_security_group_rule\" \"restrict_edge\" {\n  cidr_blocks = [\"10.20.0.0/16\"]\n}\n",
				Description: "Restricts drifted sg-edge-01 back to private CIDR",
			},
		},
		Usage: kernel.TokenUsage{PromptTokens: 40, CompletionTokens: 25, TotalTokens: 65},
	}, nil
}

func TestAdversarialE2EOperationalCapabilitiesAllFourBlocks(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	driftAct := &spyOpsActuator{name: "lock-drifted-sg"}
	schedAct := &spyOpsActuator{name: "proactive-audit"}
	decider := &spyOpsDecider{}

	cfg := config.VerticalConfig{
		TenantID:    "acme",
		VerticalID:  "secops",
		OODA:        config.OODAConfig{MaxParallelActions: 4},
		StateLimits: config.StateLimitsConfig{MaxEntities: 64, MaxRecentEvents: 64, MaxEntityBytes: 2048},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel: 5_000_000, MaxMemoryPages: 64, Timeout: 5 * time.Second,
			MaxDiskBytes: 1 << 20, MaxFiles: 16, MaxFileBytes: 256 << 10,
			MaxStdoutBytes: 64 << 10, MaxStderrBytes: 16 << 10,
		},
		Cognitive:   config.CognitiveConfig{Enabled: false},
		FastPathRules: []config.FastPathRuleConfig{
			{
				ID:                 "cel-drifted-public-sg",
				EventKind:          "topology.check",
				Expression:         `has_drifted(event.payload.node_id) && is_public(event.payload.node_id)`,
				ActionKind:         kernel.ActionKindNativeActuator,
				Target:             "lock-drifted-sg",
				ParametersTemplate: json.RawMessage(`{"action":"lock"}`),
				Priority:           100,
			},
			{
				ID:                 "cel-proactive-schedule-guard",
				EventKind:          "schedule.tick",
				Expression:         `event.payload.schedule_id == "guard-drift-audit"`,
				ActionKind:         kernel.ActionKindNativeActuator,
				Target:             "proactive-audit",
				ParametersTemplate: json.RawMessage(`{"action":"audit"}`),
				Priority:           90,
			},
		},
		Schedules: []config.ScheduleConfig{
			{
				ID:               "guard-drift-audit",
				Interval:         35 * time.Millisecond,
				PromptOrRuleHint: "audit-public-sg",
				Enabled:          true,
			},
		},
		Security: config.SecurityConfig{
			AirgapMode: true,
			Network:    config.NetworkAllowlistConfig{DefaultMode: kernel.NetworkModeNone},
			Crypto:     config.CryptoConfig{AuditMaxFileBytes: 4 << 20, AuditMaxBackups: 5},
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
				Rules: []config.PolicyRuleConfig{
					{
						ID:           "allow-ops-actuators",
						Effect:       kernel.EffectAllow,
						AllowedRoles: []kernel.Role{kernel.RoleOperator, kernel.RoleSecurityAdmin},
						ActionKinds:  []kernel.ActionKind{kernel.ActionKindNativeActuator},
						Targets:      []string{"lock-drifted-sg", "proactive-audit"},
					},
				},
			},
			RBAC: config.RBACConfig{
				Bindings: []config.RoleBinding{
					{PrincipalID: "alice", TenantID: "acme", VerticalID: "secops", Role: kernel.RoleOperator},
				},
			},
		},
	}

	k, err := runtime.NewBuilder(
		runtime.WithVerticalConfig(cfg),
		runtime.WithStorageDir(dir),
		runtime.WithMasterKey(masterKey),
		runtime.WithCustomDecider(decider),
		runtime.WithActuator(driftAct),
		runtime.WithActuator(schedAct),
	).Build(ctx)
	if err != nil {
		t.Fatalf("Builder.Build: %v", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = k.Stop(stopCtx)
	}()

	// -------------------------------------------------------------------------
	// BLOCK 1: Live Topology Drift + <1ms CEL Fast-Path (0 LLM tokens) + Blast Radius
	// -------------------------------------------------------------------------
	baseSnap := kernel.TopologySnapshot{
		TenantID: "acme", VerticalID: "secops",
		Nodes: []kernel.AssetNode{
			{NodeID: "sg-edge-01", Kind: "sg", Attributes: json.RawMessage(`{"cidr":"10.20.0.0/16"}`), ExposedPublic: false},
			{NodeID: "api-gw", Kind: "endpoint", Attributes: json.RawMessage(`{"tls":"1.3"}`), ExposedPublic: false},
			{NodeID: "payments-db", Kind: "bucket", Attributes: json.RawMessage(`{"tier":"pci"}`), ExposedPublic: false},
		},
		Edges: []kernel.AssetEdge{
			{SrcNodeID: "sg-edge-01", Relation: "protects", DstNodeID: "api-gw"},
			{SrcNodeID: "api-gw", Relation: "connects", DstNodeID: "payments-db"},
		},
	}
	if _, err := k.UpsertTopologySnapshot(ctx, baseSnap); err != nil {
		t.Fatalf("baseline UpsertTopologySnapshot: %v", err)
	}
	driftedSnap := baseSnap
	driftedSnap.Nodes = append([]kernel.AssetNode(nil), baseSnap.Nodes...)
	driftedSnap.Nodes[0] = kernel.AssetNode{
		NodeID: "sg-edge-01", Kind: "sg",
		Attributes: json.RawMessage(`{"cidr":"0.0.0.0/0"}`), ExposedPublic: true,
	}
	delta, err := k.UpsertTopologySnapshot(ctx, driftedSnap)
	if err != nil || len(delta.Modified) != 1 || delta.Modified[0].NodeID != "sg-edge-01" {
		t.Fatalf("expected sg-edge-01 drift delta, got delta=%+v err=%v", delta, err)
	}

	evStart := time.Now()
	fpOut, slowResults, err := k.ProcessEventSync(ctx, kernel.Event{
		ID: "ev-drift-1", TenantID: "acme", VerticalID: "secops", Source: "discovery",
		Kind: "topology.check", Timestamp: time.Now().UTC(),
		Payload: json.RawMessage(`{"node_id":"sg-edge-01"}`),
	}, false)
	if err != nil {
		t.Fatalf("ProcessEventSync drift event failed: %v", err)
	}
	if len(fpOut.MatchedRuleIDs) != 1 || fpOut.MatchedRuleIDs[0] != "cel-drifted-public-sg" ||
		len(fpOut.ActionResults) != 1 || fpOut.ActionResults[0].Status != kernel.ActionStatusSucceeded ||
		len(slowResults) != 0 || driftAct.count.Load() != 1 {
		t.Fatalf("expected Fast-Path CEL drift trigger, got matched=%v fpResults=%+v slow=%+v calls=%d", fpOut.MatchedRuleIDs, fpOut.ActionResults, slowResults, driftAct.count.Load())
	}
	if decider.calls != 0 {
		t.Fatalf("expected 0 LLM calls on Fast-Path topology CEL trigger, got %d", decider.calls)
	}
	_ = evStart

	br, err := k.QueryBlastRadius(ctx, "acme", "secops", "sg-edge-01", 2)
	if err != nil || len(br.Nodes) != 3 || br.DepthByNode["payments-db"] != 2 {
		t.Fatalf("unexpected QueryBlastRadius result: br=%+v err=%v", br, err)
	}

	// -------------------------------------------------------------------------
	// BLOCK 2: Promote Closed Session -> FTS5 Top-3 Auto-Recall + Tenant Isolation
	// -------------------------------------------------------------------------
	alice := kernel.Principal{ID: "alice", TenantID: "acme", VerticalID: "secops", Role: kernel.RoleOperator, AuthMethod: "mtls"}
	sess1, err := k.CreateSession(ctx, alice, kernel.CreateSessionInput{
		TenantID: "acme", VerticalID: "secops", Title: "Incident sg-edge-01 public exposure",
	})
	if err != nil {
		t.Fatalf("CreateSession #1: %v", err)
	}
	if _, err := k.AppendSessionTurn(ctx, alice, kernel.AppendTurnInput{
		SessionID: sess1.SessionID, Kind: kernel.TurnKindUser, Content: "sg-edge-01 opened 0.0.0.0/0 affecting payments-db",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.AppendSessionTurn(ctx, alice, kernel.AppendTurnInput{
		SessionID: sess1.SessionID, Kind: kernel.TurnKindAssistant, AuthorOverride: "assistant",
		Content: "Restricted sg-edge-01 ingress back to 10.20.0.0/16 via OpenTofu patch",
	}); err != nil {
		t.Fatal(err)
	}

	// Promoting an OPEN session MUST be rejected fail-closed!
	if _, err := k.PromoteSessionToPlaybook(ctx, alice, kernel.PromoteSessionInput{
		SessionID: sess1.SessionID, Title: "sg-edge-01 public exposure runbook", Tags: []string{"sg", "edge", "opentofu"},
	}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput promoting open session, got: %v", err)
	}

	if _, err := k.CloseSession(ctx, alice, sess1.SessionID); err != nil {
		t.Fatalf("CloseSession #1: %v", err)
	}
	pb, err := k.PromoteSessionToPlaybook(ctx, alice, kernel.PromoteSessionInput{
		SessionID: sess1.SessionID, Title: "sg-edge-01 public exposure runbook", Tags: []string{"sg", "edge", "opentofu"},
	})
	if err != nil || pb.SourceSessionID != sess1.SessionID {
		t.Fatalf("PromoteSessionToPlaybook failed: pb=%+v err=%v", pb, err)
	}

	// Cross-tenant isolation check on FTS5 SearchPlaybooks.
	if rivalHits, err := k.SearchPlaybooks(ctx, "rival", "secops", "sg-edge-01", 3); err != nil || len(rivalHits) != 0 {
		t.Fatalf("TENANT LEAK: rival saw acme playbooks: hits=%+v err=%v", rivalHits, err)
	}

	// -------------------------------------------------------------------------
	// BLOCK 4 (+ Block 2 auto-recall): ConverseStream recalls Playbook & emits .tf Artifact
	// -------------------------------------------------------------------------
	sess2, err := k.CreateSession(ctx, alice, kernel.CreateSessionInput{
		TenantID: "acme", VerticalID: "secops", Title: "Follow-up sg-edge-01 investigation",
	})
	if err != nil {
		t.Fatalf("CreateSession #2: %v", err)
	}
	convResp, err := k.ConverseStream(ctx, kernel.ConverseRequest{
		SessionID: sess2.SessionID,
		Principal: alice,
		Message:   "Investigate sg-edge-01 public exposure and emit an opentofu patch",
	}, nil)
	if err != nil {
		t.Fatalf("ConverseStream failed: %v", err)
	}
	if len(decider.seenPlaybooks) != 1 || decider.seenPlaybooks[0].PlaybookID != pb.PlaybookID {
		t.Fatalf("expected promoted playbook auto-recalled into CognitiveRequest, got: %+v", decider.seenPlaybooks)
	}
	if len(convResp.Artifacts) != 1 || convResp.Artifacts[0].Filename != "fix_sg_edge_01.tf" {
		t.Fatalf("expected 1 emitted .tf artifact, got: %+v", convResp.Artifacts)
	}
	tfBytes, err := os.ReadFile(convResp.Artifacts[0].StoragePath)
	if err != nil {
		t.Fatalf("read emitted .tf artifact: %v", err)
	}
	sum := sha256.Sum256(tfBytes)
	if hex.EncodeToString(sum[:]) != convResp.Artifacts[0].SHA256 {
		t.Fatalf("emitted .tf SHA-256 mismatch")
	}
	artAudit, err := k.QueryAudit(ctx, kernel.AuditFilter{TenantID: "acme", VerticalID: "secops", Kind: kernel.AuditArtifactEmitted})
	if err != nil || len(artAudit) != 1 || !strings.Contains(string(artAudit[0].Payload), convResp.Artifacts[0].SHA256) {
		t.Fatalf("expected AUDIT_ARTIFACT_EMITTED with matching SHA-256, got: %+v err=%v", artAudit, err)
	}

	// Adversarial path traversal emitted by prompt-injected LLM MUST fail closed!
	decider.mu.Lock()
	decider.emitTraversalArt = true
	decider.mu.Unlock()
	if _, err := k.ConverseStream(ctx, kernel.ConverseRequest{
		SessionID: sess2.SessionID,
		Principal: alice,
		Message:   "Emit malicious artifact",
	}, nil); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("SECURITY FAILURE: path traversal artifact in ConverseStream was not blocked: %v", err)
	}
	deniedAudit, err := k.QueryAudit(ctx, kernel.AuditFilter{TenantID: "acme", VerticalID: "secops", Kind: kernel.AuditAccessDenied})
	if err != nil || len(deniedAudit) < 1 {
		t.Fatalf("expected AUDIT_ACCESS_DENIED for path traversal attempt, got: %+v err=%v", deniedAudit, err)
	}

	// -------------------------------------------------------------------------
	// BLOCK 3: Proactive VerticalConfig.Schedules Auto-Trigger + Graceful Stop(ctx)
	// -------------------------------------------------------------------------
	if err := k.Start(ctx); err != nil {
		t.Fatalf("Kernel.Start: %v", err)
	}
	waitUntil := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitUntil) && schedAct.count.Load() == 0 {
		time.Sleep(15 * time.Millisecond)
	}
	if schedAct.count.Load() < 1 {
		t.Fatal("proactive VerticalConfig.Schedules did not trigger OODA actuator automatically")
	}

	// Verify cryptographic audit chain integrity across all 4 operational blocks.
	rep, err := k.VerifyAudit(ctx)
	if err != nil || !rep.Valid {
		t.Fatalf("VerifyAudit failed after all 4 operational blocks: rep=%+v err=%v", rep, err)
	}

	stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := k.Stop(stopCtx); err != nil {
		t.Fatalf("Kernel.Stop failed: %v", err)
	}
}
