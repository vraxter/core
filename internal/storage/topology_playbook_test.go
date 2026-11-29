package storage_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vraxter/core/internal/audit"
	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/kernel"
)

func openOpsTestStores(t *testing.T, dbPath string, masterKey []byte) (*storage.DB, *crypto.KeyRing, *storage.TopologyStore, *storage.PlaybookStore) {
	t.Helper()
	ctx := context.Background()
	db, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	salt, err := db.LoadOrInitSalt(ctx)
	if err != nil {
		t.Fatalf("LoadOrInitSalt: %v", err)
	}
	kr, err := crypto.NewKeyRing(masterKey, salt)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	aead, err := kr.DBFieldAEAD()
	if err != nil {
		t.Fatalf("DBFieldAEAD: %v", err)
	}
	fc, err := storage.NewFieldCipher(aead, 1)
	if err != nil {
		t.Fatalf("NewFieldCipher: %v", err)
	}
	topo, err := storage.NewTopologyStore(ctx, db, fc, nil)
	if err != nil {
		t.Fatalf("NewTopologyStore: %v", err)
	}
	redactor := audit.NewRedactor()
	pb, err := storage.NewPlaybookStore(db, fc, redactor.RedactString, nil)
	if err != nil {
		t.Fatalf("NewPlaybookStore: %v", err)
	}
	return db, kr, topo, pb
}

func TestTopologyStoreDriftBlastRadiusEncryptionAndIsolation(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "ops_topo.db")
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	db, kr, topo, _ := openOpsTestStores(t, dbPath, masterKey)

	const secretAttr = "internal-vault-endpoint-998877"
	snap1 := kernel.TopologySnapshot{
		TenantID:   "acme",
		VerticalID: "cloudops",
		Nodes: []kernel.AssetNode{
			{NodeID: "vpc-1", Kind: "vpc", Attributes: json.RawMessage(`{"cidr":"10.0.0.0/16"}`), ExposedPublic: false},
			{NodeID: "sg-public", Kind: "sg", Attributes: json.RawMessage(`{"ingress":"10.0.0.0/8","note":"` + secretAttr + `"}`), ExposedPublic: false},
			{NodeID: "app-api", Kind: "endpoint", Attributes: json.RawMessage(`{"port":8443}`), ExposedPublic: false},
			{NodeID: "db-prod", Kind: "bucket", Attributes: json.RawMessage(`{"encrypted":true}`), ExposedPublic: false},
			{NodeID: "tmp-node", Kind: "endpoint", Attributes: json.RawMessage(`{"ephemeral":true}`), ExposedPublic: false},
		},
		Edges: []kernel.AssetEdge{
			{SrcNodeID: "vpc-1", Relation: "contains", DstNodeID: "sg-public"},
			{SrcNodeID: "sg-public", Relation: "protects", DstNodeID: "app-api"},
			{SrcNodeID: "app-api", Relation: "reads", DstNodeID: "db-prod"},
		},
	}

	delta1, err := topo.UpsertSnapshot(ctx, snap1)
	if err != nil {
		t.Fatalf("UpsertSnapshot #1: %v", err)
	}
	if len(delta1.Added) != 5 || len(delta1.Modified) != 0 || len(delta1.Removed) != 0 {
		t.Fatalf("unexpected initial delta: %+v", delta1)
	}
	if topo.HasDrifted("acme", "cloudops", "sg-public") || topo.IsPublic("acme", "cloudops", "sg-public") {
		t.Fatal("baseline node should not be drifted or public")
	}

	// Second snapshot: sg-public drifts to 0.0.0.0/0 + public, tmp-node removed.
	snap2 := kernel.TopologySnapshot{
		TenantID:   "acme",
		VerticalID: "cloudops",
		Nodes: []kernel.AssetNode{
			snap1.Nodes[0],
			{NodeID: "sg-public", Kind: "sg", Attributes: json.RawMessage(`{"ingress":"0.0.0.0/0","note":"` + secretAttr + `"}`), ExposedPublic: true},
			snap1.Nodes[2],
			snap1.Nodes[3],
		},
		Edges: snap1.Edges,
	}
	delta2, err := topo.UpsertSnapshot(ctx, snap2)
	if err != nil {
		t.Fatalf("UpsertSnapshot #2: %v", err)
	}
	if len(delta2.Modified) != 1 || delta2.Modified[0].NodeID != "sg-public" || delta2.Modified[0].PrevHash == delta2.Modified[0].NextHash {
		t.Fatalf("expected sg-public drift modification, got: %+v", delta2.Modified)
	}
	if len(delta2.Removed) != 1 || delta2.Removed[0] != "tmp-node" {
		t.Fatalf("expected tmp-node removal, got: %+v", delta2.Removed)
	}
	if !topo.HasDrifted("acme", "cloudops", "sg-public") || !topo.IsPublic("acme", "cloudops", "sg-public") {
		t.Fatal("expected <1ms CEL oracle to report sg-public drifted & public")
	}
	if topo.HasDrifted("rival", "cloudops", "sg-public") || topo.IsPublic("rival", "cloudops", "sg-public") {
		t.Fatal("TENANT LEAK: rival tenant observed acme topology flags")
	}

	// Bounded BFS Blast Radius: depth=2 reaches sg-public(0) -> app-api(1) -> db-prod(2).
	br2, err := topo.QueryBlastRadius(ctx, "acme", "cloudops", "sg-public", 2)
	if err != nil {
		t.Fatalf("QueryBlastRadius(depth=2): %v", err)
	}
	if len(br2.Nodes) != 3 || br2.DepthByNode["sg-public"] != 0 || br2.DepthByNode["app-api"] != 1 || br2.DepthByNode["db-prod"] != 2 {
		t.Fatalf("unexpected blast radius depth=2: nodes=%d depths=%+v", len(br2.Nodes), br2.DepthByNode)
	}
	// Bounded BFS Blast Radius: depth=1 stops at app-api (excludes db-prod).
	br1, err := topo.QueryBlastRadius(ctx, "acme", "cloudops", "sg-public", 1)
	if err != nil {
		t.Fatalf("QueryBlastRadius(depth=1): %v", err)
	}
	if len(br1.Nodes) != 2 {
		t.Fatalf("expected depth=1 to bound at 2 nodes, got %d (%+v)", len(br1.Nodes), br1.DepthByNode)
	}
	if _, err := topo.QueryBlastRadius(ctx, "rival", "cloudops", "sg-public", 2); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("expected cross-tenant blast radius query to fail, got: %v", err)
	}

	// Verify attributes are encrypted at rest (zero plaintext on disk) and survive restart.
	kr.Close()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	rawDB, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawDB, []byte(secretAttr)) {
		t.Fatal("SECURITY LEAK: unencrypted asset_nodes attribute found in SQLite file")
	}

	db2, kr2, topo2, _ := openOpsTestStores(t, dbPath, masterKey)
	defer func() { kr2.Close(); _ = db2.Close() }()
	if !topo2.HasDrifted("acme", "cloudops", "sg-public") || !topo2.IsPublic("acme", "cloudops", "sg-public") {
		t.Fatal("hydrated topology cache lost drift/exposure flags after restart")
	}
	loaded, err := topo2.GetNode(ctx, "acme", "cloudops", "sg-public")
	if err != nil || !strings.Contains(string(loaded.Attributes), secretAttr) {
		t.Fatalf("GetNode after restart failed: node=%+v err=%v", loaded, err)
	}
}

func TestPlaybookStoreFTS5RecallEncryptionAndTenantIsolation(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "ops_pb.db")
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)

	db, kr, _, pbStore := openOpsTestStores(t, dbPath, masterKey)

	acmeOp := kernel.Principal{ID: "alice", TenantID: "acme", VerticalID: "cloudops", Role: kernel.RoleOperator, AuthMethod: "mtls"}
	rivalOp := kernel.Principal{ID: "bob", TenantID: "rival", VerticalID: "cloudops", Role: kernel.RoleOperator, AuthMethod: "mtls"}
	viewer := kernel.Principal{ID: "carol", TenantID: "acme", VerticalID: "cloudops", Role: kernel.RoleViewer, AuthMethod: "mtls"}

	// Viewer cannot create playbooks.
	if _, err := pbStore.SavePlaybook(ctx, viewer, kernel.SavePlaybookInput{
		Title: "Unauthorized", Resolution: "nope",
	}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for viewer, got: %v", err)
	}
	// Cross-tenant creation denied.
	if _, err := pbStore.SavePlaybook(ctx, acmeOp, kernel.SavePlaybookInput{
		TenantID: "rival", VerticalID: "cloudops", Title: "Cross", Resolution: "nope",
	}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for cross-tenant save, got: %v", err)
	}

	const secretBody = "run-remediate-sg-step-alpha-42"
	const leakedToken = "Bearer tok-secret-999111222333"
	saved, err := pbStore.SavePlaybook(ctx, acmeOp, kernel.SavePlaybookInput{
		SourceSessionID: "sess-001",
		Title:           "Security Group Public Ingress Remediation",
		Tags:            []string{"sg", "aws", "ingress", "zero-trust"},
		Resolution:      secretBody + " with " + leakedToken,
	})
	if err != nil {
		t.Fatalf("SavePlaybook acme: %v", err)
	}
	if strings.Contains(saved.Resolution, "tok-secret-999111222333") {
		t.Fatalf("expected secret token redaction before saving playbook, got: %s", saved.Resolution)
	}

	// Save identical topic in rival tenant to test strict tenant isolation.
	if _, err := pbStore.SavePlaybook(ctx, rivalOp, kernel.SavePlaybookInput{
		Title:      "Security Group Public Ingress Remediation Rival",
		Tags:       []string{"sg", "aws", "ingress"},
		Resolution: "rival-only-secret-resolution",
	}); err != nil {
		t.Fatalf("SavePlaybook rival: %v", err)
	}

	// FTS5 recall scoped strictly to acme.
	hits, err := pbStore.SearchPlaybooks(ctx, "acme", "cloudops", "security group ingress", 3)
	if err != nil {
		t.Fatalf("SearchPlaybooks acme: %v", err)
	}
	if len(hits) != 1 || hits[0].PlaybookID != saved.PlaybookID || !strings.Contains(hits[0].Resolution, secretBody) {
		t.Fatalf("unexpected acme search hits: %+v", hits)
	}

	// Adversarial FTS5 operator injection must be safely sanitized without error.
	injHits, err := pbStore.SearchPlaybooks(ctx, "acme", "cloudops", `security* OR "ingress" : ^ NEAR/2 (bad)`, 3)
	if err != nil {
		t.Fatalf("adversarial FTS5 syntax query failed: %v", err)
	}
	if len(injHits) != 1 || injHits[0].PlaybookID != saved.PlaybookID {
		t.Fatalf("expected safe match on sanitized FTS5 query, got: %+v", injHits)
	}

	// Verify resolution plaintext is AES-256-GCM encrypted in SQLite file on disk!
	kr.Close()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	rawDB, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawDB, []byte(secretBody)) || bytes.Contains(rawDB, []byte("rival-only-secret-resolution")) {
		t.Fatal("SECURITY LEAK: unencrypted playbook resolution found in SQLite file")
	}

	// Reopen DB and verify FTS5 + decryption still works after restart.
	db2, kr2, _, pbStore2 := openOpsTestStores(t, dbPath, masterKey)
	defer func() { kr2.Close(); _ = db2.Close() }()
	hitsAfter, err := pbStore2.SearchPlaybooks(ctx, "acme", "cloudops", "zero-trust sg", 3)
	if err != nil || len(hitsAfter) != 1 || !strings.Contains(hitsAfter[0].Resolution, secretBody) {
		t.Fatalf("FTS5 search after restart failed: hits=%+v err=%v", hitsAfter, err)
	}
	_ = time.Second
}
