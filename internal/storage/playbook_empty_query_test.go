package storage_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/vraxter/core/pkg/kernel"
)

func TestPlaybookStoreEmptyQueryListsRecentPlaybooks(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "pb.db")
	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 1)
	}
	db, kr, _, ps := openOpsTestStores(t, dbPath, masterKey)
	defer func() { kr.Close(); _ = db.Close() }()

	actor := kernel.Principal{ID: "sec-lead", TenantID: "default", VerticalID: "vraxter-sentinel", Role: kernel.RoleSecurityAdmin}
	p1, err := ps.SavePlaybook(ctx, actor, kernel.SavePlaybookInput{
		TenantID: "default", VerticalID: "vraxter-sentinel",
		Title: "OIDC Hardening", Tags: []string{"oidc"}, Resolution: "Enforce PKCE S256",
	})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := ps.SavePlaybook(ctx, actor, kernel.SavePlaybookInput{
		TenantID: "default", VerticalID: "vraxter-sentinel",
		Title: "K8s CIS Lock", Tags: []string{"k8s"}, Resolution: "Drop ALL capabilities",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Truly blank query lists recent playbooks newest-first (used by Web Console Offline Playbooks).
	hits, err := ps.SearchPlaybooks(ctx, "default", "vraxter-sentinel", "", 10)
	if err != nil {
		t.Fatalf("empty query SearchPlaybooks failed: %v", err)
	}
	if len(hits) != 2 || hits[0].PlaybookID != p2.PlaybookID || hits[1].PlaybookID != p1.PlaybookID {
		t.Fatalf("expected 2 playbooks newest-first [%s, %s], got %+v", p2.PlaybookID, p1.PlaybookID, hits)
	}
	// Non-empty keyword-only garbage must still return empty.
	garbage, err := ps.SearchPlaybooks(ctx, "default", "vraxter-sentinel", "AND OR NOT", 10)
	if err != nil || len(garbage) != 0 {
		t.Fatalf("keyword-only query expected empty, got %+v err=%v", garbage, err)
	}
}
