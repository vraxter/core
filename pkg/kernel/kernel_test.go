package kernel_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

func TestSentinelErrorsWrappingAndMatching(t *testing.T) {
	err := kernel.WrapError(kernel.ErrAirgapViolation, "validateCognitive", "remote provider forbidden")
	if !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("expected errors.Is to match ErrAirgapViolation, got %v", err)
	}
	if errors.Is(err, kernel.ErrPolicyDenied) {
		t.Fatalf("unexpected match against unrelated sentinel")
	}

	var ke *kernel.KernelError
	if !errors.As(err, &ke) {
		t.Fatalf("expected errors.As to extract *KernelError")
	}
	if ke.Op != "validateCognitive" || !strings.Contains(ke.Error(), "remote provider forbidden") {
		t.Fatalf("unexpected KernelError representation: %q", ke.Error())
	}
	if kernel.WrapError(nil, "noop", "ignored") != nil {
		t.Fatalf("wrapping nil sentinel must return nil")
	}
}

func TestTenantAndIdentifierValidationAdversarial(t *testing.T) {
	if got := kernel.NormalizeTenantID(""); got != kernel.DefaultTenantID {
		t.Fatalf("empty tenant must normalize to %q, got %q", kernel.DefaultTenantID, got)
	}
	if got := kernel.NormalizeTenantID("   "); got != kernel.DefaultTenantID {
		t.Fatalf("whitespace tenant must normalize to %q, got %q", kernel.DefaultTenantID, got)
	}
	if got := kernel.NormalizeTenantID("  acme-01  "); got != "acme-01" {
		t.Fatalf("expected trimmed tenant, got %q", got)
	}

	valid := []string{"default", "a", "acme-prod", "sec_ops_01", strings.Repeat("a", 64)}
	for _, id := range valid {
		if err := kernel.ValidateTenantID(id); err != nil {
			t.Errorf("expected valid tenant %q, got error: %v", id, err)
		}
		if err := kernel.ValidateVerticalID(id); err != nil {
			t.Errorf("expected valid vertical %q, got error: %v", id, err)
		}
	}

	adversarial := []string{
		"",
		"../etc",
		"tenant/../other",
		"tenant/sub",
		`tenant\sub`,
		"tenant|aad_inject",
		"tenant.dot",
		"UPPERCASE",
		"-leading-dash",
		"_leading_underscore",
		"has space",
		"null\x00byte",
		strings.Repeat("a", 65),
	}
	for _, bad := range adversarial {
		if err := kernel.ValidateTenantID(bad); !errors.Is(err, kernel.ErrInvalidTenant) {
			t.Errorf("adversarial tenant %q must fail with ErrInvalidTenant, got %v", bad, err)
		}
		if err := kernel.ValidateVerticalID(bad); !errors.Is(err, kernel.ErrInvalidVertical) {
			t.Errorf("adversarial vertical %q must fail with ErrInvalidVertical, got %v", bad, err)
		}
	}
}

func TestRBACRolesAndPrincipalValidation(t *testing.T) {
	if kernel.RoleViewer.CanResolveApprovals() || kernel.RoleViewer.CanManageConfig() || kernel.RoleViewer.CanLoadSkills() {
		t.Fatal("viewer must not have privileged capabilities")
	}
	if !kernel.RoleOperator.CanResolveApprovals() || kernel.RoleOperator.CanManageConfig() || kernel.RoleOperator.CanLoadSkills() {
		t.Fatal("operator may resolve approvals only, never manage config or load skills")
	}
	if !kernel.RoleSecurityAdmin.CanResolveApprovals() || !kernel.RoleSecurityAdmin.CanManageConfig() || !kernel.RoleSecurityAdmin.CanLoadSkills() {
		t.Fatal("security_admin must hold all administrative capabilities")
	}
	if kernel.Role("superadmin").Valid() || kernel.Role("").Valid() {
		t.Fatal("unrecognized or empty role must not be valid")
	}

	p := kernel.Principal{ID: "alice", VerticalID: "sentinel", Role: kernel.RoleOperator}
	p.Normalize()
	if p.TenantID != kernel.DefaultTenantID {
		t.Fatalf("expected default tenant, got %q", p.TenantID)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("valid principal rejected: %v", err)
	}

	pBadRole := kernel.Principal{ID: "mallory", TenantID: "default", VerticalID: "sentinel", Role: "root"}
	if err := pBadRole.Validate(); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for invalid role, got %v", err)
	}
}

func TestEventStateActionNormalizationAndDeepClone(t *testing.T) {
	ev := kernel.Event{
		ID:         "01937000-0000-7000-8000-000000000001",
		VerticalID: "sentinel",
		Source:     "os-sensor",
		Kind:       "process_exec",
		Timestamp:  time.Now(),
		Payload:    json.RawMessage(`{"pid":42}`),
		Metadata:   map[string]string{"host": "node-1"},
	}
	ev.Normalize()
	if ev.TenantID != kernel.DefaultTenantID {
		t.Fatalf("Event.Normalize must default TenantID, got %q", ev.TenantID)
	}
	if err := ev.Validate(); err != nil {
		t.Fatalf("valid event rejected: %v", err)
	}

	clonedEv := ev.Clone()
	clonedEv.Payload[0] = 'X'
	clonedEv.Metadata["host"] = "mutated"
	if string(ev.Payload) != `{"pid":42}` || ev.Metadata["host"] != "node-1" {
		t.Fatal("Event.Clone leaked mutable slice/map references")
	}

	badEv := ev
	badEv.Payload = json.RawMessage(`{invalid`)
	if err := badEv.Validate(); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("invalid JSON payload must fail with ErrInvalidInput, got %v", err)
	}

	snap := kernel.StateSnapshot{
		VerticalID:     "sentinel",
		Entities:       map[string]json.RawMessage{"host-1": json.RawMessage(`{"ok":true}`)},
		RecentEventIDs: []string{"e1"},
		Counters:       map[string]int64{"alerts": 1},
	}
	snap.Normalize()
	if snap.TenantID != kernel.DefaultTenantID {
		t.Fatalf("StateSnapshot.Normalize must default TenantID, got %q", snap.TenantID)
	}
	clonedSnap := snap.Clone()
	clonedSnap.Entities["host-1"][0] = '!'
	clonedSnap.RecentEventIDs[0] = "tampered"
	clonedSnap.Counters["alerts"] = 99
	if string(snap.Entities["host-1"]) != `{"ok":true}` || snap.RecentEventIDs[0] != "e1" || snap.Counters["alerts"] != 1 {
		t.Fatal("StateSnapshot.Clone leaked mutable references")
	}

	prop := kernel.ActionProposal{
		ProposalID: "01937000-0000-7000-8000-000000000002",
		VerticalID: "sentinel",
		EventID:    ev.ID,
		Origin:     kernel.OriginFastPath,
		ActionKind: kernel.ActionKindWASMSkill,
		Target:     "isolate-host",
		Parameters: json.RawMessage(`{"host":"node-1"}`),
		SecretRefs: []string{"API_TOKEN"},
	}
	prop.Normalize()
	if prop.TenantID != kernel.DefaultTenantID {
		t.Fatalf("ActionProposal.Normalize must default TenantID, got %q", prop.TenantID)
	}
	if err := prop.Validate(); err != nil {
		t.Fatalf("valid proposal rejected: %v", err)
	}
	clonedProp := prop.Clone()
	clonedProp.Parameters[0] = '!'
	clonedProp.SecretRefs[0] = "MUTATED"
	if string(prop.Parameters) != `{"host":"node-1"}` || prop.SecretRefs[0] != "API_TOKEN" {
		t.Fatal("ActionProposal.Clone leaked mutable references")
	}

	ticket := kernel.ApprovalTicket{ApprovalID: "t1", VerticalID: "sentinel", Proposal: prop}
	ticket.TenantID = ""
	ticket.Normalize()
	if ticket.TenantID != kernel.DefaultTenantID {
		t.Fatalf("ApprovalTicket.Normalize must default TenantID, got %q", ticket.TenantID)
	}

	auditIn := kernel.AuditEntryInput{VerticalID: "sentinel", Kind: kernel.AuditActionIntent, Summary: "test"}
	auditIn.Normalize()
	if auditIn.TenantID != kernel.DefaultTenantID {
		t.Fatalf("AuditEntryInput.Normalize must default TenantID, got %q", auditIn.TenantID)
	}

	manifest := kernel.SkillManifest{Name: "echo", Version: "1.0.0", VerticalID: "sentinel", WasmSHA256: "ABCD"}
	manifest.Normalize()
	if manifest.TenantID != kernel.DefaultTenantID || manifest.WasmSHA256 != "abcd" {
		t.Fatalf("SkillManifest.Normalize failed: tenant=%q sha=%q", manifest.TenantID, manifest.WasmSHA256)
	}
}
