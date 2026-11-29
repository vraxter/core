package kernel_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

func TestKernelErrorNilAndFormattingBranches(t *testing.T) {
	var nilErr *kernel.KernelError
	if got := nilErr.Error(); got != "<nil>" {
		t.Fatalf("nil *KernelError.Error() = %q, want %q", got, "<nil>")
	}
	if got := nilErr.Unwrap(); got != nil {
		t.Fatalf("nil *KernelError.Unwrap() = %v, want nil", got)
	}

	cases := []struct {
		name     string
		err      *kernel.KernelError
		wantText string
	}{
		{
			name:     "op_and_detail",
			err:      &kernel.KernelError{Sentinel: kernel.ErrPolicyDenied, Op: "PolicyGate.Evaluate", Detail: "rule denied"},
			wantText: "PolicyGate.Evaluate: " + kernel.ErrPolicyDenied.Error() + ": rule denied",
		},
		{
			name:     "op_only",
			err:      &kernel.KernelError{Sentinel: kernel.ErrRateLimited, Op: "PolicyGate.Evaluate"},
			wantText: "PolicyGate.Evaluate: " + kernel.ErrRateLimited.Error(),
		},
		{
			name:     "detail_only",
			err:      &kernel.KernelError{Sentinel: kernel.ErrSSRFBlocked, Detail: "imds blocked"},
			wantText: kernel.ErrSSRFBlocked.Error() + ": imds blocked",
		},
		{
			name:     "sentinel_only",
			err:      &kernel.KernelError{Sentinel: kernel.ErrAirgapViolation},
			wantText: kernel.ErrAirgapViolation.Error(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.err.Error(); got != tc.wantText {
				t.Fatalf("Error() = %q, want %q", got, tc.wantText)
			}
			if !errors.Is(tc.err, tc.err.Sentinel) {
				t.Fatalf("errors.Is(%v, %v) = false, want true", tc.err, tc.err.Sentinel)
			}
			if tc.err.Unwrap() != tc.err.Sentinel {
				t.Fatalf("Unwrap() = %v, want %v", tc.err.Unwrap(), tc.err.Sentinel)
			}
		})
	}

	if !errors.Is(kernel.WrapError(kernel.ErrDenied, "", ""), kernel.ErrPolicyDenied) {
		t.Fatal("ErrDenied alias must match ErrPolicyDenied")
	}
}

func TestActionKindAndProposalValidateNegativeCases(t *testing.T) {
	if !kernel.ActionKindWASMSkill.Valid() || !kernel.ActionKindNativeActuator.Valid() {
		t.Fatal("recognized ActionKinds must be valid")
	}
	for _, bad := range []kernel.ActionKind{"", "shell", "WASM_SKILL", "http"} {
		if bad.Valid() {
			t.Fatalf("ActionKind(%q).Valid() = true, want false", bad)
		}
	}

	base := func() kernel.ActionProposal {
		return kernel.ActionProposal{
			ProposalID: "prop-1",
			TenantID:   "acme",
			VerticalID: "sentinel",
			EventID:    "ev-1",
			Origin:     kernel.OriginCognitive,
			ActionKind: kernel.ActionKindNativeActuator,
			Target:     "restart-unit",
			Parameters: json.RawMessage(`{"unit":"sshd"}`),
			SecretRefs: []string{"API_KEY"},
		}
	}

	// Valid cognitive + native actuator + empty parameters.
	okProp := base()
	okProp.Parameters = nil
	if err := okProp.Validate(); err != nil {
		t.Fatalf("valid proposal rejected: %v", err)
	}

	cases := []struct {
		name     string
		mutate   func(*kernel.ActionProposal)
		expected error
	}{
		{
			name:     "empty_proposal_id",
			mutate:   func(p *kernel.ActionProposal) { p.ProposalID = "" },
			expected: kernel.ErrInvalidInput,
		},
		{
			name:     "invalid_tenant_id",
			mutate:   func(p *kernel.ActionProposal) { p.TenantID = "../escape" },
			expected: kernel.ErrInvalidTenant,
		},
		{
			name:     "empty_tenant_id",
			mutate:   func(p *kernel.ActionProposal) { p.TenantID = "" },
			expected: kernel.ErrInvalidTenant,
		},
		{
			name:     "invalid_vertical_id",
			mutate:   func(p *kernel.ActionProposal) { p.VerticalID = "INVALID|AAD" },
			expected: kernel.ErrInvalidVertical,
		},
		{
			name:     "invalid_origin",
			mutate:   func(p *kernel.ActionProposal) { p.Origin = "manual" },
			expected: kernel.ErrInvalidInput,
		},
		{
			name:     "empty_origin",
			mutate:   func(p *kernel.ActionProposal) { p.Origin = "" },
			expected: kernel.ErrInvalidInput,
		},
		{
			name:     "invalid_action_kind",
			mutate:   func(p *kernel.ActionProposal) { p.ActionKind = "exec_shell" },
			expected: kernel.ErrInvalidInput,
		},
		{
			name:     "empty_target",
			mutate:   func(p *kernel.ActionProposal) { p.Target = "" },
			expected: kernel.ErrInvalidInput,
		},
		{
			name:     "malformed_json_parameters",
			mutate:   func(p *kernel.ActionProposal) { p.Parameters = json.RawMessage(`{"broken":`) },
			expected: kernel.ErrInvalidInput,
		},
		{
			name:     "empty_secret_ref",
			mutate:   func(p *kernel.ActionProposal) { p.SecretRefs = []string{"OK_KEY", ""} },
			expected: kernel.ErrInvalidInput,
		},
		{
			name:     "whitespace_secret_ref",
			mutate:   func(p *kernel.ActionProposal) { p.SecretRefs = []string{"  \t\n  "} },
			expected: kernel.ErrInvalidInput,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := base()
			tc.mutate(&p)
			if err := p.Validate(); !errors.Is(err, tc.expected) {
				t.Fatalf("Validate() = %v, want %v", err, tc.expected)
			}
		})
	}
}

func TestEventValidateNegativeCasesAndNormalizeTimezone(t *testing.T) {
	loc := time.FixedZone("UTC-3", -3*3600)
	ev := kernel.Event{
		ID:         "  ev-1  ",
		TenantID:   "  ",
		VerticalID: " sentinel ",
		SessionID:  " sess-1 ",
		Source:     " sensor ",
		Kind:       " alert ",
		Timestamp:  time.Date(2026, 6, 1, 12, 0, 0, 0, loc),
	}
	ev.Normalize()
	if ev.TenantID != kernel.DefaultTenantID || ev.Timestamp.Location() != time.UTC || ev.ID != "ev-1" {
		t.Fatalf("Event.Normalize unexpected result: %+v", ev)
	}
	if err := ev.Validate(); err != nil {
		t.Fatalf("normalized valid event rejected: %v", err)
	}

	// Zero timestamp stays zero on Normalize and is rejected by Validate.
	zeroEv := ev
	zeroEv.Timestamp = time.Time{}
	zeroEv.Normalize()
	if !zeroEv.Timestamp.IsZero() {
		t.Fatal("zero timestamp must remain zero after Normalize")
	}

	cases := []struct {
		name     string
		mutate   func(*kernel.Event)
		expected error
	}{
		{
			name:     "empty_id",
			mutate:   func(e *kernel.Event) { e.ID = "" },
			expected: kernel.ErrInvalidInput,
		},
		{
			name:     "invalid_tenant_id",
			mutate:   func(e *kernel.Event) { e.TenantID = "BAD_TENANT" },
			expected: kernel.ErrInvalidTenant,
		},
		{
			name:     "invalid_vertical_id",
			mutate:   func(e *kernel.Event) { e.VerticalID = "../vert" },
			expected: kernel.ErrInvalidVertical,
		},
		{
			name:     "empty_source",
			mutate:   func(e *kernel.Event) { e.Source = "" },
			expected: kernel.ErrInvalidInput,
		},
		{
			name:     "empty_kind",
			mutate:   func(e *kernel.Event) { e.Kind = "" },
			expected: kernel.ErrInvalidInput,
		},
		{
			name:     "zero_timestamp",
			mutate:   func(e *kernel.Event) { e.Timestamp = time.Time{} },
			expected: kernel.ErrInvalidInput,
		},
		{
			name:     "invalid_json_payload",
			mutate:   func(e *kernel.Event) { e.Payload = json.RawMessage(`[1,2,`) },
			expected: kernel.ErrInvalidInput,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cur := ev
			tc.mutate(&cur)
			if err := cur.Validate(); !errors.Is(err, tc.expected) {
				t.Fatalf("Event.Validate() = %v, want %v", err, tc.expected)
			}
		})
	}
}

func TestPlanModePolicyEffectTrustTierValidation(t *testing.T) {
	// PlanMode normalization and validation.
	normCases := []struct {
		in    kernel.PlanMode
		want  kernel.PlanMode
		valid bool
	}{
		{"", kernel.PlanModeAuto, true},
		{"   \t ", kernel.PlanModeAuto, true},
		{"AUTO", kernel.PlanModeAuto, true},
		{"  Plan_First  ", kernel.PlanModePlanFirst, true},
		{"SMART", kernel.PlanModeSmart, true},
		{"manual", kernel.PlanMode("manual"), false},
		{"plan-first", kernel.PlanMode("plan-first"), false},
	}
	for _, tc := range normCases {
		got := kernel.NormalizePlanMode(tc.in)
		if got != tc.want {
			t.Errorf("NormalizePlanMode(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if got.Valid() != tc.valid {
			t.Errorf("PlanMode(%q).Valid() = %v, want %v", got, got.Valid(), tc.valid)
		}
	}
	if kernel.PlanMode("").Valid() || kernel.PlanMode("AUTO").Valid() {
		t.Fatal("unnormalized empty or uppercase PlanMode must be invalid")
	}

	// PolicyEffect validation.
	for _, ok := range []kernel.PolicyEffect{kernel.EffectAllow, kernel.EffectDeny, kernel.EffectRequireApproval} {
		if !ok.Valid() {
			t.Errorf("PolicyEffect(%q).Valid() = false, want true", ok)
		}
	}
	for _, bad := range []kernel.PolicyEffect{"", "ALLOW", "block", "audit", "require-approval"} {
		if bad.Valid() {
			t.Errorf("PolicyEffect(%q).Valid() = true, want false", bad)
		}
	}

	// TrustTier validation.
	for _, ok := range []kernel.TrustTier{kernel.TrustTierCorporate, kernel.TrustTierEphemeral} {
		if !ok.Valid() {
			t.Errorf("TrustTier(%q).Valid() = false, want true", ok)
		}
	}
	for _, bad := range []kernel.TrustTier{"", "CORPORATE", "community", "untrusted"} {
		if bad.Valid() {
			t.Errorf("TrustTier(%q).Valid() = true, want false", bad)
		}
	}
}

func TestSessionAccessLevelTurnKindAndAttributedFormatting(t *testing.T) {
	accessCases := []struct {
		level    kernel.SessionAccessLevel
		valid    bool
		canWrite bool
	}{
		{kernel.SessionAccessOwner, true, true},
		{kernel.SessionAccessCollaborator, true, true},
		{kernel.SessionAccessObserver, true, false},
		{"", false, false},
		{"admin", false, false},
		{"OWNER", false, false},
	}
	for _, tc := range accessCases {
		if got := tc.level.Valid(); got != tc.valid {
			t.Errorf("SessionAccessLevel(%q).Valid() = %v, want %v", tc.level, got, tc.valid)
		}
		if got := tc.level.CanWrite(); got != tc.canWrite {
			t.Errorf("SessionAccessLevel(%q).CanWrite() = %v, want %v", tc.level, got, tc.canWrite)
		}
	}

	for _, ok := range []kernel.SessionTurnKind{
		kernel.TurnKindUser,
		kernel.TurnKindAssistant,
		kernel.TurnKindSkillResult,
		kernel.TurnKindHandoff,
	} {
		if !ok.Valid() {
			t.Errorf("SessionTurnKind(%q).Valid() = false, want true", ok)
		}
	}
	for _, bad := range []kernel.SessionTurnKind{"", "system", "USER", "tool"} {
		if bad.Valid() {
			t.Errorf("SessionTurnKind(%q).Valid() = true, want false", bad)
		}
	}

	formatted := kernel.FormatAttributedTurn(kernel.SessionTurn{
		AuthorPrincipal: "  alice@acme  ",
		Kind:            kernel.TurnKindUser,
		Content:         "investigate node-7",
	})
	if formatted != "[alice@acme (user)]: investigate node-7" {
		t.Fatalf("FormatAttributedTurn() = %q", formatted)
	}

	emptyAuthor := kernel.FormatAttributedTurn(kernel.SessionTurn{
		AuthorPrincipal: "   ",
		Kind:            kernel.TurnKindHandoff,
		Content:         "handoff note",
	})
	if emptyAuthor != "[ (handoff)]: handoff note" {
		t.Fatalf("FormatAttributedTurn(blank author) = %q", emptyAuthor)
	}
}

func TestPrincipalValidateNegativeAndStateSnapshotAndDriftDelta(t *testing.T) {
	principalCases := []struct {
		name     string
		p        kernel.Principal
		expected error
	}{
		{
			name:     "empty_principal_id",
			p:        kernel.Principal{ID: "", TenantID: "default", VerticalID: "sentinel", Role: kernel.RoleViewer},
			expected: kernel.ErrPermissionDenied,
		},
		{
			name:     "invalid_tenant",
			p:        kernel.Principal{ID: "alice", TenantID: "BAD/TENANT", VerticalID: "sentinel", Role: kernel.RoleViewer},
			expected: kernel.ErrInvalidTenant,
		},
		{
			name:     "invalid_vertical",
			p:        kernel.Principal{ID: "alice", TenantID: "default", VerticalID: "bad|vertical", Role: kernel.RoleViewer},
			expected: kernel.ErrInvalidVertical,
		},
		{
			name:     "empty_role",
			p:        kernel.Principal{ID: "alice", TenantID: "default", VerticalID: "sentinel", Role: ""},
			expected: kernel.ErrPermissionDenied,
		},
	}
	for _, tc := range principalCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.p.Validate(); !errors.Is(err, tc.expected) {
				t.Fatalf("Principal.Validate() = %v, want %v", err, tc.expected)
			}
		})
	}

	// StateSnapshot.Normalize with non-zero local timestamp and nil Entities Clone.
	loc := time.FixedZone("UTC+2", 2*3600)
	snap := kernel.StateSnapshot{
		TenantID:   "  ",
		VerticalID: "  secops  ",
		UpdatedAt:  time.Date(2026, 5, 1, 10, 30, 0, 0, loc),
	}
	snap.Normalize()
	if snap.TenantID != kernel.DefaultTenantID || snap.VerticalID != "secops" || snap.UpdatedAt.Location() != time.UTC {
		t.Fatalf("StateSnapshot.Normalize() unexpected: %+v", snap)
	}
	cloned := snap.Clone()
	if cloned.Entities != nil {
		t.Fatalf("expected nil Entities after Clone of nil Entities, got %v", cloned.Entities)
	}

	// DriftDelta.HasChanges boundary cases.
	if (kernel.DriftDelta{}).HasChanges() {
		t.Fatal("empty DriftDelta must report HasChanges() == false")
	}
	if !(kernel.DriftDelta{Added: []kernel.AssetNode{{NodeID: "n1"}}}).HasChanges() {
		t.Fatal("DriftDelta with Added must report HasChanges() == true")
	}
	if !(kernel.DriftDelta{Modified: []kernel.DriftChange{{NodeID: "n1", ChangeType: kernel.DriftModified}}}).HasChanges() {
		t.Fatal("DriftDelta with Modified must report HasChanges() == true")
	}
	if !(kernel.DriftDelta{Removed: []string{"n1"}}).HasChanges() {
		t.Fatal("DriftDelta with Removed must report HasChanges() == true")
	}

	// ValidateIdentifier boundary lengths (0, 64, 65).
	if err := kernel.ValidateIdentifier(""); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("empty identifier must fail with ErrInvalidInput, got %v", err)
	}
	if err := kernel.ValidateIdentifier(strings.Repeat("z", 64)); err != nil {
		t.Fatalf("64-char identifier must succeed, got %v", err)
	}
	if err := kernel.ValidateIdentifier(strings.Repeat("z", 65)); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("65-char identifier must fail with ErrInvalidInput, got %v", err)
	}
}
