package transport

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/vraxter/core/pkg/kernel"
)

func TestPlanToProtoIncludesWYSIWYSParametersAndSecretRefs(t *testing.T) {
	plan := &kernel.ExecutionPlan{
		PlanID:    "plan-1",
		SessionID: "sess-1",
		PlanHash:  "deadbeef",
		Summary:   "Audit TLS endpoint",
		Status:    kernel.PlanStatusPendingConfirmation,
		Steps: []kernel.PlannedStep{
			{
				StepIndex:    1,
				Kind:         kernel.ActionKindWASMSkill,
				Target:       "tls-cert-audit",
				SpecialistID: "compliance",
				RequiresHITL: false,
				Rationale:    "Check TLS 1.3 handshake on 127.0.0.1:8443",
				Proposal: kernel.ActionProposal{
					ActionKind: kernel.ActionKindWASMSkill,
					Target:     "tls-cert-audit",
					Parameters: json.RawMessage(`{"endpoints":[{"addr":"127.0.0.1:8443"}]}`),
					SecretRefs: []string{"TLS_AUDIT_TOKEN"},
				},
			},
		},
	}

	protoPlan := planToProto(plan)
	if protoPlan == nil || len(protoPlan.GetSteps()) != 1 {
		t.Fatalf("unexpected proto plan: %+v", protoPlan)
	}
	st := protoPlan.GetSteps()[0]
	if string(st.GetParametersJson()) != `{"endpoints":[{"addr":"127.0.0.1:8443"}]}` {
		t.Fatalf("unexpected parameters_json: %q", string(st.GetParametersJson()))
	}
	if len(st.GetSecretRefs()) != 1 || st.GetSecretRefs()[0] != "TLS_AUDIT_TOKEN" {
		t.Fatalf("unexpected secret_refs: %v", st.GetSecretRefs())
	}
}

func TestMapKernelErrorExposesCognitiveAndTimeoutErrors(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want codes.Code
	}{
		{"cognitive_invalid", kernel.WrapError(kernel.ErrCognitiveInvalidOutput, "test", "bad json"), codes.FailedPrecondition},
		{"token_budget", kernel.WrapError(kernel.ErrTokenBudgetExceeded, "test", "window exhausted"), codes.ResourceExhausted},
		{"circuit_open", kernel.WrapError(kernel.ErrCircuitOpen, "test", "provider tripped"), codes.Unavailable},
		{"timeout", kernel.WrapError(kernel.ErrExecutionTimeout, "test", "deadline"), codes.DeadlineExceeded},
		{"ctx_deadline", context.DeadlineExceeded, codes.DeadlineExceeded},
		{"ssrf", kernel.WrapError(kernel.ErrSSRFBlocked, "test", "imds"), codes.PermissionDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mapped := mapKernelError(tc.err)
			st, ok := status.FromError(mapped)
			if !ok || st.Code() != tc.want {
				t.Fatalf("expected code %s, got %v", tc.want, mapped)
			}
			if strings.Contains(st.Message(), "internal kernel error") {
				t.Fatalf("error %s must not be masked as generic internal error: %q", tc.name, st.Message())
			}
		})
	}
}
