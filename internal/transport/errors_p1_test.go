package transport

import (
	"errors"
	"net"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/vraxter/core/pkg/kernel"
)

func TestMapKernelErrorEliteP1Diagnostics(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want codes.Code
	}{
		{"dial_refused", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}, codes.Unavailable},
		{"conn_refused_str", errors.New("post http://127.0.0.1:8000: dial tcp 127.0.0.1:8000: connection refused"), codes.Unavailable},
		{"idp_unavail", kernel.WrapError(kernel.ErrIdPUnavailable, "auth", "jwks down"), codes.Unavailable},
		{"secret_denied", kernel.WrapError(kernel.ErrSecretAccessDenied, "broker", "host mismatch"), codes.PermissionDenied},
		{"fuel_exhausted", kernel.WrapError(kernel.ErrFuelExhausted, "sandbox", "budget exceeded"), codes.ResourceExhausted},
		{"contract_violation", kernel.WrapError(kernel.ErrContractViolation, "dag", "bad schema"), codes.InvalidArgument},
		{"cap_not_found", kernel.WrapError(kernel.ErrCapabilityNotFound, "dag", "missing skill"), codes.NotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, ok := status.FromError(mapKernelError(tc.err))
			if !ok || st.Code() != tc.want {
				t.Fatalf("expected code %v, got %v (%q)", tc.want, st.Code(), st.Message())
			}
			if strings.Contains(st.Message(), "internal kernel error") {
				t.Fatalf("error %s must not be masked as internal kernel error: %q", tc.name, st.Message())
			}
		})
	}
}
