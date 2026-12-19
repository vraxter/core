package sandbox

import (
	"errors"
	"testing"

	"github.com/vraxter/core/pkg/kernel"
)

func TestP1_ClassifyHostErrorDistinguishesPolicyFromTransport(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int32
	}{
		{"invalid_input", kernel.WrapError(kernel.ErrInvalidInput, "test", "bad url"), hostErrInvalidArgs},
		{"network_denied", kernel.WrapError(kernel.ErrNetworkDenied, "test", "not allowlisted"), hostErrPolicyDenied},
		{"airgap", kernel.WrapError(kernel.ErrAirgapViolation, "test", "airgap"), hostErrPolicyDenied},
		{"ssrf", kernel.WrapError(kernel.ErrSSRFBlocked, "test", "imds"), hostErrPolicyDenied},
		{"secret_denied", kernel.WrapError(kernel.ErrSecretAccessDenied, "test", "domain"), hostErrPolicyDenied},
		{"timeout_or_transport", errors.New("i/o timeout"), hostErrNetworkFailed},
		{"quota_body_size", kernel.WrapError(kernel.ErrQuotaExceeded, "test", "response too large"), hostErrNetworkFailed},
	}
	for _, tc := range cases {
		if got := classifyHostError(tc.err); got != tc.want {
			t.Errorf("%s: classifyHostError(%v) = %d, want %d", tc.name, tc.err, got, tc.want)
		}
	}
}
