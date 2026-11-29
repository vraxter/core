package netshield

import (
	"net/http"

	"github.com/vraxter/core/pkg/kernel"
)

type airgapBlockedTransport struct{}

func (airgapBlockedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, kernel.WrapError(
		kernel.ErrAirgapViolation,
		"airgapBlockedTransport.RoundTrip",
		"outbound HTTP via http.DefaultTransport is unconditionally blocked in AirgapMode",
	)
}

// EnforceProcessAirgap replaces Go's http.DefaultTransport and
// http.DefaultClient.Transport with a fail-closed RoundTripper that always
// returns kernel.ErrAirgapViolation, preventing third-party libraries from
// opening sockets outside netshield. The returned restore closure is intended
// strictly for controlled test teardown.
func EnforceProcessAirgap() func() {
	prevDefault := http.DefaultTransport
	prevClient := http.DefaultClient.Transport
	blocked := airgapBlockedTransport{}
	http.DefaultTransport = blocked
	http.DefaultClient.Transport = blocked
	return func() {
		http.DefaultTransport = prevDefault
		http.DefaultClient.Transport = prevClient
	}
}
