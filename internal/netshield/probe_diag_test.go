package netshield

import (
	"crypto/x509"
	"strings"
	"testing"
)

func TestP1_ClassifyTLSError(t *testing.T) {
	if got := classifyTLSError(x509.CertificateInvalidError{Reason: x509.Expired}); !strings.Contains(got, "expired") {
		t.Fatalf("expected expired classification, got %q", got)
	}
	if got := classifyTLSError(x509.UnknownAuthorityError{}); !strings.Contains(got, "self-signed") {
		t.Fatalf("expected self-signed/unknown authority classification, got %q", got)
	}
	if got := classifyTLSError(x509.HostnameError{Host: "wrong.host.badssl.com", Certificate: &x509.Certificate{}}); !strings.Contains(got, "hostname mismatch") {
		t.Fatalf("expected hostname mismatch classification, got %q", got)
	}
}
