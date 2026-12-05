package transport

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"net/url"
	"testing"

	"google.golang.org/protobuf/proto"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

// FuzzMTLSAndProtoParsing fuzzes X.509 SPIFFE/Subject extraction and gRPC
// protobuf deserialization for AdminService and ApprovalService requests to
// guarantee zero panics on hostile network inputs.
func FuzzMTLSAndProtoParsing(f *testing.F) {
	f.Add("spiffe://vraxter/default/secops/operator/alice", "alice", "tenant:default", "role:operator", []byte{0x0a, 0x07, 'd', 'e', 'f', 'a', 'u', 'l', 't'})
	f.Add("spiffe://evil/default/secops/security_admin/root", "", "", "", []byte{0xff, 0xff, 0x00, 0x01})
	f.Add("spiffe://vraxter/t1/v1/policy_admin/bob", "bob", "org", "vertical:v1", []byte{})

	f.Fuzz(func(t *testing.T, spiffeRaw, cn, org, ou string, protoBytes []byte) {
		if u, err := url.Parse(spiffeRaw); err == nil {
			_, _ = extractFromSPIFFE([]*url.URL{u})
		}
		leaf := &x509.Certificate{
			Subject: pkix.Name{
				CommonName:         cn,
				Organization:       []string{org},
				OrganizationalUnit: []string{ou},
			},
		}
		_, _ = extractFromSubject(leaf)

		var revReq vraxterv1.RevokeRequest
		_ = proto.Unmarshal(protoBytes, &revReq)
		var appReq vraxterv1.ResolveApprovalRequest
		_ = proto.Unmarshal(protoBytes, &appReq)
		var propReq vraxterv1.ApplySignedProposalRequest
		_ = proto.Unmarshal(protoBytes, &propReq)
	})
}
