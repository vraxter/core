package transport_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"

	"google.golang.org/grpc/credentials"

	"github.com/vraxter/core/internal/transport"
	"github.com/vraxter/core/pkg/kernel"
)

func TestPeerMapperFailClosedAndMultiTenant(t *testing.T) {
	uid1000 := uint32(1000)
	gid2000 := uint32(2000)
	mapper := transport.NewPeerMapper([]transport.PeerCredMapping{
		{
			UID:            &uid1000,
			GID:            &gid2000,
			PrincipalID:    "alice",
			TenantID:       "acme",
			VerticalID:     "sentinel",
			Role:           kernel.RoleOperator,
			AllowedTenants: []string{"acme"},
		},
		{
			WindowsSID:     "S-1-5-21-1000",
			PrincipalID:    "win-admin",
			TenantID:       "default",
			VerticalID:     "sentinel",
			Role:           kernel.RoleSecurityAdmin,
			AllowedTenants: []string{"default", "acme"},
		},
	})

	id, err := mapper.Resolve(transport.RawPeerCred{HasUnix: true, UID: 1000, GID: 2000, PID: 99})
	if err != nil || id.Principal.ID != "alice" || id.Principal.Role != kernel.RoleOperator {
		t.Fatalf("expected mapped Unix peer, got id=%+v err=%v", id, err)
	}
	if !id.CanAccessTenant("acme") || id.CanAccessTenant("globex") {
		t.Fatalf("unexpected tenant scope for alice: %+v", id)
	}

	// Unmapped UID fails closed with ErrPermissionDenied.
	if _, err := mapper.Resolve(transport.RawPeerCred{HasUnix: true, UID: 9999, GID: 2000}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("unmapped Unix UID must fail with ErrPermissionDenied, got %v", err)
	}

	// Windows SID mapping works and unmapped SID fails closed.
	winID, err := mapper.Resolve(transport.RawPeerCred{WindowsSID: "S-1-5-21-1000"})
	if err != nil || winID.Principal.Role != kernel.RoleSecurityAdmin || !winID.CanAccessTenant("acme") {
		t.Fatalf("expected mapped Windows SID, got id=%+v err=%v", winID, err)
	}
	if _, err := mapper.Resolve(transport.RawPeerCred{WindowsSID: "S-1-5-21-9999"}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("unmapped Windows SID must fail with ErrPermissionDenied, got %v", err)
	}
}

func TestExtractMTLSIdentitySPIFFEAndSubject(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	makeLeaf := func(tmpl x509.Certificate) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}

	spiffeURI, _ := url.Parse("spiffe://vraxter/acme/sentinel/security_admin/sec-lead")
	spiffeCert := makeLeaf(x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		URIs:         []*url.URL{spiffeURI},
	})
	id, err := transport.ExtractMTLSIdentity(credentials.TLSInfo{
		State: tls.ConnectionState{
			Version:        tls.VersionTLS13,
			VerifiedChains: [][]*x509.Certificate{{spiffeCert}},
		},
	})
	if err != nil || id.Principal.ID != "sec-lead" || id.Principal.Role != kernel.RoleSecurityAdmin || id.Principal.TenantID != "acme" {
		t.Fatalf("SPIFFE extraction failed: id=%+v err=%v", id, err)
	}

	// TLS 1.2 downgraded state rejected fail-closed.
	if _, err := transport.ExtractMTLSIdentity(credentials.TLSInfo{
		State: tls.ConnectionState{
			Version:        tls.VersionTLS12,
			VerifiedChains: [][]*x509.Certificate{{spiffeCert}},
		},
	}); !errors.Is(err, kernel.ErrPermissionDenied) {
		t.Fatalf("TLS 1.2 must fail with ErrPermissionDenied, got %v", err)
	}

	// X.509 Subject fields extraction.
	subjCert := makeLeaf(x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		Subject: pkix.Name{
			CommonName:         "ops-user",
			Organization:       []string{"tenant:acme"},
			OrganizationalUnit: []string{"role:operator", "vertical:sentinel"},
		},
	})
	subjID, err := transport.ExtractMTLSIdentity(credentials.TLSInfo{
		State: tls.ConnectionState{
			Version:        tls.VersionTLS13,
			VerifiedChains: [][]*x509.Certificate{{subjCert}},
		},
	})
	if err != nil || subjID.Principal.ID != "ops-user" || subjID.Principal.Role != kernel.RoleOperator || subjID.Principal.VerticalID != "sentinel" {
		t.Fatalf("Subject extraction failed: id=%+v err=%v", subjID, err)
	}
}
