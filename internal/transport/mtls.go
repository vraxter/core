package transport

import (
	"crypto/tls"
	"crypto/x509"
	"net/url"
	"os"
	"strings"

	"google.golang.org/grpc/credentials"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// NewMTLSServerCredentials builds mutual TLS 1.3-only gRPC server credentials.
func NewMTLSServerCredentials(cfg config.MTLSConfig) (credentials.TransportCredentials, error) {
	if cfg.MinTLSVersion != 0 && cfg.MinTLSVersion < tls.VersionTLS13 {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewMTLSServerCredentials", "TLS version below 1.3 is forbidden")
	}
	cert, err := tls.LoadX509KeyPair(cfg.ServerCertPath, cfg.ServerKeyPath)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewMTLSServerCredentials", "failed loading server cert/key: "+err.Error())
	}
	caPEM, err := os.ReadFile(cfg.ClientCAPath)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewMTLSServerCredentials", "failed reading client CA file")
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewMTLSServerCredentials", "invalid client CA PEM")
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	}
	return credentials.NewTLS(tlsCfg), nil
}

// NewMTLSClientCredentials builds mutual TLS 1.3 client credentials for callers/tests.
func NewMTLSClientCredentials(certPath, keyPath, caPath, serverName string) (credentials.TransportCredentials, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewMTLSClientCredentials", "failed loading client cert/key: "+err.Error())
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewMTLSClientCredentials", "failed reading server CA file")
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewMTLSClientCredentials", "invalid server CA PEM")
	}
	return credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		ServerName:   serverName,
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
	}), nil
}

// ExtractMTLSIdentity extracts Principal, Role, TenantID, and VerticalID from
// a verified client X.509 certificate negotiated over TLS 1.3.
// Supported encodings on the leaf certificate:
//   - SPIFFE URI SAN: spiffe://vraxter/<tenant>/<vertical>/<role>/<principal_id>
//   - X.509 Subject fields: CN=<principal_id>, O=[tenant:<id>], OU=[role:<role>, vertical:<id>]
func ExtractMTLSIdentity(tlsInfo credentials.TLSInfo) (PeerIdentity, error) {
	if tlsInfo.State.Version < tls.VersionTLS13 {
		return PeerIdentity{}, kernel.WrapError(kernel.ErrPermissionDenied, "ExtractMTLSIdentity", "TLS 1.3 is mandatory")
	}
	if len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
		return PeerIdentity{}, kernel.WrapError(kernel.ErrPermissionDenied, "ExtractMTLSIdentity", "verified client X.509 certificate required")
	}
	leaf := tlsInfo.State.VerifiedChains[0][0]
	serial := ""
	if leaf.SerialNumber != nil {
		serial = leaf.SerialNumber.Text(16)
	}

	if id, ok := extractFromSPIFFE(leaf.URIs); ok {
		id.CertSerial = serial
		return id, nil
	}
	id, err := extractFromSubject(leaf)
	if err != nil {
		return PeerIdentity{}, err
	}
	id.CertSerial = serial
	return id, nil
}

func extractFromSPIFFE(uris []*url.URL) (PeerIdentity, bool) {
	for _, u := range uris {
		if u == nil || u.Scheme != "spiffe" || !strings.EqualFold(u.Host, "vraxter") {
			continue
		}
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) != 4 {
			continue
		}
		p := kernel.Principal{
			TenantID:   kernel.NormalizeTenantID(parts[0]),
			VerticalID: strings.TrimSpace(parts[1]),
			Role:       kernel.Role(strings.TrimSpace(parts[2])),
			ID:         strings.TrimSpace(parts[3]),
			AuthMethod: "mtls_x509",
		}
		if err := p.Validate(); err != nil {
			continue
		}
		return PeerIdentity{
			Principal:      p,
			AllowedTenants: []string{p.TenantID},
		}, true
	}
	return PeerIdentity{}, false
}

func extractFromSubject(leaf *x509.Certificate) (PeerIdentity, error) {
	principalID := strings.TrimSpace(leaf.Subject.CommonName)
	var (
		role           kernel.Role
		verticalID     string
		allowedTenants []string
	)
	for _, org := range leaf.Subject.Organization {
		clean := strings.TrimSpace(org)
		if rest, ok := strings.CutPrefix(clean, "tenant:"); ok {
			allowedTenants = append(allowedTenants, kernel.NormalizeTenantID(rest))
		} else if clean != "" {
			allowedTenants = append(allowedTenants, kernel.NormalizeTenantID(clean))
		}
	}
	for _, ou := range leaf.Subject.OrganizationalUnit {
		clean := strings.TrimSpace(ou)
		switch {
		case strings.HasPrefix(clean, "role:"):
			role = kernel.Role(strings.TrimPrefix(clean, "role:"))
		case strings.HasPrefix(clean, "vertical:"):
			verticalID = strings.TrimPrefix(clean, "vertical:")
		case strings.HasPrefix(clean, "tenant:"):
			allowedTenants = append(allowedTenants, kernel.NormalizeTenantID(strings.TrimPrefix(clean, "tenant:")))
		case kernel.Role(clean).Valid():
			role = kernel.Role(clean)
		}
	}

	tenantID := kernel.DefaultTenantID
	if len(allowedTenants) > 0 {
		tenantID = allowedTenants[0]
	} else {
		allowedTenants = []string{tenantID}
	}

	p := kernel.Principal{
		ID:         principalID,
		TenantID:   tenantID,
		VerticalID: strings.TrimSpace(verticalID),
		Role:       role,
		AuthMethod: "mtls_x509",
	}
	if err := p.Validate(); err != nil {
		return PeerIdentity{}, kernel.WrapError(kernel.ErrPermissionDenied, "ExtractMTLSIdentity", "client certificate lacks valid principal/role/scope: "+err.Error())
	}
	return PeerIdentity{
		Principal:      p,
		AllowedTenants: allowedTenants,
	}, nil
}
