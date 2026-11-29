package bootstrap

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vraxter/core/internal/crypto"
)

type mtlsBundlePaths struct {
	caPath         string
	srvCertPath    string
	srvKeyPath     string
	clientCertPath string
	clientKeyPath  string
}

func generateLocalMTLSBundle(certsDir, tenantID, verticalID, adminPrincipal string) (mtlsBundlePaths, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return mtlsBundlePaths{}, err
	}
	defer caKey.D.SetInt64(0)

	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "vraxter-bootstrap-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return mtlsBundlePaths{}, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return mtlsBundlePaths{}, err
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return mtlsBundlePaths{}, err
	}
	defer srvKey.D.SetInt64(0)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		return mtlsBundlePaths{}, err
	}
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		return mtlsBundlePaths{}, err
	}
	defer crypto.Zeroize(srvKeyDER)

	// Mint an initial security_admin client certificate signed by the ephemeral CA
	// before discarding caKey so the bootstrapped mTLS deployment is usable immediately.
	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return mtlsBundlePaths{}, err
	}
	defer cliKey.D.SetInt64(0)
	spiffeURI := &url.URL{
		Scheme: "spiffe",
		Host:   "vraxter",
		Path:   fmt.Sprintf("/%s/%s/security_admin/%s", tenantID, verticalID, adminPrincipal),
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject: pkix.Name{
			CommonName:         adminPrincipal,
			Organization:       []string{"tenant:" + tenantID},
			OrganizationalUnit: []string{"vertical:" + verticalID, "role:security_admin"},
		},
		URIs:        []*url.URL{spiffeURI},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		return mtlsBundlePaths{}, err
	}
	cliKeyDER, err := x509.MarshalECPrivateKey(cliKey)
	if err != nil {
		return mtlsBundlePaths{}, err
	}
	defer crypto.Zeroize(cliKeyDER)

	paths := mtlsBundlePaths{
		caPath:         filepath.Join(certsDir, "ca.crt"),
		srvCertPath:    filepath.Join(certsDir, "server.crt"),
		srvKeyPath:     filepath.Join(certsDir, "server.key"),
		clientCertPath: filepath.Join(certsDir, "client.crt"),
		clientKeyPath:  filepath.Join(certsDir, "client.key"),
	}

	if err := writeFileMode0600(paths.caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})); err != nil {
		return mtlsBundlePaths{}, err
	}
	if err := writeFileMode0600(paths.srvCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})); err != nil {
		return mtlsBundlePaths{}, err
	}
	if err := writeFileMode0600(paths.srvKeyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER})); err != nil {
		return mtlsBundlePaths{}, err
	}
	if err := writeFileMode0600(paths.clientCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER})); err != nil {
		return mtlsBundlePaths{}, err
	}
	if err := writeFileMode0600(paths.clientKeyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER})); err != nil {
		return mtlsBundlePaths{}, err
	}
	return paths, nil
}

func writeFileMode0600(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	return restrictOwnerFileACL(path)
}

func isPrivateBaseURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap().WithZone("")
	return addr.IsLoopback() || addr.IsPrivate()
}
