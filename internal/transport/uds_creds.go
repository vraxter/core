package transport

import (
	"context"
	"net"

	"google.golang.org/grpc/credentials"

	"github.com/vraxter/core/pkg/kernel"
)

const udsPeerCredAuthType = "uds_peercred"

// UDSAuthInfo carries kernel-extracted peer identity inside gRPC Peer.AuthInfo.
type UDSAuthInfo struct {
	Identity PeerIdentity
}

// AuthType identifies this credential scheme as OS peer-credential authenticated UDS.
func (UDSAuthInfo) AuthType() string { return udsPeerCredAuthType }

// UDSTransportCredentials enforces kernel peer-credential extraction and
// fail-closed PeerMapper authorization during the gRPC ServerHandshake.
type UDSTransportCredentials struct {
	mapper *PeerMapper
}

// NewUDSTransportCredentials constructs fail-closed UDS TransportCredentials.
func NewUDSTransportCredentials(mapper *PeerMapper) (*UDSTransportCredentials, error) {
	if mapper == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewUDSTransportCredentials", "PeerMapper is required")
	}
	return &UDSTransportCredentials{mapper: mapper}, nil
}

func (c *UDSTransportCredentials) ClientHandshake(_ context.Context, _ string, rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return rawConn, UDSAuthInfo{}, nil
}

func (c *UDSTransportCredentials) ServerHandshake(rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	cred, err := extractPeerCred(rawConn)
	if err != nil {
		return nil, nil, err
	}
	id, err := c.mapper.Resolve(cred)
	if err != nil {
		return nil, nil, err
	}
	return rawConn, UDSAuthInfo{Identity: id}, nil
}

func (c *UDSTransportCredentials) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: udsPeerCredAuthType}
}

func (c *UDSTransportCredentials) Clone() credentials.TransportCredentials {
	return &UDSTransportCredentials{mapper: c.mapper}
}

func (c *UDSTransportCredentials) OverrideServerName(string) error { return nil }
