package config

import "crypto/tls"

const (
	// DefaultMaxRecvMsgBytes caps incoming gRPC messages to 4 MiB.
	DefaultMaxRecvMsgBytes = 4 << 20
	// DefaultMaxSendMsgBytes caps outgoing gRPC messages to 4 MiB.
	DefaultMaxSendMsgBytes = 4 << 20
	// DefaultMinTLSVersion enforces TLS 1.3 unconditionally.
	DefaultMinTLSVersion = tls.VersionTLS13
)

// UDSConfig configures the Unix Domain Socket listener.
// On Unix, FileMode may only be 0600 (single owner) or 0660 with GroupName
// (e.g. "vraxter") for concurrent multi-user access authenticated via SO_PEERCRED.
type UDSConfig struct {
	Enabled    bool   `json:"enabled" yaml:"enabled"`
	SocketPath string `json:"socket_path,omitempty" yaml:"socket_path,omitempty"`
	FileMode   uint32 `json:"file_mode,omitempty" yaml:"file_mode,omitempty"`
	GroupName  string `json:"group_name,omitempty" yaml:"group_name,omitempty"`
}

// MTLSConfig configures the TCP mTLS 1.3 listener where Principal and Role are
// extracted from the verified client X.509 certificate.
type MTLSConfig struct {
	Enabled        bool   `json:"enabled" yaml:"enabled"`
	ListenAddr     string `json:"listen_addr,omitempty" yaml:"listen_addr,omitempty"`
	ServerCertPath string `json:"server_cert_path,omitempty" yaml:"server_cert_path,omitempty"`
	ServerKeyPath  string `json:"server_key_path,omitempty" yaml:"server_key_path,omitempty"`
	ClientCAPath   string `json:"client_ca_path,omitempty" yaml:"client_ca_path,omitempty"`
	MinTLSVersion  uint16 `json:"min_tls_version,omitempty" yaml:"min_tls_version,omitempty"`
}

// TransportConfig configures the segregated gRPC transport listeners.
type TransportConfig struct {
	UDS                  UDSConfig  `json:"uds" yaml:"uds"`
	MTLS                 MTLSConfig `json:"mtls" yaml:"mtls"`
	MaxRecvMsgBytes      int        `json:"max_recv_msg_bytes,omitempty" yaml:"max_recv_msg_bytes,omitempty"`
	MaxSendMsgBytes      int        `json:"max_send_msg_bytes,omitempty" yaml:"max_send_msg_bytes,omitempty"`
	MaxConcurrentStreams uint32     `json:"max_concurrent_streams,omitempty" yaml:"max_concurrent_streams,omitempty"`
}
