//go:build unix && !linux && !darwin

package transport

import (
	"net"

	"github.com/vraxter/core/pkg/kernel"
)

func extractPeerCred(net.Conn) (RawPeerCred, error) {
	return RawPeerCred{}, kernel.WrapError(
		kernel.ErrPermissionDenied,
		"extractPeerCred",
		"UDS kernel peer credential extraction is unsupported on this OS (fail-closed)",
	)
}
