//go:build linux

package transport

import (
	"net"

	"golang.org/x/sys/unix"

	"github.com/vraxter/core/pkg/kernel"
)

func extractPeerCred(conn net.Conn) (RawPeerCred, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return RawPeerCred{}, kernel.WrapError(kernel.ErrPermissionDenied, "extractPeerCred", "connection is not a Unix domain socket")
	}
	rawConn, err := uc.SyscallConn()
	if err != nil {
		return RawPeerCred{}, kernel.WrapError(kernel.ErrPermissionDenied, "extractPeerCred", "failed accessing socket fd")
	}
	var (
		ucred *unix.Ucred
		opErr error
	)
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		ucred, opErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); ctrlErr != nil {
		return RawPeerCred{}, kernel.WrapError(kernel.ErrPermissionDenied, "extractPeerCred", "socket control failed")
	}
	if opErr != nil || ucred == nil {
		return RawPeerCred{}, kernel.WrapError(kernel.ErrPermissionDenied, "extractPeerCred", "SO_PEERCRED failed")
	}
	return RawPeerCred{
		HasUnix: true,
		UID:     ucred.Uid,
		GID:     ucred.Gid,
		PID:     ucred.Pid,
	}, nil
}
