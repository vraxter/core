//go:build darwin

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
		xucred *unix.Xucred
		opErr  error
	)
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		xucred, opErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); ctrlErr != nil {
		return RawPeerCred{}, kernel.WrapError(kernel.ErrPermissionDenied, "extractPeerCred", "socket control failed")
	}
	if opErr != nil || xucred == nil {
		return RawPeerCred{}, kernel.WrapError(kernel.ErrPermissionDenied, "extractPeerCred", "LOCAL_PEERCRED failed")
	}
	var gid uint32
	if xucred.Ngroups > 0 {
		gid = xucred.Groups[0]
	}
	return RawPeerCred{
		HasUnix: true,
		UID:     xucred.Uid,
		GID:     gid,
	}, nil
}
