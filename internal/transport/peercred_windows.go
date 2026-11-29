//go:build windows

package transport

import (
	"fmt"
	"math"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vraxter/core/pkg/kernel"
)

// sioAFUnixGetPeerPID is Win32 afunix.h SIO_AF_UNIX_GETPEERPID (_WSAIOR(IOC_VENDOR, 256)).
const sioAFUnixGetPeerPID uint32 = 0x58000100

// CurrentWindowsUserSID returns the canonical SID string of the current OS user
// (used to configure restrictive Windows UDS DACLs and peer mappings).
func CurrentWindowsUserSID() (string, error) {
	tok := windows.GetCurrentProcessToken()
	user, err := tok.GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		return "", kernel.WrapError(kernel.ErrPermissionDenied, "CurrentWindowsUserSID", "failed querying Windows process token SID")
	}
	return user.User.Sid.String(), nil
}

// CurrentLocalPeerMapping constructs a PeerCredMapping bound to the current
// Windows user SID so local UDS clients running under this account map cleanly
// to the specified RBAC principal and tenant scope.
func CurrentLocalPeerMapping(principalID, tenantID, verticalID string, role kernel.Role, allowedTenants []string) (PeerCredMapping, error) {
	sid, err := CurrentWindowsUserSID()
	if err != nil {
		return PeerCredMapping{}, err
	}
	return PeerCredMapping{
		WindowsSID:     sid,
		PrincipalID:    principalID,
		TenantID:       tenantID,
		VerticalID:     verticalID,
		Role:           role,
		AllowedTenants: allowedTenants,
	}, nil
}

func extractPeerCred(conn net.Conn) (RawPeerCred, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return RawPeerCred{}, kernel.WrapError(kernel.ErrPermissionDenied, "extractPeerCred", "connection is not an AF_UNIX socket")
	}
	rawConn, err := uc.SyscallConn()
	if err != nil {
		return RawPeerCred{}, kernel.WrapError(kernel.ErrPermissionDenied, "extractPeerCred", "failed accessing AF_UNIX raw socket")
	}

	var peerPID uint64
	var bytesReturned uint32
	var ioctlErr error
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		ioctlErr = windows.WSAIoctl(
			windows.Handle(fd),
			sioAFUnixGetPeerPID,
			nil,
			0,
			(*byte)(unsafe.Pointer(&peerPID)),
			uint32(unsafe.Sizeof(peerPID)),
			&bytesReturned,
			nil,
			0,
		)
	}); ctrlErr != nil {
		return RawPeerCred{}, kernel.WrapError(kernel.ErrPermissionDenied, "extractPeerCred", "AF_UNIX control call failed")
	}
	// Windows afunix.sys writes the peer PID into lpvOutBuffer while leaving
	// lpcbBytesReturned as 0, so validate ioctlErr and the non-zero PID range.
	if ioctlErr != nil || peerPID == 0 || peerPID > math.MaxUint32 {
		return RawPeerCred{}, kernel.WrapError(kernel.ErrPermissionDenied, "extractPeerCred",
			fmt.Sprintf("SIO_AF_UNIX_GETPEERPID failed: pid=%d err=%v", peerPID, ioctlErr))
	}

	sid, err := lookupProcessUserSID(uint32(peerPID))
	if err != nil {
		return RawPeerCred{}, err
	}
	return RawPeerCred{
		HasUnix:    false,
		PID:        int32(peerPID),
		WindowsSID: sid,
	}, nil
}

func lookupProcessUserSID(pid uint32) (string, error) {
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", kernel.WrapError(kernel.ErrPermissionDenied, "lookupProcessUserSID", "failed opening peer process handle")
	}
	defer func() { _ = windows.CloseHandle(proc) }()

	var tok windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &tok); err != nil {
		return "", kernel.WrapError(kernel.ErrPermissionDenied, "lookupProcessUserSID", "failed opening peer process token")
	}
	defer func() { _ = tok.Close() }()

	user, err := tok.GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		return "", kernel.WrapError(kernel.ErrPermissionDenied, "lookupProcessUserSID", "failed querying peer token user SID")
	}
	return user.User.Sid.String(), nil
}
