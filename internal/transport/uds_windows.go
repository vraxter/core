//go:build windows

package transport

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

func listenUDS(cfg config.UDSConfig) (net.Listener, error) {
	sockPath := strings.TrimSpace(cfg.SocketPath)
	if sockPath == "" {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "listenUDS", "socket_path is required")
	}
	parentDir := filepath.Dir(sockPath)
	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "listenUDS", "failed creating UDS parent dir")
	}
	// Lock the dedicated socket parent directory to owner-only (inheritable to
	// child files/dirs!) BEFORE creating the AF_UNIX listener so no other local
	// account can connect pre-DACL and child files remain owner-accessible.
	if cleanParent, cleanTemp := filepath.Clean(parentDir), filepath.Clean(os.TempDir()); !strings.EqualFold(cleanParent, cleanTemp) {
		if err := applyRestrictiveWindowsDACL(parentDir, true); err != nil {
			return nil, err
		}
	}
	if err := os.Remove(sockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "listenUDS", "failed removing stale socket")
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := applyRestrictiveWindowsDACL(sockPath, false); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

func applyRestrictiveWindowsDACL(path string, isDir bool) error {
	tok := windows.GetCurrentProcessToken()
	user, err := tok.GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		return kernel.WrapError(kernel.ErrPermissionDenied, "applyRestrictiveWindowsDACL", "cannot determine current user SID")
	}
	inheritance := uint32(windows.NO_INHERITANCE)
	if isDir {
		inheritance = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}
	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(user.User.Sid),
			},
		},
	}
	dacl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return kernel.WrapError(kernel.ErrPermissionDenied, "applyRestrictiveWindowsDACL", "failed constructing DACL")
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	)
}
