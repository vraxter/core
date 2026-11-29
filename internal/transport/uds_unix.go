//go:build unix

package transport

import (
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

func listenUDS(cfg config.UDSConfig) (net.Listener, error) {
	sockPath := strings.TrimSpace(cfg.SocketPath)
	if sockPath == "" {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "listenUDS", "socket_path is required")
	}
	mode := cfg.FileMode
	if mode == 0 {
		mode = 0o600
	}
	if mode&0o007 != 0 || (mode != 0o600 && mode != 0o660) {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "listenUDS", "uds file_mode must be 0600 or 0660")
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o750); err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "listenUDS", "failed creating UDS parent dir")
	}
	if err := os.Remove(sockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "listenUDS", "failed removing stale socket")
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, os.FileMode(mode)); err != nil {
		_ = ln.Close()
		return nil, err
	}
	if mode == 0o660 && strings.TrimSpace(cfg.GroupName) != "" {
		grp, err := user.LookupGroup(strings.TrimSpace(cfg.GroupName))
		if err != nil {
			_ = ln.Close()
			return nil, kernel.WrapError(kernel.ErrInvalidConfig, "listenUDS", "group lookup failed for "+cfg.GroupName)
		}
		gid, err := strconv.Atoi(grp.Gid)
		if err != nil {
			_ = ln.Close()
			return nil, kernel.WrapError(kernel.ErrInvalidConfig, "listenUDS", "invalid GID for "+cfg.GroupName)
		}
		if err := os.Chown(sockPath, -1, gid); err != nil {
			_ = ln.Close()
			return nil, err
		}
	}
	return ln, nil
}
