//go:build !windows

package bootstrap

import "os"

func restrictOwnerFileACL(path string) error {
	return os.Chmod(path, 0o600)
}
