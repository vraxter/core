//go:build unix

package storage

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"

	"github.com/vraxter/core/pkg/kernel"
)

type fileLock struct {
	file *os.File
}

func acquireFileLock(lockPath string) (*fileLock, error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrStorageLocked, "acquireFileLock", "cannot open instance lock file")
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, kernel.WrapError(kernel.ErrStorageLocked, "acquireFileLock", "database is locked by another running instance")
		}
		return nil, kernel.WrapError(kernel.ErrStorageLocked, "acquireFileLock", "flock failed")
	}
	return &fileLock{file: f}, nil
}

func (l *fileLock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	unlockErr := unix.Flock(int(l.file.Fd()), unix.LOCK_UN)
	closeErr := l.file.Close()
	l.file = nil
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}
