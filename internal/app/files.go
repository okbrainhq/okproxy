package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// writeFile atomically replaces path with a file of mode 0600.
func writeFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".okproxy-*") // created with 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails after the rename, as intended
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// ErrAlreadyRunning means another app instance owns the state directory. It
// may also be the old Node based app, which locks the same file.
var ErrAlreadyRunning = errors.New("OkProxy is already running")

// lockState takes <dir>/app.lock. The kernel releases the lock when the
// process ends, however it ends, so there are no stale locks to clean up.
func lockState(dir string) (release func(), err error) {
	path := filepath.Join(dir, "app.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w (state directory %s)", ErrAlreadyRunning, dir)
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return func() { f.Close() }, nil
}
