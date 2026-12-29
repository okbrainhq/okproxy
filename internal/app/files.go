package app

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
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

// writeNewManagedFile creates a brand-new file exclusively inside
// <stateDir>/identities/ with mode 0600. It never overwrites an existing file
// and never follows symlinks.
func writeNewManagedFile(stateDir string, data []byte) (fileName, fullPath string, meta fileMeta, err error) {
	dir := filepath.Join(stateDir, "identities")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fileMeta{}, fmt.Errorf("cannot create the identities directory: %w", err)
	}
	dirSt, err := os.Lstat(dir)
	if err != nil {
		return "", "", fileMeta{}, fmt.Errorf("cannot inspect the identities directory: %w", err)
	}
	if !dirSt.IsDir() {
		return "", "", fileMeta{}, fmt.Errorf("identities path %s is not a directory", dir)
	}

	var f *os.File
	for range 32 {
		var b [12]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", "", fileMeta{}, err
		}
		name := hex.EncodeToString(b[:]) + ".okproxy"
		candidate := filepath.Join(dir, name)
		opened, openErr := os.OpenFile(candidate, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if errors.Is(openErr, fs.ErrExist) {
			continue
		}
		if openErr != nil {
			return "", "", fileMeta{}, openErr
		}
		fileName, fullPath, f = name, candidate, opened
		break
	}
	if f == nil {
		return "", "", fileMeta{}, errors.New("cannot allocate a unique managed key filename")
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(fullPath)
		}
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return "", "", fileMeta{}, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", "", fileMeta{}, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return "", "", fileMeta{}, err
	}
	if err := f.Close(); err != nil {
		return "", "", fileMeta{}, err
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		meta = fileMeta{
			dev:   uint64(sys.Dev),
			ino:   uint64(sys.Ino),
			size:  st.Size(),
			mtime: st.ModTime().UnixNano(),
			mode:  st.Mode(),
			uid:   sys.Uid,
		}
	}
	cleanup = false
	return fileName, fullPath, meta, nil
}

// ErrAlreadyRunning means another app instance owns the state directory or menu
// socket. It may also be the old Node based app, which locks the same file.
var ErrAlreadyRunning = errors.New("OkProxy is already running")

// lockFile takes an exclusive non-blocking flock on path without following symlinks.
func lockFile(path, label string) (release func(), err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w (%s)", ErrAlreadyRunning, label)
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return func() { f.Close() }, nil
}

// lockState takes <dir>/app.lock. The kernel releases the lock when the
// process ends, however it ends, so there are no stale locks to clean up.
func lockState(dir string) (release func(), err error) {
	return lockFile(filepath.Join(dir, "app.lock"), "state directory "+dir)
}
