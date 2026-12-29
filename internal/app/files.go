package app

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

var (
	errManagedDirSymlink = errors.New("identities directory is a symbolic link")
	errManagedDirNotDir  = errors.New("identities path is not a directory")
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

// openManagedDir opens <stateDir>/identities as a confined os.Root handle,
// rejecting any symlink (internal or external) or non-directory at that path.
func openManagedDir(stateDir string, create bool) (*os.Root, error) {
	stateRoot, err := os.OpenRoot(stateDir)
	if err != nil {
		return nil, err
	}
	defer stateRoot.Close()

	if create {
		if _, err := stateRoot.Lstat("identities"); errors.Is(err, fs.ErrNotExist) {
			if mkErr := stateRoot.Mkdir("identities", 0o700); mkErr != nil && !errors.Is(mkErr, fs.ErrExist) {
				return nil, fmt.Errorf("cannot create the identities directory: %w", mkErr)
			}
		}
	}

	lst, err := stateRoot.Lstat("identities")
	if err != nil {
		return nil, err
	}
	if lst.Mode()&fs.ModeSymlink != 0 {
		return nil, errManagedDirSymlink
	}
	if !lst.IsDir() {
		return nil, errManagedDirNotDir
	}

	idRoot, err := stateRoot.OpenRoot("identities")
	if err != nil {
		return nil, err
	}
	st, err := idRoot.Stat(".")
	if err != nil || !os.SameFile(lst, st) {
		_ = idRoot.Close()
		return nil, errors.New("identities directory changed while opening")
	}
	return idRoot, nil
}

// openManagedRegularFile opens a single regular file inside an opened
// identities/ root without following symlinks (neither internal nor external)
// and without blocking on FIFOs.
func openManagedRegularFile(idRoot *os.Root, name string) (*os.File, fs.FileInfo, error) {
	if !isValidManagedName(name) {
		return nil, nil, errors.New("invalid managed key filename")
	}
	lst, err := idRoot.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if lst.Mode()&fs.ModeSymlink != 0 {
		return nil, nil, syscall.ELOOP
	}
	if !lst.Mode().IsRegular() {
		return nil, nil, syscall.ENXIO
	}
	f, err := idRoot.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !st.Mode().IsRegular() || !os.SameFile(lst, st) {
		_ = f.Close()
		return nil, nil, syscall.ELOOP
	}
	return f, st, nil
}

// writeNewManagedFile creates a brand-new file exclusively inside
// <stateDir>/identities/ with mode 0600, returning its filename, display path,
// SHA-256 content digest, and file metadata. It never overwrites an existing
// file and never follows symlinks.
func writeNewManagedFile(stateDir string, data []byte) (fileName, fullPath, digest string, meta fileMeta, err error) {
	idRoot, err := openManagedDir(stateDir, true)
	if err != nil {
		return "", "", "", fileMeta{}, err
	}
	defer idRoot.Close()

	var f *os.File
	for range 32 {
		var b [12]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", "", "", fileMeta{}, err
		}
		name := hex.EncodeToString(b[:]) + ".okproxy"
		opened, openErr := idRoot.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if errors.Is(openErr, fs.ErrExist) {
			continue
		}
		if openErr != nil {
			return "", "", "", fileMeta{}, openErr
		}
		fileName, f = name, opened
		break
	}
	if f == nil {
		return "", "", "", fileMeta{}, errors.New("cannot allocate a unique managed key filename")
	}
	fullPath = filepath.Join(filepath.Clean(stateDir), "identities", fileName)

	cleanup := true
	defer func() {
		if cleanup {
			_ = idRoot.Remove(fileName)
		}
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return "", "", "", fileMeta{}, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", "", "", fileMeta{}, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return "", "", "", fileMeta{}, err
	}
	if err := f.Close(); err != nil {
		return "", "", "", fileMeta{}, err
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
	sum := sha256.Sum256(data)
	digest = hex.EncodeToString(sum[:])
	cleanup = false
	return fileName, fullPath, digest, meta, nil
}

// deleteManagedCopy unlinks a managed key copy relative to an opened
// <stateDir>/identities/ directory handle ONLY if:
//  1. identities/ is a real directory of stateDir (not a symlink),
//  2. fileName is a regular file opened without following symlinks,
//  3. its SHA-256 content matches expectedDigest recorded when copied, and
//  4. no other registration in remaining references it (by managed name, path,
//     or underlying file identity).
//
// If the file is already absent, it returns ("", ""). In any other failure or
// mismatch case it leaves the file untouched and returns the exact path and a
// plain reason.
func deleteManagedCopy(stateDir, fileName, expectedDigest string, remaining []storedIdentity) (leftPath, reason string) {
	if !isValidManagedName(fileName) {
		return fileName, "its filename is outside the state directory's identities folder"
	}
	fullPath := filepath.Join(filepath.Clean(stateDir), "identities", fileName)

	idRoot, err := openManagedDir(stateDir, false)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", ""
		}
		return fullPath, err.Error()
	}
	defer idRoot.Close()

	lst, err := idRoot.Lstat(fileName)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", ""
		}
		return fullPath, err.Error()
	}
	if lst.Mode()&fs.ModeSymlink != 0 {
		return fullPath, "it is a symbolic link"
	}
	if !lst.Mode().IsRegular() {
		return fullPath, "it is not a regular file"
	}

	for _, other := range remaining {
		if other.Managed && other.File == fileName {
			return fullPath, "another registered key still uses it"
		}
		if !other.Managed {
			otherPath := filepath.Clean(other.Path)
			if otherPath == fullPath {
				return fullPath, "another registered key still uses it"
			}
			if ost, serr := os.Lstat(otherPath); serr == nil && os.SameFile(lst, ost) {
				return fullPath, "another registered key still uses it"
			}
		}
	}

	if !isValidSHA256Hex(expectedDigest) {
		return fullPath, "this registration has no recorded content digest for the copy"
	}

	f, _, err := openManagedRegularFile(idRoot, fileName)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", ""
		}
		return fullPath, fmt.Sprintf("cannot verify it safely: %v", err)
	}
	data, readErr := io.ReadAll(io.LimitReader(f, identityMax+1))
	_ = f.Close()
	if readErr != nil {
		return fullPath, fmt.Sprintf("cannot read it to verify its contents: %v", readErr)
	}
	if len(data) > identityMax {
		return fullPath, "its contents no longer match the copy OkProxy made"
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != expectedDigest {
		return fullPath, "its contents no longer match the copy OkProxy made"
	}

	if err := idRoot.Remove(fileName); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fullPath, err.Error()
	}
	return "", ""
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
