package pki

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// ErrDirSync is wrapped when a file was atomically renamed into place, but
// opening, syncing, or closing its parent directory failed. Because the rename
// already succeeded, the new file may be visible on disk even though power-loss
// durability is uncertain; callers must not assume the write did not commit.
var ErrDirSync = errors.New("directory sync after rename failed")

// WriteSecret atomically replaces path with a file of mode 0600.
func WriteSecret(path string, data []byte) error { return writeFile(path, data, 0o600) }

var syncDir = defaultSyncDir

func defaultSyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

func writeFile(path string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".okproxy-*") // created with 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails after the rename, as intended
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	// Without this a power loss could bring the old file back, and with it a
	// revoked identity. Any error here happens after the rename succeeded.
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("%s: %w: %w", path, ErrDirSync, err)
	}
	return nil
}

// ReadSecret reads a file with private keys. It refuses symlinks, files of
// other users, files that group or others can access, and files over limit.
func ReadSecret(path string, limit int) ([]byte, error) {
	// O_NONBLOCK: opening a named pipe must fail below, not wait here.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat() // the opened file, not the path: no race
	if err != nil {
		return nil, err
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); !st.Mode().IsRegular() || !ok || int(sys.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%s: must be a regular file owned by this user", path)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: mode %04o is too open, want 0600", path, st.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, limit)
	}
	return data, nil
}
