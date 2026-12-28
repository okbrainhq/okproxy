package client

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/okbrainhq/okproxy/internal/pki"
)

// lockIdentity makes this process the only one that runs the tunnel of id. Two
// of them would push each other off the server for ever.
//
// The file is named after the CA and the client name, not after the identity
// file or its serial, so copies and renewals of one identity exclude each other
// too. It is never removed or renamed: that would let two processes hold locks
// on two files of the same name. The kernel frees the lock when the process
// ends, however it ends.
func lockIdentity(dir string, id *pki.Identity, owner string) (release func(), err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(id.Trust.PQRoot.Raw)
	h.Write(id.Trust.ClassicRoot.Raw)
	io.WriteString(h, id.Name)
	path := filepath.Join(dir, hex.EncodeToString(h.Sum(nil))+".lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		defer f.Close()
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("lock %s: %w", path, err)
		}
		return nil, fmt.Errorf("%w by %s", ErrIdentityInUse, holder(f))
	}
	// Only for the message above; the lock works without it.
	if err := f.Truncate(0); err == nil {
		fmt.Fprintf(f, "%s (pid %d)\n", printable(owner, 64), os.Getpid())
	}
	return func() { f.Close() }, nil
}

func holder(f *os.File) string {
	data, _ := io.ReadAll(io.LimitReader(f, 256))
	line, _, whole := strings.Cut(string(data), "\n")
	if !whole { // it has the lock, but has not written its name yet
		return "another program"
	}
	return printable(line, 128)
}

// printable keeps text from elsewhere harmless in logs and on terminals.
func printable(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return -1
		}
		return r
	}, s)
	return s[:min(len(s), limit)]
}
