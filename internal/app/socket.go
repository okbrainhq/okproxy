package app

import (
	"bufio"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"
)

const maxMenuClients = 32

// menuWriteTimeout drops a stuck or unresponsive socket client so it never
// blocks the app or other clients. Overridden in tests for speed.
var menuWriteTimeout = 2 * time.Second

// listenMenuSocket prepares and binds the Unix stream socket for --menu-socket.
// Ownership is serialized by a companion lock file beside the socket path so a
// second instance with a different state directory can never displace a live
// socket. It refuses in-use sockets even when created without the lock file,
// and only unlinks a proven stale socket or the exact inode created here.
func listenMenuSocket(rawPath string) (*net.UnixListener, func(), error) {
	path := strings.TrimSpace(rawPath)
	if path == "" {
		return nil, nil, errors.New("menu socket path is empty")
	}
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, nil, fmt.Errorf("menu socket path: %w", err)
		}
		path = filepath.Join(home, strings.TrimPrefix(path, "~"))
	}
	path = filepath.Clean(path)
	dir := filepath.Dir(path)

	if err := ensurePrivateSocketDir(dir); err != nil {
		return nil, nil, err
	}

	unlockSock, err := lockFile(path+".lock", "menu socket "+path)
	if err != nil {
		return nil, nil, err
	}
	keepLock := false
	defer func() {
		if !keepLock {
			unlockSock()
		}
	}()

	// Inspect any existing path: refuse non-sockets and live listeners; remove
	// only a proven stale socket (ECONNREFUSED).
	if st, err := os.Lstat(path); err == nil {
		if st.Mode().Type() != fs.ModeSocket {
			return nil, nil, fmt.Errorf("menu socket path %s already exists and is not a socket", path)
		}
		conn, dialErr := net.DialTimeout("unix", path, 250*time.Millisecond)
		if dialErr == nil {
			conn.Close()
			return nil, nil, fmt.Errorf("%w (menu socket %s)", ErrAlreadyRunning, path)
		}
		if !errors.Is(dialErr, syscall.ECONNREFUSED) && !errors.Is(dialErr, fs.ErrNotExist) {
			return nil, nil, fmt.Errorf("menu socket %s is not stale: %w", path, dialErr)
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, nil, fmt.Errorf("cannot remove stale menu socket %s: %w", path, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("cannot inspect menu socket %s: %w", path, err)
	}

	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, nil, fmt.Errorf("cannot open menu socket %s: %w", path, err)
	}
	// Never let net.UnixListener unlink blindly by name on Close; cleanup below
	// checks dev/ino first so it can only unlink the exact socket we created.
	ln.SetUnlinkOnClose(false)

	sockSt, statErr := os.Lstat(path)
	if statErr != nil || sockSt.Mode().Type() != fs.ModeSocket {
		ln.Close()
		return nil, nil, fmt.Errorf("cannot inspect newly created menu socket %s: %v", path, statErr)
	}
	sockSys, hasSys := sockSt.Sys().(*syscall.Stat_t)
	var sockDev, sockIno uint64
	if hasSys {
		sockDev, sockIno = uint64(sockSys.Dev), uint64(sockSys.Ino)
	}

	unlinkOwned := func() {
		cur, err := os.Lstat(path)
		if err != nil || cur.Mode().Type() != fs.ModeSocket {
			return
		}
		if hasSys {
			curSys, ok := cur.Sys().(*syscall.Stat_t)
			if !ok || uint64(curSys.Dev) != sockDev || uint64(curSys.Ino) != sockIno {
				return
			}
		}
		_ = os.Remove(path)
	}

	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		unlinkOwned()
		return nil, nil, fmt.Errorf("cannot set permissions on menu socket %s: %w", path, err)
	}

	keepLock = true
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			ln.Close()
			unlinkOwned()
			unlockSock()
		})
	}
	return ln, cleanup, nil
}

func ensurePrivateSocketDir(dir string) error {
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("cannot create menu socket directory %s: %w", dir, err)
		}
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("cannot inspect menu socket directory %s: %w", dir, err)
	}
	if !st.IsDir() {
		return fmt.Errorf("menu socket directory %s is not a directory", dir)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(sys.Uid) != currentEuid() {
		return fmt.Errorf("menu socket directory %s must be owned by the current user", dir)
	}
	if perm := st.Mode().Perm(); perm != 0o700 {
		return fmt.Errorf("menu socket directory %s has mode %04o, want 0700", dir, perm)
	}
	return nil
}

// serveMenuSocket accepts menu clients until ctx ends, then closes all active
// connections and waits for their goroutines to exit.
func serveMenuSocket(ctx context.Context, a *App, ln *net.UnixListener, url string) (wait func()) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := map[net.Conn]struct{}{}

	stopAfter := context.AfterFunc(ctx, func() {
		ln.Close()
		mu.Lock()
		for c := range conns {
			c.Close()
		}
		mu.Unlock()
	})

	wg.Go(func() {
		for {
			conn, err := ln.AcceptUnix()
			if err != nil {
				if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
					a.log.Warn("menu socket accept", "error", err)
				}
				return
			}
			mu.Lock()
			if ctx.Err() != nil || len(conns) >= maxMenuClients {
				mu.Unlock()
				conn.Close()
				if ctx.Err() == nil {
					a.log.Warn("menu socket: too many clients, dropping connection")
				}
				continue
			}
			conns[conn] = struct{}{}
			mu.Unlock()

			wg.Go(func() {
				defer func() {
					mu.Lock()
					delete(conns, conn)
					mu.Unlock()
					conn.Close()
				}()
				serveMenuSocketClient(ctx, a, conn, url)
			})
		}
	})

	return func() {
		stopAfter()
		ln.Close()
		mu.Lock()
		for c := range conns {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}
}

func serveMenuSocketClient(ctx context.Context, a *App, conn net.Conn, url string) {
	cctx, ccancel := context.WithCancel(ctx)
	defer ccancel()
	stopClose := context.AfterFunc(cctx, func() { conn.Close() })
	defer stopClose()

	errorsCh := make(chan string, 16)
	var writerDone sync.WaitGroup
	writerDone.Go(func() {
		defer ccancel()
		send := func(v any) bool {
			line, err := json.Marshal(v)
			if err != nil {
				return false
			}
			if err := conn.SetWriteDeadline(time.Now().Add(menuWriteTimeout)); err != nil {
				return false
			}
			_, err = conn.Write(append(line, '\n'))
			return err == nil
		}

		changed, cancelSub := a.hub.subscribe()
		defer cancelSub()

		if !send(map[string]string{"url": url}) {
			return
		}
		var last menuStatus
		for {
			s := a.state()
			next := menuStatus{Status: s.Status, Autostart: s.Autostart, Identities: s.Identities}
			if !reflect.DeepEqual(quiet(next), quiet(last)) {
				if !send(next) {
					return
				}
				last = next
			}
			select {
			case <-cctx.Done():
				return
			case text := <-errorsCh:
				if !send(map[string]string{"error": text}) {
					return
				}
			case <-changed:
				select {
				case <-cctx.Done():
					return
				case text := <-errorsCh:
					if !send(map[string]string{"error": text}) {
						return
					}
				case <-time.After(menuPause):
				}
			}
		}
	})

	fail := func(text string) {
		a.log.Warn("menu socket command failed", "reason", text)
		select {
		case errorsCh <- text:
		default:
			// Client is not draining responses: drop it so it never stalls anything.
			ccancel()
			conn.Close()
		}
	}

	lines := bufio.NewScanner(conn)
	lines.Buffer(nil, 64<<10)
	for lines.Scan() {
		if cctx.Err() != nil {
			break
		}
		if len(lines.Bytes()) == 0 {
			continue
		}
		var c menuCommand
		if json.Unmarshal(lines.Bytes(), &c) != nil {
			fail("The menu sent a command that is not valid.")
			continue
		}
		if err := a.doMenuCommand(c); err != nil {
			fail(err.Error())
		}
	}
	if err := lines.Err(); err != nil && cctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
		a.log.Warn("menu socket client closed", "error", err)
	}
	ccancel()
	conn.Close()
	writerDone.Wait()
}
