package app

import (
	"bufio"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/client"
	"github.com/okbrainhq/okproxy/internal/pki/pkitest"
)

type socketMessage struct {
	URL        string          `json:"url"`
	Error      string          `json:"error"`
	Status     *client.Status  `json:"status"`
	Autostart  *bool           `json:"autostart"`
	Identities []IdentityEntry `json:"identities"`
}

func shortSocketTempDir(t *testing.T) string {
	t.Helper()
	// macOS sockaddr_un.sun_path is limited to 104 bytes, whereas t.TempDir()
	// under /var/folders/.../<long test name> already approaches that limit.
	dir, err := os.MkdirTemp("/tmp", "okp-sock-*")
	if err != nil {
		return t.TempDir()
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func dialMenuSocket(t *testing.T, sockPath string) (net.Conn, chan socketMessage, func(string)) {
	t.Helper()
	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial %s: %v", sockPath, err)
	}
	msgs := make(chan socketMessage, 128)
	go func() {
		defer close(msgs)
		sc := bufio.NewScanner(conn)
		sc.Buffer(nil, 256<<10)
		for sc.Scan() {
			var m socketMessage
			if err := json.Unmarshal(sc.Bytes(), &m, json.RejectUnknownMembers(true)); err != nil {
				t.Errorf("bad socket json %q: %v", sc.Text(), err)
				continue
			}
			msgs <- m
		}
	}()
	send := func(line string) {
		t.Helper()
		if _, err := io.WriteString(conn, line+"\n"); err != nil {
			t.Fatalf("write %q: %v", line, err)
		}
	}
	t.Cleanup(func() { conn.Close() })
	return conn, msgs, send
}

func waitSocketMsg(t *testing.T, msgs chan socketMessage, what string, match func(socketMessage) bool) socketMessage {
	t.Helper()
	deadline := time.After(15 * time.Second)
	for {
		select {
		case m, ok := <-msgs:
			if !ok {
				t.Fatalf("socket closed while waiting for %s", what)
			}
			if match(m) {
				return m
			}
		case <-deadline:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func TestMenuSocketMultiClientAndCommands(t *testing.T) {
	k := pkitest.New(t)
	k.ServerAddr = "edge.example.com:9443"
	keyDir := t.TempDir()
	key1 := writeKeyFile(t, filepath.Join(keyDir, "k1.okproxy"), file(t, k, k.Client("k1", "k1.example.com")), 0o600)
	key2 := writeKeyFile(t, filepath.Join(keyDir, "k2.okproxy"), file(t, k, k.Client("k2", "k2.example.com")), 0o600)

	stateDir := t.TempDir()
	// Parent directory does not exist yet: app must create it with 0700 and socket with 0600.
	sockDir := filepath.Join(shortSocketTempDir(t), "okproxy-go")
	sockPath := filepath.Join(sockDir, "menu.sock")

	o, fl := options(t, stateDir)
	o.MenuSocket = sockPath
	url, quit, done := start(t, o)

	// Verify directory 0700 and socket 0600 permissions.
	if st, err := os.Lstat(sockDir); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("socket dir mode: %v %v", st, err)
	}
	if st, err := os.Lstat(sockPath); err != nil || st.Mode().Type() != os.ModeSocket || st.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode: %v %v", st, err)
	}

	// Connect two clients simultaneously.
	c1, m1, send1 := dialMenuSocket(t, sockPath)
	c2, m2, send2 := dialMenuSocket(t, sockPath)

	first1 := waitSocketMsg(t, m1, "c1 url", func(m socketMessage) bool { return m.URL != "" })
	first2 := waitSocketMsg(t, m2, "c2 url", func(m socketMessage) bool { return m.URL != "" })
	if first1.URL != url || first2.URL != url {
		t.Fatalf("urls: %q %q want %q", first1.URL, first2.URL, url)
	}
	waitSocketMsg(t, m1, "c1 initial status", func(m socketMessage) bool { return m.Status != nil && m.Identities != nil })
	waitSocketMsg(t, m2, "c2 initial status", func(m socketMessage) bool { return m.Status != nil && m.Identities != nil })

	// Client 1 sends a failing command: ONLY Client 1 gets the error line!
	send1(`{"cmd":"add-identity","path":"/nonexistent/path.okproxy"}`)
	waitSocketMsg(t, m1, "c1 error", func(m socketMessage) bool { return strings.Contains(m.Error, "not found") })
	select {
	case unexpected := <-m2:
		if unexpected.Error != "" {
			t.Fatalf("client 2 received client 1's error: %+v", unexpected)
		}
	case <-time.After(150 * time.Millisecond):
	}

	// Client 1 adds key1 and key2; BOTH clients see both keys in status updates.
	send1(`{"cmd":"add-identity","path":"` + key1 + `"}`)
	waitSocketMsg(t, m1, "c1 sees key1", func(m socketMessage) bool { return len(m.Identities) == 1 && m.Identities[0].Name == "k1" })
	waitSocketMsg(t, m2, "c2 sees key1", func(m socketMessage) bool { return len(m.Identities) == 1 && m.Identities[0].Name == "k1" })

	send2(`{"cmd":"add-identity","path":"` + key2 + `"}`)
	got := waitSocketMsg(t, m1, "c1 sees key2", func(m socketMessage) bool { return len(m.Identities) == 2 })
	id1, id2 := got.Identities[0].ID, got.Identities[1].ID

	// Client 2 switches to key2 while stopped (no target needed when stopped); Client 1 sees active change.
	send2(`{"cmd":"use-identity","id":"` + id2 + `"}`)
	waitSocketMsg(t, m1, "c1 sees key2 active", func(m socketMessage) bool { return len(m.Identities) == 2 && m.Identities[1].Active })

	// Set target on key1 and start the tunnel; switching back to key2 without a
	// target while live returns a plain-word error only to the caller and keeps
	// key1 running, while switching with a target succeeds.
	send2(`{"cmd":"use-identity","id":"` + id1 + `","target":"localhost:4100"}`)
	waitSocketMsg(t, m1, "c1 sees key1 active with target", func(m socketMessage) bool {
		return len(m.Identities) == 2 && m.Identities[0].Active && m.Identities[0].Target == "localhost:4100"
	})
	send2(`{"cmd":"start"}`)
	waitSocketMsg(t, m2, "c2 sees tunnel connected", func(m socketMessage) bool {
		return m.Status != nil && m.Status.State == client.StateConnected && m.Status.Target == "localhost:4100"
	})
	send2(`{"cmd":"use-identity","id":"` + id2 + `"}`)
	waitSocketMsg(t, m2, "c2 missing-target error", func(m socketMessage) bool {
		return strings.Contains(m.Error, "Set the local target for k2 first")
	})
	if fl.count() != 1 || fl.last().cfg.Identity.Name != "k1" {
		t.Fatalf("missing-target switch disturbed tunnel: count=%d name=%s", fl.count(), fl.last().cfg.Identity.Name)
	}
	send2(`{"cmd":"use-identity","id":"` + id2 + `","target":"localhost:4200"}`)
	waitSocketMsg(t, m1, "c1 sees key2 connected with target", func(m socketMessage) bool {
		return len(m.Identities) == 2 && m.Identities[1].Active && m.Identities[1].Target == "localhost:4200" &&
			m.Status != nil && m.Status.State == client.StateConnected && m.Status.Target == "localhost:4200"
	})
	if fl.count() != 2 || fl.last().cfg.Identity.Name != "k2" {
		t.Fatalf("switch with target did not restart on k2: count=%d name=%s", fl.count(), fl.last().cfg.Identity.Name)
	}
	send2(`{"cmd":"stop"}`)
	waitSocketMsg(t, m2, "c2 sees tunnel stopped", func(m socketMessage) bool {
		return m.Status != nil && m.Status.State == client.StateStopped
	})

	// Disconnecting Client 1 must NOT stop the app or disturb Client 2.
	c1.Close()
	send2(`{"cmd":"remove-identity","id":"` + id1 + `"}`)
	waitSocketMsg(t, m2, "c2 sees key1 removed", func(m socketMessage) bool { return len(m.Identities) == 1 && m.Identities[0].ID == id2 })

	// Clean exit removes the socket file.
	c2.Close()
	quit()
	ended(t, done)
	if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket was not removed on clean exit: %v", err)
	}
}

func TestMenuSocketStuckClientDropped(t *testing.T) {
	origTimeout := menuWriteTimeout
	menuWriteTimeout = 150 * time.Millisecond
	t.Cleanup(func() { menuWriteTimeout = origTimeout })

	stateDir := t.TempDir()
	sockPath := filepath.Join(shortSocketTempDir(t), "okproxy-go", "menu.sock")
	o, _ := options(t, stateDir)
	o.MenuSocket = sockPath
	_, quit, done := start(t, o)
	defer func() { quit(); ended(t, done) }()

	// Connect a stuck client that NEVER reads, and reduce its recv buffer to fill quickly.
	stuck, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer stuck.Close()
	if uc, ok := stuck.(*net.UnixConn); ok {
		_ = uc.SetReadBuffer(1024)
	}

	// Connect a healthy client.
	_, healthyMsgs, sendHealthy := dialMenuSocket(t, sockPath)
	waitSocketMsg(t, healthyMsgs, "healthy url", func(m socketMessage) bool { return m.URL != "" })
	waitSocketMsg(t, healthyMsgs, "healthy status", func(m socketMessage) bool { return m.Status != nil })

	// Spam bad commands from stuck client without reading so its error queue/write buffer fills and it gets dropped.
	for range 256 {
		if _, err := io.WriteString(stuck, `{"cmd":"unknown"}`+"\n"); err != nil {
			break
		}
	}

	// Healthy client remains completely responsive!
	sendHealthy(`{"cmd":"unknown"}`)
	waitSocketMsg(t, healthyMsgs, "healthy still alive", func(m socketMessage) bool { return m.Error != "" })
}

func TestMenuSocketStaleAndPermissions(t *testing.T) {
	// 1. Stale socket is removed and replaced.
	sockDir := filepath.Join(shortSocketTempDir(t), "okproxy-go")
	must(t, os.MkdirAll(sockDir, 0o700))
	sockPath := filepath.Join(sockDir, "menu.sock")
	staleLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	must(t, err)
	staleLn.SetUnlinkOnClose(false)
	staleLn.Close()
	if st, err := os.Lstat(sockPath); err != nil || st.Mode().Type() != os.ModeSocket {
		t.Fatalf("expected stale socket: %v %v", st, err)
	}

	o, _ := options(t, t.TempDir())
	o.MenuSocket = sockPath
	_, quit, done := start(t, o)
	_, msgs, _ := dialMenuSocket(t, sockPath)
	waitSocketMsg(t, msgs, "url after stale cleanup", func(m socketMessage) bool { return m.URL != "" })
	quit()
	ended(t, done)

	// 2. Non-socket file at socket path is refused and NEVER deleted.
	nonSock := filepath.Join(sockDir, "regular.txt")
	must(t, os.WriteFile(nonSock, []byte("keep me"), 0o600))
	o2, _ := options(t, t.TempDir())
	o2.MenuSocket = nonSock
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := Run(ctx, o2); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("non-socket should be refused, got: %v", err)
	}
	if data, err := os.ReadFile(nonSock); err != nil || string(data) != "keep me" {
		t.Fatalf("non-socket file was modified or deleted: %q %v", data, err)
	}

	// 3. Parent directory with bad permissions (0755) is refused.
	badDir := filepath.Join(shortSocketTempDir(t), "open-dir")
	must(t, os.MkdirAll(badDir, 0o755))
	must(t, os.Chmod(badDir, 0o755))
	o3, _ := options(t, t.TempDir())
	o3.MenuSocket = filepath.Join(badDir, "menu.sock")
	if err := Run(ctx, o3); err == nil || !strings.Contains(err.Error(), "0700") {
		t.Fatalf("bad dir mode should be refused, got: %v", err)
	}

	// 4. Combining --menu and --menu-socket is refused.
	o4, _ := options(t, t.TempDir())
	o4.MenuIn, o4.MenuOut = strings.NewReader(""), io.Discard
	o4.MenuSocket = filepath.Join(sockDir, "both.sock")
	if err := Run(ctx, o4); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("combining menu and menu-socket should fail: %v", err)
	}
}

func TestM8MenuSocketRefusesLiveSocketFromSecondStateDir(t *testing.T) {
	sockDir := filepath.Join(shortSocketTempDir(t), "okproxy-go")
	sockPath := filepath.Join(sockDir, "menu.sock")

	// 1. Start first app with stateDir1 on sockPath.
	o1, _ := options(t, t.TempDir())
	o1.MenuSocket = sockPath
	_, quit1, done1 := start(t, o1)
	defer func() { quit1(); ended(t, done1) }()

	// Second app with a DIFFERENT stateDir2 pointing at the SAME sockPath MUST be refused!
	o2, _ := options(t, t.TempDir())
	o2.MenuSocket = sockPath
	ctx2, cancel2 := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel2()
	if err := Run(ctx2, o2); err == nil || !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("M8 regression: second state dir displaced live menu socket: %v", err)
	}

	// First listener must STILL be alive and serving!
	_, msgs, _ := dialMenuSocket(t, sockPath)
	waitSocketMsg(t, msgs, "first listener still alive", func(m socketMessage) bool { return m.URL != "" })

	// 2. Even an external live Unix listener without a .lock file MUST be refused and never unlinked.
	extSock := filepath.Join(sockDir, "external.sock")
	extLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: extSock, Net: "unix"})
	must(t, err)
	defer extLn.Close()
	if _, _, err := listenMenuSocket(extSock); err == nil || !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("M8 regression: listenMenuSocket displaced external live listener: %v", err)
	}
	if _, err := os.Lstat(extSock); err != nil {
		t.Fatalf("M8 regression: external live socket was removed: %v", err)
	}

	// 3. Double cleanup is safe and never removes a replaced socket at the same path.
	ownSock := filepath.Join(sockDir, "owned.sock")
	ln, cleanup, err := listenMenuSocket(ownSock)
	must(t, err)
	ln.Close()
	cleanup()
	cleanup() // idempotent second call
	if _, err := os.Lstat(ownSock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owned socket not removed on cleanup: %v", err)
	}
}
