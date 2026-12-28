package e2e

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// cut opens a stream of events and a WebSocket. The function that it returns
// waits until both have ended, and checks that nothing looks complete.
func (b *browser) cut() (ended func()) {
	b.Helper()
	next, _ := b.watch()
	if _, err := next(); err != nil {
		b.Fatal(err)
	}
	s := b.open()
	return func() {
		b.Helper()
		var err error
		b.eventually("the events end", func() bool { _, err = next(); return err != nil })
		if err == io.EOF {
			b.Error("the response ended as if it were complete")
		}
		for {
			op, _, err := s.receive()
			if ne, ok := err.(interface{ Timeout() bool }); ok && ne.Timeout() {
				b.Error("the WebSocket is still open")
			}
			if err != nil || op == opClose {
				return
			}
		}
	}
}

func TestClientRestart(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.issue("laptop", domain)
	w.serve()
	b := w.browser(domain)
	b.becomes(502, "Tunnel client not connected for "+domain)
	for _, end := range []func(*process){
		(*process).stop,
		(*process).kill,
		func(p *process) { // it hangs, and somebody starts another one
			os.RemoveAll(w.path(".okproxy-locks")) // as on another computer
			p.Process.Signal(syscall.SIGSTOP)
		},
	} {
		p := w.connect("laptop", "--parallel-sockets", "2")
		b.want("/hello", 200, "hello")
		ended := b.cut()
		end(p)
		next := w.connect("laptop")
		ended()
		b.exercise(1 << 20)
		next.stop()
		b.becomes(502, "Tunnel client not connected for "+domain)
	}
}

func TestServerRestart(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.issue("laptop", domain)
	w.serve()
	p := w.connect("laptop", "--parallel-sockets", "2")
	b := w.browser(domain)
	for i, end := range []func(*process){(*process).stop, (*process).kill} {
		b.want("/hello", 200, "hello")
		ended := b.cut()
		end(w.server)
		ended()
		w.waitStatus("laptop.json", "reconnecting", func(s status) bool { return s.State == "reconnecting" && s.Error != "" })
		w.serve()
		w.ready("laptop")
		w.waitStatus("laptop.json", "connected again", func(s status) bool { return s.State == "connected" && s.connectedLanes() == 2 && s.Reconnects > i })
		b.exercise(1 << 20)
	}
	p.stop()
}

// A new registry takes effect while the server runs.
func TestRevocation(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.issue("laptop", domain)
	w.issue("nas", other)
	w.serve()
	w.connect("laptop")
	w.connect("nas")
	b := w.browser(domain)
	b.want("/hello", 200, "hello")
	ended := b.cut()

	// A damaged upload changes nothing.
	good, err := os.ReadFile(w.path("registry.json"))
	w.must(err)
	w.must(os.WriteFile(w.path("registry.json"), good[:len(good)/2], 0o600))
	w.server.logs("registry cannot be read, still using the last good version")
	b.want("/hello", 200, "hello")
	if out, code := w.run("status", "--status-file", "server.json"); code != 1 || !strings.Contains(out, "not ready: registry") {
		t.Errorf("status with a damaged registry: %d %s", code, out)
	}

	w.ca("revoke", "laptop")
	w.export()
	start := time.Now()
	w.waitStatus("laptop.json", "revoked", func(s status) bool {
		return s.State == "reconnecting" && s.Error == "the server refused this identity: revoked"
	})
	t.Logf("the client knows after %v", time.Since(start))
	ended()
	b.becomes(404, "Unknown tunnel domain")
	w.browser(other).exercise(1 << 20)

	// An old registry does not bring it back, also after a restart of the client.
	w.must(os.WriteFile(w.path("registry.json"), good, 0o600))
	w.server.logs(`(?i)registry cannot be read.*generation`)
	w.must(os.RemoveAll(w.path(".okproxy-locks")))
	w.client("laptop")
	w.waitStatus("laptop.json", "refused", func(s status) bool { return strings.Contains(s.Error, "revoked") })
	b.want("/hello", 503, "Domain metadata unavailable") // the old file still lists it
}

func (w *world) rename(from, to string) {
	w.Helper()
	w.must(os.Rename(w.path(from), w.path(to)))
}

// A client gets a new file for the same name. The old one ends at once.
func TestClientRenewal(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.issue("laptop", domain)
	w.serve()
	old := w.connect("laptop")
	b := w.browser(domain)
	b.want("/hello", 200, "hello")
	if out, code := w.run("ca", "issue-client", "--name", "laptop", "--domain", domain, "--server", w.tunnel); code == 0 {
		t.Errorf("a second owner without --replace:\n%s", out)
	}
	w.issue("laptop", domain, "--replace", "--out", "renewed.okproxy")
	w.waitStatus("laptop.json", "refused", func(s status) bool { return strings.Contains(s.Error, "revoked") })
	b.becomes(502, "not connected")

	// The old process still holds the lock, so the new one says so.
	w.rename("renewed.okproxy", "laptop.okproxy")
	second := w.client("laptop")
	if code := second.end(); code != 3 || !strings.Contains(second.log.String(), "already in use by okproxy client (pid ") {
		t.Errorf("exit code %d\n%s", code, second.log)
	}
	old.stop()
	w.connect("laptop")
	b.exercise(1 << 20)
}

// In the app, importing the new file is all there is to do.
func TestClientRenewalInApp(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.issue("laptop", domain)
	w.serve()
	app := w.app("laptop", `{"target":"`+w.targetAddr+`"}`)
	b := w.browser(domain)
	b.want("/hello", 200, "hello")
	w.issue("laptop", domain, "--replace", "--out", "renewed.okproxy")
	b.becomes(502, "not connected")
	a := openPage(w, "http://127.0.0.1:"+app.Args[4]+"/")
	renewed, err := os.ReadFile(w.path("renewed.okproxy"))
	w.must(err)
	a.post("api/identity", string(renewed))
	w.ready("laptop")
	b.exercise(1 << 20)
	app.stop()
}

// Renewing the certificates of the server keeps its keys, so nobody else has
// to do anything.
func TestServerRenewal(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.issue("laptop", domain)
	w.serve()
	client := w.connect("laptop")
	w.ca("issue-server", "--host", "127.0.0.1", "--renew")
	w.export()
	w.browser(domain).becomes(200, "hello")
	w.server.stop()
	w.rename("server-renewed.okproxy", "server.okproxy")
	w.serve()
	w.ready("laptop")
	w.browser(domain).exercise(1 << 20)
	client.stop()
}

// New keys of the server are a different server to every client, until it gets
// a new file.
func TestServerKeyChange(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.issue("laptop", domain)
	w.serve()
	old := w.connect("laptop")
	b := w.browser(domain)
	w.ca("issue-server", "--host", "127.0.0.1", "--replace", "--out", "new-server.okproxy")
	w.export()
	w.server.stop()
	w.rename("new-server.okproxy", "server.okproxy")
	w.serve()
	w.waitStatus("laptop.json", "refuses the server", func(s status) bool {
		return strings.Contains(s.Error, "the server does not have the keys in this identity file")
	})
	b.want("/hello", 502, "not connected")
	old.stop()
	w.issue("laptop", domain, "--replace", "--out", "renewed.okproxy")
	w.rename("renewed.okproxy", "laptop.okproxy")
	w.connect("laptop")
	b.exercise(1 << 20)
}

// With --keep-old, new files work with the old and the new keys, so clients can
// move one by one before the server does.
func TestServerKeyChangeWithoutGap(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.issue("laptop", domain)
	w.serve()
	old := w.connect("laptop")
	b := w.browser(domain)
	w.ca("issue-server", "--host", "127.0.0.1", "--replace", "--keep-old", "--out", "new-server.okproxy")
	w.export()
	b.want("/hello", 200, "hello")
	w.issue("laptop", domain, "--replace", "--out", "renewed.okproxy")
	old.stop()
	w.rename("renewed.okproxy", "laptop.okproxy")
	w.connect("laptop") // to the old keys
	b.want("/hello", 200, "hello")
	w.server.stop()
	w.rename("new-server.okproxy", "server.okproxy")
	w.serve()
	w.ready("laptop") // the same process, to the new keys
	b.exercise(1 << 20)
}

func TestStatusExitCodes(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.issue("laptop", domain)
	expect := func(want int, text string, args ...string) string {
		t.Helper()
		out, code := w.run(append([]string{"status"}, args...)...)
		if code != want || !strings.Contains(out, text) {
			t.Errorf("status %v: exit code %d, %s; want %d, %s", args, code, out, want, text)
		}
		return out
	}
	expect(2, "usage")
	expect(2, "flag provided but not defined", "--nothing")
	expect(2, "usage", "--status-file", "server.json", "more")
	expect(1, "no such file", "--status-file", "server.json")
	w.serve()
	out := expect(0, "\nready\n", "--status-file", "server.json")
	if !strings.HasPrefix(out, "server behind-proxy, pid ") || !strings.Contains(out, "\ngeneration 3\n") {
		t.Error(out)
	}
	expect(1, "laptop is not connected", "--status-file", "server.json", "--expect", "laptop")
	client := w.connect("laptop")
	out = expect(0, "ready", "--status-file", "server.json", "--expect", "laptop")
	key := strings.Fields(out[strings.Index(out, "session "):])[1]
	expect(0, "ready", "--status-file", "server.json", "--expect", key, "--expect", "laptop")
	expect(1, "nas is not connected", "--status-file", "server.json", "--expect", key, "--expect", "nas")
	expect(0, "state connected\n", "--status-file", "laptop.json")
	expect(0, "client laptop to "+w.tunnel, "--status-file", "laptop.json", "--expect", "laptop")
	expect(1, "this is client laptop, not nas", "--status-file", "laptop.json", "--expect", "nas")

	w.server.kill()
	w.waitStatus("laptop.json", "reconnecting", func(s status) bool { return s.State == "reconnecting" })
	expect(1, "state reconnecting\n", "--status-file", "laptop.json")
	start := time.Now()
	expect(1, "not ready", "--status-file", "laptop.json", "--wait", "1500ms")
	if d := time.Since(start); d < 1500*time.Millisecond {
		t.Errorf("--wait gave up after %v", d)
	}
	w.must(os.WriteFile(w.path("bad.json"), []byte("{}"), 0o600))
	expect(1, "not a status file", "--status-file", "bad.json")

	// The file of a server that was killed stays, but it gets old.
	w.eventually("the file is too old", func() bool {
		out, code := w.run("status", "--status-file", "server.json")
		return code == 1 && strings.Contains(out, "the server is not running or hangs")
	})
	w.serve()
	expect(0, "state connected\n", "--status-file", "laptop.json", "--wait", patience.String())
	client.stop()
	expect(1, "state stopped", "--status-file", "laptop.json")
	w.server.stop()
	expect(1, "no such file", "--status-file", "server.json")
}

func TestExitCodes(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.issue("laptop", domain)
	expect := func(want int, text string, args ...string) {
		t.Helper()
		p := w.start(strings.Join(args, " "), w.command(program, args...))
		if code := p.end(); code != want || !strings.Contains(p.log.String(), text) {
			t.Errorf("okproxy %v: exit code %d, want %d %q\n%s", args, code, want, text, p.log)
		}
	}
	client := func(args ...string) []string {
		return append([]string{"client", "--identity", "laptop.okproxy", "--target", w.targetAddr, "--status-file", "failed.json"}, args...)
	}
	expect(2, "usage")
	expect(2, `unknown command "nothing"`, "nothing")
	expect(0, "okproxy 1.2.3", "version")
	expect(2, "--identity is missing", "client")
	expect(2, "no such file", client("--identity", "none.okproxy")...)
	expect(2, "identity of a server", client("--identity", "server.okproxy")...)
	expect(2, "want host:port", client("--target", "nowhere")...)
	expect(2, "does not include the domain", client("--domain", other)...)
	expect(1, "not a directory", client("--lock-dir", "laptop.okproxy")...)
	var s status
	data, err := os.ReadFile(w.path("failed.json"))
	if err != nil || json.Unmarshal(data, &s) != nil || s.State != "failed" || s.Error == "" {
		t.Errorf("status file: %s %v", data, err)
	}
	expect(1, "no such file", "server", "--identity", "none.okproxy", "--registry", "registry.json", "--tls-addr", w.tunnel, "--http-addr", w.public)
	expect(1, "belongs to a client", "server", "--identity", "laptop.okproxy", "--registry", "registry.json", "--tls-addr", w.tunnel, "--http-addr", w.public)
	expect(1, "registry", "server", "--identity", "server.okproxy", "--registry", "none.json", "--tls-addr", w.tunnel, "--http-addr", w.public)
	expect(2, "needs --edge", "server", "--accept-tos")
	w.serve()
	expect(1, "address already in use", "server", "--identity", "server.okproxy", "--registry", "registry.json", "--tls-addr", w.tunnel, "--http-addr", w.public)

	// Files that others can read are not private keys any more.
	w.must(os.Chmod(w.path("laptop.okproxy"), 0o644))
	expect(2, "0600", client()...)
	w.must(os.Chmod(w.path("laptop.okproxy"), 0o600))

	// A second app says that one is running already.
	w.app("laptop", `{"target":"`+w.targetAddr+`"}`)
	port := freeAddr(t)[len("127.0.0.1:"):]
	expect(3, "already", "app", "--port", port, "--state-dir", filepath.Join(w.dir, "app-laptop"))
	expect(3, "this identity is already in use by OkProxy Client", client()...)
}
