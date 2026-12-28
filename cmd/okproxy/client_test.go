package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/client"
	"github.com/okbrainhq/okproxy/internal/client/clienttest"
)

var built struct {
	sync.Once
	dir string
	err error
}

func TestMain(m *testing.M) {
	// Non-interactive and nohup shells ignore SIGHUP (and sometimes SIGINT);
	// okproxy client preserves an ignored disposition on purpose. Keeping any
	// ignored stop signal caught here causes execve to reset it to SIG_DFL in
	// child processes while still discarding signals sent to the test runner.
	var caught []os.Signal
	for _, sig := range []os.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP} {
		if signal.Ignored(sig) {
			caught = append(caught, sig)
		}
	}
	if len(caught) > 0 {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, caught...)
		defer signal.Stop(ch)
	}
	code := m.Run()
	if built.dir != "" {
		os.RemoveAll(built.dir)
	}
	os.Exit(code)
}

// program builds okproxy once for all tests that run it.
func program(t *testing.T) string {
	t.Helper()
	built.Do(func() {
		if built.dir, built.err = os.MkdirTemp("", "okproxy-test"); built.err != nil {
			return
		}
		out, err := exec.Command("go", "build", "-race=false", "-ldflags", "-X main.version=1.2.3", "-o", filepath.Join(built.dir, "okproxy"), ".").CombinedOutput()
		if err != nil {
			built.err = fmt.Errorf("%w\n%s", err, out)
		}
	})
	if built.err != nil {
		t.Fatal(built.err)
	}
	return filepath.Join(built.dir, "okproxy")
}

// child is a running okproxy client with a status pipe and a home of its own.
type child struct {
	*exec.Cmd
	t      *testing.T
	stdin  io.WriteCloser
	status *bufio.Reader // file descriptor 3
	stderr *bytes.Buffer // complete after wait
	last   client.Status
}

func startChild(t *testing.T, home string, args ...string) *child {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	c := &child{Cmd: exec.CommandContext(t.Context(), program(t), append([]string{"client", "--status-fd", "3", "--exit-on-stdin-eof"}, args...)...),
		t: t, status: bufio.NewReader(r), stderr: &bytes.Buffer{}}
	c.Env = append(os.Environ(), "HOME="+home)
	c.ExtraFiles, c.Stderr = []*os.File{w}, c.stderr
	if c.stdin, err = c.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	time.AfterFunc(30*time.Second, func() { c.Process.Kill() })
	if line, _ := c.status.ReadString('\n'); line != `{"v":1,"version":"1.2.3"}`+"\n" {
		t.Fatalf("first line %q", line)
	}
	return c
}

// until reads the status until ok, or until its end.
func (c *child) until(what string, ok func(client.Status) bool) client.Status {
	c.t.Helper()
	for {
		line, err := c.status.ReadBytes('\n')
		if err != nil {
			if what == "end" {
				return c.last
			}
			c.t.Fatalf("no status %q; last %+v\n%s", what, c.last, c.stderr)
		}
		c.last = client.Status{}
		if err := json.Unmarshal(line, &c.last); err != nil || c.last.Version != 1 || c.last.Lanes == nil || c.last.Domains == nil {
			c.t.Fatalf("%v in %s", err, line)
		}
		if ok != nil && ok(c.last) {
			return c.last
		}
	}
}

func (c *child) state(want string) client.Status {
	c.t.Helper()
	return c.until(want, func(s client.Status) bool { return s.State == want })
}

// end reads the rest and returns the exit code.
func (c *child) end() (code int, last client.Status) {
	c.t.Helper()
	last = c.until("end", nil)
	c.Wait()
	return c.ProcessState.ExitCode(), last
}

func readStatus(t *testing.T, path string) (s client.Status) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || info.Mode().Perm() != 0o600 || json.Unmarshal(data, &s) != nil {
		t.Fatal(err, info.Mode(), string(data))
	}
	return s
}

func helloTarget(t *testing.T) string {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "hello from %s", r.Host) }))
	t.Cleanup(target.Close)
	return target.Listener.Addr().String()
}

func ask(t *testing.T, s *clienttest.Server, path string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	resp, err := s.Do(ctx, clienttest.Request{Path: path, PublicHost: "a.example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return string(resp.Body)
}

func TestClientProgram(t *testing.T) {
	t.Parallel()
	s, home, target := clienttest.New(t), t.TempDir(), helloTarget(t)
	id := s.Kit.Client("laptop", "a.example.com", "b.example.com")
	file := filepath.Join(home, "status.json")
	c := startChild(t, home, "--identity", s.Kit.Write(id), "--target", target, "--owner", "OkBrainCC", "--status-file", file,
		"--parallel-sockets", "2", "--domain", "a.example.com", "--preserve-host", "--target-timeout", "5000", "--target-keepalive-timeout", "0")
	if first := c.until("first", func(client.Status) bool { return true }); first.State != client.StateConnecting || first.Name != "laptop" || first.Server != s.Addr || first.Target != target {
		t.Fatalf("%+v", first)
	}
	up := c.until("both lanes", func(st client.Status) bool {
		return len(st.Lanes) == 2 && st.Lanes[0].State == client.LaneConnected && st.Lanes[1].State == client.LaneConnected
	})
	if up.State != client.StateConnected || strings.Join(up.Domains, " ") != "a.example.com" || !up.CertExpires.Equal(id.NotAfter) {
		t.Fatalf("%+v", up)
	}
	if got := ask(t, s, "/"); got != "hello from a.example.com" {
		t.Fatal(got)
	}
	c.until("counters", func(st client.Status) bool { return st.BytesOut == 24 && st.Lanes[1].RTTMs > 0 })
	for end := time.Now().Add(5 * time.Second); readStatus(t, file).State != client.StateConnected; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%+v", readStatus(t, file))
		}
	}

	// A renewed identity in another file is still the same client.
	second := startChild(t, home, "--identity", s.Kit.Write(s.Kit.Replace("laptop", "a.example.com")), "--target", target)
	code, last := second.end()
	want := fmt.Sprintf("this identity is already in use by OkBrainCC (pid %d)", c.Process.Pid)
	if code != 3 || last.State != client.StateFailed || last.Error != want || !strings.HasSuffix(second.stderr.String(), "okproxy client: "+want+"\n") {
		t.Fatalf("exit code %d, %+v\n%s", code, last, second.stderr)
	}

	s.Drop()
	again := c.until("reconnected", func(st client.Status) bool { return st.State == client.StateConnected && st.Reconnects == 1 })
	if again.Error != "" {
		t.Fatalf("%+v", again)
	}
	ask(t, s, "/")

	c.stdin.Close()
	code, last = c.end()
	if code != 0 || last.State != client.StateStopped || last.Error != "" {
		t.Fatalf("exit code %d, %+v\n%s", code, last, c.stderr)
	}
	if st := readStatus(t, file); st.State != client.StateStopped {
		t.Fatalf("%+v", st)
	}
	entries, _ := os.ReadDir(home)
	if info, err := os.Stat(filepath.Join(home, ".okproxy-locks")); err != nil || info.Mode().Perm() != 0o700 || len(entries) != 2 {
		t.Fatal(entries, err)
	}
	if log := c.stderr.String(); strings.Contains(log, "PRIVATE") || !strings.Contains(log, "msg=connected") {
		t.Fatal(log)
	}
}

func TestClientStops(t *testing.T) {
	t.Parallel()
	s, home := clienttest.New(t), t.TempDir()
	path := s.Kit.Write(s.Kit.Client("laptop", "a.example.com"))
	args := []string{"--identity", path, "--target", "127.0.0.1:1"}
	killed := startChild(t, home, args...)
	killed.state(client.StateConnected)
	killed.Process.Kill()
	killed.end()
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP} { // each also proves that the lock is free again
		c := startChild(t, home, args...)
		c.state(client.StateConnected)
		c.Process.Signal(sig)
		if code, last := c.end(); code != 0 || last.State != client.StateStopped {
			t.Fatalf("%v: exit code %d, %+v\n%s", sig, code, last, c.stderr)
		}
	}
	// A failure that needs a human is reported and does not end the process.
	s.Set(clienttest.Reject("revoked"))
	c := startChild(t, home, args...)
	refused := c.until("refused", func(st client.Status) bool { return st.Error != "" })
	if refused.State != client.StateConnecting || refused.Error != "the server refused this identity: revoked" {
		t.Fatalf("%+v", refused)
	}
	c.stdin.Close()
	if code, last := c.end(); code != 0 || last.State != client.StateStopped {
		t.Fatalf("exit code %d, %+v", code, last)
	}
}

// A supervisor that reads nothing or has closed the pipe does no harm.
func TestClientStatusReader(t *testing.T) {
	t.Parallel()
	s, home, target := clienttest.New(t), t.TempDir(), helloTarget(t)
	args := []string{"--identity", s.Kit.Write(s.Kit.Client("laptop", "a.example.com")), "--target", target}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	c := exec.CommandContext(t.Context(), program(t), append([]string{"client", "--status-fd", "3"}, args...)...)
	c.Env, c.ExtraFiles = append(os.Environ(), "HOME="+home), []*os.File{w}
	var log bytes.Buffer
	c.Stderr = &log
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if got := ask(t, s, "/"); got != "hello from "+target {
		t.Fatal(got)
	}
	c.Process.Signal(syscall.SIGTERM)
	if err := c.Wait(); err != nil || strings.Count(log.String(), "nobody reads the status") != 1 {
		t.Fatal(err, log.String())
	}

	// A full pipe.
	r, w, err = os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	w.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := w.Write(make([]byte, 1<<20)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	log.Reset()
	c = exec.CommandContext(t.Context(), program(t), append([]string{"client", "--status-fd", "3"}, args...)...)
	c.Env, c.ExtraFiles, c.Stderr = append(os.Environ(), "HOME="+home), []*os.File{w}, &log
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	ask(t, s, "/")
	at := time.Now()
	c.Process.Signal(syscall.SIGTERM)
	if err := c.Wait(); err != nil || time.Since(at) > 20*time.Second {
		t.Fatal(err, time.Since(at), log.String())
	}
}

func TestClientRefusesBadInput(t *testing.T) {
	t.Parallel()
	s, home := clienttest.New(t), t.TempDir()
	good := s.Kit.Write(s.Kit.Client("laptop", "a.example.com"))
	old := s.Kit.Write(s.Kit.ClientUntil(time.Now().Add(-time.Hour), "old", "b.example.com"))
	damaged := filepath.Join(t.TempDir(), "damaged.okproxy")
	os.WriteFile(damaged, []byte("{}"), 0o600)

	run := func(args ...string) (code int, stderr string) {
		c := exec.CommandContext(t.Context(), program(t), append([]string{"client"}, args...)...)
		c.Env = append(os.Environ(), "HOME="+home)
		var out, log bytes.Buffer
		c.Stdout, c.Stderr = &out, &log
		c.Run()
		if out.Len() > 0 {
			t.Errorf("%v: stdout %q", args, &out)
		}
		return c.ProcessState.ExitCode(), log.String()
	}
	for _, args := range [][]string{
		{}, {"--target", "localhost:3000"}, {"--identity", good}, {"--nonsense"}, {"--identity", good, "--target", "localhost:3000", "extra"},
		{"--identity", good, "--target", "localhost:3000", "--target-timeout", "-1"},
		{"--identity", good, "--target", "localhost:3000", "--target-timeout", "soon"},
		{"--identity", good, "--target", "localhost:3000", "--status-fd", "77"},
		{"--identity", good, "--target", "localhost:3000", "--status-fd", "2"},
		{"--identity", good, "--target", "localhost:3000", "--key", "old-client-key.pem"},
	} {
		if code, log := run(args...); code != 2 || !strings.Contains(log, "okproxy client: ") {
			t.Errorf("%v: exit code %d\n%s", args, code, log)
		}
	}
	if code, log := run("--help"); code != 0 || !strings.Contains(log, "-parallel-sockets number") {
		t.Errorf("--help: exit code %d\n%s", code, log)
	}

	for _, tc := range []struct{ args, want string }{
		{"--identity " + home + "/missing.okproxy --target localhost:3000", "no such file"},
		{"--identity " + damaged + " --target localhost:3000", "--identity: "},
		{"--identity " + s.Kit.ServerPath + " --target localhost:3000", "identity of a server"},
		{"--identity " + old + " --target localhost:3000", "the identity has expired on "},
		{"--identity " + good + " --target localhost", "want host:port"},
		{"--identity " + good + " --target ::1:3000", "want host:port"},
		{"--identity " + good + " --target localhost:3000 --server example.com", ""},
		{"--identity " + good + " --target localhost:3000 --domain c.example.com", "does not include the domain c.example.com"},
		{"--identity " + good + " --target localhost:3000 --parallel-sockets 33", "want 1 to 32"},
	} {
		file := filepath.Join(t.TempDir(), "status.json")
		c := startChild(t, home, append(strings.Fields(tc.args), "--status-file", file)...)
		code, last := c.end()
		if code != 2 || last.State != client.StateFailed || last.Error == "" || !strings.Contains(last.Error, tc.want) || !strings.HasSuffix(c.stderr.String(), "okproxy client: "+last.Error+"\n") {
			t.Errorf("%s: exit code %d, %+v\n%s", tc.args, code, last, c.stderr)
		}
		if saved := readStatus(t, file); saved.Error != last.Error {
			t.Errorf("%+v", saved)
		}
	}
	if entries, _ := os.ReadDir(home); len(entries) > 0 {
		t.Errorf("a refused start left %v", entries)
	}
}

func TestMillis(t *testing.T) {
	for in, want := range map[string]time.Duration{"30000": 30 * time.Second, "0": -1, "0s": -1, "1h": time.Hour, "1.5s": 1500 * time.Millisecond} {
		var m millis
		if err := m.Set(in); err != nil || time.Duration(m) != want {
			t.Errorf("%s: %v, %v", in, time.Duration(m), err)
		}
	}
	for _, in := range []string{"", "-1", "-5s", "x", "99999999999999999999"} {
		if new(millis).Set(in) == nil {
			t.Errorf("accepted %q", in)
		}
	}
}

// page talks to the web page of okproxy app.
type page struct {
	t          *testing.T
	url, token string
}

func openPage(t *testing.T, url string) *page {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	html, _ := io.ReadAll(resp.Body)
	m := regexp.MustCompile(`[0-9a-f]{64}`).Find(html)
	if m == nil {
		t.Fatalf("no token in\n%s", html)
	}
	return &page{t, url, string(m)}
}

func (p *page) post(path, body string) {
	p.t.Helper()
	req, _ := http.NewRequestWithContext(p.t.Context(), "POST", p.url+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", strings.TrimSuffix(p.url, "/"))
	req.Header.Set("X-OkProxy-Token", p.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer resp.Body.Close()
	if answer, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 {
		p.t.Fatalf("%s: %s %s", path, resp.Status, answer)
	}
}

func (p *page) until(what string, ok func(client.Status) bool) client.Status {
	p.t.Helper()
	var state struct{ Status client.Status }
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		resp, err := http.Get(p.url + "api/state")
		if err != nil {
			p.t.Fatal(err)
		}
		err = json.NewDecoder(resp.Body).Decode(&state)
		resp.Body.Close()
		if err != nil {
			p.t.Fatal(err)
		}
		if ok(state.Status) {
			return state.Status
		}
	}
	p.t.Fatalf("timed out: %s; %+v", what, state.Status)
	return client.Status{}
}

func connected(s client.Status) bool { return s.State == client.StateConnected }

// The app runs the real tunnel, applies new settings to it, and shares the
// lock of the identity with okproxy client.
func TestAppTunnel(t *testing.T) {
	t.Parallel()
	s, home, first, second := clienttest.New(t), t.TempDir(), helloTarget(t), helloTarget(t)
	file := s.Kit.Write(s.Kit.Client("laptop", "a.example.com"))
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	app := exec.CommandContext(t.Context(), program(t), "app", "--print-url", "--port", freePort(t))
	app.Env = append(os.Environ(), "HOME="+home)
	stdout, _ := app.StdoutPipe()
	if err := app.Start(); err != nil {
		t.Fatal(err)
	}
	url, _ := bufio.NewReader(stdout).ReadString('\n')
	p := openPage(t, strings.TrimSpace(url))
	p.post("api/identity", string(data))
	p.post("api/settings", `{"target":"`+first+`"}`)
	p.post("api/start", "{}")
	p.until("connected", connected)
	if got := ask(t, s, "/"); got != "hello from "+first {
		t.Fatal(got)
	}

	// New settings replace the tunnel without a conflict over the lock.
	old := s.Session()
	p.post("api/settings", `{"target":"`+second+`","parallelSockets":3}`)
	<-old.Failed()
	p.until("three lanes", func(st client.Status) bool {
		return connected(st) && len(st.Lanes) == 3 && st.Lanes[2].State == client.LaneConnected
	})
	if got := ask(t, s, "/"); got != "hello from "+second {
		t.Fatal(got)
	}

	c := startChild(t, home, "--identity", file, "--target", first)
	if code, last := c.end(); code != 3 || !strings.HasPrefix(last.Error, "this identity is already in use by OkProxy Client (pid ") {
		t.Fatalf("exit code %d, %+v", code, last)
	}

	// And the other way round.
	p.post("api/stop", "{}")
	c = startChild(t, home, "--identity", file, "--target", first, "--owner", "OkBrainCC")
	c.state(client.StateConnected)
	p.post("api/start", "{}")
	failed := p.until("failed", func(st client.Status) bool { return st.State == client.StateFailed })
	if want := fmt.Sprintf("this identity is already in use by OkBrainCC (pid %d)", c.Process.Pid); failed.Error != want {
		t.Fatalf("%+v", failed)
	}
	c.stdin.Close()
	c.end()
	p.post("api/start", "{}")
	p.until("connected again", connected)

	app.Process.Signal(syscall.SIGTERM)
	if err := app.Wait(); err != nil {
		t.Fatal(err)
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}
