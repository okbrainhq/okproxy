// Package e2e tests okproxy as one product. Every part runs as its own process
// with the real program: ca, server, client and app, and also the old Node
// client. The tests play the browser and the target.
//
// With -race the server, the client and the app run with the race detector too.
package e2e

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	domain     = "app.example.test"
	other      = "other.example.test"
	passphrase = "correct horse battery staple"

	// patience is for things that must happen. A busy machine needs it.
	patience = 60 * time.Second
)

var (
	raceDetector bool
	release      string // the program as it is shipped
	program      string // the same, or with the race detector

	// inNamespace is set when this program has started itself again to play with
	// network interfaces, see network_linux_test.go.
	inNamespace = os.Getenv("E2E_NAMESPACE")
)

func TestMain(m *testing.M) {
	if inNamespace != "" { // the outer tests have built the programs
		release, program = os.Getenv("E2E_RELEASE"), os.Getenv("E2E_PROGRAM")
		os.Exit(m.Run())
	}
	dir, err := os.MkdirTemp("", "okproxy-e2e")
	if err != nil {
		panic(err)
	}
	release = filepath.Join(dir, "okproxy")
	program = release
	build(release, "CGO_ENABLED=0", "-race=false")
	if raceDetector {
		// The CA tool stays without: the key derivation would take very long.
		program = filepath.Join(dir, "okproxy-race")
		build(program, "CGO_ENABLED=1", "-race")
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func build(path, env, race string) {
	cmd := exec.Command("go", "build", race, "-ldflags", "-X main.version=1.2.3", "-o", path, "../../cmd/okproxy")
	cmd.Env = append(os.Environ(), env)
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n%s", err, out)
		os.Exit(1)
	}
}

// world is one installation: a CA, a server and a target. Its files are in one
// directory, which is also the home directory of all processes.
type world struct {
	*testing.T
	dir            string
	tunnel, public string // addresses of the server
	target         *httptest.Server
	targetAddr     string
	serverArgs     []string
	prefix         []string // runs before the server, such as nsenter
	env            []string
	server         *process
	legacyDir      string
	processes      []*process
}

func newWorld(t *testing.T) *world { t.Helper(); return newWorldAt(t, "127.0.0.1") }

// newWorldAt has a server with another address.
func newWorldAt(t *testing.T, host string) *world {
	t.Helper()
	w := bareWorld(t)
	w.ca("init")
	w.ca("issue-server", "--host", host)
	w.export()
	w.target = httptest.NewServer(target{})
	t.Cleanup(w.target.Close)
	t.Cleanup(w.target.CloseClientConnections)
	w.targetAddr = w.target.Listener.Addr().String()
	return w
}

func bareWorld(t *testing.T) *world {
	w := &world{T: t, dir: t.TempDir(), tunnel: freeAddr(t), public: freeAddr(t)}
	t.Cleanup(func() {
		for _, p := range w.processes {
			p.Process.Kill()
			<-p.done
			if strings.Contains(p.log.String(), "WARNING: DATA RACE") || strings.Contains(p.log.String(), "\ngoroutine ") {
				t.Errorf("%s: see its log", p.name)
			}
		}
		for _, p := range w.processes {
			if t.Failed() {
				t.Logf("%s:\n%s", p.name, p.log)
			}
		}
	})
	return w
}

func (w *world) path(name string) string { return filepath.Join(w.dir, name) }

func (w *world) must(err error) {
	w.Helper()
	if err != nil {
		w.Fatal(err)
	}
}

// command prepares any program with the environment of this world.
func (w *world) command(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.Dir = w.dir
	cmd.Env = append(append(os.Environ(), "HOME="+w.dir), w.env...)
	cmd.SysProcAttr = childAttr()
	return cmd
}

// run runs okproxy to its end and returns what it printed and the exit code.
func (w *world) run(args ...string) (string, int) {
	w.Helper()
	cmd := w.command(release, args...)
	if args[0] == "ca" && (args[1] == "init" || strings.HasPrefix(args[1], "issue-")) {
		r, pass, err := os.Pipe()
		w.must(err)
		defer r.Close()
		fmt.Fprintln(pass, passphrase)
		pass.Close()
		cmd.Args = append(cmd.Args, "--passphrase-fd", "3")
		cmd.ExtraFiles = []*os.File{r}
	}
	out, err := cmd.CombinedOutput()
	if _, exited := errors.AsType[*exec.ExitError](err); err != nil && !exited {
		w.Fatal(err)
	}
	return string(out), cmd.ProcessState.ExitCode()
}

func (w *world) ca(args ...string) string {
	w.Helper()
	out, code := w.run(append([]string{"ca"}, args...)...)
	if code != 0 {
		w.Fatalf("okproxy ca %v: exit code %d\n%s", args, code, out)
	}
	return out
}

// export installs the registry, as the deployment script does.
func (w *world) export() { w.Helper(); w.ca("export", "--install", w.path("registry.json")) }

// issue makes a client identity and tells the server about it.
func (w *world) issue(name, domain string, more ...string) {
	w.Helper()
	w.ca(append([]string{"issue-client", "--name", name, "--domain", domain, "--server", w.tunnel}, more...)...)
	w.export()
}

var (
	portMu sync.Mutex
	ports  = map[int]bool{}
)

// freeAddr picks an address that stays free while a server restarts: its port
// is below those that systems hand out by themselves.
func freeAddr(t *testing.T) string {
	portMu.Lock()
	defer portMu.Unlock()
	for range 1000 {
		port := 15000 + rand.IntN(17000)
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		if ports[port] {
			continue
		}
		if ln, err := net.Listen("tcp", addr); err == nil {
			ln.Close()
			ports[port] = true
			return addr
		}
	}
	t.Fatal("no free port")
	return ""
}

// process is a running program.
type process struct {
	*exec.Cmd
	w    *world
	name string
	log  *buffer
	done chan struct{} // closed when it has ended
}

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func (w *world) start(name string, cmd *exec.Cmd) *process {
	w.Helper()
	p := &process{Cmd: cmd, w: w, name: name, log: &buffer{}, done: make(chan struct{})}
	if cmd.Stdout == nil {
		cmd.Stdout = p.log
	}
	cmd.Stderr = p.log
	w.must(cmd.Start())
	go func() {
		defer close(p.done)
		cmd.Wait()
	}()
	w.processes = append(w.processes, p)
	return p
}

// end waits until the process has ended and returns its exit code.
func (p *process) end() int {
	p.w.Helper()
	select {
	case <-p.done:
		return p.ProcessState.ExitCode()
	case <-time.After(patience):
		p.w.Fatalf("%s does not end", p.name)
		return 0
	}
}

// stop asks the process to end, as systemd does.
func (p *process) stop() {
	p.w.Helper()
	p.Process.Signal(syscall.SIGTERM)
	if code := p.end(); code != 0 {
		p.w.Errorf("%s: exit code %d after SIGTERM", p.name, code)
	}
}

func (p *process) kill() {
	p.Process.Kill()
	<-p.done
}

// logs waits for a line that matches and returns its groups.
func (p *process) logs(pattern string) []string {
	p.w.Helper()
	re := regexp.MustCompile(pattern)
	var match []string
	p.w.eventually(fmt.Sprintf("%s logs %q", p.name, pattern), func() bool {
		match = re.FindStringSubmatch(p.log.String())
		return match != nil
	})
	return match
}

func (w *world) eventually(what string, ok func() bool) {
	w.Helper()
	for end := time.Now().Add(patience); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	w.Fatalf("timed out: %s", what)
}

// serve starts the server, with the arguments of the last time if there are none.
func (w *world) serve(args ...string) *process {
	w.Helper()
	if len(args) > 0 {
		w.serverArgs = args
	}
	all := append(append([]string{}, w.prefix...), program, "server", "--identity", "server.okproxy", "--registry", "registry.json",
		"--status-file", "server.json", "--tls-addr", w.tunnel)
	if !strings.Contains(strings.Join(w.serverArgs, " "), "--edge") {
		all = append(all, "--http-addr", w.public)
	}
	all = append(all, w.serverArgs...)
	w.server = w.start("server", w.command(all[0], all[1:]...))
	w.server.logs("tunnel server listening")
	return w.server
}

// connect starts okproxy client and waits until it is connected.
func (w *world) connect(name string, args ...string) *process {
	w.Helper()
	p := w.client(name, args...)
	w.waitStatus(name+".json", "connected", func(s status) bool { return s.State == "connected" && p.running() })
	w.ready(name)
	return p
}

func (p *process) running() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

func (w *world) client(name string, args ...string) *process {
	w.Helper()
	os.Remove(w.path(name + ".json"))
	return w.start("client "+name, w.command(program, append([]string{"client", "--identity", name + ".okproxy", "--target", w.targetAddr,
		"--status-file", name + ".json"}, args...)...))
}

// status is what the tests need from the status of a client.
type status struct {
	State, Error, Name string
	Reconnects         int
	Lanes              []struct{ Name, State string }
}

func (s status) connectedLanes() (n int) {
	for _, l := range s.Lanes {
		if l.State == "connected" {
			n++
		}
	}
	return n
}

func (w *world) waitStatus(file, what string, ok func(status) bool) (s status) {
	w.Helper()
	w.eventually(file+" shows: "+what, func() bool {
		s = status{}
		data, err := os.ReadFile(w.path(file))
		return err == nil && json.Unmarshal(data, &s) == nil && ok(s)
	})
	return s
}

// ready waits until the server has these sessions.
func (w *world) ready(names ...string) string {
	w.Helper()
	args := []string{"status", "--status-file", "server.json", "--wait", patience.String()}
	for _, n := range names {
		args = append(args, "--expect", n)
	}
	out, code := w.run(args...)
	if code != 0 {
		w.Fatalf("exit code %d: %s", code, out)
	}
	return out
}

// app starts okproxy app with an identity and waits until it is connected.
func (w *world) app(name, settings string) *process {
	w.Helper()
	port := freeAddr(w.T)[len("127.0.0.1:"):]
	cmd := w.command(program, "app", "--print-url", "--port", port, "--state-dir", w.path("app-"+name))
	out := &buffer{}
	cmd.Stdout = out
	p := w.start("app "+name, cmd)
	var page string
	w.eventually("the app prints its address", func() bool {
		page = strings.TrimSpace(out.String())
		return page != ""
	})
	a := openPage(w, page)
	identity, err := os.ReadFile(w.path(name + ".okproxy"))
	w.must(err)
	a.post("api/identity", string(identity))
	a.post("api/settings", settings)
	a.post("api/start", "{}")
	w.ready(name)
	w.eventually("the page shows the connection", func() bool { return strings.Contains(a.get("api/state"), `"state":"connected"`) })
	return p
}

type page struct {
	w          *world
	url, token string
}

func openPage(w *world, url string) *page {
	w.Helper()
	p := &page{w: w, url: url}
	match := regexp.MustCompile(`[0-9a-f]{64}`).FindString(p.get(""))
	if match == "" {
		w.Fatal("no token in the page")
	}
	p.token = match
	return p
}

func (p *page) get(path string) string {
	p.w.Helper()
	res, err := plain.Get(p.url + path)
	p.w.must(err)
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	p.w.must(err)
	return string(body)
}

func (p *page) post(path, body string) {
	p.w.Helper()
	r := request("POST", p.url+path, strings.NewReader(body), "Content-Type", "application/json", "X-OkProxy-Token", p.token,
		"Origin", strings.TrimSuffix(p.url, "/"))
	res, err := plain.Do(r)
	p.w.must(err)
	defer res.Body.Close()
	if answer, _ := io.ReadAll(res.Body); res.StatusCode != 200 {
		p.w.Fatalf("%s: %s %s", path, res.Status, answer)
	}
}
