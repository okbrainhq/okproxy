//go:build linux

package deploygo

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// These tests run client-go.sh with the real program, a real server and the real
// Node client as the old unit. Of the target, only systemd and what needs root
// are mocks. So the flags in the unit, the exit codes, `okproxy status` and `ca
// inspect` fit together here or not at all.

const realDomain = "a0.localhost" // curl knows by itself that this is 127.0.0.1

type realSite struct {
	*sandbox
	scope, okproxy, work string
	tunnel, public       string
	legacyKey            string // of the old client
}

func newRealSite(t *testing.T, scope string) *realSite {
	t.Helper()
	for _, name := range []string{"/usr/bin/curl", "node", "openssl"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s is not installed", name)
		}
	}
	s := &realSite{sandbox: newSandbox(t), scope: scope}
	s.work = s.dir + "/work"
	s.must(os.MkdirAll(s.local+"/dist", 0o755))
	s.must(os.Mkdir(s.work, 0o700))
	s.okproxy = realProgram(t)
	s.realBinaries(s.okproxy)
	s.change(func(st *state) { st.Real = true })
	s.tunnel, s.public = freeAddr(t), freeAddr(t)

	// The server knows the old client and will know the new one.
	s.do(s.okproxy, "ca", "init")
	s.do(s.okproxy, "ca", "issue-server", "--host", "127.0.0.1")
	s.do(s.okproxy, "ca", "export", "--install", "registry.json")
	ca := repo(t) + "/apps/server/bin/tunnel-ca.js"
	s.do("node", ca, "init", "--ca-dir", "old/ca")
	s.do("node", ca, "issue-server", "--hostname", "127.0.0.1", "--output", "old/certs", "--ca-dir", "old/ca")
	s.do("node", ca, "issue-client", "--name", "a0", "--domain", realDomain, "--output", "old/client", "--ca-dir", "old/ca")
	s.write(s.work+"/old/ca/crl.txt", "")
	block, _ := pem.Decode([]byte(s.read(s.work + "/old/client/client-cert.pem")))
	leaf, err := x509.ParseCertificate(block.Bytes)
	s.must(err)
	s.legacyKey = "legacy:" + leaf.SerialNumber.String()

	server := exec.Command(s.okproxy, "server", "--identity", "server.okproxy", "--registry", "registry.json", "--status-file", "server.json",
		"--tls-addr", s.tunnel, "--http-addr", s.public, "--legacy-dir", "old", "--legacy-handover", realDomain)
	log, err := os.Create(s.work + "/server.log")
	s.must(err)
	server.Dir, server.Stderr = s.work, log
	server.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	s.must(server.Start())
	t.Cleanup(func() {
		server.Process.Kill()
		server.Wait()
		log.Close()
		if t.Failed() {
			t.Logf("server:\n%s", s.read(log.Name()))
		}
	})

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "hello ", r.Host) }))
	t.Cleanup(target.Close)
	node, err := exec.LookPath("node")
	s.must(err)
	old := s.work + "/old/"
	s.write(s.dir+"/etc/okproxy-client-a0.service", strings.Join([]string{"ExecStart=" + node, repo(t) + "/apps/client/index.js",
		"--server", s.tunnel, "--target", target.Listener.Addr().String(), "--key", old + "client/client-key.pem", "--cert", old + "client/client-cert.pem",
		"--ca", old + "ca/ca-cert.pem"}, " ")+"\n")
	s.systemctl("daemon-reload")
	s.systemctl("enable", "--now", "okproxy-client-a0")
	s.connected(s.legacyKey)

	s.useClient("SCOPE", scope, "IDENTITY", s.work+"/a0.okproxy", "TARGET", target.Listener.Addr().String(),
		"CHECK_URL", "http://"+realDomain+s.public[strings.Index(s.public, ":"):]+"/", "PARALLEL_SOCKETS", "3", "PRESERVE_HOST", "yes")
	s.issue()
	return s
}

var (
	realOnce sync.Once
	realDir  string // removed by TestMain
)

// realProgram builds okproxy like scripts/build-go.sh.
func realProgram(t *testing.T) string {
	t.Helper()
	realOnce.Do(func() {
		dir, err := os.MkdirTemp("", "okproxy-deploy")
		if err != nil {
			t.Fatal(err)
		}
		realDir = dir
		cmd := exec.Command("go", "build", "-race=false", "-trimpath", "-ldflags", "-s -w -X main.version=v9", "-o", dir+"/okproxy", "./cmd/okproxy")
		cmd.Dir, cmd.Env = repo(t), append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	})
	return realDir + "/okproxy"
}

var usedAddrs sync.Map

// freeAddr never returns the same address twice: it may not be in use yet.
func freeAddr(t *testing.T) string {
	t.Helper()
	for range 1000 {
		addr := fmt.Sprintf("127.0.0.1:%d", 10000+rand.IntN(5000)) // the scripts and tests/go use others
		if _, used := usedAddrs.LoadOrStore(addr, true); used {
			continue
		}
		if ln, err := net.Listen("tcp", addr); err == nil {
			ln.Close()
			return addr
		}
	}
	t.Fatal("no free port")
	return ""
}

// realBinaries makes a program the release for every machine.
func (s *realSite) realBinaries(program string) {
	s.Helper()
	sums := ""
	for _, arch := range []string{"amd64", "arm64"} {
		name := "okproxy-linux-" + arch
		data, err := os.ReadFile(program)
		s.must(err)
		s.must(os.WriteFile(s.local+"/dist/"+name, data, 0o755))
		out, err := exec.Command("sha256sum", s.local+"/dist/"+name).Output()
		s.must(err)
		sums += strings.Fields(string(out))[0] + "  " + name + "\n"
	}
	s.write(s.local+"/dist/SHA256SUMS", sums)
}

// do runs a program on "your machine".
func (s *realSite) do(name string, args ...string) string {
	s.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = s.work
	cmd.Env = append(os.Environ(), "HOME="+s.work)
	if args[0] == "ca" && (args[1] == "init" || strings.HasPrefix(args[1], "issue")) {
		r, w, err := os.Pipe()
		s.must(err)
		defer r.Close()
		w.WriteString("a passphrase for tests only\n")
		w.Close()
		cmd.ExtraFiles, cmd.Args = []*os.File{r}, append(cmd.Args, "--passphrase-fd", "3")
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		s.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

func (s *realSite) systemctl(args ...string) {
	s.Helper()
	cmd := exec.Command(s.dir+"/bin/systemctl", args...)
	cmd.Env = s.env
	if out, code := s.finish(cmd); code != 0 {
		s.Fatalf("systemctl %v: %d %s", args, code, out)
	}
}

// issue makes the identity of the new client, or renews it.
func (s *realSite) issue(more ...string) {
	s.Helper()
	os.Remove(s.work + "/a0.okproxy")
	s.do(s.okproxy, append([]string{"ca", "issue-client", "--name", "a0", "--domain", realDomain, "--server", s.tunnel}, more...)...)
	s.export()
}

// export installs the registry and waits until the server uses it.
func (s *realSite) export() {
	s.Helper()
	out := s.do(s.okproxy, "ca", "export", "--install", "registry.json") // "Installed registry generation N as ..."
	generation := "\ngeneration " + strings.Fields(out)[3] + "\n"
	for range 600 {
		cmd := exec.Command(s.okproxy, "status", "--status-file", s.work+"/server.json")
		if out, _ := cmd.CombinedOutput(); strings.Contains(string(out), generation) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	s.Fatalf("the server does not load the registry: %s", out)
}

// connected waits until the server has the session.
func (s *realSite) connected(name string) {
	s.Helper()
	s.do(s.okproxy, "status", "--status-file", "server.json", "--wait", "60s", "--expect", name)
}

func (s *realSite) unit() string { return "okproxy-client-go-a0" }

func (s *realSite) unitLog() string { return s.read(s.dir + "/" + s.unit() + ".log") }

func TestRealClient(t *testing.T) {
	t.Parallel()
	for _, scope := range []string{"system", "user"} {
		t.Run(scope, func(t *testing.T) {
			s := newRealSite(t, scope)
			s.contains(s.ok(clientScript, "install"), "Release v9-", "is connected and starts at boot", "RESULT: ok")
			s.expectClient(scope, "new")
			s.connected("a0")
			s.contains(s.ok(clientScript, "status"), "Release: v9-", "state connected", "client a0 to "+s.tunnel)
			if out := s.do("/usr/bin/curl", "-s", s.public, "-H", "Host: "+realDomain); out != "hello "+realDomain {
				t.Errorf("the target answers %q", out)
			}
			s.contains(s.do(s.okproxy, "status", "--status-file", "server.json"), ", 3 lane(s)")

			// The same again, and then a renewal: its registry ends the old identity.
			s.ok(clientScript, "update")
			_, identity, _ := s.clientFiles(scope)
			before := s.read(identity)
			s.issue("--replace")
			s.ok(clientScript, "update")
			s.connected("a0")
			if s.read(identity) == before {
				t.Error("the client has the old identity")
			}

			// And back to Node.
			s.contains(s.ok(clientScript, "uninstall"), "okproxy-client-a0 runs again")
			s.connected(s.legacyKey)
			s.expectClient(scope, "old")
		})
	}
}

// impatient is the real program with a short --wait, for deployments that fail.
func (s *realSite) impatient() {
	s.Helper()
	path := s.work + "/impatient"
	s.write(path, "#!/bin/sh\nif [ \"$1\" = status ] && [ \"$5\" = 60s ]; then set -- status --status-file \"$3\" --wait 4s; fi\nexec "+s.okproxy+" \"$@\"\n")
	s.realBinaries(path)
}

func TestRealClientReturnsToNode(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		prepare func(*realSite)
		log     []string // of the unit
	}{
		"revoked identity": {func(s *realSite) {
			s.do(s.okproxy, "ca", "revoke", "a0")
			s.export()
		}, []string{"the server refused this identity: revoked"}},
		// Exit code 2 must not lead to a restart.
		"wrong settings": {func(s *realSite) { s.setting("PARALLEL_SOCKETS", "99") }, []string{"want 1 to 32", "unit-runner: exit code 2"}},
		"target":         {func(s *realSite) { s.setting("TARGET", "nowhere") }, []string{"want host:port", "unit-runner: exit code 2"}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newRealSite(t, "user")
			s.impatient()
			c.prepare(s)
			s.contains(s.fails("the client did not connect", clientScript, "install"), "The old state is back.", "RESULT: failed")
			s.expectClient("user", "old")
			s.contains(s.unitLog(), c.log...)
			if n := strings.Count(s.unitLog(), "exit code 2"); n > 1 {
				t.Errorf("started %d times with settings that cannot work", n)
			}
			s.connected(s.legacyKey)
		})
	}
}

// setting changes one line of the settings.
func (s *realSite) setting(name, value string) {
	s.Helper()
	s.write(s.config, s.read(s.config)+name+"='"+value+"'\n")
}

// Another program that uses the identity gives exit code 3. The unit tries again
// until the identity is free.
func TestRealClientIdentityInUse(t *testing.T) {
	s := newRealSite(t, "user")
	other := exec.Command(s.okproxy, "client", "--identity", s.work+"/a0.okproxy", "--target", "127.0.0.1:1", "--owner", "somebody else")
	other.Env = append(os.Environ(), "HOME="+s.home)
	other.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	s.must(other.Start())
	defer func() { other.Process.Kill(); other.Wait() }()
	s.connected("a0")
	s.setting("CHECK_URL", "")
	time.AfterFunc(3*time.Second, func() { other.Process.Signal(syscall.SIGTERM) })
	s.ok(clientScript, "install")
	s.expectClient("user", "new")
	s.contains(s.unitLog(), "already in use by somebody else (pid ", "unit-runner: exit code 3")
}

// The client accepts every option that the script can write.
func TestRealClientOptions(t *testing.T) {
	s := newRealSite(t, "system")
	s.impatient()
	s.setting("MULTIPATH", "yes") // cannot reach a server on loopback, but must be understood
	s.fails("the client did not connect", clientScript, "install")
	s.contains(s.unitLog(), "msg=connecting")
	s.lacks(s.unitLog(), "exit code 2", "exit code 1")
	s.expectClient("system", "old")
}
