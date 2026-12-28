package e2e

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// These tests are the move from Node to Go: the unmodified Node client next to
// the Go client, on one port of the Go server.

// nodeServer creates the files of an old Node server, with its own CA tool.
func (w *world) nodeServer() {
	w.Helper()
	for _, name := range []string{"node", "openssl"} {
		if _, err := exec.LookPath(name); err != nil {
			w.Skipf("%s is not installed", name)
		}
	}
	w.legacyDir = w.path("release")
	w.must(os.Mkdir(w.legacyDir, 0o700))
	w.nodeCA("init")
	w.nodeCA("issue-server", "--hostname", "127.0.0.1", "--output", w.legacyDir+"/certs")
	w.must(os.WriteFile(w.legacyDir+"/ca/crl.txt", nil, 0o600))
}

func (w *world) node(script string, args ...string) *exec.Cmd {
	w.Helper()
	path, err := filepath.Abs("../../" + script)
	w.must(err)
	return w.command("node", append([]string{path}, args...)...)
}

func (w *world) nodeCA(args ...string) {
	w.Helper()
	if out, err := w.node("apps/server/bin/tunnel-ca.js", append(args, "--ca-dir", w.legacyDir+"/ca")...).CombinedOutput(); err != nil {
		w.Fatalf("tunnel-ca %v: %v\n%s", args, err, out)
	}
}

// nodeClient issues a certificate and starts the Node client. The key is how
// the server names its session.
func (w *world) nodeClient(name, domain string, args ...string) (p *process, key string) {
	w.Helper()
	dir := w.path("node-" + name)
	w.nodeCA("issue-client", "--output", dir, "--name", name, "--domain", domain)
	data, err := os.ReadFile(dir + "/client-cert.pem")
	w.must(err)
	block, _ := pem.Decode(data)
	leaf, err := x509.ParseCertificate(block.Bytes)
	w.must(err)
	p = w.start("Node client "+name, w.node("apps/client/index.js", append([]string{"--server", w.tunnel, "--target", w.targetAddr,
		"--key", dir + "/client-key.pem", "--cert", dir + "/client-cert.pem", "--ca", w.legacyDir + "/ca/ca-cert.pem"}, args...)...))
	return p, "legacy:" + leaf.SerialNumber.String()
}

// nodeBrowser visits a domain behind a Node client, which has no flow control.
func (w *world) nodeBrowser(host string) *browser {
	b := w.browser(host)
	b.quiet = true
	return b
}

const nodeSize = 3 << 20 // less than the 4 MiB that may wait in the server

func TestNodeClientNextToGoClient(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.nodeServer()
	w.issue("laptop", other)
	w.serve("--legacy-dir", w.legacyDir)
	_, key := w.nodeClient("old", domain, "--parallel-sockets", "2")
	w.connect("laptop")
	w.ready(key, "laptop")
	w.nodeBrowser(domain).exercise(nodeSize)
	w.browser(other).exercise(large)

	// Both at the same time.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			if res, body, err := w.browser(domain).do("GET", "/hello", nil); err != nil || res.StatusCode != 200 || body != "hello" {
				t.Errorf("the Node client: %v %q %v", res, body, err)
			}
		}
	}()
	w.browser(other).crowd(4 << 20)
	<-done

	// The old revocation list counts too.
	ended := w.browser(domain).cut()
	w.nodeCA("revoke", "--serial", strings.TrimPrefix(key, "legacy:"))
	ended()
	w.browser(domain).becomes(404, "Unknown tunnel domain")
	w.browser(other).want("/hello", 200, "hello")
}

// The Node client writes the body of these requests without a length, so the
// target would take it for another request. The server does not let that happen.
func TestNodeClientDoesNotSmuggle(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.nodeServer()
	var mu sync.Mutex
	var got []string
	w.targetAddr = rawTarget(t, func(head string) string {
		mu.Lock()
		defer mu.Unlock()
		line, _, _ := strings.Cut(head, " HTTP/1.1\r\n")
		got = append(got, line)
		return "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	})
	w.serve("--legacy-dir", w.legacyDir)
	_, key := w.nodeClient("old", domain)
	w.ready(key)
	b := w.browser(domain)
	hidden := "GET /hidden HTTP/1.1\r\nHost: x\r\n\r\n"
	for _, method := range []string{"GET", "HEAD", "OPTIONS", "DELETE", "TRACE"} {
		if res, _, err := b.do(method, "/body", strings.NewReader(hidden)); err != nil || res.StatusCode != 400 {
			t.Errorf("%s with a body: %v %v", method, res, err)
		}
		if res, _, err := b.do(method, "/", nil); err != nil || res.StatusCode != 200 {
			t.Errorf("%s: %v %v", method, res, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"GET /", "HEAD /", "OPTIONS /", "DELETE /", "TRACE /"}; !slices.Equal(got, want) {
		t.Errorf("the target got %q, want %q", got, want)
	}
}

// The new client takes the domain and the old one, which keeps running, gets it
// back.
func TestHandover(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.nodeServer()
	w.serve("--legacy-dir", w.legacyDir, "--legacy-handover", domain)
	node, key := w.nodeClient("old", domain)
	w.ready(key)
	b := w.nodeBrowser(domain)
	b.exercise(nodeSize)

	// The registry names the new owner, and still the old client serves.
	w.issue("laptop", domain)
	w.server.logs("registry loaded")
	time.Sleep(time.Second)
	w.ready(key)
	b.want("/hello", 200, "hello")

	ended := b.cut()
	client := w.connect("laptop")
	ended()
	if out := w.ready("laptop"); !strings.Contains(out, "handover "+domain+": served by dual:") || !strings.Contains(out, ", 1 takeover(s)") {
		t.Error(out)
	}
	w.browser(domain).exercise(large)
	time.Sleep(3 * time.Second) // the Node client keeps trying all the time
	if out := w.ready("laptop"); strings.Contains(out, key) || !strings.Contains(out, ", 1 takeover(s)") {
		t.Error(out)
	}

	client.stop()
	if out := w.ready(key); !strings.Contains(out, "handover "+domain+": served by "+key+", 2 takeover(s)") {
		t.Error(out)
	}
	b.exercise(nodeSize)

	// The end of the move: without the option nobody else can have the domain.
	w.connect("laptop")
	w.server.stop()
	w.serve("--behind-proxy")
	w.ready("laptop")
	w.browser(domain).exercise(1 << 20)
	if out := w.ready(); strings.Contains(out, "legacy") {
		t.Error(out)
	}
	node.kill()
}

// Without --legacy-handover the upload of the registry ends the old client.
func TestRegistryTakesDomainFromNodeClient(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.nodeServer()
	w.serve("--legacy-dir", w.legacyDir)
	_, key := w.nodeClient("old", domain)
	w.ready(key)
	b := w.nodeBrowser(domain)
	b.want("/hello", 200, "hello")
	w.issue("laptop", domain)
	b.becomes(502, "Tunnel client not connected for "+domain)
	w.connect("laptop")
	b.want("/hello", 200, "hello")
}
