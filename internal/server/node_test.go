package server

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// These tests run the unmodified Node client of this repository against the
// server, as it will be during the move. They are skipped only without node.

type nodeWorld struct {
	*site
	dir     string // the release directory of the old server
	files   map[string][3]string
	serials map[string]string
	useCA   bool // certificates come from the Node CA tool
	legacy  *legacyCA
	target  *httptest.Server
	read    chan struct{} // one element for every MiB that the browser has read
	hashed  atomic.Int64  // bytes of request bodies that the target has read
	lanes   laneMeter
}

// laneMeter counts what the server has read from each lane.
type laneMeter struct {
	net.Listener
	mu    sync.Mutex
	lanes map[*meteredLane]bool
}

type meteredLane struct {
	net.Conn
	meter *laneMeter
	n     atomic.Int64
}

func (m *laneMeter) wrap(ln net.Listener) net.Listener {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Listener, m.lanes = ln, map[*meteredLane]bool{}
	return m
}

func (m *laneMeter) Accept() (net.Conn, error) {
	conn, err := m.Listener.Accept()
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	l := &meteredLane{Conn: conn, meter: m}
	m.lanes[l] = true
	return l, nil
}

func (l *meteredLane) Read(p []byte) (int, error) {
	n, err := l.Conn.Read(p)
	l.n.Add(int64(n))
	return n, err
}

func (l *meteredLane) Close() error {
	l.meter.mu.Lock()
	delete(l.meter.lanes, l)
	l.meter.mu.Unlock()
	return l.Conn.Close()
}

// totals returns the count of every open lane.
func (m *laneMeter) totals() map[*meteredLane]int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	totals := map[*meteredLane]int64{}
	for l := range m.lanes {
		totals[l] = l.n.Load()
	}
	return totals
}

func newNodeWorld(t *testing.T) *nodeWorld {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not installed")
	}
	w := &nodeWorld{site: newSite(t), files: map[string][3]string{}, serials: map[string]string{}, read: make(chan struct{}, 100)}
	if _, err := exec.LookPath("openssl"); err == nil { // which the Node CA tool needs
		w.useCA, w.dir = true, t.TempDir()
		w.config.LegacyDir = w.dir
		w.ca("init")
		w.ca("issue-server", "--hostname", "127.0.0.1", "--output", w.dir+"/certs")
	} else {
		w.legacy = w.withLegacy()
		w.dir = w.legacy.dir
	}
	w.wrap = w.lanes.wrap
	w.target = httptest.NewServer(http.HandlerFunc(w.serveTarget))
	t.Cleanup(w.target.Close)
	t.Cleanup(w.target.CloseClientConnections) // first: WebSockets and SSE never end
	return w
}

func (w *nodeWorld) ca(args ...string) {
	w.t.Helper()
	cmd := exec.Command("node", append([]string{"../../apps/server/bin/tunnel-ca.js"}, append(args, "--ca-dir", w.dir+"/ca")...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		w.t.Fatalf("%v: %v\n%s", args, err, out)
	}
}

// issue creates the files of a client: key, certificate and CA.
func (w *nodeWorld) issue(name string, domains ...string) {
	w.t.Helper()
	dir := w.t.TempDir()
	files := [3]string{dir + "/client-key.pem", dir + "/client-cert.pem", w.dir + "/ca/ca-cert.pem"}
	if w.useCA {
		args := []string{"issue-client", "--output", dir, "--name", name}
		for _, d := range domains {
			args = append(args, "--domain", d)
		}
		w.ca(args...)
	} else {
		cert, _ := w.legacy.client(nil, domains...)
		key, _ := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		w.writeFile(files[0], pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
		w.writeFile(files[1], pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	}
	data, err := os.ReadFile(files[1])
	if err != nil {
		w.t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		w.t.Fatal(err)
	}
	w.files[name], w.serials[name] = files, leaf.SerialNumber.String()
}

func (w *nodeWorld) revoke(name string) {
	w.t.Helper()
	if w.useCA {
		w.ca("revoke", "--serial", w.serials[name])
	} else {
		w.legacy.write("ca/crl.txt", w.serials[name]+"\n")
	}
}

// run starts the Node client and waits until it is connected.
func (w *nodeWorld) run(name string, args ...string) *exec.Cmd {
	w.t.Helper()
	f := w.files[name]
	cmd := exec.Command("node", append([]string{
		"../../apps/client/index.js", "--server", w.tunnel, "--target", w.target.Listener.Addr().String(), "--key", f[0], "--cert", f[1], "--ca", f[2],
	}, args...)...)
	out := &safeBuffer{}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.Env = append(os.Environ(), "HOME="+w.t.TempDir())
	if err := cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if w.t.Failed() {
			w.t.Logf("Node client:\n%s", out)
		}
	})
	w.connected(name)
	return cmd
}

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func (w *nodeWorld) live(name string) *SessionStatus {
	for _, e := range w.status().Sessions {
		if e.Key == "legacy:"+w.serials[name] {
			return &e
		}
	}
	return nil
}

func (w *nodeWorld) connected(name string) {
	w.t.Helper()
	w.eventually(name+" is connected", func() bool { return w.live(name) != nil })
}

// serveTarget is the web application behind the client.
func (w *nodeWorld) serveTarget(rw http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(rw)
	switch r.URL.Path {
	case "/info":
		rw.Header()["Set-Cookie"] = []string{"a=1", "b=2"}
		h := r.Header
		fmt.Fprintf(rw, "%s %s %s %s %s %s", r.Method, r.RequestURI, h.Get("X-Forwarded-Host"), h.Get("X-Forwarded-Proto"), h.Get("X-Forwarded-For"), h.Get("Cookie"))
	case "/hash":
		h := sha256.New()
		io.Copy(io.MultiWriter(h, writerFunc(func(p []byte) { w.hashed.Add(int64(len(p))) })), r.Body)
		fmt.Fprintf(rw, "%x", h.Sum(nil))
	case "/large", "/film.mp4":
		// Node clients have no flow control. A response that is 4 MiB ahead of
		// the browser is cut, here and in the Node server. And the client itself
		// ends the session when one of its lanes is 4 MiB behind. On a busy
		// machine both can happen, so do not run ahead.
		before := w.lanes.totals()
		behind := func(n int64) bool {
			if r.URL.Path != "/large" {
				return false // uses one lane
			}
			for l, total := range w.lanes.totals() {
				if start, ok := before[l]; ok && total-start < n {
					return true
				}
			}
			return false
		}
		block := bytes.Repeat([]byte("0123456789abcdef"), 1<<16)
		for i := range 64 {
			if i >= 2 && r.URL.RawQuery != "unpaced" {
				select {
				case <-w.read:
				case <-r.Context().Done():
					return
				}
				for behind(int64(i-2)<<20) && r.Context().Err() == nil {
					time.Sleep(time.Millisecond)
				}
			}
			if _, err := rw.Write(block); err != nil {
				return
			}
			rc.Flush()
		}
	case "/events":
		rw.Header().Set("Content-Type", "text/event-stream")
		rc.Flush()
		for i := 0; ; i++ {
			fmt.Fprintf(rw, "data: %d\n\n", i)
			if rc.Flush() != nil {
				return
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	case "/ws":
		conn, buf, err := rc.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+sampleReply+"\r\n\r\n")
		io.Copy(conn, buf) // echoes, also the close frame
	default:
		http.Error(rw, "not here", http.StatusNotFound)
	}
}

type writerFunc func([]byte)

func (f writerFunc) Write(p []byte) (int, error) { f(p); return len(p), nil }

// upload is a request body that waits for the target. The Node client ends the
// session when a body is 4 MiB ahead of it, which happens on a busy machine.
type upload struct {
	r     *bytes.Reader
	w     *nodeWorld
	start int64
}

func (w *nodeWorld) upload(body []byte) io.Reader {
	return &upload{bytes.NewReader(body), w, w.hashed.Load()}
}

func (u *upload) Read(p []byte) (int, error) {
	sent := u.r.Size() - int64(u.r.Len())
	for end := time.Now().Add(soon); sent-(u.w.hashed.Load()-u.start) > 2<<20; time.Sleep(100 * time.Microsecond) {
		if time.Now().After(end) {
			return 0, errors.New("the target does not read")
		}
	}
	return u.r.Read(p[:min(len(p), 64<<10)])
}

// exercise uses the tunnel in every way that matters.
func (w *nodeWorld) exercise(host string) {
	t := w.t
	t.Helper()
	browser := w.browser(false)
	url := "http://" + host
	res, body, err := fetch(browser, "GET", url+"/info?a=%2F", nil, "Cookie", "x=1", "X-Forwarded-Proto", "https")
	if want := "GET /info?a=%2F " + host + " https 127.0.0.1 x=1"; err != nil || body != want || len(res.Header["Set-Cookie"]) != 2 {
		t.Fatalf("GET: %v %q %v, want %q", res, body, err, want)
	}
	if res, body, err := fetch(browser, "GET", url+"/none", nil); err != nil || res.StatusCode != 404 || body != "not here\n" {
		t.Errorf("404: %v %q %v", res, body, err)
	}
	if _, body, err := fetch(browser, "POST", url+"/info", strings.NewReader("form")); err != nil || !strings.HasPrefix(body, "POST") {
		t.Errorf("POST: %q %v", body, err)
	}
	data := bytes.Repeat([]byte("0123456789abcde\n"), 2<<20) // 32 MiB
	want := fmt.Sprintf("%x", sha256.Sum256(data))
	for _, kind := range []string{"application/json", "application/octet-stream"} { // on all lanes, and on one
		if _, body, err := fetch(browser, "POST", url+"/hash", w.upload(data), "Content-Type", kind); err != nil || body != want {
			t.Errorf("upload as %s: %q %v", kind, body, err)
		}
	}
	for _, path := range []string{"/large", "/film.mp4"} {
		w.download(url + path)
	}
	w.events(host)
	w.echoWebSocket(host)
}

func (w *nodeWorld) download(url string) {
	w.t.Helper()
	for len(w.read) > 0 {
		<-w.read
	}
	res, err := w.browser(false).Get(url)
	if err != nil {
		w.t.Fatal(err)
	}
	defer res.Body.Close()
	want := bytes.Repeat([]byte("0123456789abcdef"), 1<<16)
	got := make([]byte, len(want))
	for i := range 64 {
		if _, err := io.ReadFull(res.Body, got); err != nil || !bytes.Equal(got, want) {
			w.t.Fatalf("download %s: MiB %d: %v", url, i, err)
		}
		w.read <- struct{}{}
	}
	if n, err := res.Body.Read(got); n != 0 || err != io.EOF {
		w.t.Fatalf("download %s: %d bytes too many, %v", url, n, err)
	}
}

// events reads the start of an SSE stream and leaves.
func (w *nodeWorld) events(host string) {
	w.t.Helper()
	res, err := w.browser(false).Get("http://" + host + "/events")
	if err != nil || res.Header.Get("Content-Type") != "text/event-stream" {
		w.t.Fatal(res, err)
	}
	defer res.Body.Close()
	lines := bufio.NewReader(res.Body)
	for i := range 5 {
		if line, err := lines.ReadString('\n'); err != nil || line != fmt.Sprintf("data: %d\n", i) {
			w.t.Fatalf("event %d: %q, %v", i, line, err)
		}
		lines.ReadString('\n')
	}
}

func (w *nodeWorld) echoWebSocket(host string) {
	w.t.Helper()
	b := w.raw()
	b.send(upgradeRequest(host, "/ws"))
	if res, body := b.response(); res.StatusCode != 101 || res.Header.Get("Sec-WebSocket-Accept") != sampleReply {
		w.t.Fatal(res, body)
	}
	for _, size := range []int{5, 1000, 70000, 3 << 20} {
		frame := wsFrame(text, true, strings.Repeat("x", size))
		go io.WriteString(b, frame)
		buf := make([]byte, len(frame))
		if _, err := io.ReadFull(b.br, buf); err != nil || string(buf) != frame {
			w.t.Fatalf("echo of %d bytes: %v", size, err)
		}
	}
	last := wsFrame(closing, true, "\x03\xe8")
	b.send(last)
	if got, err := io.ReadAll(b.br); string(got) != last || err != nil {
		w.t.Fatalf("close: %q, %v", got, err)
	}
}

func TestNodeClient(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		args  []string
		lanes int
	}{
		{"one lane", nil, 1},
		{"four lanes", []string{"--parallel-sockets", "4"}, 4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := newNodeWorld(t)
			w.issue("old", domain)
			w.start()
			w.run("old", tt.args...)
			w.eventually("all lanes", func() bool { e := w.live("old"); return e != nil && len(e.Lanes) == tt.lanes })
			w.exercise(domain)
			w.eventually("no active streams", func() bool { e := w.live("old"); return e != nil && e.ActiveStreams == 0 })
			if n := w.logs.count("client disconnected"); n != 0 {
				t.Errorf("the session ended %d times", n)
			}
		})
	}
}

// With --multipath the client binds one lane to each network interface.
func TestNodeClientMultipath(t *testing.T) {
	t.Parallel()
	w := newNodeWorld(t)
	w.issue("old", domain)
	w.start()
	// The client only uses interfaces from which it can reach the server.
	usable, skipped := 0, regexp.MustCompile(`^(lo|awdl|llw|utun|bridge|vmenet|anpi|gif|stf|ap)`)
	interfaces, _ := net.Interfaces()
	for _, i := range interfaces {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			ip, _, _ := net.ParseCIDR(a.String())
			if ip.To4() == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || skipped.MatchString(i.Name) {
				continue
			}
			conn, err := (&net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: ip}}).Dial("tcp", w.tunnel)
			if err == nil {
				conn.Close()
				usable++
				break
			}
		}
	}
	if usable == 0 {
		// Then the client has nothing to bind to. The lanes of one session are
		// also tested with --parallel-sockets.
		t.Log("no network interface besides loopback")
		return
	}
	w.run("old", "--multipath", "--parallel-sockets", "2")
	w.eventually("two lanes per interface", func() bool { e := w.live("old"); return e != nil && len(e.Lanes) == 2*usable })
	t.Logf("%d interfaces: %+v", usable, w.live("old").Lanes)
	w.exercise(domain)
}

func TestNodeClientReconnects(t *testing.T) {
	t.Parallel()
	w := newNodeWorld(t)
	w.issue("old", domain)
	w.start()
	w.run("old", "--parallel-sockets", "2")
	bothLanes := func() bool { e := w.live("old"); return e != nil && len(e.Lanes) == 2 }
	w.eventually("both lanes", bothLanes)
	first := w.live("old").Since

	// The server ends the session.
	w.server.hub.mu.Lock()
	w.server.hub.routes[domain].wire.Fail("test")
	w.server.hub.mu.Unlock()
	w.eventually("a new session", func() bool { return bothLanes() && w.live("old").Since.After(first) })
	w.events(domain)

	// The server restarts, with a request and a WebSocket open.
	res, err := w.browser(false).Get("http://" + domain + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	w.server.stopGrace = 100 * time.Millisecond
	w.stop()
	if _, err := io.Copy(io.Discard, res.Body); err == nil {
		t.Error("the response ended as if it were complete")
	}
	w.start()
	w.eventually("both lanes", bothLanes)
	w.exercise(domain)
}

func TestNodeClientRevocation(t *testing.T) {
	t.Parallel()
	w := newNodeWorld(t)
	w.issue("old", domain)
	w.issue("stay", other)
	w.start()
	w.run("old")
	w.run("stay")
	res, err := w.browser(false).Get("http://" + domain + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b := w.raw()
	b.send(upgradeRequest(domain, "/ws"))
	b.response()
	w.revoke("old")
	if _, err := io.Copy(io.Discard, res.Body); err == nil {
		t.Error("the response ended as if it were complete")
	}
	if _, err := io.Copy(io.Discard, b.br); os.IsTimeout(err) {
		t.Error("the WebSocket is still open")
	}
	for end := time.Now().Add(1500 * time.Millisecond); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if w.live("old") != nil {
			t.Fatal("the revoked client is back")
		}
	}
	w.eventually("the revoked client tries again", func() bool { return w.logs.count("refused: revoked") > 0 })
	w.want(domain, "/", 404, "Unknown tunnel domain")
	w.exercise(other)
}

// The move itself: the new client takes the domain, and the old one, which is
// still running, gets it back when the new one goes.
func TestNodeClientHandover(t *testing.T) {
	t.Parallel()
	w := newNodeWorld(t)
	w.issue("old", domain)
	w.config.LegacyHandover = []string{domain}
	id := w.Client("mac", domain)
	w.start()
	w.run("old")
	w.exercise(domain)
	owner := w.connect(id, who("new"))
	w.want(domain, "/", 200, "new")
	time.Sleep(1200 * time.Millisecond) // the old client keeps trying
	w.want(domain, "/", 200, "new")
	if owner.session.Err() != nil {
		t.Fatal(owner.session.Err())
	}
	owner.session.Fail("off")
	w.connected("old")
	w.exercise(domain)
	if h := w.handover(domain); h.Takeovers != 2 {
		t.Errorf("%+v", h)
	}
}

// In Node on both ends, a browser that stops reading ends the whole session.
func TestNodeClientSlowReader(t *testing.T) {
	t.Parallel()
	w := newNodeWorld(t)
	w.issue("old", domain)
	w.start()
	w.run("old") // with one lane: it ends its session when one lane is far behind another
	slow := w.raw()
	slow.send("GET /large?unpaced HTTP/1.1\r\nHost: " + domain + "\r\n\r\n")
	if _, err := slow.br.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if code, body := w.get(domain, "/info"); code != 200 {
			t.Fatal(code, body)
		}
	}
	if n := w.logs.count("client disconnected"); n != 0 {
		t.Errorf("the session ended %d times", n)
	}
	w.exercise(domain)
}

// A client that hangs leaves its connections open. The next process does not
// have to wait for the PONG timeout.
func TestNodeClientFrozen(t *testing.T) {
	t.Parallel()
	w := newNodeWorld(t)
	w.issue("old", domain)
	w.start()
	first := w.run("old")
	first.Process.Signal(syscall.SIGSTOP)
	since := w.live("old").Since
	start := time.Now()
	w.run("old")
	w.eventually("the new process is connected", func() bool { e := w.live("old"); return e != nil && e.Since.After(since) })
	if d := time.Since(start); d < probeTimeout/2 {
		t.Errorf("the session was replaced after %v, without a probe", d)
	}
	w.events(domain)
}
