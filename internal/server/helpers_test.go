package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/acme/acmetest"
	"github.com/okbrainhq/okproxy/internal/dualauth"
	"github.com/okbrainhq/okproxy/internal/edge"
	"github.com/okbrainhq/okproxy/internal/pki"
	"github.com/okbrainhq/okproxy/internal/pki/pkitest"
	"github.com/okbrainhq/okproxy/internal/wire"
	"github.com/okbrainhq/okproxy/internal/wire/wiretest"
)

const (
	domain = "app.example.test"
	other  = "other.example.test"
	third  = "third.example.test"
	soon   = 10 * time.Second // for things that must happen, on a busy machine too
)

var discard = slog.New(slog.DiscardHandler)

// site is a CA with a server and everything that talks to it.
type site struct {
	*pkitest.Kit
	t      *testing.T
	config Config
	logs   *logBook

	server *Server
	tunnel string // addresses
	public string
	stop   func() // waits until the server has stopped

	edgeCA *acmetest.CA                    // set by withEdge
	wrap   func(net.Listener) net.Listener // of the tunnel port
}

func newSite(t *testing.T) *site {
	t.Helper()
	k := pkitest.New(t)
	c := DefaultConfig()
	c.IdentityPath, c.RegistryPath = k.ServerPath, k.RegistryPath
	logs := &logBook{out: t.Output()}
	t.Cleanup(logs.mute)
	return &site{Kit: k, t: t, config: c, logs: logs}
}

// withEdge switches to edge mode and stores public certificates, so that the
// ACME client has nothing to do.
func (s *site) withEdge(domains ...string) {
	s.t.Helper()
	s.edgeCA = acmetest.New(s.t)
	dir := filepath.Join(s.t.TempDir(), "acme")
	for _, d := range domains {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			s.t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			s.t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			s.t.Fatal(err)
		}
		s.writeFile(filepath.Join(dir, d, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		s.writeFile(filepath.Join(dir, d, "cert.pem"), s.edgeCA.Issue(d, key.Public(), time.Now().Add(-time.Hour), 90*24*time.Hour))
	}
	s.config.Edge = &edge.Config{
		HTTPAddr: "127.0.0.1:0", HTTPSAddr: "127.0.0.1:0", StateDir: dir, DirectoryURL: s.edgeCA.DirectoryURL(), AcceptTOS: true,
	}
}

func (s *site) writeFile(path string, data []byte) {
	s.t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		s.t.Fatal(err)
	}
}

// start runs the server on free ports, with a short poll interval.
func (s *site) start(change ...func(*Server)) *site {
	s.t.Helper()
	server, err := New(s.config, slog.New(s.logs))
	if err != nil {
		s.t.Fatal(err)
	}
	server.pollInterval = 20 * time.Millisecond
	for _, f := range change {
		f(server)
	}
	tunnel := listen(s.t)
	if s.tunnel != "" { // a restart, so clients find it again
		tunnel.Close()
		s.eventually("the old port is free", func() bool {
			tunnel, err = net.Listen("tcp", s.tunnel)
			return err == nil
		})
	}
	if s.wrap != nil {
		tunnel = s.wrap(tunnel)
	}
	servePublic := server.serveEdge
	if s.config.Edge == nil {
		public := listen(s.t)
		s.public = public.Addr().String()
		servePublic = func(ctx context.Context) error { return server.serveProxy(ctx, public) }
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.serve(ctx, tunnel, servePublic) }()
	s.server, s.tunnel = server, tunnel.Addr().String()
	s.stop = sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				s.t.Errorf("serve: %v", err)
			}
		case <-time.After(20 * time.Second):
			s.t.Error("the server did not stop")
		}
	})
	s.t.Cleanup(s.stop)
	if s.config.Edge != nil {
		s.eventually("edge address", func() bool {
			s.public = s.logs.value("edge: serving", "https")
			return s.public != ""
		})
	}
	return s
}

func listen(t testing.TB) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

func (s *site) eventually(what string, ok func() bool) {
	s.t.Helper()
	eventually(s.t, what, ok)
}

func eventually(t testing.TB, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(soon); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("never happened: %s", what)
		}
	}
}

// status is what the status file would say now.
func (s *site) status() *Status {
	var st Status
	s.server.hub.fill(&st)
	return &st
}

func (s *site) session(id *pki.Identity) *SessionStatus {
	for _, e := range s.status().Sessions {
		if e.Key == dualKey(id.Serial) {
			return &e
		}
	}
	return nil
}

// waitFor returns id when the server knows it.
func (s *site) waitFor(id *pki.Identity) *pki.Identity {
	s.t.Helper()
	s.eventually("the registry is loaded", func() bool { return s.status().Registry.Generation == s.Registry.Generation })
	return id
}

// logBook keeps the log of a server and copies it to the test output.
type logBook struct {
	out     io.Writer
	mu      sync.Mutex
	entries []string
	attrs   []map[string]string
}

// mute ends the output with the test. A lane may still log its end after that.
func (b *logBook) mute() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.out = io.Discard
}

func (b *logBook) Enabled(context.Context, slog.Level) bool { return true }
func (b *logBook) WithGroup(string) slog.Handler            { return b }
func (b *logBook) WithAttrs([]slog.Attr) slog.Handler       { return b }

func (b *logBook) Handle(_ context.Context, r slog.Record) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	attrs, line := map[string]string{}, r.Level.String()+" "+r.Message
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.String()
		line += fmt.Sprintf(" %s=%q", a.Key, a.Value)
		return true
	})
	b.entries, b.attrs = append(b.entries, line), append(b.attrs, attrs)
	fmt.Fprintln(b.out, r.Time.Format("05.000"), line)
	return nil
}

// value returns an attribute of the first record with this message.
func (b *logBook) value(message, key string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i, e := range b.entries {
		if strings.Contains(e, message) {
			return b.attrs[i][key]
		}
	}
	return ""
}

func (b *logBook) count(text string) (n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, e := range b.entries {
		if strings.Contains(e, text) {
			n++
		}
	}
	return n
}

// Tunnel clients.

// dial authenticates as id. The next thing the server expects is INIT.
func (s *site) dial(id *pki.Identity) *wiretest.Conn {
	s.t.Helper()
	conn, err := s.tryDial(id)
	if err != nil {
		s.t.Fatal(err)
	}
	return conn
}

func (s *site) tryDial(id *pki.Identity) (*wiretest.Conn, error) {
	raw, err := net.Dial("tcp", s.tunnel)
	if err != nil {
		return nil, err
	}
	s.t.Cleanup(func() { raw.Close() })
	conn, _, err := dualauth.Client(context.Background(), raw, &dualauth.Config{Identity: id, ServerName: "127.0.0.1", Authorize: dualauth.AllowAny})
	if err != nil {
		return nil, err
	}
	return wiretest.Wrap(conn), nil
}

// helloInit is a complete INIT payload.
func helloInit(nonce, lane string, domains ...string) map[string]any {
	return map[string]any{
		"version": wire.Version, "capability": wire.Capability, "clientSession": nonce, "interface": lane,
		"maxFrameSize": wire.MaxPayload, "domains": append([]string{}, domains...),
	}
}

func jsonFrame(typ byte, stream, seq uint32, payload any) wire.Frame {
	data, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return wire.Frame{Stream: stream, Type: typ, Seq: seq, Payload: data}
}

// initReply is ServerInit and InitReject in one.
type initReply struct {
	wire.ServerInit
	Error string `json:"error"`
}

// hello sends INIT and returns the answer.
func hello(lane *wiretest.Conn, init map[string]any) (r initReply, err error) {
	if err := lane.Send(jsonFrame(wire.TypeInit, 0, 0, init)); err != nil {
		return r, err
	}
	f, err := lane.Next(soon)
	if err != nil {
		return r, err
	}
	if f.Type != wire.TypeInit || f.Stream != 0 || f.Seq != 0 {
		return r, fmt.Errorf("unexpected frame %+v", f)
	}
	return r, json.Unmarshal(f.Payload, &r)
}

// tunnelClient is a tunnel client whose target is a Go function.
type tunnelClient struct {
	t       *testing.T
	ack     wire.ServerInit
	nonce   string
	session *wire.Session
	lanes   []*wiretest.Conn
	calls   chan *call // every stream that arrived, if nobody handles it
	taps    []*tap
}

// tap sees every frame that arrives on a lane. Recv cannot tell a client that
// has read the FIN of a request that the browser is gone.
type tap struct {
	net.Conn
	partial []byte

	mu     sync.Mutex
	frames []wire.Frame // without the payload of DATA
}

func (l *tap) Read(p []byte) (int, error) {
	n, err := l.Conn.Read(p)
	l.partial = append(l.partial, p[:n]...)
	for {
		r := bytes.NewReader(l.partial)
		f, err := wire.ReadFrame(r)
		if err != nil {
			break
		}
		l.partial = l.partial[len(l.partial)-r.Len():]
		if f.Type == wire.TypeData {
			f.Payload = nil
		}
		l.mu.Lock()
		l.frames = append(l.frames, f)
		l.mu.Unlock()
	}
	return n, err
}

// ends returns the FIN and ERROR frames of a stream in the order of arrival.
func (l *tap) ends(stream uint32) (ends []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, f := range l.frames {
		if f.Stream != stream {
			continue
		}
		switch f.Type {
		case wire.TypeFin:
			ends = append(ends, "FIN")
		case wire.TypeError:
			ends = append(ends, "ERROR "+string(f.Payload))
		}
	}
	return ends
}

// aborted waits until the server has cancelled the stream and returns the reason.
func (c *tunnelClient) aborted(stream uint32) string {
	c.t.Helper()
	var ends []string
	eventually(c.t, fmt.Sprintf("ERROR for stream %d", stream), func() bool {
		ends = c.taps[0].ends(stream)
		return len(ends) > 0 && strings.HasPrefix(ends[len(ends)-1], "ERROR ")
	})
	return strings.TrimPrefix(ends[len(ends)-1], "ERROR ")
}

// call is one stream, seen from the client.
type call struct {
	*wire.Stream
	client *tunnelClient
	typ    byte
	open   openingPayload
	raw    map[string]any // the same payload, undecoded
}

type connectOptions struct {
	lanes   int
	domains []string
	credit  int
	setup   func(*wiretest.Conn) // before the session starts
}

// connect opens a session as id and passes every stream to handle. Without
// handle, streams go to client.calls.
func (s *site) connect(id *pki.Identity, handle func(*call), change ...func(*connectOptions)) *tunnelClient {
	s.t.Helper()
	c, err := s.tryConnect(func() (*wiretest.Conn, error) { return s.tryDial(id) }, handle, change...)
	if err != nil {
		s.t.Fatal(err)
	}
	return c
}

func (s *site) tryConnect(dial func() (*wiretest.Conn, error), handle func(*call), change ...func(*connectOptions)) (*tunnelClient, error) {
	o := connectOptions{lanes: 1}
	for _, f := range change {
		f(&o)
	}
	c := &tunnelClient{t: s.t, nonce: wire.NewNonce(), calls: make(chan *call, 1000)}
	for i := range o.lanes {
		conn, err := dial()
		if err != nil {
			return nil, err
		}
		name := fmt.Sprintf("lane-%d", i)
		init := helloInit(c.nonce, name, o.domains...)
		if o.credit != 0 {
			init["credit"] = o.credit
		}
		reply, err := hello(conn, init)
		if err != nil {
			return nil, err
		}
		if reply.Error != "" {
			return nil, refusedError(reply.Error)
		}
		if i == 0 {
			c.ack = reply.ServerInit
			c.session = wire.NewSession(wire.RoleClient, wire.Limits{MaxStreams: reply.MaxConcurrentStreams, Credit: reply.Credit}, nil)
			s.t.Cleanup(func() { c.session.Fail("test over") })
		}
		if o.setup != nil {
			o.setup(conn)
		}
		c.lanes = append(c.lanes, conn)
		l := &tap{Conn: conn}
		c.taps = append(c.taps, l)
		if err := c.session.AddLane(wire.NewLane(name, l)); err != nil {
			return nil, err
		}
	}
	go func() {
		for {
			st, err := c.session.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				first, err := st.Recv(context.Background())
				if err != nil {
					st.Close()
					return
				}
				x := &call{Stream: st, client: c, typ: first.Type}
				if err := errors.Join(json.Unmarshal(first.Payload, &x.open), json.Unmarshal(first.Payload, &x.raw)); err != nil {
					s.t.Error(err)
				}
				if handle == nil {
					c.calls <- x
				} else {
					handle(x)
				}
			}()
		}
	}()
	return c, nil
}

type refusedError string

func (e refusedError) Error() string { return "refused: " + string(e) }

func (c *tunnelClient) next() *call {
	c.t.Helper()
	select {
	case x := <-c.calls:
		return x
	case <-time.After(soon):
		c.t.Fatal("no request arrived")
		return nil
	}
}

// ended waits for the end of the session.
func (c *tunnelClient) ended() {
	c.t.Helper()
	select {
	case <-c.session.Failed():
	case <-time.After(soon):
		c.t.Fatal("the session is still open")
	}
}

func (c *call) headers(status int, headers map[string]any) error {
	payload, _ := json.Marshal(map[string]any{"status": status, "headers": headers})
	return c.Send(context.Background(), c.typ, payload)
}

func (c *call) data(p string) error { return c.Send(context.Background(), wire.TypeData, []byte(p)) }

func (c *call) end() error {
	err := c.Send(context.Background(), wire.TypeFin, nil)
	c.Close()
	return err
}

func (c *call) reply(status int, body string) {
	c.headers(status, map[string]any{"content-type": "text/plain"})
	c.data(body)
	c.end()
}

// body reads until FIN.
func (c *call) body() ([]byte, error) {
	var body []byte
	for {
		f, err := c.Recv(context.Background())
		if err != nil {
			return body, err
		}
		if f.Type == wire.TypeFin {
			return body, nil
		}
		body = append(body, f.Payload...)
	}
}

// aborted waits until the server has cancelled the stream and returns the reason.
func (c *call) aborted() string { return c.client.aborted(c.ID()) }

// echo answers with the request body.
func echo(c *call) {
	body, err := c.body()
	if err != nil {
		return
	}
	c.reply(200, string(body))
}

func hi(c *call) {
	if _, err := c.body(); err == nil {
		c.reply(200, "hi")
	}
}

// edgeGroups is explicit so that the tests do not depend on GODEBUG=tlsmlkem=0.
var edgeGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}

// Legacy PKI: what the Node CA leaves on disk.

type legacyCA struct {
	t      *testing.T
	dir    string // for --legacy-dir
	key    *ecdsa.PrivateKey
	cert   *x509.Certificate
	issued map[string]any
	serial int64
}

func (s *site) withLegacy() *legacyCA {
	s.t.Helper()
	ca := &legacyCA{t: s.t, dir: s.t.TempDir(), issued: map[string]any{}, serial: 1}
	ca.key = newKey(s.t)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "old CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour * 1000),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, ca.key.Public(), ca.key)
	if err != nil {
		s.t.Fatal(err)
	}
	ca.cert, _ = x509.ParseCertificate(der)
	for _, d := range []string{"ca", "certs"} {
		if err := os.Mkdir(filepath.Join(ca.dir, d), 0o700); err != nil {
			s.t.Fatal(err)
		}
	}
	server, _ := ca.issue(&x509.Certificate{
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotAfter: ca.cert.NotAfter,
	})
	keyDER, _ := x509.MarshalPKCS8PrivateKey(server.PrivateKey)
	ca.write("certs/server-key.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})))
	ca.write("certs/server-cert.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate[0]})))
	ca.write("ca/ca-cert.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})))
	ca.write("ca/crl.txt", "")
	s.config.LegacyDir = ca.dir
	return ca
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func (ca *legacyCA) write(name, content string) {
	ca.t.Helper()
	path := filepath.Join(ca.dir, name)
	if err := os.WriteFile(path+".new", []byte(content), 0o600); err != nil {
		ca.t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		ca.t.Fatal(err)
	}
}

func (ca *legacyCA) issue(template *x509.Certificate) (tls.Certificate, string) {
	ca.t.Helper()
	ca.serial++
	key := newKey(ca.t)
	if template.SerialNumber == nil {
		template.SerialNumber = big.NewInt(ca.serial)
	}
	template.NotBefore = time.Now().Add(-time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, key.Public(), ca.key)
	if err != nil {
		ca.t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, template.SerialNumber.String()
}

// client issues a client certificate and lists its domains.
func (ca *legacyCA) client(change func(*x509.Certificate), domains ...string) (cert tls.Certificate, serial string) {
	ca.t.Helper()
	template := &x509.Certificate{
		Subject: pkix.Name{CommonName: "tunnel-client"}, DNSNames: domains, NotAfter: ca.cert.NotAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if change != nil {
		change(template)
	}
	cert, serial = ca.issue(template)
	for _, d := range domains {
		ca.issued[d] = map[string]any{"serials": []string{serial}, "status": "valid"}
	}
	index, _ := json.Marshal(map[string]any{"domains": ca.issued})
	ca.write("ca/issued-domains.json", string(index))
	return cert, serial
}

// tlsConfig is what the Node client uses.
func (ca *legacyCA) tlsConfig(cert tls.Certificate) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return &tls.Config{
		MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, RootCAs: pool, ServerName: "127.0.0.1",
		Certificates: []tls.Certificate{cert},
	}
}

func (s *site) tryDialLegacy(c *tls.Config) (*wiretest.Conn, error) {
	conn, err := tls.Dial("tcp", s.tunnel, c)
	if err != nil {
		return nil, err
	}
	s.t.Cleanup(func() { conn.Close() })
	return wiretest.Wrap(conn), nil
}

func (s *site) connectLegacy(ca *legacyCA, cert tls.Certificate, handle func(*call), change ...func(*connectOptions)) (*tunnelClient, error) {
	return s.tryConnect(func() (*wiretest.Conn, error) { return s.tryDialLegacy(ca.tlsConfig(cert)) }, handle, change...)
}

func (s *site) mustLegacy(ca *legacyCA, cert tls.Certificate, handle func(*call), change ...func(*connectOptions)) *tunnelClient {
	s.t.Helper()
	c, err := s.connectLegacy(ca, cert, handle, change...)
	if err != nil {
		s.t.Fatal(err)
	}
	return c
}

// Browsers.

// browser returns an HTTP client that connects to the server whatever the URL
// says, without a proxy, redirects or compression.
func (s *site) browser(http2 bool) *http.Client {
	tr := &http.Transport{
		DisableCompression: true, ForceAttemptHTTP2: http2, MaxIdleConnsPerHost: 100, ReadBufferSize: 64 << 10,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", s.public)
		},
	}
	if s.edgeCA != nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: s.edgeCA.Roots, CurvePreferences: edgeGroups}
	}
	s.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (s *site) url(path string) string {
	if s.edgeCA != nil {
		return "https://" + domain + path
	}
	return "http://" + domain + path
}

// get returns the status and the body.
func (s *site) get(host, path string) (int, string) {
	s.t.Helper()
	res, body, err := fetch(s.browser(false), http.MethodGet, "http://"+host+path, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	return res.StatusCode, body
}

type result struct {
	*http.Response
	body string
	err  error
}

// async runs fetch in the background.
func async(c *http.Client, method, url string, body io.Reader, headers ...string) <-chan result {
	done := make(chan result, 1)
	go func() {
		res, text, err := fetch(c, method, url, body, headers...)
		done <- result{res, text, err}
	}()
	return done
}

func fetch(c *http.Client, method, url string, body io.Reader, headers ...string) (*http.Response, string, error) {
	r, err := http.NewRequest(method, url, body)
	if err != nil {
		return nil, "", err
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	res, err := c.Do(r)
	if err != nil {
		return nil, "", err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	return res, string(data), err
}

// want fails unless the answer is exactly this.
func (s *site) want(host, path string, status int, text string) {
	s.t.Helper()
	if code, body := s.get(host, path); code != status || body != text {
		s.t.Fatalf("GET %s%s = %d %q, want %d %q", host, path, code, body, status, text)
	}
}

// rawBrowser is a connection on which the test writes HTTP by hand.
type rawBrowser struct {
	net.Conn
	t  testing.TB
	br *bufio.Reader
}

func (s *site) raw() *rawBrowser {
	s.t.Helper()
	conn, err := net.Dial("tcp", s.public)
	if err != nil {
		s.t.Fatal(err)
	}
	if s.edgeCA != nil {
		conn = tls.Client(conn, &tls.Config{RootCAs: s.edgeCA.Roots, ServerName: domain, NextProtos: []string{"http/1.1"}, CurvePreferences: edgeGroups})
	}
	s.t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	return &rawBrowser{conn, s.t, bufio.NewReader(conn)}
}

func (b *rawBrowser) send(text string) {
	b.t.Helper()
	if _, err := io.WriteString(b, text); err != nil {
		b.t.Fatal(err)
	}
}

func (b *rawBrowser) response() (*http.Response, string) {
	b.t.Helper()
	res, err := http.ReadResponse(b.br, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	if res.StatusCode == http.StatusSwitchingProtocols {
		return res, ""
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return res, string(body)
}

// overBoth runs a test behind a proxy with HTTP/1.1, and on the edge with
// HTTP/1.1 and HTTP/2.
func overBoth(t *testing.T, change func(*site), test func(*testing.T, *site, *http.Client)) {
	for _, mode := range []string{"behind-proxy", "edge HTTP/1.1", "edge HTTP/2"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			s := newSite(t)
			if mode != "behind-proxy" {
				s.withEdge(domain)
			}
			if change != nil {
				change(s)
			}
			test(t, s, s.browser(mode == "edge HTTP/2"))
		})
	}
}

func sortedKeys(h http.Header) []string {
	var names []string
	for name := range h {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func jsonInto(data []byte, v any) error { return json.Unmarshal(data, v) }

// disturb gives every lane another fault.
func disturb() func(*wiretest.Conn) {
	n := uint64(0)
	return func(lane *wiretest.Conn) {
		n++
		switch n {
		case 1:
			lane.SetRule(wiretest.Shuffle(8, n))
		case 2:
			lane.SetRule(wiretest.Duplicate())
			lane.SetDelay(5 * time.Millisecond)
		default:
			i := 0
			lane.SetRule(wiretest.Drop(func(wire.Frame) bool { i++; return i%3 == 0 }))
		}
	}
}
