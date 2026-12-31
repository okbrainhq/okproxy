package edge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/acme/acmetest"
)

const (
	domain = "app.example.test"
	other  = "other.example.test"
)

// world is what outlives a restart of the edge: the CA, the clock, the domain
// list and the state directory.
type world struct {
	t       *testing.T
	ca      *acmetest.CA
	dir     string
	handler http.Handler

	mu      sync.Mutex
	offset  time.Duration
	domains []string
}

func newWorld(t *testing.T, domains ...string) *world {
	w := &world{t: t, ca: acmetest.New(t), dir: filepath.Join(t.TempDir(), "acme"), domains: domains}
	w.ca.Set(func(o *acmetest.Options) { o.Now = w.now })
	w.handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(rw, "%s %s", r.Proto, r.Host)
	})
	return w
}

func (w *world) now() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return time.Now().Add(w.offset)
}

func (w *world) advance(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.offset += d
}

func (w *world) setDomains(names ...string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.domains = names
}

func (w *world) list() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.domains
}

type running struct {
	*world
	server        *server
	plain, secure string // addresses
	stop          func()
}

func (w *world) start(change ...func(*server)) *running {
	w.t.Helper()
	s, err := newServer(Config{
		Handler: w.handler, Domains: w.list, StateDir: w.dir, DirectoryURL: w.ca.DirectoryURL(), AcceptTOS: true,
	}, slog.New(slog.NewTextHandler(w.t.Output(), nil)))
	if err != nil {
		w.t.Fatal(err)
	}
	s.tick = 5 * time.Millisecond
	s.manager.now = w.now
	s.manager.client.Now = w.now
	s.manager.client.HTTP = w.ca.Server.Client()
	s.manager.client.PollInterval = 5 * time.Millisecond
	for _, f := range change {
		f(s)
	}
	plain, secure := listen(w.t), listen(w.t)
	w.ca.Set(func(o *acmetest.Options) { o.ChallengeAddr = plain.Addr().String() })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx, plain, secure) }()
	r := &running{world: w, server: s, plain: plain.Addr().String(), secure: secure.Addr().String()}
	r.stop = sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				w.t.Errorf("serve: %v", err)
			}
		case <-time.After(20 * time.Second):
			w.t.Error("the edge did not stop")
		}
	})
	w.t.Cleanup(r.stop)
	return r
}

func listen(t *testing.T) net.Listener {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timeout: %s", what)
		}
	}
}

func (r *running) tlsConfig(name string, protos ...string) *tls.Config {
	return &tls.Config{ServerName: name, RootCAs: r.ca.Roots, Time: r.now, NextProtos: protos,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}} // whatever GODEBUG says
}

func (r *running) dial(name string, protos ...string) (*tls.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", r.secure, r.tlsConfig(name, protos...))
	if err == nil {
		r.t.Cleanup(func() { conn.Close() })
	}
	return conn, err
}

// serial returns the served certificate's serial number, or "" if there is none.
func (r *running) serial(name string) string {
	conn, err := r.dial(name)
	if err != nil {
		return ""
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0].SerialNumber.String()
}

func (r *running) waitCertificate(name string) string {
	r.t.Helper()
	var serial string
	waitFor(r.t, "certificate for "+name, func() bool { serial = r.serial(name); return serial != "" })
	return serial
}

// settle waits until the domain is loaded and no attempt is running, or one has
// reached the CA. After it, a test can say that nothing was requested.
func (r *running) settle(name string) {
	r.t.Helper()
	before := r.ca.Stats().Orders
	m := r.server.manager
	waitFor(r.t, "loading "+name, func() bool { return m.serves(name) })
	time.Sleep(30 * time.Millisecond) // several ticks
	waitFor(r.t, "attempts to end", func() bool {
		m.mu.RLock()
		defer m.mu.RUnlock()
		return !m.inflight[name] || r.ca.Stats().Orders > before
	})
}

// waitRecord waits until the stored record satisfies ok.
func (r *running) waitRecord(name string, ok func(record) bool) record {
	r.t.Helper()
	var got record
	waitFor(r.t, "record of "+name, func() bool {
		var err error
		got, err = store{r.dir}.record(name)
		return err == nil && ok(got)
	})
	return got
}

// client sends every request to the edge, whatever its host name.
func (r *running) client(sni string, http2 bool) *http.Client {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(!http2)
	protocols.SetHTTP2(http2)
	transport := &http.Transport{
		TLSClientConfig: r.tlsConfig(sni), Protocols: protocols,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, r.secure)
		},
	}
	r.t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 10 * time.Second}
}

func get(t *testing.T, c *http.Client, url string) (*http.Response, string) {
	t.Helper()
	res, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, string(body)
}

func TestIssuesAndServes(t *testing.T) {
	t.Parallel()
	r := newWorld(t, "App.Example.Test.", other, "*.example.test", "localhost", "192.0.2.1", "example.123").start()
	r.waitCertificate(domain)
	r.waitCertificate(other)
	if r.server.manager.serves("192.0.2.1") || r.server.manager.serves("example.123") {
		t.Error("serves a name that no CA can certify")
	}
	for _, http2 := range []bool{false, true} {
		res, body := get(t, r.client(domain, http2), "https://"+domain+"/x")
		if want := res.Proto + " " + domain; res.StatusCode != 200 || body != want {
			t.Errorf("got %d %q, want %q", res.StatusCode, body, want)
		}
		if (res.ProtoMajor == 2) != http2 {
			t.Errorf("protocol %s with http2=%v", res.Proto, http2)
		}
		for name, value := range responseHeaders {
			if got := res.Header.Values(name); !reflect.DeepEqual(got, []string{value}) {
				t.Errorf("%s = %q", name, got)
			}
		}
	}
	conn, err := r.dial(domain)
	if err != nil {
		t.Fatal(err)
	}
	if id := conn.ConnectionState().CurveID; id != tls.X25519MLKEM768 {
		t.Errorf("key exchange %v is not hybrid", id)
	}
	if s := r.ca.Stats(); s.Orders != 2 || s.Accounts != 1 {
		t.Errorf("CA traffic: %+v", s)
	}
	filepath.WalkDir(r.dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		info, _ := d.Info()
		if info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s has mode %v", path, info.Mode())
		}
		return nil
	})
}

func TestHybridKeyExchange(t *testing.T) {
	t.Parallel()
	r := newWorld(t, domain).start()
	r.waitCertificate(domain)
	for _, group := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024} {
		for _, http2 := range []bool{false, true} {
			c := r.client(domain, http2)
			c.Transport.(*http.Transport).TLSClientConfig.CurvePreferences = []tls.CurveID{group}
			res, body := get(t, c, "https://"+domain+"/")
			if res.StatusCode != 200 || body != res.Proto+" "+domain || (res.ProtoMajor == 2) != http2 {
				t.Errorf("%v, http2=%v: %d %q", group, http2, res.StatusCode, body)
			}
			if res.TLS.Version != tls.VersionTLS13 || res.TLS.CurveID != group {
				t.Errorf("%v, http2=%v: got %s with %v", group, http2, tls.VersionName(res.TLS.Version), res.TLS.CurveID)
			}
		}
	}
	// A client whose key shares are only for groups that the edge refuses, but
	// that also offers an accepted one, is asked again (HelloRetryRequest).
	config := r.tlsConfig(domain)
	config.CurvePreferences = []tls.CurveID{tls.SecP256r1MLKEM768, tls.CurveP256, tls.SecP384r1MLKEM1024}
	conn, err := tls.Dial("tcp", r.secure, config)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if cs := conn.ConnectionState(); !cs.HelloRetryRequest || cs.CurveID != tls.SecP384r1MLKEM1024 {
		t.Errorf("HelloRetryRequest %v, chose %v", cs.HelloRetryRequest, cs.CurveID)
	}
}

// There is no classical fallback. Every refusal must come from the server, and
// because of the key exchange or the version, not of anything else.
func TestClassicalClientsAreRefused(t *testing.T) {
	t.Parallel()
	r := newWorld(t, domain).start()
	r.waitCertificate(domain)
	refused := func(name, want string, change func(*tls.Config)) {
		t.Helper()
		for _, proto := range []string{"", "http/1.1", "h2"} {
			config := r.tlsConfig(domain)
			if proto != "" {
				config.NextProtos = []string{proto}
			}
			change(config)
			conn, err := tls.Dial("tcp", r.secure, config)
			if err == nil {
				conn.Close()
				t.Errorf("%s, ALPN %q: accepted", name, proto)
			} else if !strings.Contains(err.Error(), "remote error: tls: "+want) {
				t.Errorf("%s, ALPN %q: %v, want %s", name, proto, err, want)
			}
		}
	}
	all := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	for _, group := range all {
		refused(group.String(), "handshake failure", func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{group} })
	}
	refused("all classical groups", "handshake failure", func(c *tls.Config) { c.CurvePreferences = all })
	for _, version := range []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12} {
		refused(tls.VersionName(version), "protocol version not supported", func(c *tls.Config) {
			c.MinVersion, c.MaxVersion, c.CurvePreferences = tls.VersionTLS10, version, all
		})
	}
	// The policy is the same whoever asks and whatever the name is.
	config := r.server.tlsConfig()
	if want := []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}; config.MinVersion != tls.VersionTLS13 ||
		!reflect.DeepEqual(config.CurvePreferences, want) || config.GetConfigForClient != nil {
		t.Errorf("TLS policy: %+v", config)
	}
}

func TestRestartUsesStoredState(t *testing.T) {
	t.Parallel()
	w := newWorld(t, domain)
	r := w.start()
	serial := r.waitCertificate(domain)
	r.waitRecord(domain, func(rec record) bool { return rec.Failures == 0 })
	r.stop()

	before := w.ca.Stats().Requests
	w.ca.Set(func(o *acmetest.Options) { o.Down = true })
	r = w.start()
	if got := r.serial(domain); got != serial { // at the very first handshake
		t.Errorf("serial %q after the restart, want %q", got, serial)
	}
	r.settle(domain)
	if n := w.ca.Stats().Requests; n != before {
		t.Errorf("%d requests to the CA after a restart", n-before)
	}
}

func TestRenewal(t *testing.T) {
	t.Parallel()
	w := newWorld(t, domain)
	r := w.start()
	first := r.waitCertificate(domain)
	r.waitRecord(domain, func(rec record) bool { return rec.Failures == 0 })

	w.advance(55 * 24 * time.Hour) // 35 of 90 days left
	r.settle(domain)
	if got := r.serial(domain); got != first || w.ca.Stats().Orders != 1 {
		t.Fatal("renewed too early")
	}

	// The CA fails: the old certificate stays, and the retries back off.
	w.ca.Set(func(o *acmetest.Options) { o.Down = true })
	w.advance(6 * 24 * time.Hour)
	for want := 1; want <= 3; want++ {
		r.waitRecord(domain, func(rec record) bool {
			return rec.Failures == want && rec.LastError != "the attempt was interrupted"
		})
		if got := r.serial(domain); got != first {
			t.Fatalf("serial %q during an outage, want %q", got, first)
		}
		w.advance(time.Hour)
	}

	w.ca.Set(func(o *acmetest.Options) { o.Down = false })
	w.advance(2 * 24 * time.Hour)
	waitFor(t, "the renewed certificate", func() bool { got := r.serial(domain); return got != "" && got != first })
	if s := w.ca.Stats(); s.Orders != 2 || s.Accounts != 1 {
		t.Errorf("CA traffic: %+v", s)
	}
}

func TestExpiredCertificateIsNotServed(t *testing.T) {
	t.Parallel()
	w := newWorld(t, domain)
	r := w.start()
	r.waitCertificate(domain)
	w.ca.Set(func(o *acmetest.Options) { o.Down = true })
	w.advance(91 * 24 * time.Hour)
	config := r.tlsConfig(domain)
	config.InsecureSkipVerify = true // the refusal must come from the server
	if _, err := tls.Dial("tcp", r.secure, config); err == nil {
		t.Error("an expired certificate was served")
	}
}

func TestRateLimitSurvivesRestart(t *testing.T) {
	t.Parallel()
	w := newWorld(t, domain)
	w.ca.Set(func(o *acmetest.Options) { o.RateLimit, o.RetryAfter = true, 30*time.Hour })
	r := w.start()
	rec := r.waitRecord(domain, func(rec record) bool { return strings.Contains(rec.LastError, "rateLimited") })
	if wait := rec.NextAttempt.Sub(w.now()); wait < 29*time.Hour {
		t.Errorf("next attempt in %v, before Retry-After", wait)
	}
	r.stop()

	w.ca.Set(func(o *acmetest.Options) { o.RateLimit = false })
	before := w.ca.Stats().Requests
	for range 3 {
		r = w.start()
		r.settle(domain)
		r.stop()
	}
	if n := w.ca.Stats().Requests; n != before {
		t.Errorf("%d requests during the back-off", n-before)
	}
	w.advance(31 * time.Hour)
	w.start().waitCertificate(domain)
}

func TestRestartLoopDuringAnOrderBacksOff(t *testing.T) {
	t.Parallel()
	w := newWorld(t, domain)
	reached, release := make(chan bool, 10), make(chan bool)
	defer close(release)
	w.ca.Set(func(o *acmetest.Options) {
		o.BeforeValidate = func(string) { reached <- true; <-release }
	})
	r := w.start()
	<-reached
	r.stop()
	for range 3 {
		r = w.start()
		r.settle(domain)
		r.stop()
	}
	if n := w.ca.Stats().Orders; n != 1 {
		t.Errorf("%d orders in a restart loop, want 1", n)
	}
}

func TestFailedChallenge(t *testing.T) {
	t.Parallel()
	w := newWorld(t, domain)
	nowhere := httptest.NewServer(http.NotFoundHandler())
	defer nowhere.Close()
	r := w.start()
	edgeAddr := r.plain
	w.ca.Set(func(o *acmetest.Options) { o.ChallengeAddr = nowhere.Listener.Addr().String() })
	w.setDomains(domain, other)
	rec := r.waitRecord(other, func(rec record) bool { return strings.Contains(rec.LastError, "unauthorized") })
	if wait := rec.NextAttempt.Sub(w.now()); rec.Failures != 1 || wait < 30*time.Second || wait > 2*time.Minute {
		t.Errorf("record after one failure: %+v", rec)
	}
	orders := w.ca.Stats().Orders
	r.settle(other)
	if n := w.ca.Stats().Orders; n != orders {
		t.Error("retried before the back-off ended")
	}
	if r.serial(other) != "" {
		t.Error("a certificate is served although the challenge failed")
	}
	w.ca.Set(func(o *acmetest.Options) { o.ChallengeAddr = edgeAddr })
	w.advance(2 * time.Minute)
	r.waitCertificate(other)
}

func TestDomainRemovedDuringOrder(t *testing.T) {
	t.Parallel()
	w := newWorld(t, domain)
	r := (*running)(nil)
	started := make(chan bool)
	w.ca.Set(func(o *acmetest.Options) {
		o.BeforeValidate = func(name string) {
			<-started
			w.setDomains()
			waitFor(t, "the removal", func() bool { return !r.server.manager.serves(name) })
		}
	})
	r = w.start()
	close(started)
	waitFor(t, "the validation", func() bool { return w.ca.Stats().Validations == 1 })
	waitFor(t, "the end of the attempt", func() bool {
		r.server.manager.mu.RLock()
		defer r.server.manager.mu.RUnlock()
		return len(r.server.manager.inflight) == 0 && len(r.server.manager.challenges) == 0
	})
	if s := w.ca.Stats(); s.Issued != 0 {
		t.Error("the order was finalized after the removal")
	}
	if cert, err := (store{w.dir}).certificate(domain); cert != nil || err != nil {
		t.Errorf("stored certificate %v, %v", cert, err)
	}
	if r.serial(domain) != "" {
		t.Error("a removed domain is served")
	}

	w.ca.Set(func(o *acmetest.Options) { o.BeforeValidate = nil })
	w.setDomains(domain)
	w.advance(time.Hour)
	r.waitCertificate(domain)
}

func TestRemovedDomainEndsOpenConnections(t *testing.T) {
	t.Parallel()
	for _, http2 := range []bool{false, true} {
		w := newWorld(t, domain)
		r := w.start()
		r.waitCertificate(domain)
		c := r.client(domain, http2)
		get(t, c, "https://"+domain+"/")
		w.setDomains()
		waitFor(t, "the removal", func() bool { return !r.server.manager.serves(domain) })
		if res, _ := get(t, c, "https://"+domain+"/"); res.StatusCode != http.StatusMisdirectedRequest {
			t.Errorf("%s: status %d on the old connection", res.Proto, res.StatusCode)
		}
		if _, err := c.Get("https://" + domain + "/"); err == nil {
			t.Error("a new connection still works")
		}
	}
}

func TestDamagedState(t *testing.T) {
	t.Parallel()
	overwrite := func(file, data string) func(*testing.T, *world) {
		return func(t *testing.T, w *world) {
			if err := os.WriteFile(filepath.Join(w.dir, file), []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	key, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	otherKey, _ := keyPEM(key)
	cases := map[string]struct {
		damage  func(*testing.T, *world)
		reissue bool
	}{
		"empty certificate":     {overwrite(domain+"/cert.pem", ""), true},
		"garbage certificate":   {overwrite(domain+"/cert.pem", "-----BEGIN CERTIFICATE-----\nx"), true},
		"empty key":             {overwrite(domain+"/key.pem", ""), true},
		"key of something else": {overwrite(domain+"/key.pem", string(otherKey)), true},
		"huge key":              {overwrite(domain+"/key.pem", strings.Repeat("x", maxStateFile+1)), true},
		"certificate of another domain": {func(t *testing.T, w *world) {
			overwrite(domain+"/cert.pem", string(w.ca.Issue(other, &key.PublicKey, w.now(), time.Hour)))(t, w)
			overwrite(domain+"/key.pem", string(otherKey))(t, w)
		}, true},
		"missing files":         {func(t *testing.T, w *world) { os.RemoveAll(filepath.Join(w.dir, domain)) }, true},
		"empty record":          {overwrite(domain+"/meta.json", ""), false},
		"unknown record field":  {overwrite(domain+"/meta.json", `{"version":1,"failures":0,"x":1}`), false},
		"future record version": {overwrite(domain+"/meta.json", `{"version":9,"failures":0}`), false},
		"far future attempt": {func(t *testing.T, w *world) {
			overwrite(domain+"/cert.pem", "")(t, w)
			overwrite(domain+"/meta.json", `{"version":1,"failures":3,"nextAttempt":"2999-01-01T00:00:00Z"}`)(t, w)
		}, true},
		"account key": {overwrite("account.key", "nonsense"), false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, domain)
			r := w.start()
			first := r.waitCertificate(domain)
			r.waitRecord(domain, func(rec record) bool { return rec.Failures == 0 })
			r.stop()
			c.damage(t, w)
			r = w.start()
			got := r.waitCertificate(domain)
			if (got != first) != c.reissue {
				t.Errorf("reissued = %v, want %v", got != first, c.reissue)
			}
			if c.reissue {
				r.waitRecord(domain, func(rec record) bool { return rec.Failures == 0 })
			}
			// Whatever was damaged, the next renewal works.
			w.advance(70 * 24 * time.Hour)
			waitFor(t, "renewal", func() bool { s := r.serial(domain); return s != "" && s != got })
		})
	}
}

func TestDamagedRecordWithoutCertificateWaits(t *testing.T) {
	t.Parallel()
	w := newWorld(t, domain)
	if err := os.MkdirAll(filepath.Join(w.dir, domain), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.dir, domain, "meta.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := w.start()
	r.settle(domain)
	if n := w.ca.Stats().Requests; n != 0 {
		t.Errorf("%d requests although the back-off state was lost", n)
	}
	w.advance(2 * time.Minute)
	r.waitCertificate(domain)
}

func TestInterruptedSaveIsFinished(t *testing.T) {
	t.Parallel()
	ca := acmetest.New(t)
	st := store{t.TempDir()}
	pair := func() (chain, key []byte) {
		k, err := newKey()
		if err != nil {
			t.Fatal(err)
		}
		key, _ = keyPEM(k)
		return ca.Issue(domain, &k.PublicKey, time.Now(), time.Hour), key
	}
	oldChain, oldKey := pair()
	if err := st.saveCertificate(domain, oldChain, oldKey, record{}); err != nil {
		t.Fatal(err)
	}
	stored := func(want []byte) {
		t.Helper()
		cert, err := st.certificate(domain)
		if err != nil {
			t.Fatal(err)
		}
		if got := bytes.HasPrefix(want, chainPEM([]*x509.Certificate{cert.Leaf})); !got {
			t.Error("the wrong certificate was loaded")
		}
	}
	chain, key := pair()
	if err := errors.Join(writeNew(st.path(domain, "cert.pem"), chain), writeNew(st.path(domain, "key.pem"), key)); err != nil {
		t.Fatal(err)
	}
	stored(oldChain) // stopped before the first rename
	if err := os.Rename(st.path(domain, "key.pem.new"), st.path(domain, "key.pem")); err != nil {
		t.Fatal(err)
	}
	stored(chain) // stopped between the renames
	stored(chain) // and the pair is complete now
	if _, err := os.Stat(st.path(domain, "cert.pem.new")); !os.IsNotExist(err) {
		t.Error("cert.pem.new was not moved")
	}
}

func TestUnwritableStateMeansNoOrder(t *testing.T) {
	t.Parallel()
	w := newWorld(t, domain)
	if err := os.MkdirAll(w.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// A file where the domain's directory belongs also stops root.
	if err := os.WriteFile(filepath.Join(w.dir, domain), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r := w.start()
	r.settle(domain)
	if n := w.ca.Stats().Requests; n != 0 {
		t.Errorf("%d requests to the CA", n)
	}
	if r.serial(domain) != "" {
		t.Error("a certificate is served")
	}
}

func TestChangingTheCAReplacesCertificates(t *testing.T) {
	t.Parallel()
	w := newWorld(t, domain)
	r := w.start()
	first := r.waitCertificate(domain)
	r.waitRecord(domain, func(rec record) bool { return rec.Failures == 0 })
	r.stop()
	w.ca = acmetest.New(t) // a second CA, with another directory URL
	w.ca.Set(func(o *acmetest.Options) { o.Now = w.now })
	if second := w.start().waitCertificate(domain); second == first {
		t.Error("the first CA's certificate is still served")
	}
}

func TestUnknownServerNames(t *testing.T) {
	t.Parallel()
	r := newWorld(t, domain).start()
	r.waitCertificate(domain)
	for _, name := range []string{"unknown.example.test", "x." + domain, "", "127.0.0.1"} {
		config := r.tlsConfig(name)
		config.InsecureSkipVerify = true
		_, err := tls.Dial("tcp", r.secure, config)
		if err == nil || !strings.Contains(err.Error(), "unrecognized name") {
			t.Errorf("SNI %q: %v, want unrecognized name", name, err)
		}
	}
	if n := r.ca.Stats().Orders; n != 1 {
		t.Errorf("%d orders: a handshake must never cause one", n)
	}
}

func TestAuthorityMustMatchSNI(t *testing.T) {
	t.Parallel()
	r := newWorld(t, domain, other).start()
	r.waitCertificate(domain)
	r.waitCertificate(other)
	for _, http2 := range []bool{false, true} {
		c := r.client(domain, http2)
		for host, want := range map[string]int{
			domain: 200, "APP.example.test:443": 200, domain + ".": 200,
			other: 421, "unknown.example.test": 421,
			"127.0.0.1": 400, "[::1]:443": 400, "a_b.example": 400,
		} {
			req, _ := http.NewRequest("GET", "https://"+domain+"/", nil)
			req.Host = host
			res, err := c.Do(req)
			if err != nil {
				t.Errorf("Host %q: %v", host, err)
				continue
			}
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
			if res.StatusCode != want {
				t.Errorf("%s, Host %q: status %d, want %d", res.Proto, host, res.StatusCode, want)
			}
		}
	}
}

func TestRequestSeenByHandler(t *testing.T) {
	t.Parallel()
	w := newWorld(t, domain)
	seen := make(chan *http.Request, 1)
	w.handler = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen <- r })
	r := w.start()
	r.waitCertificate(domain)
	request := func(extra string) string {
		conn, err := r.dial(domain, "http/1.1")
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(conn, "GET /a%%2Fb//c?x=%%20 HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n%s\r\n", domain, extra)
		reply, err := io.ReadAll(conn)
		if err != nil {
			t.Fatal(err)
		}
		status, _, _ := strings.Cut(string(reply), "\r\n")
		return status
	}
	status := request("X-Forwarded-For: 1.2.3.4\r\nX-Forwarded-Proto: http\r\nForwarded: for=1.2.3.4\r\nX-Other: 1\r\n")
	if !strings.Contains(status, "200") {
		t.Fatal(status)
	}
	got := <-seen
	if !reflect.DeepEqual(got.Header, http.Header{"Connection": {"close"}, "X-Other": {"1"}}) {
		t.Errorf("header = %v", got.Header)
	}
	if got.RequestURI != "/a%2Fb//c?x=%20" || got.TLS == nil || !strings.HasPrefix(got.RemoteAddr, "127.0.0.1:") {
		t.Errorf("target %q, TLS %v, remote %q", got.RequestURI, got.TLS != nil, got.RemoteAddr)
	}

	// Only HTTP/2 can deliver a separate Host header, and Go's client never does.
	for host, want := range map[string]int{domain: 200, other: 400} {
		req := httptest.NewRequest("GET", "https://"+domain+"/", nil)
		req.TLS = &tls.ConnectionState{ServerName: domain}
		req.Header.Set("Host", host)
		rec := httptest.NewRecorder()
		r.server.serveSecure(rec, req)
		if rec.Code != want {
			t.Errorf("Host %q next to :authority: status %d, want %d", host, rec.Code, want)
		}
		if want == 200 {
			<-seen
		}
	}
}

func TestResponseHeaders(t *testing.T) {
	t.Parallel()
	w := newWorld(t, domain)
	w.handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header()["Referrer-Policy"] = []string{"no-referrer"}
		rw.Header()["X-Content-Type-Options"] = []string{"nosniff"}
		rw.Header()["Content-Type"] = nil
		switch r.URL.Path {
		case "/hint":
			rw.WriteHeader(http.StatusEarlyHints)
			rw.WriteHeader(http.StatusNoContent)
		case "/flush":
			rw.(http.Flusher).Flush()
		case "/controller":
			rc := http.NewResponseController(rw)
			if err := errors.Join(rc.SetWriteDeadline(time.Now().Add(time.Minute)), rc.EnableFullDuplex(), rc.Flush()); err != nil && r.ProtoMajor == 1 {
				t.Error(err)
			}
		case "/write":
			io.WriteString(rw, "x")
		}
	})
	r := w.start()
	r.waitCertificate(domain)
	for _, http2 := range []bool{false, true} {
		for _, path := range []string{"/", "/hint", "/flush", "/controller", "/write"} {
			res, _ := get(t, r.client(domain, http2), "https://"+domain+path)
			// Same order as behind Caddy: the browser uses the target's policy.
			if got := res.Header["Referrer-Policy"]; !reflect.DeepEqual(got, []string{"strict-origin-when-cross-origin", "no-referrer"}) {
				t.Errorf("%s %s: Referrer-Policy = %q", res.Proto, path, got)
			}
			if got := res.Header["X-Content-Type-Options"]; len(got) != 1 {
				t.Errorf("%s %s: X-Content-Type-Options = %q", res.Proto, path, got)
			}
			if res.Header.Get("Strict-Transport-Security") == "" || res.Header.Get("X-Frame-Options") != "DENY" {
				t.Errorf("%s %s: header = %v", res.Proto, path, res.Header)
			}
		}
	}
}

func TestStreamingAndAbort(t *testing.T) {
	t.Parallel()
	w := newWorld(t, domain)
	next := make(chan bool)
	w.handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		io.WriteString(rw, "one")
		rw.(http.Flusher).Flush()
		<-next
		panic(http.ErrAbortHandler)
	})
	r := w.start()
	r.waitCertificate(domain)
	for _, http2 := range []bool{false, true} {
		res, err := r.client(domain, http2).Get("https://" + domain + "/")
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 3)
		if _, err := io.ReadFull(res.Body, buf); err != nil || string(buf) != "one" {
			t.Fatalf("%s: %q, %v before the handler went on", res.Proto, buf, err)
		}
		next <- true
		if _, err := io.ReadAll(res.Body); err == nil {
			t.Errorf("%s: an aborted response ended cleanly", res.Proto)
		}
		res.Body.Close()
	}
}

func TestWebSocketUpgrade(t *testing.T) {
	t.Parallel()
	w := newWorld(t, domain)
	w.handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		hijacker, ok := rw.(http.Hijacker)
		if !ok || r.Header.Get("Upgrade") != "websocket" {
			http.Error(rw, "no upgrade", http.StatusBadRequest)
			return
		}
		conn, buf, err := hijacker.Hijack()
		if err != nil {
			http.Error(rw, err.Error(), http.StatusHTTPVersionNotSupported)
			return
		}
		go func() { // the connection outlives the handler
			defer conn.Close()
			io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			io.Copy(conn, buf)
		}()
	})
	// Upgraded connections must not fall under the header timeout.
	r := w.start(func(s *server) { s.headerTimeout = 1500 * time.Millisecond })
	r.waitCertificate(domain)
	conn, err := r.dial(domain, "http/1.1")
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nearly", domain)
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil || res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("%v, %v", res, err)
	}
	time.Sleep(2 * time.Second)
	io.WriteString(conn, " late")
	got := make([]byte, len("early late"))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "early late" {
		t.Errorf("echo = %q, %v", got, err)
	}

	// Over HTTP/2 there is nothing to hijack; the handler gets an error.
	req, _ := http.NewRequest("GET", "https://"+domain+"/", nil)
	if res, err := r.client(domain, true).Do(req); err != nil || res.StatusCode != http.StatusBadRequest {
		t.Errorf("HTTP/2: %v, %v", res, err)
	}
}

func TestSlowClientsAreCut(t *testing.T) {
	t.Parallel()
	const timeout = time.Second
	r := newWorld(t, domain).start(func(s *server) { s.headerTimeout = timeout })
	r.waitCertificate(domain)
	request := "GET / HTTP/1.1\r\nHost: " + domain + "\r\nX-Slow: " + strings.Repeat("x", 1000)
	for _, c := range []struct {
		name, addr, proto string // no proto means plain TCP
		drip              string // sent byte by byte, so the connection is never idle
		limit             time.Duration
	}{
		{"plain headers", r.plain, "", request, 15 * time.Second},
		{"HTTPS headers", r.secure, "http/1.1", request, 15 * time.Second},
		{"TLS handshake", r.secure, "", "", 15 * time.Second},
		{"HTTP/2 preface", r.secure, "h2", "", 15 * time.Second}, // 10 s, fixed in net/http
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			conn, err := net.Dial("tcp", c.addr)
			if err == nil && c.proto != "" {
				conn, err = tls.Dial("tcp", c.addr, r.tlsConfig(domain, c.proto))
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			go func() {
				for i := range len(c.drip) {
					if _, err := io.WriteString(conn, c.drip[i:i+1]); err != nil {
						return
					}
					time.Sleep(20 * time.Millisecond)
				}
			}()
			conn.SetReadDeadline(time.Now().Add(c.limit))
			if _, err := io.Copy(io.Discard, conn); errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("still open after %v", c.limit)
			}
		})
	}
}

func TestLargeHeadersAreRefused(t *testing.T) {
	t.Parallel()
	r := newWorld(t, domain).start()
	r.waitCertificate(domain)
	req, _ := http.NewRequest("GET", "https://"+domain+"/", nil)
	req.Header.Set("X-Large", strings.Repeat("x", 100<<10))
	res, err := r.client(domain, false).Do(req)
	if err == nil && res.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("status %d", res.StatusCode)
	}
}

func TestPlainPort(t *testing.T) {
	t.Parallel()
	r := newWorld(t, domain).start()
	cleanup, err := r.server.manager.present(domain, "token123", "token123.answer")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ request, status, location, body string }{
		{"GET /a%2Fb?x=1&y=%20 HTTP/1.1\r\nHost: " + domain, "301", "https://" + domain + "/a%2Fb?x=1&y=%20", ""},
		{"POST / HTTP/1.1\r\nContent-Length: 0\r\nHost: APP.example.test:80", "301", "https://" + domain + "/", ""},
		{"GET //evil.test/x HTTP/1.1\r\nHost: " + domain, "301", "https://" + domain + "//evil.test/x", ""},
		{"GET http://" + domain + "/abs?q HTTP/1.1\r\nHost: evil.test", "301", "https://" + domain + "/abs?q", ""},
		{"GET / HTTP/1.1\r\nHost: evil.test", "404", "", "Unknown domain\n"},
		{"GET / HTTP/1.1\r\nHost: 127.0.0.1", "400", "", "Bad Request\n"},
		{"GET / HTTP/1.0", "400", "", "Bad Request\n"},
		{"OPTIONS * HTTP/1.1\r\nHost: " + domain, "400", "", "Bad Request\n"},
		{"CONNECT " + domain + ":443 HTTP/1.1\r\nHost: " + domain, "405", "", "Method Not Allowed\n"},
		{"GET " + challengePath + "token123 HTTP/1.1\r\nHost: " + domain, "200", "", "token123.answer"},
		{"GET " + challengePath + "token123 HTTP/1.1\r\nHost: " + other, "404", "", "Unknown domain\n"},
		{"GET " + challengePath + "x HTTP/1.1\r\nHost: " + domain, "301", "https://" + domain + challengePath + "x", ""},
	} {
		conn, err := net.Dial("tcp", r.plain)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(15 * time.Second))
		io.WriteString(conn, c.request+"\r\nConnection: close\r\n\r\n")
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("%q: %v", c.request, err)
		}
		body, _ := io.ReadAll(res.Body)
		conn.Close()
		if !strings.HasPrefix(res.Status, c.status) || res.Header.Get("Location") != c.location || string(body) != c.body {
			t.Errorf("%q: %s, Location %q, body %q", c.request, res.Status, res.Header.Get("Location"), body)
		}
		if res.Header.Get("Strict-Transport-Security") != "" {
			t.Error("HSTS over plain HTTP")
		}
	}
	cleanup()
	if r.server.manager.challenge(domain, "token123") != "" {
		t.Error("the answer is still there after the cleanup")
	}
	if _, err := r.server.manager.present(other, "t", "a"); err == nil {
		t.Error("a challenge for an unknown domain was accepted")
	}
}

func TestTiming(t *testing.T) {
	t.Parallel()
	m := &manager{backoffUnit: time.Minute}
	for failures, want := range map[int]time.Duration{
		0: time.Minute, 1: time.Minute, 2: 2 * time.Minute, 5: 16 * time.Minute,
		11: 1024 * time.Minute, 12: 24 * time.Hour, 1 << 40: 24 * time.Hour,
	} {
		for range 20 {
			if got := m.backoff(failures); got < want || got > want+want/10 {
				t.Errorf("backoff(%d) = %v, want about %v", failures, got, want)
			}
		}
	}
	now := time.Now()
	for _, days := range []time.Duration{6, 47, 90} {
		lifetime := days * 24 * time.Hour
		leaf := &x509.Certificate{Raw: []byte{byte(days)}, NotBefore: now, NotAfter: now.Add(lifetime)}
		left := leaf.NotAfter.Sub(renewalTime(leaf))
		if left < lifetime/3 || left > lifetime/3+lifetime/30 {
			t.Errorf("%d days: renewal with %v left", days, left)
		}
	}
}

func TestImportCaddy(t *testing.T) {
	t.Parallel()
	w := newWorld(t, domain, other)
	caddy := t.TempDir()
	write := func(issuer, name string, chain, key []byte) {
		dir := filepath.Join(caddy, "certificates", issuer, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(os.WriteFile(filepath.Join(dir, name+".crt"), chain, 0o600),
			os.WriteFile(filepath.Join(dir, name+".key"), key, 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	key, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	keyData, _ := keyPEM(key)
	now := time.Now()
	const day = 24 * time.Hour
	issue := func(ca *acmetest.CA, name string, start time.Time, life time.Duration) []byte {
		return ca.Issue(name, &key.PublicKey, start, life)
	}
	write("acme-v02.api.letsencrypt.org-directory", domain, issue(w.ca, domain, now.Add(-day), 80*day), keyData)
	write("zerossl", domain, issue(w.ca, domain, now.Add(-day), 60*day), keyData)
	write("local", "internal.example.test", issue(acmetest.New(t), "internal.example.test", now.Add(-day), 60*day), keyData)
	write("zerossl", "expired.example.test", issue(w.ca, "expired.example.test", now.Add(-9*day), 8*day), keyData)
	write("zerossl", "wrong.example.test", issue(w.ca, other, now.Add(-day), 60*day), keyData)
	write("zerossl", "wildcard_.example.test", issue(w.ca, "*.example.test", now.Add(-day), 60*day), keyData)
	write("zerossl", "example.123", issue(w.ca, "example.123", now.Add(-day), 60*day), keyData)

	names, err := importCaddy(w.dir, caddy, w.ca.Roots, now, nil)
	if err != nil || !reflect.DeepEqual(names, []string{domain}) {
		t.Fatalf("imported %q, %v", names, err)
	}
	cert, err := store{w.dir}.certificate(domain)
	if err != nil || cert.Leaf.NotAfter.Sub(now) < 78*day {
		t.Fatalf("the shorter certificate was kept: %v", err)
	}
	if names, err := importCaddy(w.dir, caddy, w.ca.Roots, now, nil); err != nil || len(names) != 0 {
		t.Errorf("second import: %q, %v", names, err)
	}
	res, err := importCaddyResult(w.dir, caddy, w.ca.Roots, now, nil)
	if err != nil || len(res.Imported) != 0 || !reflect.DeepEqual(res.Retained, []string{domain}) || !reflect.DeepEqual(res.Usable, []string{domain}) {
		t.Errorf("second import result: %+v, %v", res, err)
	}
	// Adding a second domain in Caddy retains the first and imports the second.
	write("acme-v02.api.letsencrypt.org-directory", other, issue(w.ca, other, now.Add(-day), 70*day), keyData)
	// An untrusted stored certificate with a longer lifetime must be replaced, not retained.
	untrusted := acmetest.New(t)
	if err := (store{w.dir}).saveCertificate(other, issue(untrusted, other, now.Add(-day), 200*day), keyData, record{}); err != nil {
		t.Fatal(err)
	}
	res, err = importCaddyResult(w.dir, caddy, w.ca.Roots, now, nil)
	if err != nil || !reflect.DeepEqual(res.Imported, []string{other}) || !reflect.DeepEqual(res.Retained, []string{domain}) || !reflect.DeepEqual(res.Usable, []string{domain, other}) {
		t.Errorf("partial import result: %+v, %v", res, err)
	}
	if _, err := ImportCaddy(w.dir, filepath.Join(caddy, "nothing"), nil); err == nil {
		t.Error("a missing directory is not an error")
	}

	// The imported certificate is served without asking the CA, and renewed later.
	w.setDomains(domain)
	r := w.start()
	if got := r.serial(domain); got != cert.Leaf.SerialNumber.String() {
		t.Errorf("serial %q is not the imported one", got)
	}
	r.settle(domain)
	if n := w.ca.Stats().Requests; n != 0 {
		t.Errorf("%d requests to the CA", n)
	}
	w.advance(60 * day)
	waitFor(t, "renewal", func() bool { s := r.serial(domain); return s != "" && s != cert.Leaf.SerialNumber.String() })
}

func TestRunConfig(t *testing.T) {
	t.Parallel()
	good := Config{
		Handler: http.NotFoundHandler(), Domains: func() []string { return nil }, StateDir: t.TempDir(),
		HTTPAddr: "127.0.0.1:0", HTTPSAddr: "127.0.0.1:0", AcceptTOS: true,
	}
	for name, change := range map[string]func(*Config){
		"no handler":     func(c *Config) { c.Handler = nil },
		"no domains":     func(c *Config) { c.Domains = nil },
		"no state":       func(c *Config) { c.StateDir = "" },
		"no consent":     func(c *Config) { c.AcceptTOS = false },
		"http directory": func(c *Config) { c.DirectoryURL = "http://ca.test/directory" },
		"bad contact":    func(c *Config) { c.Contact = "nobody" },
		"bad address":    func(c *Config) { c.HTTPSAddr = "127.0.0.1:x" },
	} {
		c := good
		change(&c)
		if err := Run(t.Context(), c, nil); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := Run(ctx, good, nil); err != nil {
		t.Errorf("Run = %v after a normal stop", err)
	}
}
