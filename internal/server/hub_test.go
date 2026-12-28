package server

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/dualauth"
	"github.com/okbrainhq/okproxy/internal/pki"
	"github.com/okbrainhq/okproxy/internal/wire"
	"github.com/okbrainhq/okproxy/internal/wire/wiretest"
)

func offline(domain string) string { return "Tunnel client not connected for " + domain }

// busy is a client with a response and a WebSocket that never end by themselves.
type busy struct {
	*tunnelClient
	stream, ws *rawBrowser
}

func keepOpen(c *call) {
	if c.typ == wire.TypeUpgrade {
		c.headers(101, map[string]any{"sec-websocket-accept": "x"})
	} else {
		c.headers(200, nil)
		c.data("first")
	}
	// The stream stays open. It ends with the session or the browser.
}

// makeBusy needs a client with keepOpen as its handler.
func (s *site) makeBusy(c *tunnelClient, host string) *busy {
	s.t.Helper()
	b := &busy{c, s.raw(), s.raw()}
	b.stream.send("GET /events HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
	if line, err := b.stream.br.ReadString('\n'); err != nil || !strings.Contains(line, "200") {
		s.t.Fatal(line, err)
	}
	b.ws.send(upgradeRequest(host, "/ws"))
	if res, _ := b.ws.response(); res.StatusCode != 101 {
		s.t.Fatal(res.Status)
	}
	return b
}

func upgradeRequest(host, path string, headers ...string) string {
	r := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: x\r\nSec-WebSocket-Version: 13\r\n"
	for _, h := range headers {
		r += h + "\r\n"
	}
	return r + "\r\n"
}

// alive checks that nothing of the client has ended.
func (b *busy) alive() {
	b.t.Helper()
	if err := b.session.Err(); err != nil {
		b.t.Fatal("the session ended:", err)
	}
}

// cut checks that everything of the client has ended.
func (b *busy) cut() {
	b.t.Helper()
	b.ended()
	for name, conn := range map[string]*rawBrowser{"response": b.stream, "WebSocket": b.ws} {
		conn.SetReadDeadline(time.Now().Add(soon))
		rest, err := io.ReadAll(conn.br)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			b.t.Errorf("the %s is still open", name)
		}
		if strings.Contains(string(rest), "\r\n0\r\n\r\n") {
			b.t.Errorf("the %s ended as if it were complete", name)
		}
	}
}

// refusal is the reason a dual client gets, or "" if it is let in.
func (s *site) refusal(id *pki.Identity) string {
	s.t.Helper()
	r, err := hello(s.dial(id), helloInit(wire.NewNonce(), "x"))
	if err != nil {
		s.t.Fatal(err)
	}
	return r.Error
}

func TestRevokeReplaceExpire(t *testing.T) {
	t.Parallel()
	run := func(name string, test func(*testing.T, *site)) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			test(t, newSite(t))
		})
	}
	run("revoke", func(t *testing.T, s *site) {
		id, bystander := s.Client("a", domain), s.Client("b", other)
		s.start()
		a, b := s.makeBusy(s.connect(id, keepOpen), domain), s.makeBusy(s.connect(bystander, keepOpen), other)
		waiting := s.dial(id) // has authenticated, but not sent INIT
		s.Revoke(id)
		a.cut()
		b.alive()
		s.want(domain, "/", 404, "Unknown tunnel domain")
		if r, err := hello(waiting, helloInit(wire.NewNonce(), "x")); err != nil || r.Error != refusedRevoked {
			t.Error("a client that authenticated before:", r, err)
		}
		if got := s.refusal(id); got != refusedRevoked {
			t.Errorf("refusal %q", got)
		}
	})
	run("replace", func(t *testing.T, s *site) {
		id := s.Client("a", domain)
		s.start()
		a := s.makeBusy(s.connect(id, keepOpen), domain)
		next := s.Replace("a", domain)
		a.cut()
		s.want(domain, "/", 502, offline(domain))
		if got := s.refusal(id); got != refusedRevoked {
			t.Errorf("refusal %q", got)
		}
		s.connect(next, hi)
		s.want(domain, "/", 200, "hi")
	})
	run("expire", func(t *testing.T, s *site) {
		id := s.ClientUntil(time.Now().Add(4*time.Second), "a", domain)
		s.start()
		a := s.makeBusy(s.connect(id, keepOpen), domain)
		a.alive()
		a.cut()
		if early := time.Until(id.NotAfter); early > 0 {
			t.Errorf("ended %v before the identity expired", early)
		}
		if d := time.Since(id.NotAfter); d > soon {
			t.Errorf("ended %v after the identity expired", d)
		}
	})
	run("legacy CRL", func(t *testing.T, s *site) {
		ca := s.withLegacy()
		// More than 64 bits, and with an upper-case hex digit first.
		big, _ := new(big.Int).SetString("F0123456789abcdef0123456789abcdef", 16)
		cert, serial := ca.client(func(c *x509.Certificate) { c.SerialNumber = big }, domain)
		stay, _ := ca.client(nil, other)
		s.start()
		a, b := s.makeBusy(s.mustLegacy(ca, cert, keepOpen), domain), s.makeBusy(s.mustLegacy(ca, stay, keepOpen), other)
		ca.write("ca/crl.txt", "\n 17 \r\n00"+serial+"\n")
		a.cut()
		b.alive()
		s.want(domain, "/", 404, "Unknown tunnel domain")
		if _, err := s.connectLegacy(ca, cert, nil); err == nil {
			t.Error("a revoked client got in")
		}
	})
	run("legacy domain gets an owner", func(t *testing.T, s *site) {
		ca := s.withLegacy()
		cert, _ := ca.client(nil, domain, other)
		s.start()
		a := s.makeBusy(s.mustLegacy(ca, cert, keepOpen), domain)
		s.Client("a", domain)
		a.cut()
		// It may keep the rest.
		if c := s.mustLegacy(ca, cert, hi); !slices.Equal(c.ack.Domains, []string{other}) {
			t.Errorf("domains %v", c.ack.Domains)
		}
		s.want(domain, "/", 502, offline(domain))
		s.want(other, "/", 200, "hi")
	})
}

// A certificate forged with a stolen CA key can copy everything but the keys.
func TestAuthorizeChecksTheIssuedKeys(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain, other)
	e, _ := s.Registry.Lookup(id.Serial)
	server, _ := s.Registry.Lookup(s.Server.Serial)
	h := newHub(s.Registry, nil, &s.config, discard)
	peer := func(e pki.Entry) *dualauth.Peer {
		return &dualauth.Peer{Name: e.Name, Serial: e.Serial, Domains: slices.Clone(e.Domains), NotAfter: e.NotAfter, PQKeyHash: e.PQKeyHash, ClassicKeyHash: e.ClassicKeyHash}
	}
	if err := h.authorize(peer(e)); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*dualauth.Peer){
		"other ML-DSA key":     func(p *dualauth.Peer) { p.PQKeyHash[47]++ },
		"other P-384 key":      func(p *dualauth.Peer) { p.ClassicKeyHash[0]++ },
		"one more domain":      func(p *dualauth.Peer) { p.Domains = append(p.Domains, third) },
		"one domain less":      func(p *dualauth.Peer) { p.Domains = p.Domains[:1] },
		"unknown serial":       func(p *dualauth.Peer) { p.Serial = strings.Repeat("0", 32) },
		"identity of a server": func(p *dualauth.Peer) { *p = *peer(server) },
	} {
		p := peer(e)
		change(p)
		if h.authorize(p) == nil {
			t.Errorf("%s: authorized", name)
		}
		if got := h.standing(dualCredential(p)); got != refusedUnknown {
			t.Errorf("%s: standing %q", name, got)
		}
	}
}

func TestOneOwnerPerDomain(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ca := s.withLegacy()
	id := s.Client("a", domain)
	// The two CAs number independently. The same number is not the same client.
	number, _ := new(big.Int).SetString(id.Serial, 16)
	same, _ := ca.client(func(c *x509.Certificate) { c.SerialNumber = number }, other)
	thief, _ := ca.client(nil, domain)
	rival, _ := ca.client(nil, other)
	s.start()

	// Not even while the owner is away.
	if _, err := s.connectLegacy(ca, thief, nil); err == nil {
		t.Fatal("a legacy client took a domain that has an owner")
	}
	s.connect(id, hi)
	first := s.mustLegacy(ca, same, hi)
	if n := len(s.status().Sessions); n != 2 {
		t.Fatalf("%d sessions", n)
	}
	if _, err := s.connectLegacy(ca, rival, nil); err == nil {
		t.Fatal("two legacy clients serve one domain")
	}
	if _, err := s.connectLegacy(ca, thief, nil); err == nil {
		t.Fatal("a legacy client took a domain that has an owner")
	}
	s.want(domain, "/", 200, "hi")
	s.want(other, "/", 200, "hi")

	first.session.Fail("gone")
	s.eventually("the rival gets the free domain", func() bool {
		_, err := s.connectLegacy(ca, rival, func(c *call) { c.reply(200, "rival") })
		return err == nil
	})
	s.want(other, "/", 200, "rival")
}

func TestBrokenRegistryUpload(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id, revoked := s.Client("a", domain), s.Client("b", other)
	old, err := os.ReadFile(s.RegistryPath) // where b is not revoked yet
	if err != nil {
		t.Fatal(err)
	}
	s.Revoke(revoked)
	good, err := os.ReadFile(s.RegistryPath)
	if err != nil {
		t.Fatal(err)
	}
	s.start()
	a := s.makeBusy(s.connect(id, keepOpen), domain)
	for name, content := range map[string]string{
		"empty": "", "truncated": string(good[:len(good)/2]), "garbage": "not JSON", "older": string(old),
		"unknown field": strings.Replace(string(good), "{", `{"x":1,`, 1), "missing": "-",
	} {
		if content == "-" {
			os.Remove(s.RegistryPath)
		} else {
			tmp := s.RegistryPath + ".new"
			if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			os.Rename(tmp, s.RegistryPath)
		}
		s.eventually(name+": unhealthy", func() bool { st := s.status(); return !st.Registry.Healthy && st.Registry.Error != "" })
		if got := s.status().Registry.Generation; got != s.Registry.Generation {
			t.Errorf("%s: generation %d", name, got)
		}
		a.alive()
		if got := s.refusal(revoked); got != refusedRevoked {
			t.Errorf("%s: the revoked client is told %q", name, got)
		}
		s.want("new.example.test", "/", 503, "Domain metadata unavailable")

		tmp := s.RegistryPath + ".new"
		if err := os.WriteFile(tmp, good, 0o644); err != nil {
			t.Fatal(err)
		}
		os.Rename(tmp, s.RegistryPath)
		s.eventually(name+": healthy again", func() bool { return s.status().Registry.Healthy })
		s.want("new.example.test", "/", 404, "Unknown tunnel domain")
	}
	a.alive()
	// The owner can connect while the file is broken.
	os.WriteFile(s.RegistryPath, nil, 0o644)
	s.eventually("unhealthy", func() bool { return !s.status().Registry.Healthy })
	a.session.Fail("restart")
	s.eventually("the client is back", func() bool { return s.refusal(id) == "" })
	if n := s.logs.count("ERROR registry cannot be read"); n > 7 {
		t.Errorf("%d log lines for 7 broken files", n)
	}
}

func TestBrokenLegacyFiles(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ca := s.withLegacy()
	cert, serial := ca.client(nil, domain)
	bad, badSerial := ca.client(nil, other)
	ca.write("ca/crl.txt", badSerial+"\n")
	index, _ := os.ReadFile(filepath.Join(ca.dir, "ca/issued-domains.json"))
	s.start()
	a := s.makeBusy(s.mustLegacy(ca, cert, keepOpen), domain)
	health := func(want bool) {
		t.Helper()
		s.eventually(fmt.Sprint("legacy healthy: ", want), func() bool { return s.status().Legacy.Healthy == want })
	}
	still := func() {
		t.Helper()
		a.alive()
		if _, err := s.connectLegacy(ca, bad, nil); err == nil {
			t.Error("a revoked client got in")
		}
	}
	ca.write("ca/crl.txt", serial+"x\n") // a revocation that cannot be read is an error, not nothing
	health(false)
	still()
	os.Remove(filepath.Join(ca.dir, "ca/crl.txt"))
	still()
	ca.write("ca/crl.txt", "")
	health(true)
	still() // a revocation never disappears
	ca.write("ca/issued-domains.json", string(index[:len(index)/2]))
	health(false)
	still()
	s.want("new.example.test", "/", 503, "Domain metadata unavailable")
	ca.write("ca/issued-domains.json", string(index))
	health(true)
	s.want("new.example.test", "/", 404, "Unknown tunnel domain")
}

func TestNewRefusesDamagedFiles(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	client := s.Write(s.Client("a", domain))
	ca := s.withLegacy()
	ca.client(nil, other)
	s.config.StatusPath = filepath.Join(t.TempDir(), "status.json")
	if _, err := New(s.config, nil); err != nil {
		t.Fatal(err)
	}
	remove := func(name string) func(*Config) {
		return func(c *Config) { os.Remove(filepath.Join(c.LegacyDir, name)) }
	}
	write := func(name, content string) func(*Config) {
		return func(c *Config) { os.WriteFile(filepath.Join(c.LegacyDir, name), []byte(content), 0o600) }
	}
	for name, change := range map[string]func(*Config){
		"no identity":             func(c *Config) { c.IdentityPath += "x" },
		"client identity":         func(c *Config) { c.IdentityPath = client },
		"no registry":             func(c *Config) { c.RegistryPath += "x" },
		"damaged registry":        func(c *Config) { c.RegistryPath = client },
		"no CRL":                  remove("ca/crl.txt"),
		"damaged CRL":             write("ca/crl.txt", "1\nrevoked\n"),
		"negative serial":         write("ca/crl.txt", "-1\n"),
		"hex serial":              write("ca/crl.txt", "0x1f\n"),
		"damaged index":           write("ca/issued-domains.json", "{"),
		"no legacy key":           remove("certs/server-key.pem"),
		"no legacy CA":            remove("ca/ca-cert.pem"),
		"empty legacy CA":         write("ca/ca-cert.pem", ""),
		"unwritable status file":  func(c *Config) { c.StatusPath = "/nonexistent/status.json" },
		"handover without legacy": func(c *Config) { c.LegacyDir, c.LegacyHandover = "", []string{domain} },
		"bad handover domain":     func(c *Config) { c.LegacyHandover = []string{"*.example.test"} },
		"no streams":              func(c *Config) { c.MaxStreams = 0 },
		"short keep-alive":        func(c *Config) { c.KeepAliveTimeout = c.KeepAliveInterval },
	} {
		c := s.config
		c.LegacyDir = t.TempDir()
		if err := os.CopyFS(c.LegacyDir, os.DirFS(ca.dir)); err != nil {
			t.Fatal(err)
		}
		change(&c)
		if _, err := New(c, nil); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// Sites without domains have no index.
	os.Remove(filepath.Join(ca.dir, "ca/issued-domains.json"))
	if _, err := New(s.config, nil); err != nil {
		t.Error(err)
	}
}

func TestLimitsAreClamped(t *testing.T) {
	c := DefaultConfig()
	c.MaxStreams, c.HTTPHeaders = 10000, time.Second
	if err := c.check(); err != nil || c.MaxStreams != 4096 || c.HTTPHeaders != time.Hour+5*time.Second {
		t.Errorf("%+v, %v", c, err)
	}
	c.HTTPKeepAlive, c.HTTPHeaders = 0, 0
	if err := c.check(); err != nil || c.HTTPHeaders != 0 {
		t.Errorf("%+v, %v", c, err)
	}
}

// Handover: a domain that a legacy client may serve while its owner is away.

func who(name string) func(*call) {
	return func(c *call) {
		if c.open.Path == "/open" {
			keepOpen(c)
			return
		}
		if _, err := c.body(); err == nil {
			c.reply(200, name)
		}
	}
}

func (s *site) handover(domain string) HandoverStatus {
	s.t.Helper()
	for _, h := range s.status().Handover {
		if h.Domain == domain {
			return h
		}
	}
	s.t.Fatal("not in the status:", domain)
	return HandoverStatus{}
}

func TestHandoverBothWays(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ca := s.withLegacy()
	s.config.LegacyHandover = []string{strings.ToUpper(domain) + "."}
	id := s.Client("a", domain, third)
	cert, serial := ca.client(nil, domain, other)
	s.start()

	// The owner is not here yet.
	old := s.makeBusy(s.mustLegacy(ca, cert, keepOpen), domain)
	if h := s.handover(domain); h.Holder != "legacy:"+serial || h.Takeovers != 0 {
		t.Errorf("%+v", h)
	}
	// The owner takes the domain at once, with streams of the other one running.
	owner := s.makeBusy(s.connect(id, keepOpen), domain)
	old.cut()
	if h := s.handover(domain); h.Holder != dualKey(id.Serial) || h.Takeovers != 1 || h.Last.IsZero() {
		t.Errorf("%+v", h)
	}
	// The legacy client keeps its other domain, but not this one.
	back := s.mustLegacy(ca, cert, who("old"))
	if !slices.Equal(back.ack.Domains, []string{other}) {
		t.Errorf("legacy domains %v", back.ack.Domains)
	}
	if n := s.logs.count("WARN domain taken over"); n != 1 {
		t.Errorf("%d warnings", n)
	}
	owner.alive()

	// The owner leaves. The connected legacy client gets the domain back.
	owner.session.Fail("off")
	owner.cut()
	s.eventually("the legacy client serves again", func() bool {
		code, body := s.get(domain, "/")
		return code == 200 && body == "old"
	})
	if h := s.handover(domain); h.Holder != "legacy:"+serial || h.Takeovers != 2 {
		t.Errorf("%+v", h)
	}
	if n := s.logs.count("WARN domain taken over"); n != 2 {
		t.Errorf("%d warnings", n)
	}
	// It never gets a domain that is not in its certificate.
	s.want(third, "/", 502, offline(third))
}

// The owner is here as soon as it is connected, also for the domains that it did
// not ask for. This must not wait for the next look at the registry.
func TestHandoverEndsForAllDomainsOfTheOwner(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ca := s.withLegacy()
	s.config.LegacyHandover = []string{domain, third}
	id := s.Client("a", domain, third)
	cert, _ := ca.client(nil, third)
	s.start(func(s *Server) { s.pollInterval = time.Hour })
	old := s.mustLegacy(ca, cert, who("old"))
	s.want(third, "/", 200, "old")
	s.connect(id, who("owner"), func(o *connectOptions) { o.domains = []string{domain} })
	old.ended()
	s.want(third, "/", 502, offline(third))
	s.want(domain, "/", 200, "owner")
}

func TestHandoverOnlyForNamedDomains(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ca := s.withLegacy()
	s.config.LegacyHandover = []string{domain}
	s.Client("a", domain)
	s.Client("b", other)
	both, _ := ca.client(nil, domain, other)
	only, _ := ca.client(nil, other)
	s.start()
	if _, err := s.connectLegacy(ca, only, nil); err == nil {
		t.Error("a legacy client took a domain that is not named")
	}
	if c := s.mustLegacy(ca, both, who("old")); !slices.Equal(c.ack.Domains, []string{domain}) {
		t.Errorf("domains %v", c.ack.Domains)
	}
	s.want(domain, "/", 200, "old")
	s.want(other, "/", 502, offline(other))
}

func TestHandoverFromRevokedOwner(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ca := s.withLegacy()
	s.config.LegacyHandover = []string{domain}
	id := s.Client("a", domain)
	cert, _ := ca.client(nil, domain)
	s.start()
	owner := s.makeBusy(s.connect(id, keepOpen), domain)
	if _, err := s.connectLegacy(ca, cert, nil); err == nil {
		t.Fatal("a legacy client displaced the owner")
	}
	owner.alive()
	s.Revoke(id)
	owner.cut()
	old := s.mustLegacy(ca, cert, who("old"))
	s.want(domain, "/", 200, "old")
	// The revoked owner is refused and does not disturb.
	if got := s.refusal(id); got != refusedRevoked {
		t.Errorf("refusal %q", got)
	}
	if old.session.Err() != nil {
		t.Error("a revoked owner ended the legacy session")
	}
	s.want(domain, "/", 200, "old")
}

// Both clients reconnect as fast as they can, as they will during the move.
func TestHandoverWithReconnectLoops(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ca := s.withLegacy()
	s.config.LegacyHandover = []string{domain}
	id := s.Client("a", domain)
	cert, _ := ca.client(nil, domain)
	s.start()

	var ownerLive atomic.Bool
	var loops sync.WaitGroup
	// Three seconds, and longer if a busy machine needs that for a few rounds.
	started := time.Now()
	var ownerRounds, oldRounds atomic.Int32
	running := func() bool {
		d := time.Since(started)
		return d < 3*time.Second || d < 30*time.Second && (ownerRounds.Load() < 3 || oldRounds.Load() < 3)
	}
	loop := func(dial func() (*wiretest.Conn, error), name string, during func(*tunnelClient)) {
		loops.Go(func() {
			for running() {
				c, err := s.tryConnect(dial, who(name))
				if err != nil {
					continue
				}
				during(c)
				c.session.Fail("next round")
			}
		})
	}
	loop(func() (*wiretest.Conn, error) { return s.tryDial(id) }, "owner", func(c *tunnelClient) {
		ownerRounds.Add(1)
		ownerLive.Store(true)
		for range 10 { // while it is connected, nobody else answers
			if code, body := s.get(domain, "/"); code != 200 || body != "owner" {
				t.Errorf("with a live owner: %d %q", code, body)
			}
		}
		if c.session.Err() != nil {
			t.Error("the owner was displaced:", c.session.Err())
		}
		ownerLive.Store(false)
	})
	loop(func() (*wiretest.Conn, error) { return s.tryDialLegacy(ca.tlsConfig(cert)) }, "old", func(c *tunnelClient) {
		oldRounds.Add(1)
		select {
		case <-c.session.Failed():
		case <-time.After(50 * time.Millisecond):
		}
	})
	for running() {
		holders := 0
		for _, e := range s.status().Sessions {
			if slices.Contains(e.Domains, domain) {
				holders++
			}
		}
		if holders > 1 {
			t.Fatalf("%d sessions hold the domain", holders)
		}
		time.Sleep(time.Millisecond)
	}
	loops.Wait()
	h := s.handover(domain)
	t.Logf("%d owner rounds, %d legacy rounds, %d takeovers", ownerRounds.Load(), oldRounds.Load(), h.Takeovers)
	if ownerRounds.Load() < 3 || oldRounds.Load() < 3 || h.Takeovers < 2 {
		t.Error("the loops did not compete")
	}
	if n := s.logs.count("WARN domain taken over"); n != h.Takeovers {
		t.Errorf("%d warnings for %d takeovers", n, h.Takeovers)
	}
	s.connect(id, who("owner"))
	s.want(domain, "/", 200, "owner")
}

// Stream IDs run out after 65,536 requests. The session is replaced before
// that, at a moment without requests.
func TestSessionIsRecycledWhenIdle(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain)
	s.start(func(s *Server) { s.hub.recycleAfter = 5 })
	c := s.connect(id, who("a"))
	slow := s.raw()
	slow.send("GET /open HTTP/1.1\r\nHost: " + domain + "\r\n\r\n")
	if _, err := slow.br.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	for range 10 {
		s.want(domain, "/", 200, "a")
	}
	if c.session.Err() != nil {
		t.Fatal("the session ended under a running request")
	}
	slow.Close()
	c.ended()
	s.eventually("the log says why", func() bool {
		return strings.Contains(s.logs.value("client disconnected", "err"), "stream-ids-nearly-used-up")
	})
	s.connect(id, who("b"))
	s.want(domain, "/", 200, "b")
}

func TestStreamIDsRunOut(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain)
	s.start(func(s *Server) { s.hub.limits.MaxSessionStreams = 3 })
	c := s.connect(id, who("a"))
	for range 3 {
		s.want(domain, "/", 200, "a")
	}
	s.want(domain, "/", 503, "No available stream IDs")
	c.ended()
	s.connect(id, who("b"))
	s.want(domain, "/", 200, "b")
}
