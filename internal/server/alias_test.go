package server

import (
	"bufio"
	"crypto/tls"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/pki"
	"github.com/okbrainhq/okproxy/internal/wire"
)

const alias = "alias.example.test"

// refusalFor is refusal with a list of domains in INIT.
func (s *site) refusalFor(id *pki.Identity, domains ...string) string {
	s.t.Helper()
	r, err := hello(s.dial(id), helloInit(wire.NewNonce(), "x", domains...))
	if err != nil {
		s.t.Fatal(err)
	}
	return r.Error
}

func (s *site) ask(name string) int {
	s.t.Helper()
	code, _ := s.get("127.0.0.1", askPath+"?domain="+name)
	return code
}

// An alias is a name in the registry only. The client that gets it keeps its
// identity and its session, and sees the name in every request.
func TestAlias(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	a, b := s.Client("a", domain), s.Client("b", other)
	s.start()
	ca := s.connect(a, nil)
	s.connect(b, who("b"))
	since := s.session(a).Since

	s.want(alias, "/", 404, "Unknown tunnel domain")
	if code := s.ask(alias); code != 404 {
		t.Errorf("ask before the alias exists: %d", code)
	}

	s.Alias(a, alias)
	s.waitFor(a)
	if code := s.ask(alias); code != 200 {
		t.Errorf("ask: %d", code)
	}
	// The browser cannot say where it came from: the server does.
	done := async(s.browser(false), "POST", "http://ALIAS.example.test.:8443/path?q=1", strings.NewReader("body"),
		"X-Forwarded-Host", domain, "Forwarded", "host="+domain)
	x := ca.next()
	if x.open.PublicHost != alias || x.open.ClientSerial != a.Serial || x.open.Path != "/path?q=1" || x.open.Method != "POST" {
		t.Errorf("%+v", x.open)
	}
	if x.open.Headers["host"] != "ALIAS.example.test.:8443" {
		t.Errorf("the Host header is not passed on as it came: %q", x.open.Headers["host"])
	}
	echo(x)
	if r := <-done; r.err != nil || r.StatusCode != 200 || r.body != "body" {
		t.Errorf("%v %q %v", r.Response, r.body, r.err)
	}
	// The client's own domain still works, and the other client is not asked.
	done = async(s.browser(false), "GET", "http://"+domain+"/", nil)
	if x = ca.next(); x.open.PublicHost != domain {
		t.Errorf("%+v", x.open)
	}
	x.body()
	x.reply(200, "a")
	<-done
	s.want(other, "/", 200, "b")

	// A WebSocket goes the same way.
	ws := s.raw()
	ws.send(upgradeRequest(alias, "/ws", "Origin: https://"+alias))
	x = ca.next()
	if x.typ != wire.TypeUpgrade || x.open.PublicHost != alias || x.open.Headers["origin"] != "https://"+alias {
		t.Errorf("%d %+v", x.typ, x.open)
	}
	keepOpen(x)
	if res, _ := ws.response(); res.StatusCode != 101 {
		t.Error(res.Status)
	}

	// The session is the one from before, with the domains it asked for.
	st := s.session(a)
	if st == nil || !st.Since.Equal(since) || !slices.Equal(st.Domains, []string{domain}) || !slices.Equal(st.Aliases, []string{alias}) {
		t.Errorf("%+v", st)
	}
	if !slices.Equal(ca.ack.Domains, []string{domain}) {
		t.Errorf("the client was told %v", ca.ack.Domains)
	}
	if st := s.session(b); st == nil || len(st.Aliases) != 0 {
		t.Errorf("%+v", st)
	}
	if got := s.server.hub.domains(); !slices.Equal(got, []string{alias, domain, other}) {
		t.Errorf("names that may get a certificate: %v", got)
	}

	// Nobody can ask for an alias, not even the client that has it.
	if got := s.refusalFor(b, alias); got != refusedUnknown {
		t.Errorf("another client asks for the alias: %q", got)
	}
	if got := s.refusalFor(a, domain, alias); got != refusedUnknown {
		t.Errorf("its client asks for the alias: %q", got)
	}
	if err := ca.session.Err(); err != nil {
		t.Fatal("that ended the session:", err)
	}

	// Without its client the alias is known, but not served.
	ca.session.Fail("off")
	s.eventually("the client is gone", func() bool { return s.session(a) == nil })
	s.want(alias, "/", 502, offline(alias))
	if code := s.ask(alias); code != 200 {
		t.Errorf("ask while the client is away: %d", code)
	}
	s.want(other, "/", 200, "b")
	s.connect(a, who("a"))
	s.want(alias, "/", 200, "a")

	// Removed: gone at once, and the client stays.
	s.RemoveAlias(alias)
	s.waitFor(a)
	s.want(alias, "/", 404, "Unknown tunnel domain")
	if code := s.ask(alias); code != 404 {
		t.Errorf("ask after the alias is removed: %d", code)
	}
	s.want(domain, "/", 200, "a")
	if st := s.session(a); st == nil || len(st.Aliases) != 0 {
		t.Errorf("%+v", st)
	}

	// The admin can give it to another client.
	s.Alias(b, alias)
	s.waitFor(b)
	s.want(alias, "/", 200, "b")
	s.want(domain, "/", 200, "a")
	if n := len(s.status().Sessions); n != 2 {
		t.Errorf("%d sessions", n)
	}
	s.Revoke(b)
	s.waitFor(a)
	s.want(alias, "/", 404, "Unknown tunnel domain")
	s.want(other, "/", 404, "Unknown tunnel domain")
}

// A new identity for the same client name keeps the alias, and the old
// identity loses it with everything else.
func TestAliasAfterReplace(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	old := s.Client("a", domain)
	s.Alias(old, alias)
	s.start()
	busy := s.makeBusy(s.connect(old, keepOpen), alias)
	renewed := s.Replace("a", domain)
	busy.cut()
	if got := s.refusal(old); got != refusedRevoked {
		t.Errorf("refusal %q", got)
	}
	s.want(alias, "/", 502, offline(alias))
	s.connect(renewed, who("new"))
	s.want(alias, "/", 200, "new")
	s.want(domain, "/", 200, "new")
	if st := s.session(renewed); st == nil || !slices.Equal(st.Aliases, []string{alias}) {
		t.Errorf("%+v", st)
	}
}

// A client has one target. If it asked for only some of its domains, that
// target may not be the one for the alias, so the alias is not served at all.
func TestAliasNeedsAllDomainsOfTheClient(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain, other)
	s.Alias(id, alias)
	s.start()

	part := s.connect(id, who("part"), func(o *connectOptions) { o.domains = []string{other} })
	s.want(other, "/", 200, "part")
	s.want(domain, "/", 502, offline(domain))
	s.want(alias, "/", 502, offline(alias))
	if st := s.session(id); st == nil || len(st.Aliases) != 0 || !slices.Equal(st.Domains, []string{other}) {
		t.Errorf("%+v", st)
	}
	if n := s.logs.count("WARN alias not served"); n != 1 {
		t.Errorf("%d warnings", n)
	}
	if code := s.ask(alias); code != 200 {
		t.Errorf("ask: %d", code) // the name is known, so it may have its certificate
	}
	part.session.Fail("off")
	s.eventually("the client is gone", func() bool { return s.session(id) == nil })

	// All domains, named or not: one target for everything.
	for name, domains := range map[string][]string{"none named": nil, "all named": {other, domain}} {
		all := s.connect(id, who("all"), func(o *connectOptions) { o.domains = domains })
		for _, host := range []string{domain, other, alias} {
			s.want(host, "/", 200, "all")
		}
		if st := s.session(id); st == nil || !slices.Equal(st.Aliases, []string{alias}) {
			t.Errorf("%s: %+v", name, st)
		}
		all.session.Fail("off")
		s.eventually("the client is gone", func() bool { return s.session(id) == nil })
	}
	if n := s.logs.count("WARN alias not served"); n != 1 {
		t.Errorf("%d warnings", n)
	}
}

// An expired client serves neither its domain nor its alias.
func TestAliasOfExpiredClient(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.ClientUntil(time.Now().Add(12*time.Second), "a", domain) // time enough to connect
	s.Alias(id, alias)
	s.start()
	c := s.connect(id, who("a"))
	s.want(alias, "/", 200, "a")
	time.Sleep(time.Until(id.NotAfter) - time.Second)
	c.ended()
	s.want(alias, "/", 404, "Unknown tunnel domain")
	if code := s.ask(alias); code != 404 {
		t.Errorf("ask: %d", code)
	}
}

// A legacy client never serves a name that the registry gives to somebody as
// an alias, not even one that is named for handover.
func TestAliasAndLegacyClients(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ca := s.withLegacy()
	s.config.LegacyHandover = []string{alias, domain}
	id := s.Client("a", domain)
	cert, _ := ca.client(nil, alias, third)
	s.start()
	old := s.mustLegacy(ca, cert, who("old"))
	s.want(alias, "/", 200, "old") // nobody owns it yet
	s.want(third, "/", 200, "old")

	// The alias ends the session that served the name.
	s.Alias(id, alias)
	old.ended()
	s.want(alias, "/", 502, offline(alias))
	// The legacy client comes back with its other domain only, also while the
	// client of the alias is away.
	back := s.mustLegacy(ca, cert, who("old"))
	if !slices.Equal(back.ack.Domains, []string{third}) {
		t.Errorf("legacy domains %v", back.ack.Domains)
	}
	s.want(alias, "/", 502, offline(alias))
	owner := s.connect(id, who("owner"))
	s.want(alias, "/", 200, "owner")
	s.want(third, "/", 200, "old")
	if h := s.handover(alias); h.Holder != dualKey(id.Serial) || h.Takeovers != 0 {
		t.Errorf("%+v", h)
	}
	owner.session.Fail("off")
	s.eventually("the owner is gone", func() bool { return s.session(id) == nil })
	s.want(alias, "/", 502, offline(alias))
	if err := back.session.Err(); err != nil {
		t.Error("the legacy client lost its session:", err)
	}
}

// On the edge an alias is a site of its own: it has its own certificate, and a
// connection for one name cannot ask for the other.
func TestAliasOnTheEdge(t *testing.T) {
	t.Parallel()
	for _, http2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "HTTP/1.1", true: "HTTP/2"}[http2], func(t *testing.T) {
			t.Parallel()
			s := newSite(t)
			s.withEdge(domain, alias)
			id := s.Client("a", domain)
			s.config.ForwardClientIP = true
			s.start()
			c := s.connect(id, nil)
			browser := s.browser(http2)
			if _, _, err := fetch(browser, "GET", "https://"+alias+"/", nil); err == nil {
				t.Fatal("a name that is nobody's alias yet is served")
			}
			s.Alias(id, alias)
			var done <-chan result
			s.eventually("the alias is served", func() bool {
				browser.CloseIdleConnections()
				done = async(browser, "GET", "https://"+alias+"/a?b", nil, "X-Forwarded-Host", domain, "X-Forwarded-Proto", "http",
					"X-Forwarded-For", "192.0.2.7", "Forwarded", "host="+domain)
				select {
				case r := <-done:
					if r.err == nil {
						t.Fatalf("an answer without the client: %v %q", r.Response, r.body)
					}
					return false
				case x := <-c.calls:
					if x.open.PublicHost != alias || x.open.PublicProto != "https" || x.open.RemoteAddress != "127.0.0.1" || x.open.Headers["host"] != alias {
						t.Errorf("%+v", x.open)
					}
					for _, name := range []string{"x-forwarded-host", "x-forwarded-proto", "x-forwarded-for", "forwarded"} {
						if v, ok := x.open.Headers[name]; ok {
							t.Errorf("the browser's %s reached the client: %q", name, v)
						}
					}
					x.body()
					x.reply(200, "hi")
					return true
				}
			})
			if r := <-done; r.err != nil || r.StatusCode != 200 || r.body != "hi" || r.TLS.ServerName != alias ||
				r.TLS.PeerCertificates[0].VerifyHostname(alias) != nil || r.TLS.PeerCertificates[0].VerifyHostname(domain) == nil {
				t.Errorf("%v %q %v", r.Response, r.body, r.err)
			}

			// A connection for the domain cannot reach the alias, nor the other way.
			for sni, host := range map[string]string{domain: alias, alias: domain} {
				conn, err := tls.Dial("tcp", s.public, &tls.Config{RootCAs: s.edgeCA.Roots, ServerName: sni, NextProtos: []string{"http/1.1"}, CurvePreferences: edgeGroups})
				if err != nil {
					t.Fatal(err)
				}
				b := &rawBrowser{conn, t, bufio.NewReader(conn)}
				b.send("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
				if res, _ := b.response(); res.StatusCode != http.StatusMisdirectedRequest {
					t.Errorf("Host %s on a connection for %s: %s", host, sni, res.Status)
				}
				conn.Close()
			}
			select {
			case x := <-c.calls:
				t.Errorf("a misdirected request reached the client: %+v", x.open)
			default:
			}

			// Removed: the edge stops serving the name.
			s.RemoveAlias(alias)
			s.waitFor(id)
			s.eventually("the alias is gone", func() bool {
				browser.CloseIdleConnections()
				res, body, err := fetch(browser, "GET", "https://"+alias+"/", nil)
				if err == nil && res.StatusCode != http.StatusMisdirectedRequest && (res.StatusCode != 404 || body != "Unknown tunnel domain") {
					t.Fatalf("an answer for a removed alias: %v %q", res, body)
				}
				return err != nil
			})
			done = async(browser, "GET", "https://"+domain+"/", nil)
			x := c.next()
			x.body()
			x.reply(200, "still here")
			if r := <-done; r.err != nil || r.body != "still here" {
				t.Errorf("%v %q %v", r.Response, r.body, r.err)
			}
		})
	}
}
