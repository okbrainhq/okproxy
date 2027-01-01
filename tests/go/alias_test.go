package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

const alias = "alias.example.test"

// backend is a second web application, which must never see the alias.
func backend(t *testing.T, name string) string {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s got %s", name, r.Host)
	}))
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

// An alias from the first command to the last: the admin adds a name to a
// running client, the edge gets its certificate by HTTP-01, and browsers reach
// the target of that client and no other. Nothing is restarted, and the
// client keeps its identity file.
func TestAlias(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.issue("laptop", domain)
	s.issue("nas", other)
	s.serveEdge()
	s.connect("laptop", "--parallel-sockets", "2")
	s.connect("nas", "--target", backend(t, "nas"))
	s.certificate(domain)
	s.certificate(other)
	identity, err := os.ReadFile(s.path("laptop.okproxy"))
	s.must(err)
	if _, err := s.visit(alias, false).dial(); err == nil {
		t.Fatal("the server has a certificate for a name that nobody may serve")
	}

	out := s.ca("alias", "add", "laptop", "Alias.Example.Test")
	if !strings.Contains(out, "Added the alias "+alias+" to client laptop") {
		t.Errorf("ca alias add: %s", out)
	}
	s.export()
	s.certificate(alias)
	if n := s.authority.Stats().Orders; n != 3 {
		t.Errorf("%d orders for three names", n)
	}
	// Everything a browser does, with the alias as the public name. That
	// includes a forged X-Forwarded-Host, see browser.headers.
	s.visit(alias, false).exercise(4 << 20)
	h2 := s.visit(alias, true)
	h2.exercise(4 << 20)
	res, _, err := h2.do("GET", "/hello", nil)
	if err != nil || res.Proto != "HTTP/2.0" || res.TLS.ServerName != alias || res.TLS.PeerCertificates[0].VerifyHostname(alias) != nil ||
		res.TLS.PeerCertificates[0].VerifyHostname(domain) == nil {
		t.Errorf("HTTP/2: %v, %v", res, err)
	}
	// The other names are as before, each with its own target.
	s.visit(domain, true).exercise(1 << 20)
	s.visit(other, true).want("/hello", 200, "nas got ")

	// Port 80 redirects the alias to itself.
	conn, err := net.Dial("tcp", s.plain)
	s.must(err)
	defer conn.Close()
	fmt.Fprintf(conn, "GET /w/app?x HTTP/1.1\r\nHost: %s\r\n\r\n", alias)
	if res, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil || res.StatusCode != 301 || res.Header.Get("Location") != "https://"+alias+"/w/app?x" {
		t.Errorf("redirect: %v %v", res, err)
	}

	// The client did not notice anything.
	if out := s.ready("laptop", "nas"); !strings.Contains(out, " laptop: "+domain+" alias:"+alias+", 2 lane(s)") || strings.Count(out, "alias:") != 1 {
		t.Errorf("status:\n%s", out)
	}
	if n := strings.Count(s.server.log.String(), "client connected"); n != 2 {
		t.Errorf("%d sessions, want the two from the start", n)
	}
	if now, err := os.ReadFile(s.path("laptop.okproxy")); err != nil || string(now) != string(identity) {
		t.Errorf("the identity file changed: %v", err)
	}

	// Rollback: the name is gone, also for connections that are open, and the
	// rest stays.
	s.ca("alias", "remove", alias)
	s.export()
	s.eventually("the alias is gone", func() bool {
		res, _, err := h2.do("GET", "/hello", nil)
		return err != nil || res.StatusCode == http.StatusMisdirectedRequest
	})
	s.eventually("the alias has no certificate in use", func() bool {
		_, err := s.visit(alias, false).dial()
		return err != nil
	})
	s.visit(domain, true).want("/hello", 200, "hello")
	s.visit(other, true).want("/hello", 200, "nas got ")
	if n := strings.Count(s.server.log.String(), "client connected"); n != 2 {
		t.Errorf("%d sessions, want the two from the start", n)
	}
	s.server.stop()
}

// Behind a proxy such as Caddy: the ask endpoint allows the certificate, and a
// target that wants the public name as Host gets the alias there too.
func TestAliasBehindProxy(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.issue("laptop", domain)
	w.issue("nas", other)
	w.serve()
	w.connect("laptop", "--preserve-host")
	w.connect("nas", "--target", backend(t, "nas"))
	ask := func() int {
		res, _, err := w.browser("127.0.0.1").do("GET", "/_okproxy/caddy-ask?domain="+alias, nil)
		w.must(err)
		return res.StatusCode
	}
	b := w.browser(alias)
	b.want("/hello", 404, "Unknown tunnel domain")
	if code := ask(); code != 404 {
		t.Errorf("ask before the alias exists: %d", code)
	}

	w.ca("alias", "add", "laptop", alias)
	w.export()
	b.becomes(200, "hello")
	if code := ask(); code != 200 {
		t.Errorf("ask: %d", code)
	}
	for host, path := range map[string]string{alias: "/headers", strings.ToUpper(alias) + ".:443": "/headers?port"} {
		_, body, err := w.browser(host).do("GET", path, nil, "X-Forwarded-Host", domain, "X-Forwarded-Host", "evil.example.test",
			"Forwarded", "host="+domain, "X-Forwarded-Proto", "https")
		var got seen
		if err != nil || json.Unmarshal([]byte(body), &got) != nil {
			t.Fatalf("headers: %q %v", body, err)
		}
		if got.Host != alias || fmt.Sprint(got.Headers["X-Forwarded-Host"]) != "["+alias+"]" || got.Headers["Forwarded"] != nil ||
			fmt.Sprint(got.Headers["X-Forwarded-Proto"]) != "[https]" {
			t.Errorf("Host %s: the target got Host %q and %v", host, got.Host, got.Headers)
		}
	}
	// The client's own domain says what it always said.
	_, body, err := w.browser(domain).do("GET", "/headers", nil, "X-Forwarded-Host", alias)
	if !strings.Contains(body, `"Host":"`+domain+`"`) || !strings.Contains(body, `"X-Forwarded-Host":["`+domain+`"]`) || strings.Contains(body, alias) {
		t.Errorf("the domain: %s, %v", body, err)
	}
	w.browser(other).want("/hello", 200, "nas got ")

	// Nobody else gets the name while it is an alias.
	if out, code := w.run("ca", "alias", "add", "nas", alias); code != 1 || !strings.Contains(out, "already a domain or an alias of client laptop") {
		t.Errorf("a second owner: %d %s", code, out)
	}
	if out, code := w.run("ca", "issue-client", "--name", "thief", "--domain", alias, "--server", w.tunnel, "--replace"); code != 1 ||
		!strings.Contains(out, alias+" is an alias of client laptop") {
		t.Errorf("a client with the alias as its domain: %d %s", code, out)
	}

	w.ca("alias", "remove", alias)
	w.export()
	b.becomes(404, "Unknown tunnel domain")
	if code := ask(); code != 404 {
		t.Errorf("ask after the alias is removed: %d", code)
	}
	w.browser(domain).want("/hello", 200, "hello")
	if n := strings.Count(w.server.log.String(), "client connected"); n != 2 {
		t.Errorf("%d sessions, want the two from the start", n)
	}
	w.server.stop()
}
