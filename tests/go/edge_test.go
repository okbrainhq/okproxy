package e2e

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/acme/acmetest"
)

// site is a world that browsers reach directly, on unprivileged ports. A fake
// CA plays Let's Encrypt.
type site struct {
	*world
	authority     *acmetest.CA
	plain, secure string
}

// edgeGroups is explicit so that the tests do not depend on GODEBUG=tlsmlkem=0.
var edgeGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}

func newSite(t *testing.T) *site {
	t.Helper()
	if runtime.GOOS == "darwin" {
		t.Skip("macOS does not read SSL_CERT_FILE, so okproxy would not trust the fake CA")
	}
	s := &site{world: newWorld(t), authority: acmetest.New(t), plain: freeAddr(t), secure: freeAddr(t)}
	s.authority.Set(func(o *acmetest.Options) { o.ChallengeAddr = s.plain })
	s.env = []string{"SSL_CERT_FILE=" + s.path("roots.pem"), "SSL_CERT_DIR=" + s.dir}
	s.trust(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.authority.Server.Certificate().Raw}))
	return s
}

// trust makes certificates trusted roots of the system, for okproxy.
func (s *site) trust(certificates []byte) {
	s.Helper()
	f, err := os.OpenFile(s.path("roots.pem"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	s.must(err)
	_, err = f.Write(certificates)
	s.must(err)
	s.must(f.Close())
}

func (s *site) serveEdge() {
	s.Helper()
	s.serve("--edge", "--accept-tos", "--edge-http-addr", s.plain, "--edge-https-addr", s.secure, "--edge-state-dir", s.path("acme"),
		"--acme-directory", s.authority.DirectoryURL(), "--acme-contact", "admin@example.test")
}

// visit returns a browser for HTTPS. HTTP/2 is what most browsers speak.
func (s *site) visit(host string, http2 bool) *browser {
	c := &tls.Config{ServerName: host, RootCAs: s.authority.Roots, NextProtos: []string{"http/1.1"}, CurvePreferences: edgeGroups}
	dial := func() (net.Conn, error) { return tls.Dial("tcp", s.secure, c) }
	protocols := new(http.Protocols)
	protocols.SetHTTP1(!http2)
	protocols.SetHTTP2(http2)
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, s.secure)
		},
		TLSClientConfig: &tls.Config{RootCAs: s.authority.Roots, CurvePreferences: edgeGroups}, Protocols: protocols, DisableCompression: true, MaxIdleConnsPerHost: 32,
	}
	s.Cleanup(transport.CloseIdleConnections)
	return &browser{world: s.world, host: host, proto: "https", forwardedFor: "127.0.0.1", dial: dial, client: &http.Client{Transport: transport, Timeout: 5 * time.Minute}}
}

func (s *site) certificate(host string) {
	s.Helper()
	s.eventually("a certificate for "+host, func() bool {
		conn, err := s.visit(host, false).dial()
		if err == nil {
			conn.Close()
		}
		return err == nil
	})
}

func TestEdge(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.issue("laptop", domain)
	s.serveEdge()
	s.certificate(domain)
	b := s.visit(domain, false)
	b.want("/hello", 502, "Tunnel client not connected for "+domain)
	s.connect("laptop", "--parallel-sockets", "2")
	b.exercise(large)
	b.crowd(4 << 20)
	h2 := s.visit(domain, true)
	h2.exercise(large)
	h2.crowd(4 << 20)
	res, _, err := h2.do("GET", "/hello", nil)
	if err != nil || res.Proto != "HTTP/2.0" || res.Header.Get("Strict-Transport-Security") == "" || res.TLS.CurveID != tls.X25519MLKEM768 {
		t.Errorf("HTTP/2: %v, %v", res, err)
	}

	// Only hybrid key exchange, and no classical fallback.
	for _, c := range []struct {
		version uint16
		group   tls.CurveID
		ok      bool
	}{
		{tls.VersionTLS13, tls.X25519MLKEM768, true}, {tls.VersionTLS13, tls.SecP384r1MLKEM1024, true},
		{tls.VersionTLS13, tls.X25519, false}, {tls.VersionTLS13, tls.CurveP256, false}, {tls.VersionTLS13, tls.CurveP384, false},
		{tls.VersionTLS12, tls.X25519, false},
	} {
		conn, err := tls.Dial("tcp", s.secure, &tls.Config{ServerName: domain, RootCAs: s.authority.Roots, MaxVersion: c.version, CurvePreferences: []tls.CurveID{c.group}})
		if (err == nil) != c.ok {
			t.Errorf("%s with %v: %v", tls.VersionName(c.version), c.group, err)
		}
		if err == nil {
			conn.Close()
		}
	}

	// Port 80 has only the redirect.
	conn, err := net.Dial("tcp", s.plain)
	s.must(err)
	defer conn.Close()
	fmt.Fprintf(conn, "GET /a%%2Fb?c HTTP/1.1\r\nHost: %s\r\n\r\n", domain)
	if res, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil || res.StatusCode != 301 || res.Header.Get("Location") != "https://"+domain+"/a%2Fb?c" {
		t.Errorf("redirect: %v %v", res, err)
	}

	// A new client gets a certificate for its domain while the server runs, and
	// nobody gets one for a name that is not in the registry.
	if _, err := s.visit(other, false).dial(); err == nil {
		t.Error("the server has a certificate for a domain that it does not know")
	}
	s.issue("nas", other)
	s.certificate(other)
	s.connect("nas")
	s.visit(other, true).exercise(1 << 20)

	// A restart uses the stored certificates.
	orders := s.authority.Stats().Orders
	if orders != 2 {
		t.Errorf("%d orders for two domains", orders)
	}
	ended := b.cut()
	s.server.stop()
	ended()
	s.authority.Set(func(o *acmetest.Options) { o.Down = true })
	s.serveEdge()
	s.ready("laptop", "nas")
	s.visit(domain, true).exercise(1 << 20)
	if n := s.authority.Stats().Orders; n != orders {
		t.Errorf("%d new orders after a restart", n-orders)
	}

	// Without its owner the domain is gone, also for connections that are open.
	open := s.visit(domain, true)
	open.want("/hello", 200, "hello")
	s.ca("revoke", "laptop")
	s.export()
	s.eventually("the domain is gone", func() bool {
		res, _, err := open.do("GET", "/hello", nil)
		return err != nil || res.StatusCode == http.StatusMisdirectedRequest
	})
	s.visit(other, true).want("/hello", 200, "hello")
	s.server.stop()
}

// The move from Caddy: its certificates are used from the first moment.
func TestImportCaddy(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.issue("laptop", domain)
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s.must(err)
	der, err := x509.MarshalECPrivateKey(private)
	s.must(err)
	key := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	chain := s.authority.Issue(domain, &private.PublicKey, time.Now().Add(-time.Hour), 90*24*time.Hour)
	s.trust(chain) // the import takes only certificates that browsers trust
	dir := s.path("caddy/certificates/acme-v02.api.letsencrypt.org-directory/" + domain)
	s.must(os.MkdirAll(dir, 0o700))
	s.must(os.WriteFile(filepath.Join(dir, domain+".key"), key, 0o600))
	s.must(os.WriteFile(filepath.Join(dir, domain+".crt"), chain, 0o600))
	if out, code := s.run("server", "--import-caddy", s.path("caddy"), "--edge-state-dir", s.path("acme")); code != 0 || !strings.Contains(out, "Imported 1 certificate(s): "+domain) {
		t.Fatalf("%d %s", code, out)
	}
	s.authority.Set(func(o *acmetest.Options) { o.Down = true })
	s.serveEdge()
	s.connect("laptop")
	res, err := s.visit(domain, true).client.Get("https://" + domain + "/hello")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if body, _ := io.ReadAll(res.Body); string(body) != "hello" || s.authority.Stats().Orders != 0 {
		t.Errorf("%q with %d orders", body, s.authority.Stats().Orders)
	}
}
