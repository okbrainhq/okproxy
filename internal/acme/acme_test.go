package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/acme/acmetest"
)

const testDomain = "app.example.test"

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// port80 serves the presented challenges.
type port80 struct {
	mu      sync.Mutex
	answers map[string]string
	served  int
}

func (p *port80) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	answer, ok := p.answers[r.Host+r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	p.served++
	w.Write([]byte(answer))
}

func (p *port80) present(domain, token, keyAuth string) (func(), error) {
	path := domain + "/.well-known/acme-challenge/" + token
	p.mu.Lock()
	defer p.mu.Unlock()
	p.answers[path] = keyAuth
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.answers, path)
	}, nil
}

func setup(t *testing.T) (*acmetest.CA, *Client, *port80) {
	ca := acmetest.New(t)
	web := &port80{answers: map[string]string{}}
	server := httptest.NewServer(web)
	t.Cleanup(server.Close)
	ca.Set(func(o *acmetest.Options) { o.ChallengeAddr = server.Listener.Addr().String() })
	return ca, &Client{
		DirectoryURL: ca.DirectoryURL(), Key: newKey(t), AcceptTOS: true, Contact: "ops@example.test",
		HTTP: ca.Server.Client(), PollInterval: 5 * time.Millisecond,
	}, web
}

func obtain(t *testing.T, c *Client, web *port80) ([]*x509.Certificate, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	chain, err := c.Obtain(ctx, testDomain, newKey(t), web.present)
	web.mu.Lock()
	defer web.mu.Unlock()
	if len(web.answers) != 0 {
		t.Errorf("%d challenge answers were not cleaned up", len(web.answers))
	}
	return chain, err
}

func TestObtain(t *testing.T) {
	t.Parallel()
	ca, c, web := setup(t)
	for range 2 {
		chain, err := obtain(t, c, web)
		if err != nil {
			t.Fatal(err)
		}
		inter := x509.NewCertPool()
		inter.AddCert(chain[1])
		if _, err := chain[0].Verify(x509.VerifyOptions{DNSName: testDomain, Roots: ca.Roots, Intermediates: inter}); err != nil {
			t.Fatal(err)
		}
	}
	s := ca.Stats()
	if s.Accounts != 1 || s.Issued != 2 || s.BadNonces != 0 || web.served != 2 {
		t.Errorf("unexpected CA traffic: %+v, %d challenge requests", s, web.served)
	}
	if len(s.Contacts) != 1 || s.Contacts[0] != "mailto:ops@example.test" {
		t.Errorf("contacts = %q", s.Contacts)
	}
}

func TestSameKeyKeepsItsAccount(t *testing.T) {
	t.Parallel()
	ca, c, web := setup(t)
	if _, err := obtain(t, c, web); err != nil {
		t.Fatal(err)
	}
	restarted := &Client{DirectoryURL: c.DirectoryURL, Key: c.Key, AcceptTOS: true, HTTP: c.HTTP, PollInterval: c.PollInterval}
	if _, err := obtain(t, restarted, web); err != nil {
		t.Fatal(err)
	}
	if n := ca.Stats().Accounts; n != 1 {
		t.Errorf("%d accounts, want 1", n)
	}
}

func TestReusedAuthorizationNeedsNoChallenge(t *testing.T) {
	t.Parallel()
	ca, c, web := setup(t)
	ca.Set(func(o *acmetest.Options) { o.ReuseAuthz = true })
	if _, err := obtain(t, c, web); err != nil {
		t.Fatal(err)
	}
	if ca.Stats().Validations != 0 {
		t.Error("the challenge was validated again")
	}
}

func TestBadNonce(t *testing.T) {
	t.Parallel()
	ca, c, web := setup(t)
	ca.Set(func(o *acmetest.Options) { o.BadNonces = 3 })
	if _, err := obtain(t, c, web); err != nil {
		t.Fatal(err)
	}
	if n := ca.Stats().BadNonces; n != 3 {
		t.Errorf("%d nonces were rejected, want 3", n)
	}

	ca.Set(func(o *acmetest.Options) { o.BadNonces = 1000 })
	before := ca.Stats().BadNonces
	_, err := obtain(t, c, web)
	var problem *Problem
	if !errors.As(err, &problem) || !problem.is("badNonce") {
		t.Errorf("err = %v, want badNonce", err)
	}
	if n := ca.Stats().BadNonces - before; n != maxNonceRetries+1 {
		t.Errorf("%d tries, want %d", n, maxNonceRetries+1)
	}
}

func TestRateLimited(t *testing.T) {
	t.Parallel()
	ca, c, web := setup(t)
	ca.Set(func(o *acmetest.Options) { o.RateLimit, o.RetryAfter = true, 2*time.Hour })
	_, err := obtain(t, c, web)
	var problem *Problem
	if !errors.As(err, &problem) || !problem.is("rateLimited") || problem.RetryAfter != 2*time.Hour {
		t.Errorf("err = %v, want rateLimited with Retry-After", err)
	}
}

func TestPollingHonoursRetryAfterAndSurvives503(t *testing.T) {
	t.Parallel()
	ca, c, web := setup(t)
	ca.Set(func(o *acmetest.Options) { o.ProcessingPolls, o.RetryAfter, o.FailPolls = 1, time.Second, 3 })
	start := time.Now()
	if _, err := obtain(t, c, web); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < time.Second {
		t.Errorf("finished after %v, before Retry-After", d)
	}
}

func TestFailedChallenge(t *testing.T) {
	t.Parallel()
	_, c, web := setup(t)
	wrong := func(domain, token, keyAuth string) (func(), error) {
		return web.present(domain, token, "wrong")
	}
	_, err := c.Obtain(t.Context(), testDomain, newKey(t), wrong)
	if err == nil || !strings.Contains(err.Error(), "unauthorized") || !strings.Contains(err.Error(), "wrong key authorization") {
		t.Errorf("err = %v, want the CA's reason", err)
	}
	refuse := errors.New("not eligible")
	_, err = c.Obtain(t.Context(), testDomain, newKey(t), func(string, string, string) (func(), error) { return nil, refuse })
	if !errors.Is(err, refuse) {
		t.Errorf("err = %v, want %v", err, refuse)
	}
}

func TestLostAccountIsRegisteredAgain(t *testing.T) {
	t.Parallel()
	ca, c, web := setup(t)
	if _, err := obtain(t, c, web); err != nil {
		t.Fatal(err)
	}
	ca.ForgetAccounts()
	if _, err := obtain(t, c, web); err == nil {
		t.Fatal("the lost account still works")
	}
	if _, err := obtain(t, c, web); err != nil {
		t.Fatal(err)
	}
}

func TestTermsNeedConsent(t *testing.T) {
	t.Parallel()
	ca, c, web := setup(t)
	c.AcceptTOS = false
	if _, err := obtain(t, c, web); !errors.Is(err, ErrTermsNotAccepted) {
		t.Errorf("err = %v", err)
	}
	if ca.Stats().Requests != 0 {
		t.Error("the CA was contacted without consent")
	}
}

func TestIssuedChainIsChecked(t *testing.T) {
	t.Parallel()
	other := newKey(t)
	cases := map[string]func(*acmetest.CA) func(*acmetest.Options){
		"different key": func(ca *acmetest.CA) func(*acmetest.Options) {
			chain := ca.Issue(testDomain, &other.PublicKey, time.Now().Add(-time.Hour), 24*time.Hour)
			return func(o *acmetest.Options) { o.Chain = func([]byte) []byte { return chain } }
		},
		"other name": leaf(func(c *x509.Certificate) { c.DNSNames = []string{"other.example.test"} }),
		"extra name": leaf(func(c *x509.Certificate) { c.DNSNames = append(c.DNSNames, "other.example.test") }),
		"extra IP":   leaf(func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)} }),
		"expired":    leaf(func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }),
		"not yet":    leaf(func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Hour) }),
		"client certificate": leaf(func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}),
		"no issuer": chain(func(p []byte) []byte {
			block, _ := pem.Decode(p)
			return pem.EncodeToMemory(block)
		}),
		"wrong issuer": chain(func(p []byte) []byte {
			block, _ := pem.Decode(p)
			one := pem.EncodeToMemory(block)
			return append(one, one...)
		}),
		"text around it": chain(func(p []byte) []byte { return append([]byte("hello\n"), p...) }),
		"truncated":      chain(func(p []byte) []byte { return p[:len(p)-40] }),
		"empty":          chain(func([]byte) []byte { return nil }),
		"too large":      chain(func([]byte) []byte { return bytes.Repeat([]byte("\n"), maxResponseSize+1) }),
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ca, c, web := setup(t)
			ca.Set(tamper(ca))
			if _, err := obtain(t, c, web); err == nil {
				t.Error("the certificate was accepted")
			}
		})
	}
}

func leaf(edit func(*x509.Certificate)) func(*acmetest.CA) func(*acmetest.Options) {
	return func(*acmetest.CA) func(*acmetest.Options) {
		return func(o *acmetest.Options) { o.Leaf = edit }
	}
}

func chain(edit func([]byte) []byte) func(*acmetest.CA) func(*acmetest.Options) {
	return func(*acmetest.CA) func(*acmetest.Options) {
		return func(o *acmetest.Options) { o.Chain = edit }
	}
}

func TestUntrustedRepliesAreRefused(t *testing.T) {
	t.Parallel()
	cases := map[string]func(http.ResponseWriter, *http.Request) bool{
		"redirect": func(w http.ResponseWriter, r *http.Request) bool {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return true
		},
		"plain http resource": func(w http.ResponseWriter, r *http.Request) bool {
			w.Write([]byte(`{"newNonce":"http://a.test/n","newAccount":"https://a.test/a","newOrder":"https://a.test/o"}`))
			return true
		},
		"not JSON": func(w http.ResponseWriter, r *http.Request) bool {
			w.Write([]byte("<html>"))
			return true
		},
		"valid but too large": func(w http.ResponseWriter, r *http.Request) bool {
			fmt.Fprintf(w, `{"newNonce":"https://%[1]s/nonce","newAccount":"https://%[1]s/account","newOrder":"https://%[1]s/order"}`, r.Host)
			w.Write(bytes.Repeat([]byte(" "), maxResponseSize))
			return true
		},
	}
	for name, reply := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ca, c, web := setup(t)
			ca.Set(func(o *acmetest.Options) { o.Reply = reply })
			if _, err := obtain(t, c, web); err == nil {
				t.Error("no error")
			}
			if n := ca.Stats().Requests; n != 1 {
				t.Errorf("%d requests, want 1", n)
			}
		})
	}
}

func TestSilentCAEndsWithTheContext(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, c, web := setup(t)
	c.DirectoryURL = "https://" + ln.Addr().String()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.Obtain(ctx, testDomain, newKey(t), web.present); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v", err)
	}
}

func TestRetryAfter(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for value, want := range map[string]time.Duration{
		"":                              0,
		"120":                           2 * time.Minute,
		"-5":                            0,
		"soon":                          0,
		"Fri, 02 Jan 2026 03:05:05 GMT": time.Minute,
		"Fri, 02 Jan 2026 03:00:00 GMT": 0,
		"9223372036854775807":           366 * 24 * time.Hour,
	} {
		if got := retryAfter(http.Header{"Retry-After": {value}}, now); got != want {
			t.Errorf("Retry-After %q = %v, want %v", value, got, want)
		}
	}
}

// The example key of RFC 7638 is RSA, so this checks the canonical form.
func TestThumbprintInput(t *testing.T) {
	t.Parallel()
	key, err := publicJWK(&newKey(t).PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(key.X) != 64 || len(key.Y) != 64 {
		t.Errorf("coordinates are not 48 bytes: %q %q", key.X, key.Y)
	}
	small, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := publicJWK(&small.PublicKey); err == nil {
		t.Error("a P-256 account key was accepted")
	}
}

func TestContact(t *testing.T) {
	t.Parallel()
	for contact, ok := range map[string]bool{
		"": true, "a@example.test": true, "mailto:a@example.test": true,
		"a": false, "A <a@example.test>": false, "a@example.test?subject=x": false, "a@b.test,c@d.test": false,
	} {
		if err := ValidateContact(contact); (err == nil) != ok {
			t.Errorf("ValidateContact(%q) = %v", contact, err)
		}
	}
}

func TestCanonicalDomain(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"App.Example.Test.": "app.example.test", "a.b": "a.b", "xn--bcher-kva.example": "xn--bcher-kva.example",
		"": "", "localhost": "", "*.example.test": "", "a..b": "", "../b.c": "", "-a.b": "", "a.b:443": "",
		"127.0.0.1": "127.0.0.1", "\u212Aelvin.example": "", "bücher.example": "", "a_b.example": "", "a.b..": "", "a/b.c": "",
		strings.Repeat("a", 64) + ".b": "", strings.Repeat("a.", 127) + "b": "",
	} {
		got, err := CanonicalDomain(in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("CanonicalDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestCertifiable(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]bool{
		"example.test": true, "1.example": true, "a.b2": true, "a.2b": true, "xn--bcher-kva.example": true,
		"127.0.0.1": false, "1.2": false, "example.123": false,
	} {
		if Certifiable(in) != want {
			t.Errorf("Certifiable(%q) = %v", in, !want)
		}
	}
	// Obtain refuses before it talks to the CA.
	if _, err := new(Client).Obtain(t.Context(), "127.0.0.1", newKey(t), nil); err == nil || !strings.Contains(err.Error(), "canonical domain") {
		t.Errorf("Obtain for an address: %v", err)
	}
}

// The default client requires TLS 1.3, but not hybrid key exchange, which the
// production directory of Let's Encrypt refuses.
func TestDefaultTLS(t *testing.T) {
	t.Parallel()
	if groups := defaultHTTP.Transport.(*http.Transport).TLSClientConfig.CurvePreferences; groups != nil {
		t.Errorf("the default client does not use the defaults of Go: %v", groups)
	}
	hybrid := []tls.CurveID{tls.X25519MLKEM768}
	for name, c := range map[string]struct {
		config *tls.Config
		client []tls.CurveID // nil: the defaults, which have no hybrid group with GODEBUG=tlsmlkem=0
		ok     bool
	}{
		"TLS 1.2":              {&tls.Config{MaxVersion: tls.VersionTLS12}, nil, false},
		"TLS 1.3, only P-384":  {&tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP384}}, nil, true},
		"TLS 1.3, only hybrid": {&tls.Config{CurvePreferences: hybrid}, hybrid, true},
		"TLS 1.3, only P-256":  {&tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}, nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			s := httptest.NewUnstartedServer(http.NotFoundHandler())
			s.TLS = c.config
			s.StartTLS()
			defer s.Close()
			transport := defaultHTTP.Transport.(*http.Transport).Clone()
			defer transport.CloseIdleConnections()
			transport.TLSClientConfig.CurvePreferences = c.client
			transport.TLSClientConfig.RootCAs = x509.NewCertPool()
			transport.TLSClientConfig.RootCAs.AddCert(s.Certificate())
			res, err := (&http.Client{Transport: transport}).Get(s.URL)
			if err == nil {
				res.Body.Close()
			}
			if (err == nil) != c.ok || err != nil && !strings.Contains(err.Error(), "protocol version") {
				t.Error(err)
			}
		})
	}
}
