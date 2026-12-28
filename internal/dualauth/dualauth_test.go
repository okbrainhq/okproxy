package dualauth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/pki"
	"github.com/okbrainhq/okproxy/internal/pki/pkitest"
)

const host = "tunnel.example.test"

type world struct {
	ca, evil       *pki.CA
	server, client *pki.Identity
	now            time.Time
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// shared is immutable, so tests may run in parallel.
var shared = sync.OnceValue(func() *world {
	now := time.Now()
	w := &world{now: now, ca: must(pki.NewCA("okproxy", now.AddDate(-2, 0, 0))), evil: must(pki.NewCA("okproxy", now.AddDate(-2, 0, 0)))}
	w.server = must(w.ca.IssueServer(host, now))
	w.client = w.issue(w.ca, "p0", now)
	return w
})

// issue creates a client that accepts the keys of w.server.
func (w *world) issue(ca *pki.CA, name string, at time.Time) *pki.Identity {
	return must(ca.IssueClient(name, host+":9443", []string{name + ".example.test"}, pinsOf(w.server), at))
}

func pinsOf(servers ...*pki.Identity) []pki.ServerPin {
	var out []pki.ServerPin
	for _, id := range servers {
		out = append(out, pki.ServerPin{PQ: pki.KeyHash(id.Pair.PQ.Leaf), Classic: pki.KeyHash(id.Pair.Classic.Leaf)})
	}
	return out
}

func (w *world) serverCfg() *Config { return &Config{Identity: w.server, Authorize: AllowAny} }
func (w *world) clientCfg() *Config {
	return &Config{Identity: w.client, Authorize: AllowAny, ServerName: host}
}

// with returns id with other key material, as an attacker would present it.
func with(id *pki.Identity, pq, classic tls.Certificate) *pki.Identity {
	out := *id
	out.Pair = &pki.Pair{PQ: pq, Classic: classic}
	return &out
}

// certify signs an edited copy of a certificate with any CA key and a new key.
func certify(from *x509.Certificate, ca tls.Certificate, key crypto.Signer, edit func(*x509.Certificate)) tls.Certificate {
	tmpl := *from
	tmpl.ExtraExtensions, tmpl.SignatureAlgorithm, tmpl.AuthorityKeyId = nil, 0, nil
	if edit != nil {
		edit(&tmpl)
	}
	der := must(x509.CreateCertificate(rand.Reader, &tmpl, ca.Leaf, key.Public(), ca.PrivateKey))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: must(x509.ParseCertificate(der))}
}

func newPQ() crypto.Signer      { return must(mldsa.GenerateKey(mldsa.MLDSA87())) }
func newClassic() crypto.Signer { return must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader)) }

// spy records whether the code under test closed the raw connection.
type spy struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (s *spy) Close() error {
	s.once.Do(func() { close(s.closed) })
	return s.Conn.Close()
}

func tcpPair(t testing.TB) (srv, cli *spy) {
	ln := must(net.Listen("tcp", "127.0.0.1:0"))
	defer ln.Close()
	c := must(net.Dial("tcp", ln.Addr().String()))
	s := must(ln.Accept())
	t.Cleanup(func() { s.Close(); c.Close() })
	return &spy{Conn: s, closed: make(chan struct{})}, &spy{Conn: c, closed: make(chan struct{})}
}

type result struct {
	conn *tls.Conn
	peer *Peer
	err  error
	raw  *spy
}

// accept does what the listener of the server package does.
func accept(ctx context.Context, raw *spy, c *Config) result {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	conn := tls.Server(raw, c.ServerTLS())
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return result{nil, nil, err, raw}
	}
	peer, err := c.ServerProof(ctx, conn)
	if err != nil {
		conn = nil
	}
	return result{conn, peer, err, raw}
}

func dial(ctx context.Context, raw *spy, c *Config) result {
	conn, peer, err := Client(ctx, raw, c)
	return result{conn, peer, err, raw}
}

// connect runs both real endpoints against each other.
func connect(t testing.TB, sc, cc *Config) (s, c result) {
	a, b := tcpPair(t)
	done := make(chan result, 1)
	go func() { done <- accept(t.Context(), a, sc) }()
	c = dial(t.Context(), b, cc)
	return <-done, c
}

func wantErr(t *testing.T, r result, part string) {
	t.Helper()
	if r.err == nil || !strings.Contains(r.err.Error(), part) {
		t.Fatalf("error = %v, want one containing %q", r.err, part)
	}
	if r.conn != nil || r.peer != nil {
		t.Fatal("a failed authentication returned a connection or an identity")
	}
	select {
	case <-r.raw.closed:
	default:
		t.Fatal("the raw connection was left open")
	}
}

func TestMutualAuth(t *testing.T) {
	w := shared()
	s, c := connect(t, w.serverCfg(), w.clientCfg())
	if s.err != nil || c.err != nil {
		t.Fatal(s.err, c.err)
	}
	for _, tc := range []struct {
		peer *Peer
		id   *pki.Identity
	}{{s.peer, w.client}, {c.peer, w.server}} {
		p, id := tc.peer, tc.id
		if p.Name != id.Name || p.Serial != id.Serial || !slices.Equal(p.Domains, id.Domains) || !p.NotAfter.Equal(id.NotAfter) ||
			p.PQKeyHash != pki.KeyHash(id.Pair.PQ.Leaf) || p.ClassicKeyHash != pki.KeyHash(id.Pair.Classic.Leaf) {
			t.Fatalf("peer %+v does not describe identity %+v", p, id)
		}
	}
	for _, r := range []result{s, c} {
		cs := r.conn.ConnectionState()
		if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.SecP384r1MLKEM1024 || cs.DidResume || cs.NegotiatedProtocol != ALPN ||
			cs.PeerCertificates[0].SignatureAlgorithm != x509.MLDSA87 {
			t.Fatalf("bad parameters: %v %v", cs.CurveID, cs.PeerCertificates[0].SignatureAlgorithm)
		}
	}
	// The connection must stay usable after the internal deadline is gone,
	// and nothing behind the proof may have been swallowed.
	go c.conn.Write([]byte("hello"))
	buf := make([]byte, 5)
	if _, err := io.ReadFull(s.conn, buf); err != nil || string(buf) != "hello" {
		t.Fatal(err, buf)
	}
}

func TestIPAddressServer(t *testing.T) {
	k := pkitest.New(t)
	id := k.Client("p0", "p0.example.test")
	for name, ok := range map[string]bool{"127.0.0.1": true, "127.0.0.2": false, "localhost": false} {
		_, c := connect(t, &Config{Identity: k.Server, Authorize: AllowAny}, &Config{Identity: id, Authorize: AllowAny, ServerName: name})
		if (c.err == nil) != ok {
			t.Errorf("ServerName %s: %v", name, c.err)
		}
	}
}

// Everything a certificate can get wrong, on either side and on either half.
func TestRejectedCertificates(t *testing.T) {
	w := shared()
	other, reissued := w.issue(w.ca, "p1", w.now), w.issue(w.ca, "p0", w.now)
	wrongHost := must(w.ca.IssueServer("other.example.test", w.now))
	evilC := w.issue(w.evil, "p0", w.now)
	evilS := must(w.evil.IssueServer(host, w.now))
	mine, srv := w.client.Pair, w.server.Pair

	past := w.now.AddDate(-1, -1, 0)
	expiredC := w.issue(w.ca, "p0", past)
	expiredC.NotAfter = w.now.AddDate(1, 0, 0) // an attacker skips the local check
	expiredS := must(w.ca.IssueServer(host, past))
	futureC := w.issue(w.ca, "p0", w.now.AddDate(0, 0, 1))

	// The classic half alone is bad, but copies serial, names and validity.
	evilClassic := func(p *pki.Pair) tls.Certificate {
		return certify(p.PQ.Leaf, w.evil.Classic, newClassic(), nil)
	}
	serverClassic := certify(mine.PQ.Leaf, w.ca.Classic, newClassic(), func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	})
	// ML-DSA and P-384 in the wrong strength, from the right CA.
	pq65 := certify(mine.PQ.Leaf, w.ca.PQ, must(mldsa.GenerateKey(mldsa.MLDSA65())), nil)
	p256 := certify(mine.Classic.Leaf, w.ca.Classic, must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)), nil)
	bothUsages := func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	}

	const byServer, byClient = "server", "client"
	for _, tc := range []struct {
		name           string
		server, client *pki.Identity
		rejectedBy     string
		msg            string
	}{
		{"client: wrong CA, both halves", nil, with(w.client, evilC.Pair.PQ, evilC.Pair.Classic), byServer, "unknown authority"},
		{"client: only classic half valid", nil, with(w.client, evilC.Pair.PQ, mine.Classic), byServer, "tls: "},
		{"client: only ML-DSA half valid", nil, with(w.client, mine.PQ, evilClassic(mine)), byServer, "client proof: P-384 certificate: x509: certificate signed by unknown authority"},
		{"client: own ML-DSA, other client's classic", nil, with(w.client, mine.PQ, other.Pair.Classic), byServer, "not the same identity"},
		{"client: other client's ML-DSA, own classic", nil, with(w.client, other.Pair.PQ, mine.Classic), byServer, "not the same identity"},
		{"client: halves from two issuances of one name", nil, with(w.client, reissued.Pair.PQ, mine.Classic), byServer, "not the same identity"},
		{"client: expired", nil, expiredC, byServer, "expired"},
		{"client: not valid yet", nil, futureC, byServer, "not yet valid"},
		{"client: server identity", nil, with(w.client, srv.PQ, srv.Classic), byServer, "incompatible key usage"},
		{"client: classic half for servers", nil, with(w.client, mine.PQ, serverClassic), byServer, "not the same identity"},
		{"client: both usages in both halves", nil, with(w.client, certify(mine.PQ.Leaf, w.ca.PQ, newPQ(), bothUsages), certify(mine.PQ.Leaf, w.ca.Classic, newClassic(), bothUsages)), byServer, "not a client certificate"},
		{"client: ML-DSA-65", nil, with(w.client, pq65, mine.Classic), byServer, "not an ML-DSA-87 certificate"},
		{"client: P-256", nil, with(w.client, mine.PQ, p256), byServer, "not a P-384 certificate"},
		{"client: the CA itself", nil, with(w.client, w.ca.PQ, w.ca.Classic), byServer, "client proof"},
		{"server: wrong CA, both halves", with(w.server, evilS.Pair.PQ, evilS.Pair.Classic), nil, byClient, "unknown authority"},
		{"server: only classic half valid", with(w.server, evilS.Pair.PQ, srv.Classic), nil, byClient, "tls: "},
		{"server: only ML-DSA half valid", with(w.server, srv.PQ, evilClassic(srv)), nil, byClient, "server proof: P-384 certificate: x509: certificate signed by unknown authority"},
		{"server: wrong host name", wrongHost, nil, byClient, "not " + host},
		{"server: classic half for another host", with(w.server, srv.PQ, wrongHost.Pair.Classic), nil, byClient, "not the same identity"},
		{"server: client identity", with(w.server, mine.PQ, mine.Classic), nil, byClient, "tls: "},
		{"server: expired", expiredS, nil, byClient, "expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sc, cc := w.serverCfg(), w.clientCfg()
			if tc.server != nil {
				sc.Identity = tc.server
			}
			if tc.client != nil {
				cc.Identity = tc.client
			}
			s, c := connect(t, sc, cc)
			// The client must never end up with a usable connection, whoever
			// noticed the problem. A server that sent its proof cannot know.
			if c.err == nil {
				t.Fatal("client accepted")
			}
			if tc.rejectedBy == byServer {
				wantErr(t, s, tc.msg)
			} else {
				wantErr(t, c, tc.msg)
			}
		})
	}
}

func TestClassicKeyMismatch(t *testing.T) {
	// The attacker has the victim's ML-DSA key and public classic certificate.
	w := shared()
	stolen := w.client.Pair.Classic
	stolen.PrivateKey = newClassic()
	cc := w.clientCfg()
	cc.Identity = with(w.client, w.client.Pair.PQ, stolen)
	s, _ := connect(t, w.serverCfg(), cc)
	wantErr(t, s, "bad signature")
}

func TestAuthorize(t *testing.T) {
	w := shared()
	denied := errors.New("revoked")
	sc := w.serverCfg()
	var seen *Peer
	sc.Authorize = func(p *Peer) error { seen = p; return denied }
	s, c := connect(t, sc, w.clientCfg())
	wantErr(t, s, "revoked")
	wantErr(t, c, "may have rejected")
	if !errors.Is(c.err, ErrNoProof) {
		t.Fatalf("client: %v", c.err)
	}
	if !errors.Is(s.err, denied) || seen == nil || seen.Serial != w.client.Serial {
		t.Fatalf("err %v, peer %+v", s.err, seen)
	}

	cc := w.clientCfg()
	cc.Authorize = func(p *Peer) error { return denied }
	_, c = connect(t, w.serverCfg(), cc)
	wantErr(t, c, "revoked")

	// Authorize must not see a peer that failed a proof.
	stolen := w.client.Pair.Classic
	stolen.PrivateKey = newClassic()
	cc = w.clientCfg()
	cc.Identity = with(w.client, w.client.Pair.PQ, stolen)
	sc.Authorize = func(*Peer) error { t.Error("called before the proof verified"); return nil }
	connect(t, sc, cc)
}

func TestBadConfigFailsClosed(t *testing.T) {
	w := shared()
	expired := w.issue(w.ca, "p0", w.now.AddDate(-1, -1, 0))
	for name, tc := range map[string]struct {
		edit func(*Config)
		msg  string
	}{
		"no Authorize":  {func(c *Config) { c.Authorize = nil }, "no Authorize"},
		"no identity":   {func(c *Config) { c.Identity = nil }, "no identity"},
		"no ServerName": {func(c *Config) { c.ServerName = "" }, "no ServerName"},
		"own identity expired": {func(c *Config) { c.Identity = expired },
			"this identity expired on " + expired.NotAfter.Format(time.DateOnly)},
	} {
		_, b := tcpPair(t)
		cc := w.clientCfg()
		tc.edit(cc)
		t.Log(name)
		wantErr(t, dial(t.Context(), b, cc), tc.msg)
	}
	sc := w.serverCfg()
	sc.Authorize = nil
	s, _ := connect(t, sc, w.clientCfg())
	wantErr(t, s, "no Authorize")
}

// A peer with a genuine identity that offers other TLS parameters, on either side.
func TestOtherParameters(t *testing.T) {
	w := shared()
	groups := func(g ...tls.CurveID) func(*tls.Config) {
		return func(c *tls.Config) { c.CurvePreferences = g }
	}
	const noGroup = "no key exchanges supported"
	for _, tc := range []struct {
		name string
		edit func(*tls.Config)
		msg  string
	}{
		{"X25519", groups(tls.X25519), noGroup},
		{"P-384", groups(tls.CurveP384), noGroup},
		{"P-256 and P-521", groups(tls.CurveP256, tls.CurveP521), noGroup},
		{"X25519MLKEM768", groups(tls.X25519MLKEM768), noGroup},
		{"SecP256r1MLKEM768", groups(tls.SecP256r1MLKEM768), noGroup},
		{"pure MLKEM1024", groups(tls.MLKEM1024), noGroup},
		{"TLS 1.2", func(c *tls.Config) {
			c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
			c.CurvePreferences = nil
			c.Certificates = []tls.Certificate{w.client.Pair.Classic}
		}, "unsupported versions"},
		{"no ALPN", func(c *tls.Config) { c.NextProtos = nil }, "wrong ALPN"},
		{"other ALPN", func(c *tls.Config) { c.NextProtos = []string{"h2"} }, "unsupported application protocols"},
		{"no client certificate", func(c *tls.Config) { c.Certificates = nil; c.ClientAuth = tls.NoClientCert }, "didn't provide a certificate"},
	} {
		if tc.name == "X25519" && fips140.Enabled() {
			continue // such a build cannot offer X25519 at all
		}
		t.Run("client with "+tc.name, func(t *testing.T) {
			a, b := tcpPair(t)
			cfg := w.clientCfg().tlsConfig()
			cfg.VerifyConnection = nil
			tc.edit(cfg)
			go func() { cl := tls.Client(b, cfg); cl.Handshake(); cl.Read(make([]byte, 1)); b.Close() }()
			wantErr(t, accept(t.Context(), a, w.serverCfg()), tc.msg)
		})
		t.Run("server with "+tc.name, func(t *testing.T) {
			a, b := tcpPair(t)
			cfg := w.serverCfg().tlsConfig()
			cfg.VerifyConnection = nil
			tc.edit(cfg)
			go func() { tls.Server(a, cfg).Handshake(); a.Close() }()
			msg := "tls: "
			if tc.name == "no ALPN" { // TLS itself accepts this, only our check does not
				msg = tc.msg
			}
			wantErr(t, dial(t.Context(), b, w.clientCfg()), msg)
		})
	}
}

// ServerProof must not trust the caller to have used ServerTLS.
func TestServerProofChecksTheSession(t *testing.T) {
	w := shared()
	for name, tc := range map[string]struct {
		edit func(*tls.Config)
		msg  string
	}{
		"control": {func(*tls.Config) {}, ""},
		"group":   {func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768} }, "is not allowed"},
		"ALPN":    {func(c *tls.Config) { c.NextProtos = nil }, "wrong ALPN"},
		"no verification": {func(c *tls.Config) { c.ClientAuth = tls.RequireAnyClientCert },
			"peer certificate not verified"},
	} {
		a, b := tcpPair(t)
		cc, sc := w.clientCfg(), w.serverCfg()
		cfg, peerCfg := sc.tlsConfig(), cc.tlsConfig()
		for _, c := range []*tls.Config{cfg, peerCfg} {
			c.VerifyConnection = nil
			tc.edit(c)
		}
		go func() {
			conn := tls.Client(b, peerCfg)
			if conn.Handshake() == nil {
				cs := conn.ConnectionState()
				cc.sendProof(conn, &cs, pki.RoleClient)
				conn.Read(make([]byte, 1))
			}
		}()
		conn := tls.Server(a, cfg)
		if err := conn.Handshake(); err != nil {
			t.Fatal(name, err)
		}
		peer, err := sc.ServerProof(t.Context(), conn)
		if name == "control" {
			if err != nil {
				t.Fatal("control failed:", err)
			}
			continue
		}
		wantErr(t, result{nil, peer, err, a}, tc.msg)
	}

	a, _ := tcpPair(t)
	peer, err := w.serverCfg().ServerProof(t.Context(), tls.Server(a, w.serverCfg().ServerTLS()))
	wantErr(t, result{nil, peer, err, a}, "handshake is not complete")
}

func frame(body string) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

var badProofs = map[string][]byte{
	"none":                 nil,
	"half a length":        {0, 0},
	"zero length":          frame(""),
	"garbage":              frame("abcd"),
	"huge length":          []byte("\xff\xff\xff\xff"),
	"one byte over limit":  frame(fmt.Sprintf("%-16385s", `{"cert":"QUJD","sig":"QUJD"}`)),
	"truncated":            append([]byte{0, 0, 0, 200}, `{"cert":"QUJD"`...),
	"empty object":         frame(`{}`),
	"null":                 frame(`null`),
	"missing sig":          frame(`{"cert":"QUJD"}`),
	"empty sig":            frame(`{"cert":"QUJD","sig":""}`),
	"unknown field":        frame(`{"cert":"QUJD","sig":"QUJD","x":1}`),
	"duplicate field":      frame(`{"cert":"QUJD","cert":"QUJD","sig":"QUJD"}`),
	"other case":           frame(`{"Cert":"QUJD","sig":"QUJD"}`),
	"trailing value":       frame(`{"cert":"QUJD","sig":"QUJD"}{}`),
	"not a certificate":    frame(`{"cert":"QUJD","sig":"QUJD"}`),
	"application data now": []byte("GET / HTTP/1.1\r\n\r\n"),
}

// Peers that completed TLS but misbehave in the second half.
func TestBadProof(t *testing.T) {
	w := shared()
	send := func(conn *tls.Conn, data []byte) {
		if conn.Handshake() == nil && data != nil {
			conn.Write(data)
		}
		conn.CloseWrite()
	}
	for name, data := range badProofs {
		t.Run("client sends "+name, func(t *testing.T) {
			a, b := tcpPair(t)
			go send(tls.Client(b, w.clientCfg().tlsConfig()), data)
			wantErr(t, accept(t.Context(), a, w.serverCfg()), "client proof")
		})
		t.Run("server sends "+name, func(t *testing.T) {
			a, b := tcpPair(t)
			go send(tls.Server(a, w.serverCfg().tlsConfig()), data)
			wantErr(t, dial(t.Context(), b, w.clientCfg()), "server proof")
		})
	}
	for name, data := range badProofs {
		if p, err := readProofMessage(bytes.NewReader(data)); err == nil && name != "not a certificate" {
			t.Errorf("%s: parsed as %+v", name, p)
		}
	}
}

func TestSilentPeer(t *testing.T) {
	w := shared()
	short := func() context.Context {
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		t.Cleanup(cancel)
		return ctx
	}
	a, b := tcpPair(t)
	go tls.Client(b, w.clientCfg().tlsConfig()).Handshake()
	r := accept(short(), a, w.serverCfg())
	wantErr(t, r, "deadline exceeded")

	a, b = tcpPair(t)
	go tls.Server(a, w.serverCfg().tlsConfig()).Handshake()
	r = dial(short(), b, w.clientCfg())
	wantErr(t, r, "deadline exceeded")

	_, b = tcpPair(t) // silent already in TLS
	r = dial(short(), b, w.clientCfg())
	wantErr(t, r, "deadline exceeded")

	// Cancelling works at once and does not wait for the peer.
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	_, b = tcpPair(t)
	r = dial(ctx, b, w.clientCfg())
	wantErr(t, r, "canceled")
}

// The caller's context may have no deadline at all.
func TestBuiltInDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("takes 10 s")
	}
	t.Parallel()
	w := shared()
	a, b := tcpPair(t)
	conn := tls.Server(a, w.serverCfg().ServerTLS())
	go tls.Client(b, w.clientCfg().tlsConfig()).Handshake()
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	peer, err := w.serverCfg().ServerProof(context.Background(), conn)
	wantErr(t, result{nil, peer, err, a}, "deadline exceeded")
	if d := time.Since(start); d < 9*time.Second || d > 20*time.Second {
		t.Fatal("ended after", d)
	}
}

// One CA key is stolen, or its algorithm is broken: the attacker can mint one
// half for anyone. It copies the victim's certificate exactly, sits in the
// middle, passes TLS where it can and relays the genuine proofs.
func TestRelayWithStolenMLDSACA(t *testing.T) {
	w := shared()
	fakeS := certify(w.server.Pair.PQ.Leaf, w.ca.PQ, newPQ(), nil)
	fakeC := certify(w.client.Pair.PQ.Leaf, w.ca.PQ, newPQ(), nil)

	// The pins stop a forged server key already in TLS. The proof must not
	// depend on that, so this client has the forged key in its pin.
	pinned := w.clientCfg()
	pinned.Identity = with(w.client, w.client.Pair.PQ, w.client.Pair.Classic)
	pinned.Identity.ServerPins = []pki.ServerPin{{PQ: pki.KeyHash(fakeS.Leaf), Classic: pki.KeyHash(w.server.Pair.Classic.Leaf)}}
	t.Run("forged certificates", func(t *testing.T) { relay(t, pinned, fakeS, fakeC) })

	// Even the real ML-DSA keys of both sides are not enough.
	t.Run("genuine keys", func(t *testing.T) { relay(t, w.clientCfg(), w.server.Pair.PQ, w.client.Pair.PQ) })
}

// relay sits between a real server and a real client with the given ML-DSA
// halves and passes on everything after TLS.
func relay(t *testing.T, client *Config, fakeS, fakeC tls.Certificate) {
	w := shared()
	srvA, srvB := tcpPair(t) // real server <-> attacker
	cliA, cliB := tcpPair(t) // attacker <-> real client
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sres, cres := make(chan result, 1), make(chan result, 1)
	go func() { sres <- accept(ctx, srvA, w.serverCfg()) }()
	go func() { cres <- dial(ctx, cliB, client) }()

	toServer := tls.Client(srvB, (&Config{Identity: with(w.client, fakeC, w.client.Pair.Classic), ServerName: host}).tlsConfig())
	toClient := tls.Server(cliA, (&Config{Identity: with(w.server, fakeS, w.server.Pair.Classic)}).tlsConfig())
	if err := errors.Join(toServer.Handshake(), toClient.Handshake()); err != nil {
		t.Fatal("the forged ML-DSA half should pass TLS:", err)
	}
	go func() { io.Copy(toServer, toClient); srvB.Close() }()
	go func() { io.Copy(toClient, toServer); cliA.Close() }()
	wantErr(t, <-sres, "bad signature")
	if r := <-cres; r.err == nil {
		t.Fatal("client accepted a relayed session")
	}
}

func TestRelayWithStolenP384CA(t *testing.T) {
	w := shared()
	// Without a valid ML-DSA half the attacker never gets through TLS, on
	// either side, although its P-384 half is genuine.
	fakeC := with(w.client, certify(w.client.Pair.PQ.Leaf, w.evil.PQ, newPQ(), nil), certify(w.client.Pair.PQ.Leaf, w.ca.Classic, newClassic(), nil))
	cc := w.clientCfg()
	cc.Identity = fakeC
	s, _ := connect(t, w.serverCfg(), cc)
	wantErr(t, s, "unknown authority")

	fakeS := with(w.server, certify(w.server.Pair.PQ.Leaf, w.evil.PQ, newPQ(), nil), certify(w.server.Pair.PQ.Leaf, w.ca.Classic, newClassic(), nil))
	sc := w.serverCfg()
	sc.Identity = fakeS
	_, c := connect(t, sc, w.clientCfg())
	wantErr(t, c, "unknown authority")

	// A real client cannot use a forged P-384 half to become someone else.
	victim := w.issue(w.ca, "victim", w.now)
	cc.Identity = with(w.client, w.client.Pair.PQ, certify(victim.Pair.PQ.Leaf, w.ca.Classic, newClassic(), nil))
	s, _ = connect(t, w.serverCfg(), cc)
	wantErr(t, s, "not the same identity")
}

// Both CA keys are stolen. The proofs pass, so only the registry's key hashes
// can stop it: Peer has to report the presented keys, not the victim's.
func TestStolenCAIsVisibleInKeyHashes(t *testing.T) {
	w := shared()
	fake := with(w.client, certify(w.client.Pair.PQ.Leaf, w.ca.PQ, newPQ(), nil), certify(w.client.Pair.PQ.Leaf, w.ca.Classic, newClassic(), nil))
	cc, sc := w.clientCfg(), w.serverCfg()
	cc.Identity = fake
	entry := must(w.client.Entry())
	sc.Authorize = func(p *Peer) error {
		if p.Serial != entry.Serial {
			t.Error("the forgery should copy the serial")
		}
		if p.PQKeyHash == entry.PQKeyHash || p.ClassicKeyHash == entry.ClassicKeyHash {
			t.Error("a forged key has the hash of the registered key")
		}
		return errors.New("unregistered key")
	}
	s, _ := connect(t, sc, cc)
	wantErr(t, s, "unregistered key")
}

// A client accepts only servers with pinned keys. In every case here the CA
// did certify the server for the right host, so nothing but the pins can stop it.
func TestServerPins(t *testing.T) {
	w := shared()
	server := func() *pki.Identity { return must(w.ca.IssueServer(host, w.now)) }
	client := func(accepts ...*pki.Identity) *Config {
		id := must(w.ca.IssueClient("p0", host+":9443", []string{"p0.example.test"}, pinsOf(accepts...), w.now))
		return &Config{Identity: id, Authorize: AllowAny, ServerName: host}
	}
	replaced, third := server(), server()
	renewed := must(w.ca.RenewServer(w.server, w.now.Add(time.Minute)))
	// Whoever has the CA keys can copy everything but the server's own keys.
	leaf := w.server.Pair.PQ.Leaf
	forgedPQ, forgedClassic := certify(leaf, w.ca.PQ, newPQ(), nil), certify(leaf, w.ca.Classic, newClassic(), nil)
	forged := with(w.server, forgedPQ, forgedClassic)
	// The halves of two pinned servers, joined by a new pair of certificates.
	mixed := with(w.server, w.server.Pair.PQ, certify(leaf, w.ca.Classic, replaced.Pair.Classic.PrivateKey.(crypto.Signer), nil))

	old, planned, current := client(w.server), client(w.server, replaced), client(replaced)
	unpinned := client(w.server)
	unpinned.Identity.ServerPins = nil
	for _, tc := range []struct {
		name   string
		server *pki.Identity
		client *Config
		ok     bool
	}{
		{"stolen CA keys", forged, old, false},
		{"stolen CA keys, two pins", forged, planned, false},
		{"stolen CA keys, control", forged, client(forged), true},
		{"stolen CA keys and ML-DSA server key", with(w.server, w.server.Pair.PQ, forgedClassic), old, false},
		{"stolen CA keys and P-384 server key", with(w.server, forgedPQ, w.server.Pair.Classic), old, false},
		{"replaced server, old client", replaced, old, false},
		{"replaced server, new client", replaced, current, true},
		{"old server, new client", w.server, current, false},
		{"renewed server, old client", renewed, old, true},
		{"renewed server, new client", renewed, current, false},
		{"planned change, old server", w.server, planned, true},
		{"planned change, renewed server", renewed, planned, true},
		{"planned change, new server", replaced, planned, true},
		{"planned change, third server", third, planned, false},
		{"planned change, mixed halves", mixed, planned, false},
		{"no pins", w.server, unpinned, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cc := *tc.client
			cc.Authorize = func(*Peer) error {
				if !tc.ok {
					t.Error("Authorize saw a server that is not pinned")
				}
				return nil
			}
			_, c := connect(t, &Config{Identity: tc.server, Authorize: AllowAny}, &cc)
			if !tc.ok {
				wantErr(t, c, "does not have the keys in this identity file")
			} else if c.err != nil {
				t.Fatal(c.err)
			}
		})
	}
}

// A forged server must not even learn which client connects.
func TestForgedServerSeesNoClientCertificate(t *testing.T) {
	w := shared()
	leaf := w.server.Pair.PQ.Leaf
	forged := certify(leaf, w.ca.PQ, newPQ(), nil)
	for name, tc := range map[string]struct {
		cert tls.Certificate
		seen bool
	}{"forged": {forged, false}, "control": {w.server.Pair.PQ, true}} {
		a, b := tcpPair(t)
		cfg, seen := w.serverCfg().ServerTLS(), false
		cfg.Certificates = []tls.Certificate{tc.cert}
		cfg.ClientAuth, cfg.VerifyConnection = tls.RequestClientCert, nil
		cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			seen = len(raw) > 0
			return nil
		}
		done := make(chan struct{})
		go func() { tls.Server(a, cfg).Handshake(); a.Close(); close(done) }()
		dial(t.Context(), b, w.clientCfg())
		if <-done; seen != tc.seen {
			t.Errorf("%s: client certificate seen: %v", name, seen)
		}
	}
}

func TestNoResumption(t *testing.T) {
	w := shared()
	cache := tls.NewLRUClientSessionCache(4)
	for range 2 {
		a, b := tcpPair(t)
		cfg := w.clientCfg().tlsConfig()
		cfg.ClientSessionCache, cfg.SessionTicketsDisabled, cfg.VerifyConnection = cache, false, nil
		go func() {
			s := tls.Server(a, w.serverCfg().ServerTLS())
			if s.Handshake() == nil {
				s.Write([]byte("x"))
			}
			s.CloseWrite()
		}()
		c := tls.Client(b, cfg)
		// Tickets arrive after the handshake, so the client has to read.
		if got, err := io.ReadAll(c); err != nil || string(got) != "x" {
			t.Fatal("handshake or read failed:", err)
		}
		if c.ConnectionState().DidResume {
			t.Fatal("resumed")
		}
	}
	if _, ok := cache.Get(host); ok {
		t.Fatal("server issued a session ticket")
	}
}

// The attacker has the victim's ML-DSA key and a recording of a proof that the
// victim made in an earlier session with the same certificates. Only the TLS
// exporter separates the two sessions.
func TestReplayedProof(t *testing.T) {
	w := shared()
	a, b := tcpPair(t)
	go accept(t.Context(), a, w.serverCfg())
	victim := tls.Client(b, w.clientCfg().tlsConfig())
	if err := victim.Handshake(); err != nil {
		t.Fatal(err)
	}
	cs := victim.ConnectionState()
	var recorded bytes.Buffer
	if err := w.clientCfg().sendProof(&recorded, &cs, pki.RoleClient); err != nil {
		t.Fatal(err)
	}

	for name, proofFor := range map[string]func(*tls.Conn) []byte{
		"replayed": func(*tls.Conn) []byte { return recorded.Bytes() },
		"fresh": func(c *tls.Conn) []byte { // control: same path, genuine proof
			cs, buf := c.ConnectionState(), new(bytes.Buffer)
			w.clientCfg().sendProof(buf, &cs, pki.RoleClient)
			return buf.Bytes()
		},
	} {
		a, b := tcpPair(t)
		go func() {
			c := tls.Client(b, w.clientCfg().tlsConfig())
			if c.Handshake() == nil {
				c.Write(proofFor(c))
				c.Read(make([]byte, 1))
			}
		}()
		r := accept(t.Context(), a, w.serverCfg())
		if name == "replayed" {
			wantErr(t, r, "bad signature")
		} else if r.err != nil {
			t.Fatal("control failed:", r.err)
		}
	}
}

// A malicious server sends the client's own proof back.
func TestReflectedProof(t *testing.T) {
	w := shared()
	a, b := tcpPair(t)
	go func() {
		s := tls.Server(a, w.serverCfg().ServerTLS())
		if s.Handshake() == nil {
			io.Copy(s, s)
		}
	}()
	wantErr(t, dial(t.Context(), b, w.clientCfg()), "server proof")
}

// Every input must change the signed bytes.
func TestTranscriptCoversEverything(t *testing.T) {
	w := shared()
	s, c := connect(t, w.serverCfg(), w.clientCfg())
	s2, _ := connect(t, w.serverCfg(), w.clientCfg())
	if s.err != nil || c.err != nil || s2.err != nil {
		t.Fatal(s.err, c.err, s2.err)
	}
	cs, ccs, cs2 := s.conn.ConnectionState(), c.conn.ConnectionState(), s2.conn.ConnectionState()
	srv, cli, other := w.server.Pair.PQ.Leaf, w.client.Pair.PQ.Leaf, w.ca.PQ.Leaf
	base := string(must(transcript(&cs, pki.RoleServer, srv, cli)))
	if string(must(transcript(&ccs, pki.RoleServer, srv, cli))) != base {
		t.Fatal("the two ends of one session disagree")
	}
	if want := len("okproxy dual-auth v1 classic proof") + 1 + 6 + 3*48; len(base) != want {
		t.Fatalf("transcript has %d bytes, want %d", len(base), want)
	}
	for name, m := range map[string][]byte{
		"session":     must(transcript(&cs2, pki.RoleServer, srv, cli)),
		"role":        must(transcript(&cs, pki.RoleClient, cli, srv)),
		"server cert": must(transcript(&cs, pki.RoleServer, other, cli)),
		"client cert": must(transcript(&cs, pki.RoleServer, srv, other)),
	} {
		if string(m) == base {
			t.Errorf("%s is not covered", name)
		}
	}
}

// The largest identity the CA can issue must still fit into a proof message.
func TestLargestIdentity(t *testing.T) {
	w := shared()
	var domains []string
	label := strings.Repeat("a", 63)
	for i := range pki.MaxDomains {
		d := strings.Join([]string{label, label, label, label}, ".") // 255 characters
		domains = append(domains, string(rune('a'+i%26))+string(rune('a'+i/26))+d[4:])
	}
	id := must(w.ca.IssueClient(strings.Repeat("n", 64), host+":9443", domains, pinsOf(w.server), w.now))
	cc := w.clientCfg()
	cc.Identity = id
	s, c := connect(t, w.serverCfg(), cc)
	if s.err != nil || c.err != nil {
		t.Fatal(s.err, c.err)
	}
	if len(s.peer.Domains) != pki.MaxDomains {
		t.Fatal(len(s.peer.Domains), "domains")
	}
	path := t.TempDir() + "/large.okproxy"
	if err := pki.WriteIdentity(path, id); err != nil {
		t.Fatal(err)
	}
	must(pki.LoadIdentity(path))
}

// One port serves old clients (RSA certificates, X25519MLKEM768, no ALPN) and
// new ones, and a new client can never be pushed back to the old side.
func TestSharedPortWithLegacy(t *testing.T) {
	w := shared()
	mk := func(cn string, parent *tls.Certificate) tls.Certificate {
		key := newClassic() // stands for RSA, which is slow to generate
		tm := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn}, DNSNames: []string{host},
			NotBefore: w.now.Add(-time.Minute), NotAfter: w.now.Add(time.Hour), BasicConstraintsValid: true, IsCA: parent == nil}
		self := tls.Certificate{Leaf: tm, PrivateKey: key}
		if parent == nil {
			tm.KeyUsage = x509.KeyUsageCertSign
			parent = &self
		}
		return certify(tm, *parent, key, nil)
	}
	oldCA := mk("Tunnel-CA", nil)
	oldServer, oldClient := mk("server", &oldCA), mk("d0", &oldCA)
	pool := x509.NewCertPool()
	pool.AddCert(oldCA.Leaf)
	legacy := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates: []tls.Certificate{oldServer}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
	port := func(dual bool) *tls.Config {
		return &tls.Config{MinVersion: tls.VersionTLS13, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if dual && slices.Contains(hello.SupportedProtos, ALPN) {
				return w.serverCfg().ServerTLS(), nil
			}
			return legacy, nil
		}}
	}
	serve := func(raw *spy, cfg *tls.Config) chan string {
		out := make(chan string, 1)
		go func() {
			conn := tls.Server(raw, cfg)
			if err := conn.Handshake(); err != nil {
				raw.Close()
				out <- err.Error()
				return
			}
			// A legacy session must not pass as a dual one either.
			if _, err := w.serverCfg().ServerProof(t.Context(), conn); err != nil {
				out <- err.Error()
				return
			}
			out <- "dual"
		}()
		return out
	}

	a, b := tcpPair(t)
	got := serve(a, port(true))
	old := tls.Client(b, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates: []tls.Certificate{oldClient}, RootCAs: pool, ServerName: host})
	if err := old.Handshake(); err != nil {
		t.Fatal("old client:", err)
	}
	if s := <-got; !strings.Contains(s, "key exchange X25519MLKEM768 is not allowed") {
		t.Fatal("legacy session:", s)
	}

	a, b = tcpPair(t)
	got = serve(a, port(true))
	if r := dial(t.Context(), b, w.clientCfg()); r.err != nil {
		t.Fatal("new client:", r.err)
	}
	if s := <-got; s != "dual" {
		t.Fatal("new client:", s)
	}

	a, b = tcpPair(t)
	got = serve(a, port(false))
	wantErr(t, dial(t.Context(), b, w.clientCfg()), "tls: ")
	<-got
}

func FuzzProof(f *testing.F) {
	for _, data := range badProofs {
		f.Add(data)
	}
	w := shared()
	f.Add(append(frame(`{"cert":"QUJD","sig":"QUJD"}`), "INIT"...))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		p, err := readProofMessage(r)
		if err != nil {
			return
		}
		n := int(binary.BigEndian.Uint32(data))
		if n > maxProof || len(p.Cert) == 0 || len(p.Sig) == 0 || len(data)-r.Len() != 4+n {
			t.Fatalf("accepted a bad message or read beyond it: n=%d", n)
		}
		// Nothing a fuzzer finds can be signed by our CA.
		cs := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{w.client.Pair.PQ.Leaf}}
		if _, err := w.serverCfg().verifyProof(p, cs, pki.RoleClient); err == nil {
			t.Fatal("accepted a forged proof")
		}
	})
}
