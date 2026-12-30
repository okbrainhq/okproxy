package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"maps"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type world struct {
	ca, evil       *CA
	server, client *Identity
	now            time.Time
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

var shared = sync.OnceValue(func() *world {
	now := time.Now()
	w := &world{now: now, ca: must(NewCA("okproxy", now)), evil: must(NewCA("okproxy", now))}
	w.server = must(w.ca.IssueServer("tunnel.example.test", now))
	w.client = must(w.ca.IssueClient("p0", "tunnel.example.test:9443", []string{"b.example.test", "A.example.test."}, pinsOf(w.server), now))
	return w
})

func pinsOf(servers ...*Identity) []ServerPin {
	var out []ServerPin
	for _, id := range servers {
		out = append(out, must(id.Entry()).Pin())
	}
	return out
}

func wantErr(t *testing.T, what string, err error, part string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), part) {
		t.Errorf("%s: error = %v, want one containing %q", what, err, part)
	}
}

func TestNormalizeDomain(t *testing.T) {
	for in, want := range map[string]string{
		"example.com": "example.com", "Example.COM": "example.com", " a.b ": "a.b", "a.b.": "a.b",
		"xn--bcher-kva.example": "xn--bcher-kva.example", "a-1.b": "a-1.b",
		strings.Repeat("a", 63) + ".b": strings.Repeat("a", 63) + ".b",
	} {
		if got, err := NormalizeDomain(in); err != nil || got != want {
			t.Errorf("%q = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{
		"", ".", "localhost", "*.example.com", "a..b", ".a.b", "a.b..", "-a.b", "a-.b", "a_b.c", "a b.c", "a.b:443", "[::1]",
		"a.b/c", "a.b\x00", "a\n.b", strings.Repeat("a", 64) + ".b", strings.Repeat("a.", 127) + "b.c",
		"bücher.example", "\u212Aelvin.example", "a.b\u00a0", "a\u3002b",
	} {
		if got, err := NormalizeDomain(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestSplitServer(t *testing.T) {
	for in, want := range map[string][2]string{
		"T.example.com:9443": {"t.example.com", "9443"}, "127.0.0.1:1": {"127.0.0.1", "1"},
		"[2001:DB8::1]:443": {"2001:db8::1", "443"}, "[::ffff:10.0.0.1]:443": {"10.0.0.1", "443"},
	} {
		if h, p, err := SplitServer(in); err != nil || h != want[0] || p != want[1] {
			t.Errorf("%q = %q %q %v", in, h, p, err)
		}
	}
	for _, in := range []string{"", "t.example.com", "t.example.com:", "t.example.com:0", "t.example.com:65536", "t.example.com:+1",
		"t.example.com:0443", "t.example.com:https", "2001:db8::1:443", ":443", "[fe80::1%eth0]:443", "https://t.example.com:443", "tunnel:443"} {
		if h, p, err := SplitServer(in); err == nil {
			t.Errorf("%q accepted as %q %q", in, h, p)
		}
	}
}

func TestIssue(t *testing.T) {
	w := shared()
	c, s := w.client, w.server
	if c.Name != "p0" || c.Server != "tunnel.example.test:9443" || !slices.Equal(c.Domains, []string{"a.example.test", "b.example.test"}) ||
		c.Serial != SerialHex(c.Pair.Classic.Leaf) || len(c.Serial) != 32 ||
		len(c.ServerPins) != 1 || c.ServerPins[0] != (ServerPin{KeyHash(s.Pair.PQ.Leaf), KeyHash(s.Pair.Classic.Leaf)}) {
		t.Fatalf("client %+v", c)
	}
	if s.Server != "" || s.ServerPins != nil || !slices.Equal(s.Domains, []string{"tunnel.example.test"}) {
		t.Fatalf("server %+v", s)
	}
	if d := c.NotAfter.Sub(w.now); d < 364*24*time.Hour || d > 366*24*time.Hour {
		t.Fatal("client lifetime", d)
	}
	if d := w.ca.PQ.Leaf.NotAfter.Sub(w.now); d < 5*364*24*time.Hour || d > 5*366*24*time.Hour {
		t.Fatal("CA lifetime", d)
	}
	// A leaf never outlives its CA, and an expired CA issues nothing.
	old := must(NewCA("old", w.now.AddDate(-5, 0, 3)))
	short := must(old.IssueServer("t.example.test", w.now))
	if !short.NotAfter.Equal(old.PQ.Leaf.NotAfter) {
		t.Fatal("leaf ends", short.NotAfter, "CA ends", old.PQ.Leaf.NotAfter)
	}
	_, err := must(NewCA("old", w.now.AddDate(-6, 0, 0))).IssueServer("t.example.test", w.now)
	wantErr(t, "expired CA", err, "expired")

	many := make([]string, MaxDomains+1)
	for i := range many {
		many[i] = strings.Repeat("a", i+1) + ".example.test"
	}
	for name, tc := range map[string]struct {
		name, server string
		domains      []string
	}{
		"no name": {"", "t.example.test:1", many[:1]}, "bad name": {"a/b", "t.example.test:1", many[:1]},
		"escape in name": {"a\x1b[31m", "t.example.test:1", many[:1]},
		"no server":      {"a", "", many[:1]}, "no port": {"a", "t.example.test", many[:1]},
		"no domain": {"a", "t.example.test:1", nil}, "wildcard": {"a", "t.example.test:1", []string{"*.example.test"}},
		"duplicate": {"a", "t.example.test:1", []string{"x.test", "X.test."}}, "too many": {"a", "t.example.test:1", many},
		"IP as domain": {"a", "t.example.test:1", []string{"10.0.0.1"}},
	} {
		if _, err := w.ca.IssueClient(tc.name, tc.server, tc.domains, pinsOf(w.server), w.now); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	_, err = w.ca.IssueClient("a", "t.example.test:1", many[:1], nil, w.now)
	wantErr(t, "client without pins", err, "pinned keys")
	for _, h := range []string{"", "localhost", "t.example.test:9443", "*.example.test"} {
		if _, err := w.ca.IssueServer(h, w.now); err == nil {
			t.Errorf("host %q accepted", h)
		}
	}
}

func TestRenewServer(t *testing.T) {
	w := shared()
	later := w.now.Add(300 * 24 * time.Hour)
	next := must(w.ca.RenewServer(w.server, later))
	if next.Serial == w.server.Serial || !next.NotAfter.After(w.server.NotAfter) || !slices.Equal(next.Domains, w.server.Domains) {
		t.Fatalf("renewed %+v", next)
	}
	if !slices.Equal(pinsOf(next), pinsOf(w.server)) {
		t.Fatal("the keys changed")
	}
	// It is a complete identity, also when the old one has expired already.
	must(ParseIdentity(must(encodeIdentity(next))))
	must(w.ca.RenewServer(w.server, w.server.NotAfter.Add(time.Hour)))

	for name, id := range map[string]*Identity{"client": w.client, "other CA": must(w.evil.IssueServer("tunnel.example.test", w.now))} {
		_, err := w.ca.RenewServer(id, w.now)
		wantErr(t, name, err, "not a server identity of this CA")
	}
}

// certify signs an edited copy of a certificate.
func certify(from *x509.Certificate, ca tls.Certificate, key crypto.Signer, edit func(*x509.Certificate)) tls.Certificate {
	tmpl := *from
	tmpl.ExtraExtensions, tmpl.SignatureAlgorithm, tmpl.AuthorityKeyId = nil, 0, nil
	if edit != nil {
		edit(&tmpl)
	}
	return must(sign(&tmpl, ca.Leaf, key, ca.PrivateKey.(crypto.Signer)))
}

// bothHalves applies the same edit to both halves, so that only the profile
// check can notice it.
func (w *world) bothHalves(from *Identity, edit func(*x509.Certificate)) *Pair {
	pq, classic, err := newKeys()
	if err != nil {
		panic(err)
	}
	return &Pair{certify(from.Pair.PQ.Leaf, w.ca.PQ, pq, edit), certify(from.Pair.PQ.Leaf, w.ca.Classic, classic, edit)}
}

func TestVerifyPairProfile(t *testing.T) {
	w := shared()
	trust := w.ca.Trust()
	verify := func(p *Pair, role string) error {
		_, err := trust.VerifyPair(p.PQ.Leaf, p.Classic.Leaf, role, w.now)
		return err
	}
	if err := verify(w.bothHalves(w.client, nil), RoleClient); err != nil {
		t.Fatal("control failed:", err)
	}
	for name, tc := range map[string]struct {
		msg  string
		edit func(*x509.Certificate)
	}{
		"CA leaf":              {"end-entity", func(c *x509.Certificate) { c.IsCA = true }},
		"no basic constraints": {"end-entity", func(c *x509.Certificate) { c.BasicConstraintsValid = false }},
		"extra key usage":      {"wrong key usage", func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCertSign }},
		"no key usage":         {"wrong key usage", func(c *x509.Certificate) { c.KeyUsage = 0 }},
		"no EKU":               {"not a client certificate", func(c *x509.Certificate) { c.ExtKeyUsage = nil }},
		"any EKU":              {"not a client certificate", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }},
		"two EKUs": {"not a client certificate", func(c *x509.Certificate) {
			c.ExtKeyUsage = append(slices.Clone(c.ExtKeyUsage), x509.ExtKeyUsageServerAuth)
		}},
		"unknown EKU": {"not a client certificate", func(c *x509.Certificate) { c.UnknownExtKeyUsage = append(c.UnknownExtKeyUsage, []int{1, 2, 3}) }},
		"long serial": {"serial", func(c *x509.Certificate) { c.SerialNumber = new(big.Int).Lsh(big.NewInt(1), 130) }},
		"extra subject field": {"subject", func(c *x509.Certificate) {
			c.RawSubject, c.Subject = nil, pkix.Name{CommonName: "p0", Organization: []string{"x"}}
		}},
		"bad name":        {"invalid name", func(c *x509.Certificate) { c.RawSubject, c.Subject = nil, pkix.Name{CommonName: "p 0"} }},
		"email name":      {"unexpected kind", func(c *x509.Certificate) { c.EmailAddresses = []string{"a@b.test"} }},
		"URI name":        {"unexpected kind", func(c *x509.Certificate) { c.URIs = []*url.URL{{Scheme: "https", Host: "a.test"}} }},
		"IP name":         {"normal form", func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv4(1, 2, 3, 4)} }},
		"no domain":       {"domains", func(c *x509.Certificate) { c.DNSNames = nil }},
		"wildcard":        {"normal form", func(c *x509.Certificate) { c.DNSNames = []string{"*.example.test"} }},
		"upper case":      {"normal form", func(c *x509.Certificate) { c.DNSNames = []string{"A.example.test"} }},
		"unsorted":        {"not sorted", func(c *x509.Certificate) { c.DNSNames = []string{"b.example.test", "a.example.test"} }},
		"repeated domain": {"duplicate", func(c *x509.Certificate) { c.DNSNames = []string{"a.example.test", "a.example.test"} }},
		"outlives CA":     {"exceeds the CA", func(c *x509.Certificate) { c.NotAfter = w.ca.PQ.Leaf.NotAfter.Add(time.Second) }},
		"older than CA":   {"exceeds the CA", func(c *x509.Certificate) { c.NotBefore = w.ca.PQ.Leaf.NotBefore.Add(-time.Second) }},
		"expired":         {"expired", func(c *x509.Certificate) { c.NotAfter = w.now.Add(-time.Second) }},
	} {
		wantErr(t, name, verify(w.bothHalves(w.client, tc.edit), RoleClient), tc.msg)
	}
	wantErr(t, "two server hosts", verify(w.bothHalves(w.server, func(c *x509.Certificate) {
		c.DNSNames = append(slices.Clone(c.DNSNames), "u.example.test")
	}), RoleServer), "exactly one host")
	wantErr(t, "client as server", verify(w.client.Pair, RoleServer), "incompatible key usage")
	wantErr(t, "server as client", verify(w.server.Pair, RoleClient), "incompatible key usage")
	if err := verify(w.server.Pair, "admin"); err == nil {
		t.Error("unknown role accepted")
	}

	// Each half has to have exactly its own algorithm and its own CA.
	pq, classic := w.client.Pair.PQ, w.client.Pair.Classic
	p256 := certify(classic.Leaf, w.ca.Classic, must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)), nil)
	pq65 := certify(pq.Leaf, w.ca.PQ, must(mldsa.GenerateKey(mldsa.MLDSA65())), nil)
	crossed := certify(classic.Leaf, w.ca.PQ, classic.PrivateKey.(crypto.Signer), nil)
	for name, tc := range map[string]struct {
		p   *Pair
		msg string
	}{
		"swapped halves": {&Pair{classic, pq}, "not an ML-DSA-87"}, "two ML-DSA halves": {&Pair{pq, pq}, "not a P-384"},
		"ML-DSA-65": {&Pair{pq65, classic}, "not an ML-DSA-87"}, "P-256": {&Pair{pq, p256}, "not a P-384"},
		"P-384 key signed by the ML-DSA CA": {&Pair{pq, crossed}, "not a P-384"},
		"ML-DSA half from another CA":       {&Pair{certify(pq.Leaf, w.evil.PQ, pq.PrivateKey.(crypto.Signer), nil), classic}, "ML-DSA certificate: x509"},
		"P-384 half from another CA":        {&Pair{pq, certify(pq.Leaf, w.evil.Classic, classic.PrivateKey.(crypto.Signer), nil)}, "P-384 certificate: x509"},
	} {
		wantErr(t, name, verify(tc.p, RoleClient), tc.msg)
	}
}

func TestSamePair(t *testing.T) {
	w := shared()
	base := w.client.Pair.PQ.Leaf
	variant := func(edit func(*x509.Certificate)) *x509.Certificate {
		return certify(base, w.ca.Classic, must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader)), edit).Leaf
	}
	if err := samePair(base, variant(nil)); err != nil {
		t.Fatal("control failed:", err)
	}
	for name, edit := range map[string]func(*x509.Certificate){
		"serial":     func(c *x509.Certificate) { c.SerialNumber = newSerial() },
		"subject":    func(c *x509.Certificate) { c.RawSubject, c.Subject = nil, pkix.Name{CommonName: "p1"} },
		"domains":    func(c *x509.Certificate) { c.DNSNames = append([]string{"0.example.test"}, c.DNSNames...) },
		"no SAN":     func(c *x509.Certificate) { c.DNSNames = nil },
		"usage":      func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} },
		"key usage":  func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageKeyAgreement },
		"not before": func(c *x509.Certificate) { c.NotBefore = c.NotBefore.Add(time.Second) },
		"not after":  func(c *x509.Certificate) { c.NotAfter = c.NotAfter.Add(-time.Second) },
	} {
		if samePair(base, variant(edit)) == nil {
			t.Errorf("different %s accepted", name)
		}
	}
}

func TestNewTrust(t *testing.T) {
	w := shared()
	root := func(edit func(*x509.Certificate)) *x509.Certificate {
		return certify(w.ca.Classic.Leaf, w.ca.Classic, w.ca.Classic.PrivateKey.(crypto.Signer), edit).Leaf
	}
	if _, err := NewTrust(w.ca.PQ.Leaf, root(nil)); err != nil {
		t.Fatal("control failed:", err)
	}
	for name, p := range map[string][2]*x509.Certificate{
		"swapped": {w.ca.Classic.Leaf, w.ca.PQ.Leaf}, "leaf as classic root": {w.ca.PQ.Leaf, w.client.Pair.Classic.Leaf},
		"leaf as PQ root": {w.client.Pair.PQ.Leaf, w.ca.Classic.Leaf},
		"no cert sign":    {w.ca.PQ.Leaf, root(func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCRLSign })},
		"path length":     {w.ca.PQ.Leaf, root(func(c *x509.Certificate) { c.MaxPathLenZero, c.MaxPathLen = false, 1 })},
		"not self-signed": {w.ca.PQ.Leaf, certify(w.ca.Classic.Leaf, w.evil.Classic, w.ca.Classic.PrivateKey.(crypto.Signer), nil).Leaf},
	} {
		if _, err := NewTrust(p[0], p[1]); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestIdentityRoundTrip(t *testing.T) {
	w := shared()
	expired := must(must(NewCA("old", w.now.AddDate(-2, 0, 0))).IssueServer("10.1.2.3", w.now.AddDate(-1, -6, 0)))
	next := must(w.ca.IssueServer("tunnel.example.test", w.now))
	twoPins := must(w.ca.IssueClient("p0", "tunnel.example.test:9443", []string{"a.example.test"}, pinsOf(w.server, next), w.now))
	for _, id := range []*Identity{w.client, w.server, expired, twoPins} {
		path := filepath.Join(t.TempDir(), "x.okproxy")
		if err := WriteIdentity(path, id); err != nil {
			t.Fatal(err)
		}
		if m := must(os.Stat(path)).Mode(); m != 0o600 {
			t.Fatalf("mode %v", m)
		}
		got := must(LoadIdentity(path))
		if got.Name != id.Name || got.Serial != id.Serial || got.Server != id.Server || !slices.Equal(got.Domains, id.Domains) ||
			!got.NotAfter.Equal(id.NotAfter) || !slices.Equal(got.ServerPins, id.ServerPins) || !got.Trust.PQRoot.Equal(id.Trust.PQRoot) || !got.Trust.ClassicRoot.Equal(id.Trust.ClassicRoot) {
			t.Fatalf("got %+v, want %+v", got, id)
		}
		if !bytes.Equal(must(encodeIdentity(got)), must(os.ReadFile(path))) {
			t.Fatal("encoding is not stable")
		}
		a, b := must(id.Entry()), must(got.Entry())
		if a.Pin() != b.Pin() || a.PQKeyHash == a.ClassicKeyHash || !slices.Equal(b.ServerPins, id.ServerPins) {
			t.Fatal("key hashes")
		}
	}
	mixed := *w.client
	mixed.Trust = w.evil.Trust()
	if err := WriteIdentity(filepath.Join(t.TempDir(), "x"), &mixed); err == nil {
		t.Fatal("wrote an identity that cannot be loaded")
	}
}

// identityWith returns an edited identity file.
func identityWith(id *Identity, edit func(*identityFile)) []byte {
	f := identityFile{1, id.Server, encodePins(id.ServerPins), must(encodeHalf(id.Pair.PQ)), must(encodeHalf(id.Pair.Classic)), id.Trust.PQRoot.Raw, id.Trust.ClassicRoot.Raw}
	edit(&f)
	return must(json.Marshal(f))
}

func TestParseIdentityRejects(t *testing.T) {
	w := shared()
	good := must(encodeIdentity(w.client))
	other := must(w.ca.IssueClient("p1", "t.example.test:1", []string{"p1.example.test"}, pinsOf(w.server), w.now))
	reissued := must(w.ca.IssueClient("p0", "t.example.test:1", w.client.Domains, pinsOf(w.server), w.now))
	rename := func(old, new string) []byte { return bytes.Replace(good, []byte(old), []byte(new), 1) }
	edit := func(e func(*identityFile)) []byte { return identityWith(w.client, e) }
	leafOf := func(p *Pair) func(*identityFile) {
		return func(f *identityFile) { f.PQ, f.Classic = must(encodeHalf(p.PQ)), must(encodeHalf(p.Classic)) }
	}
	pin := func(pq, classic string) pinFile { return pinFile{strings.Repeat(pq, 96), strings.Repeat(classic, 96)} }
	for _, data := range [][]byte{edit(func(*identityFile) {}), identityWith(w.server, func(*identityFile) {}),
		edit(func(f *identityFile) { f.ServerKeys = append(f.ServerKeys, pin("a", "b")) })} {
		if _, err := ParseIdentity(data); err != nil {
			t.Fatal("control failed:", err)
		}
	}
	cases := map[string][]byte{
		"empty":            nil,
		"null":             []byte("null"),
		"array":            []byte("[]"),
		"PEM":              pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: w.client.Pair.PQ.Leaf.Raw}),
		"truncated":        good[:len(good)/2],
		"trailing data":    append(slices.Clone(good), "{}"...),
		"trailing text":    append(slices.Clone(good), "x"...),
		"too large":        append(slices.Clone(good), bytes.Repeat([]byte(" "), maxIdentitySize)...),
		"other version":    rename(`"okproxyIdentity": 1`, `"okproxyIdentity": 2`),
		"no version":       rename(`"okproxyIdentity": 1,`, ``),
		"unknown field":    rename(`"server"`, `"note": "", "server"`),
		"duplicate field":  rename(`"server"`, `"server": "", "server"`),
		"other case":       rename(`"server"`, `"Server"`),
		"no server":        edit(func(f *identityFile) { f.Server = "" }),
		"server, no port":  edit(func(f *identityFile) { f.Server = "tunnel.example.test" }),
		"server, raw form": edit(func(f *identityFile) { f.Server = "Tunnel.example.test:9443" }),
		"swapped halves":   edit(func(f *identityFile) { f.PQ, f.Classic = f.Classic, f.PQ }),
		"swapped keys":     edit(func(f *identityFile) { f.PQ.Key, f.Classic.Key = f.Classic.Key, f.PQ.Key }),
		"swapped roots":    edit(func(f *identityFile) { f.PQRoot, f.ClassicRoot = f.ClassicRoot, f.PQRoot }),
		"missing root":     edit(func(f *identityFile) { f.ClassicRoot = nil }),
		"missing key":      edit(func(f *identityFile) { f.PQ.Key = nil }),
		"wrong PQ key":     edit(func(f *identityFile) { f.PQ.Key = must(encodeHalf(other.Pair.PQ)).Key }),
		"wrong classic key": edit(func(f *identityFile) {
			f.Classic.Key = must(encodeHalf(other.Pair.Classic)).Key
		}),
		"other PQ half":      edit(func(f *identityFile) { f.PQ = must(encodeHalf(other.Pair.PQ)) }),
		"other classic half": edit(func(f *identityFile) { f.Classic = must(encodeHalf(other.Pair.Classic)) }),
		"two issuances":      edit(func(f *identityFile) { f.Classic = must(encodeHalf(reissued.Pair.Classic)) }),
		"other PQ root":      edit(func(f *identityFile) { f.PQRoot = w.evil.PQ.Leaf.Raw }),
		"other classic root": edit(func(f *identityFile) { f.ClassicRoot = w.evil.Classic.Leaf.Raw }),
		"leaf as root":       edit(func(f *identityFile) { f.PQRoot = f.PQ.Cert }),
		"CA as leaf": edit(func(f *identityFile) {
			f.PQ, f.Classic = must(encodeHalf(w.ca.PQ)), must(encodeHalf(w.ca.Classic))
		}),
		"server pair with an address": edit(leafOf(w.server.Pair)),
		"no pins":                     edit(func(f *identityFile) { f.ServerKeys = nil }),
		"pins missing":                bytes.Replace(good, []byte(`"serverKeys"`), []byte(`"serverkeys"`), 1),
		"three pins":                  edit(func(f *identityFile) { f.ServerKeys = append(f.ServerKeys, pin("a", "b"), pin("c", "d")) }),
		"same pin twice":              edit(func(f *identityFile) { f.ServerKeys = append(f.ServerKeys, f.ServerKeys[0]) }),
		"pins share the ML-DSA key":   edit(func(f *identityFile) { f.ServerKeys = []pinFile{pin("a", "b"), pin("a", "c")} }),
		"pins share the P-384 key":    edit(func(f *identityFile) { f.ServerKeys = []pinFile{pin("a", "c"), pin("b", "c")} }),
		"zero ML-DSA pin":             edit(func(f *identityFile) { f.ServerKeys[0].PQ = pin("0", "0").PQ }),
		"zero P-384 pin":              edit(func(f *identityFile) { f.ServerKeys[0].Classic = pin("0", "0").PQ }),
		"half a pin":                  edit(func(f *identityFile) { f.ServerKeys[0].Classic = "" }),
		"short pin":                   edit(func(f *identityFile) { f.ServerKeys[0].PQ = f.ServerKeys[0].PQ[2:] }),
		"long pin":                    edit(func(f *identityFile) { f.ServerKeys[0].PQ += "00" }),
		"pin is not hex":              edit(func(f *identityFile) { f.ServerKeys[0].PQ = pin("x", "0").PQ }),
		"server with pins": identityWith(w.server, func(f *identityFile) {
			f.ServerKeys = encodePins(w.client.ServerPins)
		}),
		"CA flag": edit(leafOf(w.bothHalves(w.client, func(c *x509.Certificate) { c.IsCA = true }))),
		"both roles": edit(leafOf(w.bothHalves(w.client, func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
		}))),
		"outlives CA": edit(leafOf(w.bothHalves(w.client, func(c *x509.Certificate) { c.NotAfter = w.now.AddDate(6, 0, 0) }))),
		"different expiry": edit(func(f *identityFile) {
			f.Classic = must(encodeHalf(certify(w.client.Pair.Classic.Leaf, w.ca.Classic, w.client.Pair.Classic.PrivateKey.(crypto.Signer),
				func(c *x509.Certificate) { c.NotAfter = c.NotAfter.Add(-time.Hour) })))
		}),
	}
	secrets := [][]byte{must(encodeHalf(w.client.Pair.PQ)).Key, must(encodeHalf(w.client.Pair.Classic)).Key}
	for name, data := range cases {
		id, err := ParseIdentity(data)
		if err == nil || id != nil {
			t.Errorf("%s: accepted (%v)", name, err)
			continue
		}
		for _, s := range secrets {
			if strings.Contains(err.Error(), base64.StdEncoding.EncodeToString(s)[:24]) {
				t.Errorf("%s: the error contains key material", name)
			}
		}
	}
}

func TestSecretFilePermissions(t *testing.T) {
	w := shared()
	dir := t.TempDir()
	path := filepath.Join(dir, "client.okproxy")
	if err := WriteIdentity(path, w.client); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o640, 0o620, 0o604, 0o602, 0o610, 0o644} {
		os.Chmod(path, mode)
		_, err := LoadIdentity(path)
		wantErr(t, mode.String(), err, "too open")
	}
	for _, mode := range []os.FileMode{0o600, 0o400} {
		os.Chmod(path, mode)
		if _, err := LoadIdentity(path); err != nil {
			t.Errorf("mode %v: %v", mode, err)
		}
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentity(link); err == nil {
		t.Error("symlink accepted")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadIdentity(fifo) // must not hang either
	wantErr(t, "named pipe", err, "regular file")
	_, err = LoadIdentity(dir)
	wantErr(t, "directory", err, "regular file")
	if os.Geteuid() != 0 {
		_, err = ReadSecret("/etc/passwd", 1<<20)
		wantErr(t, "file of another user", err, "owned by this user")
	}
	_, err = ReadSecret(path, 100)
	wantErr(t, "size limit", err, "larger than")

	// Replacing a file that was too open must not keep its mode, a symlink is
	// replaced and not followed, and no temporary file stays behind.
	os.Chmod(path, 0o666)
	for _, p := range []string{path, link} {
		if err := WriteIdentity(p, w.server); err != nil {
			t.Fatal(err)
		}
		if st := must(os.Lstat(p)); st.Mode() != 0o600 {
			t.Errorf("%s has mode %v", p, st.Mode())
		}
	}
	if left := must(filepath.Glob(filepath.Join(dir, ".okproxy-*"))); len(left) != 0 {
		t.Error("left behind:", left)
	}
	if err := WriteIdentity(filepath.Join(dir, "missing", "x"), w.client); err == nil {
		t.Error("wrote into a missing directory")
	}
}

func TestSealedCA(t *testing.T) {
	t.Parallel()
	w := shared()
	const pass = "correct horse battery staple"
	if _, err := SealCA(w.ca, ""); err == nil {
		t.Fatal("empty passphrase accepted")
	}
	if _, err := SealCA(w.ca, "only 15 letters"); err == nil {
		t.Fatal("short passphrase accepted")
	}
	sealed := must(SealCA(w.ca, pass))
	ca := must(OpenCA(sealed, pass))
	if !ca.PQ.Leaf.Equal(w.ca.PQ.Leaf) || !ca.Classic.Leaf.Equal(w.ca.Classic.Leaf) {
		t.Fatal("CA changed")
	}
	must(ca.IssueServer("t.example.test", w.now)) // the keys work
	b, _ := pem.Decode(sealed)
	for _, h := range []tls.Certificate{w.ca.PQ, w.ca.Classic} {
		if bytes.Contains(b.Bytes, must(encodeHalf(h)).Key) || bytes.Contains(b.Bytes, h.Leaf.Raw[:64]) {
			t.Fatal("contents are readable")
		}
	}

	// Each of these runs the slow key derivation.
	var wg sync.WaitGroup
	wg.Go(func() {
		if bytes.Equal(sealed, must(SealCA(w.ca, pass))) {
			t.Error("salt and nonce are not random")
		}
	})
	wg.Go(func() {
		_, err := OpenCA(sealed, "")
		wantErr(t, "empty passphrase", err, "wrong passphrase")
	})
	wg.Go(func() {
		_, err := OpenCA(sealed, pass+"x")
		wantErr(t, "wrong passphrase", err, "wrong passphrase")
	})
	for name, i := range map[string]int{"salt": 0, "nonce": saltLen, "ciphertext": saltLen + 12 + 100, "tag": len(b.Bytes) - 1} {
		c := *b
		c.Bytes = slices.Clone(b.Bytes)
		c.Bytes[i] ^= 1
		wg.Go(func() {
			_, err := OpenCA(pem.EncodeToMemory(&c), pass)
			wantErr(t, name, err, "wrong passphrase or damaged")
		})
	}
	wg.Wait()

	// Everything else is refused before the key derivation.
	header := func(edit func(map[string]string)) []byte {
		c := *b
		c.Headers = maps.Clone(b.Headers)
		edit(c.Headers)
		return pem.EncodeToMemory(&c)
	}
	block := func(edit func(*pem.Block)) []byte {
		c := *b
		edit(&c)
		return pem.EncodeToMemory(&c)
	}
	for name, data := range map[string][]byte{
		"empty":            nil,
		"other type":       block(func(b *pem.Block) { b.Type = "PRIVATE KEY" }),
		"fewer rounds":     header(func(h map[string]string) { h["Kdf"] = "pbkdf2-hmac-sha512:1" }),
		"more rounds":      header(func(h map[string]string) { h["Kdf"] = "pbkdf2-hmac-sha512:1000000000" }),
		"other version":    header(func(h map[string]string) { h["Version"] = "2" }),
		"other cipher":     header(func(h map[string]string) { h["Cipher"] = "none" }),
		"extra header":     header(func(h map[string]string) { h["Comment"] = "x" }),
		"missing header":   header(func(h map[string]string) { delete(h, "Cipher") }),
		"no header":        block(func(b *pem.Block) { b.Headers = nil }),
		"salt only":        block(func(b *pem.Block) { b.Bytes = b.Bytes[:saltLen] }),
		"text before":      append([]byte("x\n"), sealed...),
		"text after":       append(slices.Clone(sealed), "x\n"...),
		"newline after":    append(slices.Clone(sealed), '\n'),
		"second block":     append(slices.Clone(sealed), sealed...),
		"header spacing":   bytes.Replace(sealed, []byte("Version: 1"), []byte("Version:  1"), 1),
		"CRLF":             bytes.ReplaceAll(sealed, []byte("\n"), []byte("\r\n")),
		"truncated":        sealed[:len(sealed)/2],
		"far too large":    append(slices.Clone(sealed), make([]byte, maxSealedSize)...),
		"an identity file": must(encodeIdentity(w.client)),
		"unencrypted CA":   must(EncodeUnencryptedCA(w.ca)),
	} {
		_, err := OpenCA(data, pass)
		wantErr(t, name, err, "not an okproxy CA file")
	}

	// The header is authenticated by the cipher as well, not only compared.
	salt := b.Bytes[:saltLen]
	aead := must(sealedCipher(pass, salt))
	if _, err := aead.Open(nil, nil, b.Bytes[saltLen:], sealedAAD(salt)); err != nil {
		t.Fatal("control failed:", err)
	}
	if _, err := aead.Open(nil, nil, b.Bytes[saltLen:], salt); err == nil {
		t.Error("the header is not authenticated")
	}
	for _, part := range []string{sealedType, "Version: 1", "pbkdf2-hmac-sha512:1000000", "aes-256-gcm", base64.StdEncoding.EncodeToString(salt)} {
		if !bytes.Contains(sealedAAD(salt), []byte(part)) {
			t.Errorf("%q is not authenticated", part)
		}
	}
	if !strings.HasSuffix(sealedHeader["Kdf"], ":1000000") || kdfRounds != 1_000_000 {
		t.Error("the header does not state the real number of rounds")
	}
}

func TestUnencryptedCA(t *testing.T) {
	t.Parallel()
	w := shared()
	plain := must(EncodeUnencryptedCA(w.ca))
	if !IsUnencryptedCA(plain) {
		t.Fatal("IsUnencryptedCA returned false")
	}
	if IsSealedCA(plain) {
		t.Fatal("IsSealedCA returned true for unencrypted CA")
	}
	ca := must(OpenUnencryptedCA(plain))
	if !ca.PQ.Leaf.Equal(w.ca.PQ.Leaf) || !ca.Classic.Leaf.Equal(w.ca.Classic.Leaf) {
		t.Fatal("CA changed")
	}
	must(ca.IssueServer("t.example.test", w.now))

	b, _ := pem.Decode(plain)
	header := func(edit func(map[string]string)) []byte {
		c := *b
		c.Headers = maps.Clone(b.Headers)
		edit(c.Headers)
		return pem.EncodeToMemory(&c)
	}
	block := func(edit func(*pem.Block)) []byte {
		c := *b
		edit(&c)
		return pem.EncodeToMemory(&c)
	}
	wrap := func(raw []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: plainType, Headers: plainHeader, Bytes: raw})
	}
	editCA := func(edit func(*caFile)) []byte {
		f := caFile{1, must(encodeHalf(w.ca.PQ)), must(encodeHalf(w.ca.Classic))}
		edit(&f)
		return wrap(must(json.Marshal(f)))
	}
	rename := func(old, new string) []byte {
		return wrap(bytes.Replace(b.Bytes, []byte(old), []byte(new), 1))
	}

	// Outer PEM strictness.
	for name, data := range map[string][]byte{
		"empty":            nil,
		"other type":       block(func(b *pem.Block) { b.Type = "PRIVATE KEY" }),
		"sealed type":      block(func(b *pem.Block) { b.Type = sealedType }),
		"other version":    header(func(h map[string]string) { h["Version"] = "2" }),
		"extra header":     header(func(h map[string]string) { h["Comment"] = "x" }),
		"missing header":   header(func(h map[string]string) { delete(h, "Version") }),
		"no header":        block(func(b *pem.Block) { b.Headers = nil }),
		"empty bytes":      block(func(b *pem.Block) { b.Bytes = nil }),
		"text before":      append([]byte("x\n"), plain...),
		"text after":       append(slices.Clone(plain), "x\n"...),
		"newline after":    append(slices.Clone(plain), '\n'),
		"second block":     append(slices.Clone(plain), plain...),
		"header spacing":   bytes.Replace(plain, []byte("Version: 1"), []byte("Version:  1"), 1),
		"CRLF":             bytes.ReplaceAll(plain, []byte("\n"), []byte("\r\n")),
		"truncated":        plain[:len(plain)/2],
		"far too large":    append(slices.Clone(plain), make([]byte, maxSealedSize)...),
		"oversized block":  wrap(bytes.Repeat([]byte(" "), maxSealedSize)),
		"an identity file": must(encodeIdentity(w.client)),
		"a sealed CA":      must(SealCA(w.ca, "correct horse battery staple")),
	} {
		_, err := OpenUnencryptedCA(data)
		wantErr(t, name, err, "not an okproxy CA file")
	}

	// Inner JSON and NewTrust strictness.
	secrets := [][]byte{must(encodeHalf(w.ca.PQ)).Key, must(encodeHalf(w.ca.Classic)).Key}
	for name, data := range map[string][]byte{
		"not json":      wrap([]byte("not json")),
		"empty object":  wrap([]byte("{}")),
		"array":         wrap([]byte("[]")),
		"other version": rename(`"okproxyCA":1`, `"okproxyCA":2`),
		"unknown field": rename(`"okproxyCA":1`, `"okproxyCA":1,"extra":true`),
		"dup field":     rename(`"okproxyCA":1`, `"okproxyCA":1,"okproxyCA":1`),
		"wrong case":    rename(`"pq"`, `"PQ"`),
		"trailing json": wrap(append(slices.Clone(b.Bytes), "{}"...)),
		"swapped halves": editCA(func(f *caFile) {
			f.PQ, f.Classic = f.Classic, f.PQ
		}),
		"swapped keys": editCA(func(f *caFile) {
			f.PQ.Key, f.Classic.Key = f.Classic.Key, f.PQ.Key
		}),
		"mismatched key": editCA(func(f *caFile) {
			f.PQ.Key = must(encodeHalf(w.evil.PQ)).Key
		}),
		"leaf as CA": editCA(func(f *caFile) {
			f.PQ, f.Classic = must(encodeHalf(w.client.Pair.PQ)), must(encodeHalf(w.client.Pair.Classic))
		}),
		"not self-signed": editCA(func(f *caFile) {
			nonSelf := certify(w.ca.Classic.Leaf, w.evil.Classic, w.ca.Classic.PrivateKey.(crypto.Signer), nil)
			f.Classic = must(encodeHalf(nonSelf))
		}),
		"damaged cert": editCA(func(f *caFile) {
			f.PQ.Cert = []byte("bad")
		}),
		"damaged key": editCA(func(f *caFile) {
			f.Classic.Key = []byte("bad")
		}),
	} {
		got, err := OpenUnencryptedCA(data)
		if err == nil || got != nil {
			t.Errorf("%s: accepted (%v)", name, err)
			continue
		}
		for _, s := range secrets {
			if strings.Contains(err.Error(), base64.StdEncoding.EncodeToString(s)[:24]) {
				t.Errorf("%s: error contains key material", name)
			}
		}
	}
}

func FuzzParseIdentity(f *testing.F) {
	w := shared()
	f.Add(must(encodeIdentity(w.client)))
	f.Add(must(encodeIdentity(w.server)))
	f.Add(identityWith(w.client, func(f *identityFile) { f.PQ, f.Classic = f.Classic, f.PQ }))
	f.Add(identityWith(w.client, func(f *identityFile) { f.ServerKeys = append(f.ServerKeys, f.ServerKeys[0]) }))
	f.Add([]byte(`{"okproxyIdentity":1,"server":"","serverKeys":[],"pq":{"cert":"","key":""},"classic":null,"pqRoot":"","classicRoot":""}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		id, err := ParseIdentity(data)
		if err != nil {
			if id != nil {
				t.Fatal("identity returned with an error")
			}
			return
		}
		if (id.Server == "") != (len(id.ServerPins) == 0) {
			t.Fatal("accepted a client without pins or a server with pins")
		}
		again, err := ParseIdentity(must(encodeIdentity(id)))
		if err != nil || again.Serial != id.Serial || again.Server != id.Server || !slices.Equal(again.ServerPins, id.ServerPins) {
			t.Fatal("accepted an identity that does not survive a round trip:", err)
		}
	})
}
