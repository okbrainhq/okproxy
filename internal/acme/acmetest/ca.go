// Package acmetest is an in-process ACME CA for tests. It is deliberately
// strict: it verifies every JWS, spends every nonce once and fetches HTTP-01
// challenges itself, so a client that passes here follows RFC 8555.
package acmetest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var b64 = base64.RawURLEncoding

// CA is the fake authority. Change the exported fields only through Set while
// requests may be running.
type CA struct {
	Server *httptest.Server
	Roots  *x509.CertPool // verifies the issued certificates

	mu sync.Mutex
	Options
	nonces   map[string]bool
	accounts map[string]*ecdsa.PublicKey // account URL to key
	orders   []*order
	stats    Stats

	rootKey, interKey *ecdsa.PrivateKey
	root, inter       *x509.Certificate
}

// Options are the CA's behaviour and its faults.
type Options struct {
	ChallengeAddr string           // where "port 80" of every domain is
	Now           func() time.Time // defaults to time.Now
	Lifetime      time.Duration    // of leaf certificates; default 90 days

	BadNonces       int           // reject this many requests with badNonce
	RateLimit       bool          // refuse new orders with rateLimited
	RetryAfter      time.Duration // sent with rateLimited and while processing
	ProcessingPolls int           // order polls answered "processing" after finalize
	FailPolls       int           // order polls answered 503
	Down            bool          // everything answers 503
	ReuseAuthz      bool          // new orders are already authorized

	BeforeValidate func(domain string)                           // runs before the challenge is fetched
	Leaf           func(*x509.Certificate)                       // edits the leaf before signing
	Chain          func([]byte) []byte                           // edits the PEM chain
	Reply          func(http.ResponseWriter, *http.Request) bool // true = replied itself
}

// Stats counts what reached the CA.
type Stats struct {
	Requests, Accounts, Orders, Validations, Issued, BadNonces int
	Contacts                                                   []string
}

type order struct {
	account, domain, token   string
	authz, challenge, status string // authz and challenge are statuses
	problem                  map[string]any
	pollsLeft                int
	chain                    []byte
}

// New starts a CA that is closed with the test.
func New(t testing.TB) *CA {
	t.Helper()
	ca := &CA{nonces: map[string]bool{}, accounts: map[string]*ecdsa.PublicKey{}, Roots: x509.NewCertPool()}
	ca.rootKey, ca.interKey = newKey(t), newKey(t)
	now := time.Now()
	authority := func(name string, serial int64) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(10, 0, 0),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
	}
	root := authority("Fake Root", 1)
	ca.root = sign(t, root, root, &ca.rootKey.PublicKey, ca.rootKey)
	ca.inter = sign(t, authority("Fake Intermediate", 2), ca.root, &ca.interKey.PublicKey, ca.rootKey)
	ca.Roots.AddCert(ca.root)
	ca.Server = httptest.NewTLSServer(http.HandlerFunc(ca.serve))
	t.Cleanup(ca.Server.Close)
	return ca
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func sign(t testing.TB, tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, key *ecdsa.PrivateKey) *x509.Certificate {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// DirectoryURL is the client's entry point.
func (ca *CA) DirectoryURL() string { return ca.Server.URL + "/directory" }

// Set changes options safely.
func (ca *CA) Set(change func(*Options)) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	change(&ca.Options)
}

// Stats returns a snapshot of the counters.
func (ca *CA) Stats() Stats {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	s := ca.stats
	s.Contacts = slices.Clone(s.Contacts)
	return s
}

// ForgetAccounts drops all accounts, as if the CA had lost them.
func (ca *CA) ForgetAccounts() {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	clear(ca.accounts)
}

func (ca *CA) now() time.Time {
	if ca.Now != nil {
		return ca.Now()
	}
	return time.Now()
}

// Issue makes a PEM chain for pub outside the protocol, for example to prepare
// stored certificates.
func (ca *CA) Issue(domain string, pub any, notBefore time.Time, lifetime time.Duration) []byte {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return ca.issue(domain, pub, notBefore, lifetime)
}

func (ca *CA) issue(domain string, pub any, notBefore time.Time, lifetime time.Duration) []byte {
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	leaf := &x509.Certificate{
		SerialNumber: serial, DNSNames: []string{domain},
		NotBefore: notBefore, NotAfter: notBefore.Add(lifetime),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ca.Leaf != nil {
		ca.Leaf(leaf)
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca.inter, pub, ca.interKey)
	if err != nil {
		panic(err)
	}
	var chain bytes.Buffer
	pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: ca.inter.Raw})
	if ca.Chain != nil {
		return ca.Chain(chain.Bytes())
	}
	return chain.Bytes()
}

// problem is panicked by handlers and written by serve.
type problem struct {
	status       int
	kind, detail string
}

func fail(status int, kind, format string, args ...any) {
	panic(problem{status, kind, fmt.Sprintf(format, args...)})
}

func (ca *CA) serve(w http.ResponseWriter, r *http.Request) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.stats.Requests++
	if ca.Down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	defer func() {
		switch p := recover().(type) {
		case nil:
		case problem:
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(p.status)
			json.NewEncoder(w).Encode(map[string]any{
				"type": "urn:ietf:params:acme:error:" + p.kind, "detail": p.detail, "status": p.status,
			})
		default:
			panic(p)
		}
	}()
	if r.UserAgent() == "" {
		fail(400, "malformed", "no User-Agent")
	}
	if ca.Reply != nil && ca.Reply(w, r) {
		return
	}
	if r.URL.Path == "/directory" && r.Method == http.MethodGet {
		reply(w, 200, map[string]any{
			"newNonce": ca.url("/nonce"), "newAccount": ca.url("/account"), "newOrder": ca.url("/order"),
			"meta":     map[string]any{"termsOfService": "https://ca.test/terms"},
			"aRandomK": "clients must ignore this",
		})
		return
	}
	nonce := rand.Text()
	ca.nonces[nonce] = true
	w.Header().Set("Replay-Nonce", nonce)
	if r.URL.Path == "/nonce" && r.Method == http.MethodHead {
		return
	}
	if r.Method != http.MethodPost {
		fail(405, "malformed", "%s is not allowed", r.Method)
	}
	account, payload := ca.verify(r)
	path := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if path[0] == "account" {
		ca.newAccount(w, account, payload)
		return
	}
	if path[0] == "order" && len(path) == 1 {
		ca.newOrder(w, account, payload)
		return
	}
	var id int
	if len(path) != 2 {
		fail(404, "malformed", "no such resource")
	}
	if _, err := fmt.Sscanf(path[1], "%d", &id); err != nil || id >= len(ca.orders) || ca.orders[id].account != account {
		fail(404, "malformed", "no such resource")
	}
	o := ca.orders[id]
	if path[0] != "challenge" && path[0] != "finalize" && len(payload) != 0 {
		fail(400, "malformed", "POST-as-GET needs an empty payload")
	}
	switch path[0] {
	case "order":
		ca.pollOrder(w, id, o)
	case "authz":
		reply(w, 200, ca.authzJSON(id, o))
	case "challenge":
		ca.acceptChallenge(w, id, o, payload)
	case "finalize":
		ca.finalize(w, id, o, payload)
	case "cert":
		if o.status != "valid" || r.Header.Get("Accept") != "application/pem-certificate-chain" {
			fail(400, "malformed", "no certificate")
		}
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.Write(o.chain)
	default:
		fail(404, "malformed", "no such resource")
	}
}

func (ca *CA) url(format string, args ...any) string {
	return ca.Server.URL + fmt.Sprintf(format, args...)
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func strictJSON(data []byte, v any) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		fail(400, "malformed", "bad JSON: %v", err)
	}
}

func decode64(s string) []byte {
	data, err := b64.Strict().DecodeString(s)
	if err != nil {
		fail(400, "malformed", "bad base64url")
	}
	return data
}

type jwk struct{ Crv, Kty, X, Y string }

// verify authenticates one JWS. It returns the account URL and the payload.
func (ca *CA) verify(r *http.Request) (string, []byte) {
	if r.Header.Get("Content-Type") != "application/jose+json" {
		fail(415, "malformed", "wrong content type")
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var msg struct{ Protected, Payload, Signature string }
	strictJSON(body, &msg)
	var header struct {
		Alg, Nonce, URL, KID string
		JWK                  *jwk
	}
	strictJSON(decode64(msg.Protected), &header)
	if header.Alg != "ES384" {
		fail(400, "badSignatureAlgorithm", "want ES384")
	}
	if header.URL != ca.url("%s", r.URL.Path) {
		fail(403, "unauthorized", "the protected url is %q", header.URL)
	}

	account := header.KID
	var key *ecdsa.PublicKey
	if r.URL.Path == "/account" {
		if header.JWK == nil || header.KID != "" {
			fail(400, "malformed", "newAccount needs jwk and no kid")
		}
		point := append(append([]byte{4}, decode64(header.JWK.X)...), decode64(header.JWK.Y)...)
		var err error
		key, err = ecdsa.ParseUncompressedPublicKey(elliptic.P384(), point)
		if err != nil || header.JWK.Crv != "P-384" || header.JWK.Kty != "EC" {
			fail(400, "badPublicKey", "bad jwk")
		}
		account = ca.url("/acct/%s", thumbprint(key)[:16])
	} else {
		if header.JWK != nil || header.KID == "" {
			fail(400, "malformed", "kid is required")
		}
		if key = ca.accounts[account]; key == nil {
			fail(400, "accountDoesNotExist", "unknown account")
		}
	}

	sig := decode64(msg.Signature)
	digest := sha512.Sum384([]byte(msg.Protected + "." + msg.Payload))
	if len(sig) != 96 || !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])) {
		fail(400, "malformed", "bad signature")
	}

	known := ca.nonces[header.Nonce]
	delete(ca.nonces, header.Nonce)
	if !known || ca.BadNonces > 0 {
		ca.BadNonces = max(ca.BadNonces-1, 0)
		ca.stats.BadNonces++
		fail(400, "badNonce", "try again")
	}
	if r.URL.Path == "/account" {
		if ca.accounts[account] == nil {
			ca.accounts[account] = key
			ca.stats.Accounts++
		}
	}
	return account, decode64(msg.Payload)
}

func thumbprint(key *ecdsa.PublicKey) string {
	point, _ := key.Bytes()
	sum := sha256.Sum256(fmt.Appendf(nil, `{"crv":"P-384","kty":"EC","x":"%s","y":"%s"}`,
		b64.EncodeToString(point[1:49]), b64.EncodeToString(point[49:])))
	return b64.EncodeToString(sum[:])
}

func (ca *CA) newAccount(w http.ResponseWriter, account string, payload []byte) {
	var req struct {
		TermsOfServiceAgreed bool
		Contact              []string
	}
	strictJSON(payload, &req)
	if !req.TermsOfServiceAgreed {
		fail(403, "userActionRequired", "the terms were not accepted")
	}
	ca.stats.Contacts = req.Contact
	w.Header().Set("Location", account)
	reply(w, 201, map[string]any{"status": "valid"})
}

func (ca *CA) newOrder(w http.ResponseWriter, account string, payload []byte) {
	if ca.RateLimit {
		if ca.RetryAfter > 0 {
			w.Header().Set("Retry-After", fmt.Sprint(int(ca.RetryAfter.Seconds())))
		}
		fail(429, "rateLimited", "too many orders")
	}
	var req struct {
		Identifiers []struct{ Type, Value string }
	}
	strictJSON(payload, &req)
	if len(req.Identifiers) != 1 || req.Identifiers[0].Type != "dns" {
		fail(400, "malformed", "one dns identifier expected")
	}
	ca.stats.Orders++
	o := &order{
		account: account, domain: req.Identifiers[0].Value, token: rand.Text(),
		authz: "pending", challenge: "pending", status: "pending",
	}
	if ca.ReuseAuthz {
		o.authz, o.challenge, o.status = "valid", "valid", "ready"
	}
	ca.orders = append(ca.orders, o)
	id := len(ca.orders) - 1
	w.Header().Set("Location", ca.url("/order/%d", id))
	reply(w, 201, ca.orderJSON(id, o))
}

func (ca *CA) orderJSON(id int, o *order) map[string]any {
	v := map[string]any{
		"status": o.status, "finalize": ca.url("/finalize/%d", id),
		"identifiers":    []any{map[string]string{"type": "dns", "value": o.domain}},
		"authorizations": []string{ca.url("/authz/%d", id)},
	}
	if o.status == "valid" {
		v["certificate"] = ca.url("/cert/%d", id)
	}
	if o.problem != nil {
		v["error"] = o.problem
	}
	return v
}

func (ca *CA) challengeJSON(id int, o *order) map[string]any {
	v := map[string]any{"type": "http-01", "url": ca.url("/challenge/%d", id), "token": o.token, "status": o.challenge}
	if o.problem != nil {
		v["error"] = o.problem
	}
	return v
}

func (ca *CA) authzJSON(id int, o *order) map[string]any {
	return map[string]any{
		"status":     o.authz,
		"identifier": map[string]string{"type": "dns", "value": o.domain},
		"challenges": []any{
			map[string]any{"type": "dns-01", "url": ca.url("/none"), "token": "x", "status": "pending"},
			ca.challengeJSON(id, o),
		},
	}
}

func (ca *CA) acceptChallenge(w http.ResponseWriter, id int, o *order, payload []byte) {
	if string(payload) != "{}" {
		fail(400, "malformed", "a challenge is accepted with {}")
	}
	if o.challenge != "pending" {
		fail(400, "malformed", "the challenge is %s", o.challenge)
	}
	o.challenge = "processing"
	reply(w, 200, ca.challengeJSON(id, o))
	key, addr, before := ca.accounts[o.account], ca.ChallengeAddr, ca.BeforeValidate
	go func() {
		if before != nil {
			before(o.domain)
		}
		err := validate(addr, o.domain, o.token, o.token+"."+thumbprint(key))
		ca.mu.Lock()
		defer ca.mu.Unlock()
		ca.stats.Validations++
		if err != nil {
			o.challenge, o.authz, o.status = "invalid", "invalid", "invalid"
			o.problem = map[string]any{
				"type": "urn:ietf:params:acme:error:unauthorized", "detail": err.Error(), "status": 403,
			}
			return
		}
		o.challenge, o.authz, o.status = "valid", "valid", "ready"
	}()
}

func validate(addr, domain, token, want string) error {
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		Dial:              func(network, _ string) (net.Conn, error) { return net.DialTimeout(network, addr, 5*time.Second) },
	}}
	res, err := client.Get("http://" + domain + "/.well-known/acme-challenge/" + token)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	got, err := io.ReadAll(io.LimitReader(res.Body, 4096))
	if err != nil || res.StatusCode != 200 || strings.TrimRight(string(got), " \t\r\n") != want {
		return fmt.Errorf("wrong key authorization (status %d)", res.StatusCode)
	}
	return nil
}

func (ca *CA) finalize(w http.ResponseWriter, id int, o *order, payload []byte) {
	if o.status != "ready" {
		fail(403, "orderNotReady", "the order is %s", o.status)
	}
	var req struct{ CSR string }
	strictJSON(payload, &req)
	csr, err := x509.ParseCertificateRequest(decode64(req.CSR))
	if err != nil || csr.CheckSignature() != nil {
		fail(400, "badCSR", "damaged CSR")
	}
	key, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P384() || !slices.Equal(csr.DNSNames, []string{o.domain}) ||
		len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) != 0 {
		fail(400, "badCSR", "want a P-384 key and exactly %s", o.domain)
	}
	lifetime := ca.Lifetime
	if lifetime == 0 {
		lifetime = 90 * 24 * time.Hour
	}
	o.chain = ca.issue(o.domain, key, ca.now().Add(-time.Hour), lifetime)
	ca.stats.Issued++
	o.status, o.pollsLeft = "processing", ca.ProcessingPolls
	w.Header().Set("Location", ca.url("/order/%d", id))
	reply(w, 200, ca.orderJSON(id, o))
}

func (ca *CA) pollOrder(w http.ResponseWriter, id int, o *order) {
	if ca.FailPolls > 0 {
		ca.FailPolls--
		fail(503, "serverInternal", "busy")
	}
	if o.status == "processing" {
		if o.pollsLeft > 0 {
			o.pollsLeft--
			if ca.RetryAfter > 0 {
				w.Header().Set("Retry-After", fmt.Sprint(int(ca.RetryAfter.Seconds())))
			}
		} else {
			o.status = "valid"
		}
	}
	reply(w, 200, ca.orderJSON(id, o))
}
