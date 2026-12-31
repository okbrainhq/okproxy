// Package acme is a small ACME (RFC 8555) client for one purpose: certificates
// for a single DNS name, validated with HTTP-01, with P-384 keys. It has no
// external account binding, no other challenge types and no certificate storage.
package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Let's Encrypt directories.
const (
	LetsEncrypt        = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

const (
	requestTimeout  = 30 * time.Second
	maxResponseSize = 256 << 10
	maxNonces       = 16
	maxNonceRetries = 5
	userAgent       = "okproxy-acme/1 Go-http-client"
)

// ErrTermsNotAccepted means the operator has not agreed to the CA's terms.
var ErrTermsNotAccepted = errors.New("acme: the CA's terms of service have not been accepted")

// Client talks to one CA with one account. It is safe for concurrent use. Set
// the exported fields before the first call.
type Client struct {
	DirectoryURL string            // https only
	Key          *ecdsa.PrivateKey // P-384 account key
	Contact      string            // optional email address
	AcceptTOS    bool              // the operator's explicit consent

	// HTTP replaces the default HTTP client (tests, private CAs).
	HTTP *http.Client
	// Now replaces time.Now.
	Now func() time.Time
	// PollInterval is the first delay between two polls; the default is 1 s.
	// A Retry-After header takes precedence.
	PollInterval time.Duration

	accountMu sync.Mutex // held while the account is looked up
	kid       string     // account URL; empty until known

	nonceMu sync.Mutex
	nonces  []string // unused nonces, newest last
}

// defaultHTTP requires TLS 1.3, which production and staging of Let's Encrypt
// both accept. It offers hybrid key exchange but, unlike the edge, does not
// require it: on 2026-12-31 the production directory refused X25519MLKEM768 and
// SecP384r1MLKEM1024 and chose P-384, while staging accepted X25519MLKEM768.
// Requiring it would end issuance and renewal. This traffic holds no lasting secret:
// requests are signed, and keys never leave the server. Once production accepts
// a hybrid group, set CurvePreferences as in internal/edge.
var defaultHTTP = &http.Client{
	Transport: &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS13},
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     30 * time.Second,
		ForceAttemptHTTP2:   true,
	},
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

type directory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
	Meta       struct {
		TermsOfService          string `json:"termsOfService"`
		ExternalAccountRequired bool   `json:"externalAccountRequired"`
	} `json:"meta"`
}

// session is what every signed request of one Obtain call needs.
type session struct {
	*Client
	dir directory
	kid string
}

type response struct {
	status int
	header http.Header
	body   []byte
}

// open fetches the directory and finds or creates the account.
//
// newAccount returns the existing account for a known key, so the key file is
// the whole durable account state; there is no account URL on disk to go stale.
func (c *Client) open(ctx context.Context) (*session, error) {
	if !c.AcceptTOS {
		return nil, ErrTermsNotAccepted
	}
	if c.Key == nil {
		return nil, errors.New("acme: no account key")
	}
	s := &session{Client: c}
	res, err := c.do(ctx, http.MethodGet, c.DirectoryURL, nil, "")
	if err != nil {
		return nil, fmt.Errorf("acme: directory: %w", err)
	}
	if err := json.Unmarshal(res.body, &s.dir); err != nil {
		return nil, fmt.Errorf("acme: directory: %w", err)
	}
	for _, u := range []string{s.dir.NewNonce, s.dir.NewAccount, s.dir.NewOrder} {
		if err := checkURL(u); err != nil {
			return nil, fmt.Errorf("acme: directory: %w", err)
		}
	}

	c.accountMu.Lock()
	defer c.accountMu.Unlock()
	if c.kid == "" {
		if c.kid, err = s.register(ctx); err != nil {
			return nil, fmt.Errorf("acme: account: %w", err)
		}
	}
	s.kid = c.kid
	return s, nil
}

func (s *session) register(ctx context.Context) (string, error) {
	if s.dir.Meta.ExternalAccountRequired {
		return "", errors.New("this CA requires external account binding, which is not supported")
	}
	contact, err := contactURLs(s.Contact)
	if err != nil {
		return "", err
	}
	res, err := s.post(ctx, s.dir.NewAccount, map[string]any{
		"termsOfServiceAgreed": true,
		"contact":              contact,
	}, "")
	if err != nil {
		return "", err
	}
	var account struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(res.body, &account); err != nil {
		return "", err
	}
	if account.Status != "valid" {
		return "", fmt.Errorf("the account is %q", clip(account.Status))
	}
	kid := res.header.Get("Location")
	return kid, checkURL(kid)
}

// forgetAccount makes the next Obtain register again.
func (c *Client) forgetAccount() {
	c.accountMu.Lock()
	c.kid = ""
	c.accountMu.Unlock()
}

func contactURLs(contact string) ([]string, error) {
	address := strings.TrimPrefix(contact, "mailto:")
	if address == "" {
		return []string{}, nil
	}
	parsed, err := mail.ParseAddress(address)
	// RFC 8555, 7.3: one plain address, no header fields.
	if err != nil || parsed.Address != address || strings.ContainsAny(address, "?,% ") {
		return nil, errors.New("the contact must be a plain email address")
	}
	return []string{"mailto:" + address}, nil
}

// ValidateContact reports whether contact is empty or a usable email address.
func ValidateContact(contact string) error {
	if _, err := contactURLs(contact); err != nil {
		return fmt.Errorf("acme: %w", err)
	}
	return nil
}

// ValidateDirectoryURL reports whether u can be used as a DirectoryURL.
func ValidateDirectoryURL(u string) error {
	if err := checkURL(u); err != nil {
		return fmt.Errorf("acme: directory: %w", err)
	}
	return nil
}

func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("%q is not a plain https URL", clip(raw))
	}
	return nil
}

// get sends a POST-as-GET.
func (s *session) get(ctx context.Context, url, accept string) (*response, error) {
	return s.post(ctx, url, nil, accept)
}

// post signs and sends payload, or a POST-as-GET if payload is nil. It retries
// only when the CA rejects the nonce: such a request had no effect.
func (s *session) post(ctx context.Context, url string, payload any, accept string) (*response, error) {
	var body []byte
	if payload != nil {
		var err error
		if body, err = json.Marshal(payload); err != nil {
			return nil, err
		}
	}
	header := protectedHeader{URL: url, KID: s.kid}
	if s.kid == "" {
		key, err := publicJWK(&s.Key.PublicKey)
		if err != nil {
			return nil, err
		}
		header.JWK = &key
	}
	for try := 0; ; try++ {
		var err error
		if header.Nonce, err = s.nonce(ctx); err != nil {
			return nil, err
		}
		msg, err := signJWS(s.Key, header, body)
		if err != nil {
			return nil, err
		}
		res, err := s.do(ctx, http.MethodPost, url, msg, accept)
		var problem *Problem
		if errors.As(err, &problem) && problem.is("accountDoesNotExist") {
			s.forgetAccount()
		}
		if !problem.is("badNonce") || try == maxNonceRetries {
			return res, err
		}
	}
}

func (s *session) nonce(ctx context.Context) (string, error) {
	if nonce := s.takeNonce(); nonce != "" {
		return nonce, nil
	}
	if _, err := s.do(ctx, http.MethodHead, s.dir.NewNonce, nil, ""); err != nil {
		return "", fmt.Errorf("acme: new nonce: %w", err)
	}
	if nonce := s.takeNonce(); nonce != "" {
		return nonce, nil
	}
	return "", errors.New("acme: the CA sent no usable nonce")
}

func (c *Client) takeNonce() string {
	c.nonceMu.Lock()
	defer c.nonceMu.Unlock()
	if len(c.nonces) == 0 {
		return ""
	}
	last := len(c.nonces) - 1
	nonce := c.nonces[last]
	c.nonces = c.nonces[:last]
	return nonce
}

// keepNonce stores the nonce of a response. After badNonce the older ones have
// most likely expired too, so only the new one is kept.
func (c *Client) keepNonce(h http.Header, badNonce bool) {
	nonce := h.Get("Replay-Nonce")
	c.nonceMu.Lock()
	defer c.nonceMu.Unlock()
	if badNonce {
		c.nonces = nil
	}
	if !isBase64URL(nonce) || len(nonce) > 1024 {
		return
	}
	if len(c.nonces) == maxNonces {
		c.nonces = c.nonces[1:]
	}
	c.nonces = append(c.nonces, nonce)
}

func isBase64URL(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return s != ""
}

// do sends one request and reads the bounded reply. Any status other than 2xx
// is a *Problem.
func (c *Client) do(ctx context.Context, method, url string, body []byte, accept string) (*response, error) {
	if err := checkURL(url); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/jose+json")
	}

	client := *defaultHTTP
	if c.HTTP != nil {
		client = *c.HTTP
	}
	// A JWS is bound to its URL, so following a redirect can never work.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	httpRes, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer httpRes.Body.Close()
	res := &response{status: httpRes.StatusCode, header: httpRes.Header}
	res.body, err = io.ReadAll(io.LimitReader(httpRes.Body, maxResponseSize+1))
	if err != nil {
		return nil, err
	}
	if len(res.body) > maxResponseSize {
		return nil, fmt.Errorf("the reply from %s is too large", req.URL.Host)
	}
	if res.status < 200 || res.status > 299 {
		problem := parseProblem(res, c.now())
		c.keepNonce(res.header, problem.is("badNonce"))
		return nil, problem
	}
	c.keepNonce(res.header, false)
	return res, nil
}
