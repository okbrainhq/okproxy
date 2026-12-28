package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"time"
)

const (
	obtainTimeout   = 5 * time.Minute
	maxPollInterval = 10 * time.Second
)

// PresentFunc makes keyAuth available at
// http://<domain>/.well-known/acme-challenge/<token> until cleanup is called.
type PresentFunc func(domain, token, keyAuth string) (cleanup func(), err error)

type identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type order struct {
	Status         string       `json:"status"`
	Identifiers    []identifier `json:"identifiers"`
	Authorizations []string     `json:"authorizations"`
	Finalize       string       `json:"finalize"`
	Certificate    string       `json:"certificate"`
	Error          *Problem     `json:"error"`
}

type authorization struct {
	Status     string      `json:"status"`
	Identifier identifier  `json:"identifier"`
	Wildcard   bool        `json:"wildcard"`
	Challenges []challenge `json:"challenges"`
}

type challenge struct {
	Type   string   `json:"type"`
	URL    string   `json:"url"`
	Token  string   `json:"token"`
	Status string   `json:"status"`
	Error  *Problem `json:"error"`
}

// Obtain orders a certificate for exactly one domain and the given P-384 key.
// The returned chain, leaf first, has passed CheckChain and is currently valid.
func (c *Client) Obtain(ctx context.Context, domain string, key *ecdsa.PrivateKey, present PresentFunc) ([]*x509.Certificate, error) {
	if canonical, err := CanonicalDomain(domain); err != nil || canonical != domain || !Certifiable(domain) {
		return nil, fmt.Errorf("acme: %.300q is not a canonical domain name", domain)
	}
	if _, err := publicJWK(&key.PublicKey); err != nil {
		return nil, errors.New("acme: the certificate key must be P-384")
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{domain}}, key)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, obtainTimeout)
	defer cancel()
	s, err := c.open(ctx)
	if err != nil {
		return nil, err
	}

	want := identifier{Type: "dns", Value: domain}
	res, err := s.post(ctx, s.dir.NewOrder, map[string]any{"identifiers": []identifier{want}}, "")
	if err != nil {
		return nil, fmt.Errorf("acme: new order: %w", err)
	}
	orderURL := res.header.Get("Location")
	var o order
	if err := json.Unmarshal(res.body, &o); err != nil {
		return nil, fmt.Errorf("acme: new order: %w", err)
	}
	if len(o.Identifiers) != 1 || o.Identifiers[0] != want || len(o.Authorizations) != 1 {
		return nil, errors.New("acme: the order does not match the request")
	}

	if err := s.authorize(ctx, o.Authorizations[0], want, present); err != nil {
		return nil, err
	}

	// The order becomes ready shortly after its authorization became valid.
	ready, err := poll(ctx, s, orderURL, func(o *order) (bool, error) {
		switch o.Status {
		case "ready":
			return true, nil
		case "pending":
			return false, nil
		}
		return false, failed("order", o.Status, o.Error)
	})
	if err != nil {
		return nil, err
	}

	res, err = s.post(ctx, ready.Finalize, map[string]string{"csr": b64.EncodeToString(csr)}, "")
	if err != nil {
		return nil, fmt.Errorf("acme: finalize: %w", err)
	}
	if err := s.sleep(ctx, retryAfter(res.header, s.now()), 0); err != nil {
		return nil, err
	}
	issued, err := poll(ctx, s, orderURL, func(o *order) (bool, error) {
		switch o.Status {
		case "valid":
			return true, nil
		case "processing", "ready":
			return false, nil
		}
		return false, failed("order", o.Status, o.Error)
	})
	if err != nil {
		return nil, err
	}

	res, err = s.get(ctx, issued.Certificate, "application/pem-certificate-chain")
	if err != nil {
		return nil, fmt.Errorf("acme: certificate: %w", err)
	}
	if t, _, _ := mime.ParseMediaType(res.header.Get("Content-Type")); t != "application/pem-certificate-chain" {
		return nil, fmt.Errorf("acme: certificate: unexpected content type %q", clip(t))
	}
	chain, err := ParseChain(res.body)
	if err != nil {
		return nil, err
	}
	if err := CheckChain(chain, &key.PublicKey, domain); err != nil {
		return nil, err
	}
	for _, cert := range chain {
		if now := c.now(); now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return nil, errors.New("acme: the issued chain is not valid now; check this machine's clock")
		}
	}
	return chain, nil
}

// authorize proves control of the domain, unless the CA still remembers a
// recent proof.
func (s *session) authorize(ctx context.Context, url string, want identifier, present PresentFunc) error {
	res, err := s.get(ctx, url, "")
	if err != nil {
		return fmt.Errorf("acme: authorization: %w", err)
	}
	var a authorization
	if err := json.Unmarshal(res.body, &a); err != nil {
		return fmt.Errorf("acme: authorization: %w", err)
	}
	if a.Identifier != want || a.Wildcard {
		return errors.New("acme: the authorization does not match the order")
	}
	if a.Status == "valid" {
		return nil
	}
	if a.Status != "pending" {
		return a.failure()
	}
	ch := a.http01()
	if ch == nil {
		return errors.New("acme: the CA does not offer HTTP-01 for this name")
	}
	// The token becomes part of a URL and of a response body. RFC 8555 demands
	// at least 128 bits, which is 22 characters.
	if !isBase64URL(ch.Token) || len(ch.Token) < 22 || len(ch.Token) > 256 {
		return errors.New("acme: the CA sent an invalid challenge token")
	}
	key, err := publicJWK(&s.Key.PublicKey)
	if err != nil {
		return err
	}
	thumbprint, err := key.thumbprint()
	if err != nil {
		return err
	}
	cleanup, err := present(want.Value, ch.Token, ch.Token+"."+thumbprint)
	if err != nil {
		return err
	}
	defer cleanup()

	if ch.Status == "pending" { // otherwise the CA is already validating it
		// {} accepts the challenge; an empty payload would only read it.
		if _, err := s.post(ctx, ch.URL, struct{}{}, ""); err != nil {
			return fmt.Errorf("acme: challenge: %w", err)
		}
	}
	_, err = poll(ctx, s, url, func(a *authorization) (bool, error) {
		switch a.Status {
		case "valid":
			return true, nil
		case "pending":
			return false, nil
		}
		return false, a.failure()
	})
	return err
}

func (a *authorization) http01() *challenge {
	for i := range a.Challenges {
		if a.Challenges[i].Type == "http-01" {
			return &a.Challenges[i]
		}
	}
	return nil
}

// failure prefers the challenge error, which says what the CA saw.
func (a *authorization) failure() error {
	var problem *Problem
	if ch := a.http01(); ch != nil {
		problem = ch.Error
	}
	return failed("authorization", a.Status, problem)
}

func failed(what, status string, problem *Problem) error {
	if problem != nil {
		return fmt.Errorf("acme: the %s is %q: %w", what, clip(status), problem)
	}
	return fmt.Errorf("acme: the %s is %q", what, clip(status))
}

// poll reads the resource at url until done accepts it or fails. Transient
// errors do not end it: a new order costs more of the CA's rate limits than one
// more request.
func poll[T any](ctx context.Context, s *session, url string, done func(*T) (bool, error)) (*T, error) {
	failures := 0
	for try := 0; ; try++ {
		var wait time.Duration
		res, err := s.get(ctx, url, "")
		if err == nil {
			v := new(T)
			if err := json.Unmarshal(res.body, v); err != nil {
				return nil, fmt.Errorf("acme: poll: %w", err)
			}
			if ok, err := done(v); ok || err != nil {
				return v, err
			}
			wait = retryAfter(res.header, s.now())
		} else {
			failures++
			var problem *Problem
			if errors.As(err, &problem) {
				wait = problem.RetryAfter
			}
			deadline, _ := ctx.Deadline()
			if ctx.Err() != nil || failures > 5 || problem != nil && !problem.transient() ||
				wait > time.Until(deadline) { // the caller's back-off handles long waits
				return nil, fmt.Errorf("acme: poll: %w", err)
			}
		}
		if err := s.sleep(ctx, wait, try); err != nil {
			return nil, err
		}
	}
}

// sleep waits as long as the CA asked, or else for a slowly growing interval.
func (s *session) sleep(ctx context.Context, asked time.Duration, try int) error {
	wait := asked
	if wait <= 0 {
		wait = s.PollInterval
		if wait <= 0 {
			wait = time.Second
		}
		wait = min(wait<<min(try, 10), maxPollInterval)
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
