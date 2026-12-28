package edge

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/okbrainhq/okproxy/internal/acme"
)

const (
	maxWorkers = 4
	maxBackoff = 24 * time.Hour
	// Let's Encrypt's longest rate-limit window is a week. A longer wait, or a
	// stored date further away than this, is a mistake.
	maxRetryAfter = 7 * 24 * time.Hour
)

var errNotEligible = errors.New("the domain is no longer served here")

// site is one eligible domain. The manager's mutex guards the fields.
type site struct {
	cert    *tls.Certificate // nil until one was loaded or issued
	renewAt time.Time
	record  record
	cancel  context.CancelFunc // stops the running attempt, if any
}

type challengeKey struct{ domain, token string }

// manager decides which certificates exist: it follows the domain list, loads
// stored certificates and obtains missing ones in the background.
type manager struct {
	domains      func() []string
	directoryURL string
	store        store
	client       *acme.Client // Key is set on first use
	log          *slog.Logger
	now          func() time.Time
	backoffUnit  time.Duration // first delay after a failure

	wg    sync.WaitGroup
	keyMu sync.Mutex

	mu         sync.RWMutex
	sites      map[string]*site
	inflight   map[string]bool // at most one attempt per name, even if it is removed and added again
	challenges map[challengeKey]string
	rejected   map[string]bool // invalid names that were already logged
}

func (s *site) setCertificate(cert *tls.Certificate) {
	s.cert = cert
	s.renewAt = renewalTime(cert.Leaf)
}

// renewalTime is when a third of the lifetime is left, and up to a tenth of
// that earlier. The jitter comes from the certificate, so restarts do not move it.
func renewalTime(leaf *x509.Certificate) time.Time {
	left := leaf.NotAfter.Sub(leaf.NotBefore) / 3
	sum := sha256.Sum256(leaf.Raw)
	jitter := left / 10 / (1 << 16) * time.Duration(binary.BigEndian.Uint16(sum[:])) // divided first: no overflow
	return leaf.NotAfter.Add(-left - jitter)
}

func (s *site) due(now time.Time, directory string) bool {
	if wait := s.record.NextAttempt.Sub(now); wait > 0 && wait <= maxRetryAfter {
		return false
	}
	if s.cert == nil || !now.Before(s.renewAt) {
		return true
	}
	// Leaving a staging CA must not wait for the renewal date.
	return s.record.Directory != "" && s.record.Directory != directory
}

// serves reports whether domain is eligible, with or without a certificate.
func (m *manager) serves(domain string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sites[domain] != nil
}

// certificate returns the certificate for domain if it is valid now, else nil.
func (m *manager) certificate(domain string) *tls.Certificate {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.sites[domain]
	if s == nil || s.cert == nil {
		return nil
	}
	if now := m.now(); now.Before(s.cert.Leaf.NotBefore) || now.After(s.cert.Leaf.NotAfter) {
		return nil
	}
	return s.cert
}

// challenge returns the pending HTTP-01 answer, or "".
func (m *manager) challenge(domain, token string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.challenges[challengeKey{domain, token}]
}

// eligible asks the domain list itself rather than the last snapshot.
func (m *manager) eligible(domain string) bool {
	return slices.ContainsFunc(m.domains(), func(name string) bool {
		canonical, err := acme.CanonicalDomain(name)
		return err == nil && canonical == domain
	})
}

// present is the client's acme.PresentFunc.
func (m *manager) present(domain, token, keyAuth string) (func(), error) {
	if !m.eligible(domain) {
		return nil, errNotEligible
	}
	key := challengeKey{domain, token}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.challenges[key] = keyAuth
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		delete(m.challenges, key)
	}, nil
}

// tick applies changes of the domain list and starts the attempts that are due.
// Only one goroutine calls it.
func (m *manager) tick(ctx context.Context) {
	m.syncSites()
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for domain, s := range m.sites {
		if len(m.inflight) >= maxWorkers {
			return
		}
		if m.inflight[domain] || !s.due(now, m.directoryURL) {
			continue
		}
		jobCtx, cancel := context.WithCancel(ctx)
		s.cancel = cancel
		m.inflight[domain] = true
		m.wg.Go(func() {
			defer cancel()
			m.renew(jobCtx, domain, s)
			m.mu.Lock()
			defer m.mu.Unlock()
			delete(m.inflight, domain)
		})
	}
}

func (m *manager) syncSites() {
	names := map[string]bool{}
	for _, name := range m.domains() {
		domain, err := acme.CanonicalDomain(name)
		if err == nil && !acme.Certifiable(domain) {
			err = fmt.Errorf("%q is not under a top-level domain", domain)
		}
		if err == nil {
			names[domain] = true
		} else if !m.rejected[name] {
			m.rejected[name] = true
			m.log.Error("edge: skipping a name that cannot have a certificate", "err", err)
		}
	}

	var added []string
	m.mu.Lock()
	for domain, s := range m.sites {
		if !names[domain] {
			if s.cancel != nil {
				s.cancel()
			}
			delete(m.sites, domain) // the files stay, in case the domain returns
			m.log.Info("edge: domain removed", "domain", domain)
		}
	}
	for domain := range names {
		// An attempt from before a removal may still be writing files.
		if m.sites[domain] == nil && !m.inflight[domain] {
			added = append(added, domain)
		}
	}
	m.mu.Unlock()

	for _, domain := range added {
		s := m.load(domain)
		m.mu.Lock()
		m.sites[domain] = s
		m.mu.Unlock()
	}
}

func (m *manager) load(domain string) *site {
	s := &site{}
	cert, err := m.store.certificate(domain)
	if err != nil {
		m.log.Error("edge: the stored certificate is not usable", "domain", domain, "err", err)
	}
	if s.record, err = m.store.record(domain); err != nil {
		// The lost record may have been a long back-off, so do not start at once.
		m.log.Error("edge: the stored retry state is damaged", "domain", domain, "err", err)
		s.record = record{Failures: 1, NextAttempt: m.now().Add(m.backoff(1))}
	}
	if cert != nil {
		s.setCertificate(cert)
	}
	m.log.Info("edge: domain added", "domain", domain, "certificate", cert != nil, "expires", s.expires())
	return s
}

func (s *site) expires() string {
	if s.cert == nil {
		return "none"
	}
	return s.cert.Leaf.NotAfter.Format(time.RFC3339)
}

// backoff doubles from one minute to a day, plus up to a tenth of jitter.
func (m *manager) backoff(failures int) time.Duration {
	d := maxBackoff
	if shift := failures - 1; shift < 20 {
		d = min(m.backoffUnit<<max(shift, 0), maxBackoff)
	}
	return d + rand.N(d/10+1)
}

// renew makes one attempt for domain. s keeps its current certificate until a
// new one has passed every check.
func (m *manager) renew(ctx context.Context, domain string, s *site) {
	m.mu.RLock()
	r, cert := s.record, s.cert
	m.mu.RUnlock()

	r.Failures++
	r.LastError = "the attempt was interrupted"
	r.NextAttempt = m.now().Add(m.backoff(r.Failures))
	err := m.store.saveRecord(domain, r)
	if err != nil {
		err = fmt.Errorf("not attempted, because the state cannot be stored: %w", err)
	} else {
		m.log.Info("edge: requesting a certificate", "domain", domain, "attempt", r.Failures)
		err = m.obtain(ctx, domain, s)
	}
	if err == nil {
		return
	}
	if ctx.Err() != nil || errors.Is(err, errNotEligible) {
		m.log.Info("edge: certificate request stopped", "domain", domain)
		m.setRecord(s, r)
		return
	}

	wait := m.backoff(r.Failures)
	var problem *acme.Problem
	if errors.As(err, &problem) {
		wait = max(wait, min(problem.RetryAfter, maxRetryAfter))
	}
	r.NextAttempt, r.LastError = m.now().Add(wait), err.Error()
	m.setRecord(s, r)
	if err := m.store.saveRecord(domain, r); err != nil {
		m.log.Error("edge: cannot store the retry state", "domain", domain, "err", err)
	}
	level := slog.LevelError
	if cert != nil {
		// A renewal starts with a third of the lifetime left. It becomes urgent
		// when half of that is gone.
		lifetime := cert.Leaf.NotAfter.Sub(cert.Leaf.NotBefore)
		if cert.Leaf.NotAfter.Sub(m.now()) > lifetime/6 {
			level = slog.LevelWarn
		}
	}
	m.log.Log(ctx, level, "edge: no new certificate", "domain", domain, "err", err,
		"expires", s.expires(), "nextAttempt", r.NextAttempt.Format(time.RFC3339))
}

func (m *manager) setRecord(s *site, r record) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s.record = r
}

func (m *manager) obtain(ctx context.Context, domain string, s *site) error {
	if err := m.loadAccount(); err != nil {
		return fmt.Errorf("account key: %w", err)
	}
	if !m.eligible(domain) {
		return errNotEligible
	}
	key, err := newKey()
	if err != nil {
		return err
	}
	chain, err := m.client.Obtain(ctx, domain, key, m.present)
	if err != nil {
		return err
	}
	keyData, err := keyPEM(key)
	if err != nil {
		return err
	}
	chainData := chainPEM(chain)
	cert, err := parseCertificate(domain, chainData, keyData)
	if err != nil {
		return err
	}
	if !m.eligible(domain) {
		return errNotEligible
	}

	r := record{Directory: m.directoryURL}
	m.mu.Lock()
	if m.sites[domain] != s {
		m.mu.Unlock()
		return errNotEligible
	}
	s.setCertificate(cert)
	s.record = r
	m.mu.Unlock()
	m.log.Info("edge: new certificate", "domain", domain, "expires", s.expires())
	// A certificate that could not be stored is still good until a restart, and
	// then the record from before the attempt limits what a new one costs.
	if err := m.store.saveCertificate(domain, chainData, keyData, r); err != nil {
		m.log.Error("edge: the new certificate is in use but not stored", "domain", domain, "err", err)
	}
	return nil
}

// loadAccount sets the client's key before its first use.
func (m *manager) loadAccount() error {
	m.keyMu.Lock()
	defer m.keyMu.Unlock()
	if m.client.Key != nil {
		return nil
	}
	key, damaged, err := m.store.accountKey()
	if damaged != nil {
		m.log.Error("edge: the account key was damaged and is replaced", "err", damaged)
	}
	if err != nil {
		return err
	}
	m.client.Key = key
	return nil
}
