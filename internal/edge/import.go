package edge

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/okbrainhq/okproxy/internal/acme"
)

// ImportCaddy copies the certificates and keys of a Caddy data directory
// (the one that contains "certificates") into stateDir, so that the first start
// does not depend on the CA. It returns the imported domains.
//
// Only publicly trusted, currently valid certificates for one name are taken,
// and never over a stored one that lasts longer. Caddy's files are only read.
// Run it while the edge is stopped, and make sure that the edge's user owns
// stateDir afterwards.
func ImportCaddy(stateDir, caddyDir string, log *slog.Logger) ([]string, error) {
	return importCaddy(stateDir, caddyDir, nil, time.Now(), log)
}

// importCaddy uses the system's root certificates if roots is nil.
func importCaddy(stateDir, caddyDir string, roots *x509.CertPool, now time.Time, log *slog.Logger) ([]string, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	// certificates/<issuer>/<domain>/<domain>.{crt,key}
	base := filepath.Join(caddyDir, "certificates")
	issuers, err := os.ReadDir(base)
	if err != nil {
		return nil, fmt.Errorf("edge: import: %w", err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("edge: import: %w", err)
	}
	st := store{stateDir}
	var imported []string
	for _, issuer := range issuers {
		names, err := os.ReadDir(filepath.Join(base, issuer.Name()))
		if err != nil {
			log.Warn("edge: import: skipped", "issuer", issuer.Name(), "err", err)
			continue
		}
		for _, entry := range names {
			dir := filepath.Join(base, issuer.Name(), entry.Name())
			domain, err := acme.CanonicalDomain(entry.Name())
			if err != nil || domain != entry.Name() || !acme.Certifiable(domain) {
				log.Warn("edge: import: skipped, not a plain domain name", "dir", dir)
				continue
			}
			chain, key, cert, err := readCaddy(dir, domain, roots, now)
			if err != nil {
				log.Warn("edge: import: skipped", "dir", dir, "err", err)
				continue
			}
			if old, _ := st.certificate(domain); old != nil && !old.Leaf.NotAfter.Before(cert.Leaf.NotAfter) {
				log.Info("edge: import: the stored certificate lasts as long", "domain", domain)
				continue
			}
			if err := st.saveCertificate(domain, chain, key, record{}); err != nil {
				return imported, fmt.Errorf("edge: import %s: %w", domain, err)
			}
			log.Info("edge: imported", "domain", domain, "expires", cert.Leaf.NotAfter.Format(time.RFC3339))
			if !slices.Contains(imported, domain) {
				imported = append(imported, domain)
			}
		}
	}
	slices.Sort(imported)
	return imported, nil
}

func readCaddy(dir, domain string, roots *x509.CertPool, now time.Time) (chain, key []byte, cert *tls.Certificate, err error) {
	if chain, err = readFile(filepath.Join(dir, domain+".crt")); err != nil {
		return nil, nil, nil, err
	}
	if key, err = readFile(filepath.Join(dir, domain+".key")); err != nil {
		return nil, nil, nil, err
	}
	if cert, err = parseCertificate(domain, chain, key); err != nil {
		return nil, nil, nil, err
	}
	// Caddy also stores staging certificates and those of its internal CA.
	intermediates := x509.NewCertPool()
	issuers, err := acme.ParseChain(chain)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, issuer := range issuers[1:] {
		intermediates.AddCert(issuer)
	}
	_, err = cert.Leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now})
	return chain, key, cert, err
}
