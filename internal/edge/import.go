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

// ImportResult reports which domains got a newly imported certificate, which
// already had a verified usable certificate in stateDir, and the full sorted
// set of verified usable domains afterwards.
type ImportResult struct {
	Imported []string
	Retained []string
	Usable   []string
}

// ImportCaddy copies the certificates and keys of a Caddy data directory
// (the one that contains "certificates") into stateDir, so that the first start
// does not depend on the CA. It returns the newly imported domains.
//
// Only publicly trusted, currently valid certificates for one name are taken,
// and never over a verified usable stored one that lasts longer. Caddy's files
// are only read. Run it while the edge is stopped, and make sure that the
// edge's user owns stateDir afterwards.
func ImportCaddy(stateDir, caddyDir string, log *slog.Logger) ([]string, error) {
	res, err := ImportCaddyResult(stateDir, caddyDir, log)
	return res.Imported, err
}

// ImportCaddyResult is like ImportCaddy, and also reports retained and usable
// domains with verified certificates in stateDir.
func ImportCaddyResult(stateDir, caddyDir string, log *slog.Logger) (ImportResult, error) {
	return importCaddyResult(stateDir, caddyDir, nil, time.Now(), log)
}

// importCaddy uses the system's root certificates if roots is nil.
func importCaddy(stateDir, caddyDir string, roots *x509.CertPool, now time.Time, log *slog.Logger) ([]string, error) {
	res, err := importCaddyResult(stateDir, caddyDir, roots, now, log)
	return res.Imported, err
}

func importCaddyResult(stateDir, caddyDir string, roots *x509.CertPool, now time.Time, log *slog.Logger) (ImportResult, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	// certificates/<issuer>/<domain>/<domain>.{crt,key}
	base := filepath.Join(caddyDir, "certificates")
	issuers, err := os.ReadDir(base)
	if err != nil {
		return ImportResult{}, fmt.Errorf("edge: import: %w", err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return ImportResult{}, fmt.Errorf("edge: import: %w", err)
	}
	st := store{stateDir}
	var imported, retained []string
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
			if old, _ := st.certificate(domain); old != nil && verifyCertificate(old, roots, now) == nil && !old.Leaf.NotAfter.Before(cert.Leaf.NotAfter) {
				log.Info("edge: import: the stored certificate lasts as long", "domain", domain)
				if !slices.Contains(imported, domain) && !slices.Contains(retained, domain) {
					retained = append(retained, domain)
				}
				continue
			}
			if err := st.saveCertificate(domain, chain, key, record{}); err != nil {
				return finishImportResult(imported, retained), fmt.Errorf("edge: import %s: %w", domain, err)
			}
			log.Info("edge: imported", "domain", domain, "expires", cert.Leaf.NotAfter.Format(time.RFC3339))
			if !slices.Contains(imported, domain) {
				imported = append(imported, domain)
			}
			retained = slices.DeleteFunc(retained, func(d string) bool { return d == domain })
		}
	}
	if entries, err := os.ReadDir(stateDir); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			domain, err := acme.CanonicalDomain(entry.Name())
			if err != nil || domain != entry.Name() || !acme.Certifiable(domain) {
				continue
			}
			if slices.Contains(imported, domain) || slices.Contains(retained, domain) {
				continue
			}
			if old, _ := st.certificate(domain); old != nil && verifyCertificate(old, roots, now) == nil {
				retained = append(retained, domain)
			}
		}
	}
	return finishImportResult(imported, retained), nil
}

func finishImportResult(imported, retained []string) ImportResult {
	slices.Sort(imported)
	slices.Sort(retained)
	usable := slices.Concat(imported, retained)
	slices.Sort(usable)
	usable = slices.Compact(usable)
	return ImportResult{Imported: imported, Retained: retained, Usable: usable}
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
	if err = verifyCertificate(cert, roots, now); err != nil {
		return nil, nil, nil, err
	}
	return chain, key, cert, nil
}

func verifyCertificate(cert *tls.Certificate, roots *x509.CertPool, now time.Time) error {
	intermediates := x509.NewCertPool()
	for _, der := range cert.Certificate[1:] {
		issuer, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		intermediates.AddCert(issuer)
	}
	_, err := cert.Leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now})
	return err
}
