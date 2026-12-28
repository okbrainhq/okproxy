package server

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/okbrainhq/okproxy/internal/pki"
)

// legacyKeyExchange is the only group the Node client offers.
const legacyKeyExchange = tls.X25519MLKEM768

// legacyTLS returns the TLS configuration for Node clients: the old server
// certificate and the old CA, but no old TLS version or key exchange.
func legacyTLS(dir string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "certs/server-cert.pem"), filepath.Join(dir, "certs/server-key.pem"))
	if err != nil {
		return nil, fmt.Errorf("legacy server certificate: %w", err)
	}
	caPath := filepath.Join(dir, "ca/ca-cert.pem")
	ca, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("legacy CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("legacy CA: %s contains no certificate", caPath)
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{legacyKeyExchange},
		Certificates:           []tls.Certificate{cert},
		ClientCAs:              pool,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		SessionTicketsDisabled: true, // so that every lane is fully authenticated
	}, nil
}

// legacyCredential describes a Node client after its handshake.
func legacyCredential(cs tls.ConnectionState) (*credential, error) {
	if cs.Version != tls.VersionTLS13 || cs.CurveID != legacyKeyExchange || cs.NegotiatedProtocol != "" || len(cs.VerifiedChains) == 0 {
		return nil, errors.New("not a legacy client")
	}
	leaf := cs.PeerCertificates[0]
	c := &credential{
		key:  "legacy:" + leaf.SerialNumber.Text(10),
		name: leaf.Subject.CommonName,
		// The form Node gives to certificate serials.
		serial:   fmt.Sprintf("%X", leaf.SerialNumber.Bytes()),
		notAfter: leaf.NotAfter,
	}
	for _, name := range leaf.DNSNames {
		if d, err := pki.NormalizeDomain(name); err == nil && !slices.Contains(c.domains, d) {
			c.domains = append(c.domains, d)
		}
	}
	return c, nil
}

// legacyTrust is what the old CA said about its clients. It is never modified.
type legacyTrust struct {
	revoked map[string]bool     // decimal serials
	issued  map[string][]string // domain to decimal serials
}

func loadLegacyTrust(dir string) (*legacyTrust, error) {
	t := &legacyTrust{revoked: map[string]bool{}, issued: map[string][]string{}}
	path := filepath.Join(dir, "ca/crl.txt")
	crl, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("legacy revocation list: %w", err)
	}
	for i, line := range strings.Split(string(crl), "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		serial, err := decimal(line)
		if err != nil { // it may be a revocation, so do not skip it
			return nil, fmt.Errorf("legacy revocation list: %s line %d: %w", path, i+1, err)
		}
		t.revoked[serial] = true
	}

	path = filepath.Join(dir, "ca/issued-domains.json")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return t, nil // sites without domains have none, as in Node
	}
	if err != nil {
		return nil, fmt.Errorf("legacy domains: %w", err)
	}
	var index struct {
		Domains map[string]struct {
			Serials []string `json:"serials"`
			Status  string   `json:"status"`
		} `json:"domains"`
	}
	if err := json.Unmarshal(data, &index); err != nil {
		return nil, fmt.Errorf("legacy domains: %s: %w", path, err)
	}
	for name, info := range index.Domains {
		domain, err := pki.NormalizeDomain(name)
		if err != nil || info.Status != "" && info.Status != "valid" {
			continue
		}
		for _, s := range info.Serials {
			if serial, err := decimal(s); err == nil {
				t.issued[domain] = append(t.issued[domain], serial)
			}
		}
	}
	return t, nil
}

// decimal returns the canonical form of a decimal serial of any length.
func decimal(s string) (string, error) {
	if s == "" || strings.Trim(s, "0123456789") != "" {
		return "", fmt.Errorf("%q is not a decimal serial", s)
	}
	n, _ := new(big.Int).SetString(s, 10)
	return n.String(), nil
}

// valid reports whether a domain has a certificate that is not revoked.
func (t *legacyTrust) valid(domain string) bool {
	return slices.ContainsFunc(t.issued[domain], func(serial string) bool { return !t.revoked[serial] })
}
