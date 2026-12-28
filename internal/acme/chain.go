package acme

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
)

const maxChainLength = 10

// ParseChain reads a PEM file that contains certificates and nothing else.
func ParseChain(data []byte) ([]*x509.Certificate, error) {
	var chain []*x509.Certificate
	for rest := bytes.TrimSpace(data); len(rest) > 0; rest = bytes.TrimSpace(rest) {
		// pem.Decode skips text before a block; a chain has none.
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("acme: the certificate chain is not pure PEM")
		}
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("acme: the certificate chain is damaged")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("acme: certificate chain: %w", err)
		}
		if chain = append(chain, cert); len(chain) > maxChainLength {
			return nil, errors.New("acme: the certificate chain is too long")
		}
	}
	if len(chain) == 0 {
		return nil, errors.New("acme: the certificate chain is empty")
	}
	return chain, nil
}

// CheckChain verifies that chain is a server certificate for exactly domain
// and the given public key, followed by its issuers in order.
//
// It does not require a locally trusted root: staging and private CAs have
// none, and an outdated root store on the server must not stop a renewal.
// Validity dates are left to the caller.
func CheckChain(chain []*x509.Certificate, key crypto.PublicKey, domain string) error {
	if len(chain) < 2 {
		return errors.New("acme: the certificate chain has no issuer")
	}
	leaf := chain[0]
	if public, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !public.Equal(key) {
		return errors.New("acme: the certificate is for a different key")
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != domain ||
		len(leaf.IPAddresses)+len(leaf.EmailAddresses)+len(leaf.URIs) != 0 {
		return fmt.Errorf("acme: the certificate is not for exactly %s", domain)
	}
	if leaf.IsCA || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || len(leaf.UnhandledCriticalExtensions) != 0 {
		return errors.New("acme: the certificate is not a server certificate")
	}
	for i, cert := range chain[:len(chain)-1] {
		// This also checks that the parent may sign certificates.
		if err := cert.CheckSignatureFrom(chain[i+1]); err != nil {
			return fmt.Errorf("acme: certificate chain: %w", err)
		}
	}
	return nil
}
