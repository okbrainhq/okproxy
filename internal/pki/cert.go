// Package pki holds the identities of okproxy: how they are issued, stored,
// checked and revoked. It uses only the Go standard library.
//
// Every identity, server or client, is a pair of ordinary X.509 certificates:
//
//	PQ half:      ML-DSA-87 key, issued by an ML-DSA-87 CA
//	classic half: ECDSA P-384 key, issued by an ECDSA P-384 CA
//
// Both halves carry the same random serial, subject, names, usage and
// validity. A peer has to prove both, so breaking one algorithm is not enough.
package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Roles of an identity, as stored in Entry.Role.
const (
	RoleServer = "server"
	RoleClient = "client"
)

// Pair is a certificate pair with both private keys. Leaf is always set.
type Pair struct{ PQ, Classic tls.Certificate }

// Trust is the public half of one CA.
type Trust struct {
	PQ, Classic         *x509.CertPool
	PQRoot, ClassicRoot *x509.Certificate
}

// NewTrust checks both roots.
func NewTrust(pq, classic *x509.Certificate) (*Trust, error) {
	if !IsMLDSA87(pq) || !isP384(classic) {
		return nil, errors.New("want one ML-DSA-87 and one P-384 CA certificate")
	}
	for _, c := range []*x509.Certificate{pq, classic} {
		if !c.BasicConstraintsValid || !c.IsCA || !c.MaxPathLenZero || c.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, fmt.Errorf("%q is not a CA certificate", c.Subject.CommonName)
		}
		if err := c.CheckSignatureFrom(c); err != nil {
			return nil, fmt.Errorf("CA certificate %q: %w", c.Subject.CommonName, err)
		}
	}
	return trustOf(pq, classic), nil
}

func trustOf(pq, classic *x509.Certificate) *Trust {
	t := &Trust{x509.NewCertPool(), x509.NewCertPool(), pq, classic}
	t.PQ.AddCert(pq)
	t.Classic.AddCert(classic)
	return t
}

// IsMLDSA87 reports whether c holds an ML-DSA-87 key and is signed with ML-DSA-87.
func IsMLDSA87(c *x509.Certificate) bool {
	k, ok := c.PublicKey.(*mldsa.PublicKey)
	return ok && k.Parameters() == mldsa.MLDSA87() && c.SignatureAlgorithm == x509.MLDSA87
}

func isP384(c *x509.Certificate) bool {
	k, ok := c.PublicKey.(*ecdsa.PublicKey)
	return ok && k.Curve == elliptic.P384() && c.SignatureAlgorithm == x509.ECDSAWithSHA384
}

// VerifyPair checks that two certificates are the halves of one identity with
// the given role, issued by t and valid at the given time. It is used for our
// own files and for peers, so both follow the same rules. The returned entry
// describes the identity.
//
// It does not check possession of a key, revocation, pins or a host name.
func (t *Trust) VerifyPair(pq, classic *x509.Certificate, role string, at time.Time) (Entry, error) {
	if !IsMLDSA87(pq) {
		return Entry{}, errors.New("not an ML-DSA-87 certificate")
	}
	if !isP384(classic) {
		return Entry{}, errors.New("not a P-384 certificate")
	}
	if err := samePair(pq, classic); err != nil {
		return Entry{}, err
	}
	if err := verifyLeaf(pq, t.PQRoot, t.PQ, role, at); err != nil {
		return Entry{}, fmt.Errorf("ML-DSA certificate: %w", err)
	}
	if err := verifyLeaf(classic, t.ClassicRoot, t.Classic, role, at); err != nil {
		return Entry{}, fmt.Errorf("P-384 certificate: %w", err)
	}
	e := Entry{
		Serial: SerialHex(pq), Name: pq.Subject.CommonName, Role: role, Domains: certNames(pq),
		PQKeyHash: KeyHash(pq), ClassicKeyHash: KeyHash(classic), NotAfter: pq.NotAfter,
	}
	return e, e.check()
}

// verifyLeaf checks one half completely. x509's Verify accepts leaves without
// any extended key usage and ignores the basic usage, hence the exact checks.
func verifyLeaf(c, root *x509.Certificate, roots *x509.CertPool, role string, at time.Time) error {
	usage := x509.ExtKeyUsageClientAuth
	if role == RoleServer {
		usage = x509.ExtKeyUsageServerAuth
	}
	if _, err := c.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
		return err
	}
	switch {
	case !c.BasicConstraintsValid || c.IsCA:
		return errors.New("not an end-entity certificate")
	case c.KeyUsage != x509.KeyUsageDigitalSignature:
		return errors.New("wrong key usage")
	case !slices.Equal(c.ExtKeyUsage, []x509.ExtKeyUsage{usage}) || len(c.UnknownExtKeyUsage) != 0:
		return fmt.Errorf("not a %s certificate", role)
	case len(c.Subject.Names) != 1:
		return errors.New("subject must be a common name only")
	case len(c.EmailAddresses) != 0 || len(c.URIs) != 0:
		return errors.New("unexpected kind of subject alternative name")
	case c.NotBefore.Before(root.NotBefore) || c.NotAfter.After(root.NotAfter):
		return errors.New("validity exceeds the CA certificate")
	}
	return nil
}

// samePair requires both halves to come from the same issuance.
func samePair(a, b *x509.Certificate) error {
	san := func(c *x509.Certificate) []byte {
		for _, e := range c.Extensions {
			if e.Id.String() == "2.5.29.17" {
				return e.Value
			}
		}
		return nil
	}
	if a.SerialNumber.Cmp(b.SerialNumber) != 0 || !bytes.Equal(a.RawSubject, b.RawSubject) ||
		!bytes.Equal(san(a), san(b)) || a.KeyUsage != b.KeyUsage || !slices.Equal(a.ExtKeyUsage, b.ExtKeyUsage) ||
		!a.NotBefore.Equal(b.NotBefore) || !a.NotAfter.Equal(b.NotAfter) {
		return errors.New("the ML-DSA and P-384 certificates are not the same identity")
	}
	return nil
}

// certNames returns DNS names and IP addresses in the form used by Entry.
func certNames(c *x509.Certificate) []string {
	names := slices.Clone(c.DNSNames)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	return names
}

// SerialHex is the canonical form of a serial: 32 lowercase hex digits. The
// serial is shared by both halves and names the identity.
func SerialHex(c *x509.Certificate) string { return fmt.Sprintf("%032x", c.SerialNumber) }

// KeyHash is the SHA-384 of the certificate's SubjectPublicKeyInfo.
func KeyHash(c *x509.Certificate) [48]byte { return sha512.Sum384(c.RawSubjectPublicKeyInfo) }

// Fingerprint is the SHA-256 of the certificate in hex, for people to compare.
func Fingerprint(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	return hex.EncodeToString(h[:])
}
