package pki

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net"
	"time"
)

const (
	caYears  = 5
	leafLife = 365 * 24 * time.Hour
	backdate = 5 * time.Minute // tolerates clocks that are a little behind
)

// CA is a pair of independent root CAs with their private keys.
type CA struct{ Pair }

// Trust returns the public half.
func (ca *CA) Trust() *Trust { return trustOf(ca.PQ.Leaf, ca.Classic.Leaf) }

// NewCA creates two self-signed roots with unrelated keys, valid for 5 years.
func NewCA(name string, now time.Time) (*CA, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	pqKey, classicKey, err := newKeys()
	if err != nil {
		return nil, err
	}
	root := func(suffix string, key crypto.Signer) (tls.Certificate, error) {
		tmpl := &x509.Certificate{
			SerialNumber:          newSerial(),
			Subject:               pkix.Name{CommonName: name + suffix},
			NotBefore:             now.Add(-backdate),
			NotAfter:              now.AddDate(caYears, 0, 0),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
		}
		return sign(tmpl, tmpl, key, key)
	}
	ca := &CA{}
	if ca.PQ, err = root(" ML-DSA-87 CA", pqKey); err != nil {
		return nil, err
	}
	if ca.Classic, err = root(" P-384 CA", classicKey); err != nil {
		return nil, err
	}
	return ca, nil
}

// IssueClient creates an identity that may serve the given public domains
// through the tunnel server at host:port. The client will accept only servers
// with one of the pinned key pairs, see Registry.ServerPins.
func (ca *CA) IssueClient(name, server string, domains []string, pins []ServerPin, now time.Time) (*Identity, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	host, port, err := SplitServer(server)
	if err != nil {
		return nil, err
	}
	if domains, err = normalizeDomains(domains); err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: name},
		DNSNames:    domains,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	pq, classic, err := newKeys()
	if err != nil {
		return nil, err
	}
	return ca.issue(tmpl, pq, classic, net.JoinHostPort(host, port), pins, now)
}

// IssueServer creates the identity of a tunnel server with new keys. Each has
// exactly one host name or IP address, which keeps the first TLS flight small.
func (ca *CA) IssueServer(host string, now time.Time) (*Identity, error) {
	pq, classic, err := newKeys()
	if err != nil {
		return nil, err
	}
	return ca.issueServer(host, pq, classic, now)
}

// RenewServer creates new certificates for the keys of an existing server
// identity, so clients that pinned them need no new file.
func (ca *CA) RenewServer(current *Identity, now time.Time) (*Identity, error) {
	// Also refuses client identities and those of another CA.
	e, err := ca.Trust().VerifyPair(current.Pair.PQ.Leaf, current.Pair.Classic.Leaf, RoleServer, current.NotAfter)
	if err != nil {
		return nil, fmt.Errorf("not a server identity of this CA: %w", err)
	}
	pq, ok1 := current.Pair.PQ.PrivateKey.(crypto.Signer)
	classic, ok2 := current.Pair.Classic.PrivateKey.(crypto.Signer)
	if !ok1 || !ok2 {
		return nil, errors.New("the server identity has no private keys")
	}
	return ca.issueServer(e.Domains[0], pq, classic, now)
}

func (ca *CA) issueServer(host string, pq, classic crypto.Signer, now time.Time) (*Identity, error) {
	host, err := NormalizeHost(host)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "server"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	return ca.issue(tmpl, pq, classic, "", nil, now)
}

func (ca *CA) issue(tmpl *x509.Certificate, pqKey, classicKey crypto.Signer, server string, pins []ServerPin, now time.Time) (*Identity, error) {
	tmpl.SerialNumber = newSerial() // shared by both halves: it names the pair
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	tmpl.BasicConstraintsValid = true
	tmpl.NotBefore, tmpl.NotAfter = now.Add(-backdate), now.Add(leafLife)
	for _, root := range []*x509.Certificate{ca.PQ.Leaf, ca.Classic.Leaf} {
		if tmpl.NotBefore.Before(root.NotBefore) {
			tmpl.NotBefore = root.NotBefore
		}
		if tmpl.NotAfter.After(root.NotAfter) {
			tmpl.NotAfter = root.NotAfter
		}
	}
	if !tmpl.NotAfter.After(now) {
		return nil, errors.New("the CA has expired: create a new one")
	}
	var err error
	p := &Pair{}
	if p.PQ, err = sign(tmpl, ca.PQ.Leaf, pqKey, ca.PQ.PrivateKey.(crypto.Signer)); err != nil {
		return nil, err
	}
	if p.Classic, err = sign(tmpl, ca.Classic.Leaf, classicKey, ca.Classic.PrivateKey.(crypto.Signer)); err != nil {
		return nil, err
	}
	return newIdentity(p, ca.Trust(), server, pins)
}

func newKeys() (pq, classic crypto.Signer, err error) {
	if pq, err = mldsa.GenerateKey(mldsa.MLDSA87()); err != nil {
		return nil, nil, err
	}
	classic, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	return pq, classic, err
}

func newSerial() *big.Int {
	b := make([]byte, 16)
	rand.Read(b)
	b[0] = b[0]&0x7f | 0x40 // positive, always 16 bytes
	return new(big.Int).SetBytes(b)
}

func sign(tmpl, parent *x509.Certificate, key, caKey crypto.Signer) (tls.Certificate, error) {
	// x509 picks ML-DSA-87 or ECDSA with SHA-384 from the type of the CA key.
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, err
}

// The sealed CA file is one PEM block with a fixed header:
//
//	salt (16) || nonce (12) || AES-256-GCM(CA keys and certificates) || tag (16)
//
// The key is PBKDF2-HMAC-SHA-512 of the passphrase. The parameters are fixed
// by the version, so a changed file cannot choose weaker or very slow ones.
//
// The unencrypted CA file is one PEM block with its own type and version
// header, holding the same caFile JSON without encryption.
const (
	sealedType    = "OKPROXY SEALED CA KEYS"
	plainType     = "OKPROXY CA KEYS"
	kdfRounds     = 1_000_000
	saltLen       = 16
	minPassphrase = 16
	maxSealedSize = 64 << 10
)

var (
	sealedHeader = map[string]string{
		"Version": "1",
		"Kdf":     "pbkdf2-hmac-sha512:1000000",
		"Cipher":  "aes-256-gcm",
	}
	plainHeader = map[string]string{
		"Version": "1",
	}
)

type caFile struct {
	Version int      `json:"okproxyCA"`
	PQ      halfFile `json:"pq"`
	Classic halfFile `json:"classic"`
}

func encodeCAJSON(ca *CA) ([]byte, error) {
	pq, err := encodeHalf(ca.PQ)
	if err != nil {
		return nil, err
	}
	classic, err := encodeHalf(ca.Classic)
	if err != nil {
		return nil, err
	}
	return json.Marshal(caFile{1, pq, classic})
}

func parseCAJSON(plain []byte) (*CA, error) {
	var f caFile
	if json.Unmarshal(plain, &f, json.RejectUnknownMembers(true)) != nil || f.Version != 1 {
		return nil, errors.New("unknown CA file contents")
	}
	ca := &CA{}
	var err error
	if ca.PQ, err = decodeHalf(f.PQ); err != nil {
		return nil, err
	}
	if ca.Classic, err = decodeHalf(f.Classic); err != nil {
		return nil, err
	}
	if _, err := NewTrust(ca.PQ.Leaf, ca.Classic.Leaf); err != nil {
		return nil, err
	}
	return ca, nil
}

// SealCA encrypts the CA under a passphrase of at least 16 characters.
func SealCA(ca *CA, passphrase string) ([]byte, error) {
	if len(passphrase) < minPassphrase {
		return nil, errors.New("the CA passphrase must have at least 16 characters")
	}
	plain, err := encodeCAJSON(ca)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, saltLen)
	rand.Read(salt)
	aead, err := sealedCipher(passphrase, salt)
	if err != nil {
		return nil, err
	}
	body := append(salt, aead.Seal(nil, nil, plain, sealedAAD(salt))...)
	return pem.EncodeToMemory(&pem.Block{Type: sealedType, Headers: sealedHeader, Bytes: body}), nil
}

// OpenCA reverses SealCA.
func OpenCA(data []byte, passphrase string) (*CA, error) {
	if !IsSealedCA(data) {
		return nil, errors.New("not an okproxy CA file, or it was changed")
	}
	b, _ := pem.Decode(data)
	salt, sealed := b.Bytes[:saltLen], b.Bytes[saltLen:]
	aead, err := sealedCipher(passphrase, salt)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nil, sealed, sealedAAD(salt))
	if err != nil {
		return nil, errors.New("wrong passphrase or damaged CA file")
	}
	return parseCAJSON(plain)
}

// IsSealedCA checks the outer form without a passphrase. pem.Decode skips text
// around the block and tolerates odd spacing; encoding the result again and
// comparing leaves exactly one accepted form.
func IsSealedCA(data []byte) bool {
	if len(data) > maxSealedSize {
		return false
	}
	b, _ := pem.Decode(data)
	return b != nil && b.Type == sealedType && maps.Equal(b.Headers, sealedHeader) &&
		len(b.Bytes) > saltLen && bytes.Equal(pem.EncodeToMemory(b), data)
}

// EncodeUnencryptedCA encodes the CA without encryption. It writes only what
// OpenUnencryptedCA accepts.
func EncodeUnencryptedCA(ca *CA) ([]byte, error) {
	plain, err := encodeCAJSON(ca)
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: plainType, Headers: plainHeader, Bytes: plain})
	if _, err := OpenUnencryptedCA(out); err != nil {
		return nil, err
	}
	return out, nil
}

// OpenUnencryptedCA reverses EncodeUnencryptedCA.
func OpenUnencryptedCA(data []byte) (*CA, error) {
	if !IsUnencryptedCA(data) {
		return nil, errors.New("not an okproxy CA file, or it was changed")
	}
	b, _ := pem.Decode(data)
	return parseCAJSON(b.Bytes)
}

// IsUnencryptedCA checks the outer form of an unencrypted CA file. Like
// IsSealedCA, re-encoding leaves exactly one accepted form.
func IsUnencryptedCA(data []byte) bool {
	if len(data) > maxSealedSize {
		return false
	}
	b, _ := pem.Decode(data)
	return b != nil && b.Type == plainType && maps.Equal(b.Headers, plainHeader) &&
		len(b.Bytes) > 0 && bytes.Equal(pem.EncodeToMemory(b), data)
}

// sealedAAD authenticates everything outside the ciphertext.
func sealedAAD(salt []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: sealedType, Headers: sealedHeader, Bytes: salt})
}

func sealedCipher(passphrase string, salt []byte) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha512.New, passphrase, salt, kdfRounds, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block) // puts the nonce in front of the ciphertext
}
