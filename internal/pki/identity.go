package pki

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"
)

const maxIdentitySize = 128 << 10 // a file with 32 long domains is about 60 KB

// Identity is everything one server or client needs to authenticate: its own
// pair, the CA certificates, and for clients the address and keys of the server.
type Identity struct {
	Pair   *Pair
	Trust  *Trust
	Server string // host:port; empty in a server identity
	Name   string
	Serial string
	// Domains are the public names of a client, sorted. In a server identity
	// it is the one host name or IP address of the tunnel server.
	Domains  []string
	NotAfter time.Time
	// ServerPins are the keys a client accepts from its server: one pair, or
	// two during a planned key change. Empty in a server identity.
	ServerPins []ServerPin
}

// An identity is stored as one file, so a renewal is a single atomic rename
// and the halves can never get out of step.
type identityFile struct {
	Version     int       `json:"okproxyIdentity"`
	Server      string    `json:"server"`
	ServerKeys  []pinFile `json:"serverKeys"`
	PQ          halfFile  `json:"pq"`
	Classic     halfFile  `json:"classic"`
	PQRoot      []byte    `json:"pqRoot"`
	ClassicRoot []byte    `json:"classicRoot"`
}

type halfFile struct {
	Cert []byte `json:"cert"` // X.509, DER
	Key  []byte `json:"key"`  // PKCS#8, DER; ML-DSA keys in the RFC 9881 seed form
}

// newIdentity checks the complete profile. It does not look at the clock:
// an expired file must still load so that a program can say so.
func newIdentity(p *Pair, t *Trust, server string, pins []ServerPin) (*Identity, error) {
	role := RoleServer
	if server != "" {
		role = RoleClient
		host, port, err := SplitServer(server)
		if err != nil {
			return nil, err
		}
		if net.JoinHostPort(host, port) != server {
			return nil, fmt.Errorf("server address %q is not in normal form", server)
		}
	}
	if err := checkPins(role, pins); err != nil {
		return nil, err
	}
	e, err := t.VerifyPair(p.PQ.Leaf, p.Classic.Leaf, role, p.PQ.Leaf.NotAfter)
	if err != nil {
		return nil, err
	}
	return &Identity{Pair: p, Trust: t, Server: server, Name: e.Name, Serial: e.Serial, Domains: e.Domains, NotAfter: e.NotAfter,
		ServerPins: slices.Clone(pins)}, nil
}

// Entry returns the registry entry for this identity.
func (id *Identity) Entry() (Entry, error) {
	role := RoleClient
	if id.Server == "" {
		role = RoleServer
	}
	e, err := id.Trust.VerifyPair(id.Pair.PQ.Leaf, id.Pair.Classic.Leaf, role, id.NotAfter)
	e.ServerPins = slices.Clone(id.ServerPins)
	return e, err
}

// LoadIdentity reads an identity file. It refuses symlinks, files of other
// users and files that group or others can access. It does not refuse an
// expired identity: check NotAfter.
func LoadIdentity(path string) (*Identity, error) {
	data, err := ReadSecret(path, maxIdentitySize)
	if err != nil {
		return nil, err
	}
	id, err := ParseIdentity(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return id, nil
}

// ParseIdentity decodes and fully checks the contents of an identity file.
// Its errors never contain parts of the input, which may hold private keys.
func ParseIdentity(data []byte) (*Identity, error) {
	if len(data) > maxIdentitySize {
		return nil, errors.New("identity file is too large")
	}
	var f identityFile
	if json.Unmarshal(data, &f, json.RejectUnknownMembers(true)) != nil || f.Version != 1 {
		return nil, errors.New("not an okproxy identity file of version 1, or it is damaged")
	}
	p := &Pair{}
	var err error
	if p.PQ, err = decodeHalf(f.PQ); err != nil {
		return nil, err
	}
	if p.Classic, err = decodeHalf(f.Classic); err != nil {
		return nil, err
	}
	pqRoot, err := x509.ParseCertificate(f.PQRoot)
	if err != nil {
		return nil, errors.New("damaged ML-DSA CA certificate")
	}
	classicRoot, err := x509.ParseCertificate(f.ClassicRoot)
	if err != nil {
		return nil, errors.New("damaged P-384 CA certificate")
	}
	trust, err := NewTrust(pqRoot, classicRoot)
	if err != nil {
		return nil, err
	}
	pins, err := decodePins(f.ServerKeys)
	if err != nil {
		return nil, err
	}
	return newIdentity(p, trust, f.Server, pins)
}

// WriteIdentity atomically replaces path with a file of mode 0600. It writes
// only what ParseIdentity accepts.
func WriteIdentity(path string, id *Identity) error {
	data, err := encodeIdentity(id)
	if err != nil {
		return err
	}
	if _, err := ParseIdentity(data); err != nil {
		return err
	}
	return WriteSecret(path, data)
}

func encodeIdentity(id *Identity) ([]byte, error) {
	pq, err := encodeHalf(id.Pair.PQ)
	if err != nil {
		return nil, err
	}
	classic, err := encodeHalf(id.Pair.Classic)
	if err != nil {
		return nil, err
	}
	return encodeFile(identityFile{1, id.Server, encodePins(id.ServerPins), pq, classic, id.Trust.PQRoot.Raw, id.Trust.ClassicRoot.Raw})
}

func encodeFile(v any) ([]byte, error) {
	data, err := json.Marshal(v, jsontext.WithIndent("  "))
	return append(data, '\n'), err
}

func encodeHalf(c tls.Certificate) (halfFile, error) {
	key, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	return halfFile{c.Leaf.Raw, key}, err
}

func decodeHalf(h halfFile) (tls.Certificate, error) {
	leaf, err := x509.ParseCertificate(h.Cert)
	if err != nil {
		return tls.Certificate{}, errors.New("damaged certificate")
	}
	key, err := x509.ParsePKCS8PrivateKey(h.Key)
	if err != nil {
		return tls.Certificate{}, errors.New("damaged private key")
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return tls.Certificate{}, errors.New("unsupported private key")
	}
	if pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(leaf.PublicKey) {
		return tls.Certificate{}, errors.New("private key does not match its certificate")
	}
	return tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: signer, Leaf: leaf}, nil
}
