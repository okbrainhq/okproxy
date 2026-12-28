// Package dualauth authenticates both ends of a tunnel connection twice.
//
//  1. TLS 1.3 with the hybrid key exchange SecP384r1MLKEM1024 and mutual
//     ML-DSA-87 certificates, done entirely by crypto/tls.
//  2. Inside that session each side proves its P-384 identity by signing the
//     TLS exporter and both ML-DSA certificates. The client proves first.
//
// Both must succeed and there is no fallback. A client also requires that both
// keys of the server are pinned in its identity.
//
// Tunnel frames follow on the same connection. The client is authenticated once
// it has verified the server's proof. The server only knows that it sent its
// proof, so it must not treat the peer as ready before it has received a valid
// INIT.
package dualauth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"time"

	"github.com/okbrainhq/okproxy/internal/pki"
)

const (
	// ALPN is how a client announces this protocol in its first message.
	ALPN = "okproxy-dual/1"

	// Timeout is the limit for TLS and proof together. A listener that runs
	// the handshake itself must start it at accept and use the same context
	// for HandshakeContext and ServerProof.
	Timeout = 10 * time.Second

	keyExchange   = tls.SecP384r1MLKEM1024
	proofLabel    = "okproxy dual-auth v1 classic proof\x00"
	exporterLabel = "EXPORTER-okproxy-dual-auth-v1"
	maxProof      = 16 << 10
)

// Peer is the authenticated identity of the other side.
type Peer struct {
	Name, Serial              string
	Domains                   []string // sorted; for a server its one host
	NotAfter                  time.Time
	PQKeyHash, ClassicKeyHash [48]byte // SHA-384 of SubjectPublicKeyInfo
}

// Config is what one side needs. It is not modified and may be shared.
type Config struct {
	Identity   *pki.Identity
	ServerName string // client: host name or IP of the server, without port or brackets

	// Authorize decides about a peer after both proofs have verified. It is
	// required. If it returns an error the connection is closed and the peer
	// is not told why.
	Authorize func(*Peer) error
}

// AllowAny is the Authorize function of clients. Client itself accepts only a
// server that the CA certified for ServerName and whose keys are pinned.
func AllowAny(*Peer) error { return nil }

// ServerTLS returns a new TLS configuration for accepting dual clients, also
// for use in GetConfigForClient. After the handshake call ServerProof.
func (c *Config) ServerTLS() *tls.Config { return c.tlsConfig() }

func (c *Config) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{keyExchange}, // the only one: no fallback exists
		Certificates:           []tls.Certificate{c.Identity.Pair.PQ},
		RootCAs:                c.Identity.Trust.PQ,
		ClientCAs:              c.Identity.Trust.PQ,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ServerName:             c.ServerName,
		NextProtos:             []string{ALPN},
		SessionTicketsDisabled: true, // no resumption: every session is fully authenticated
		VerifyConnection:       checkPolicy,
	}
}

// checkPolicy pins the negotiated parameters. It runs inside the handshake,
// before the peer has proved possession of its key, so it must not authorize.
func checkPolicy(cs tls.ConnectionState) error {
	switch {
	case cs.Version != tls.VersionTLS13:
		return errors.New("not TLS 1.3")
	case cs.CurveID != keyExchange:
		return fmt.Errorf("key exchange %v is not allowed", cs.CurveID)
	case cs.DidResume:
		return errors.New("resumed session")
	case cs.NegotiatedProtocol != ALPN:
		return errors.New("wrong ALPN protocol")
	case len(cs.VerifiedChains) == 0:
		return errors.New("peer certificate not verified")
	}
	for _, cert := range cs.VerifiedChains[0] {
		if !pki.IsMLDSA87(cert) {
			return fmt.Errorf("%q is not an ML-DSA-87 certificate", cert.Subject.CommonName)
		}
	}
	return nil
}

// checkServer is checkPolicy for clients. It also looks for the ML-DSA key in
// the pins. The complete check follows with the proof, but here it comes before
// the client sends its certificate, so a forged server does not learn who
// connects.
func (c *Config) checkServer(cs tls.ConnectionState) error {
	if err := checkPolicy(cs); err != nil {
		return err
	}
	key := pki.KeyHash(cs.PeerCertificates[0])
	if !slices.ContainsFunc(c.Identity.ServerPins, func(p pki.ServerPin) bool { return p.PQ == key }) {
		return errNotPinned
	}
	return nil
}

// ErrNoProof means that TLS succeeded, but the peer closed the connection where
// its proof belongs. A server does that when Authorize refuses a client, for
// example because the registry does not list it.
var ErrNoProof = errors.New("connection closed; the other side may have rejected this one")

var errNotPinned = errors.New("the server does not have the keys in this identity file; " +
	"if it was given new keys, this client needs a new file, otherwise this is not the real server")

func (c *Config) check() error {
	if c.Identity == nil || c.Identity.Pair == nil || c.Identity.Trust == nil {
		return errors.New("no identity configured")
	}
	if c.Authorize == nil { // fail closed
		return errors.New("no Authorize function configured")
	}
	return nil
}

// ServerProof runs the second authentication on a connection that completed
// its handshake with ServerTLS. No tunnel data may be used before it returns
// without error. On an error the connection is closed.
func (c *Config) ServerProof(ctx context.Context, conn *tls.Conn) (*Peer, error) {
	return guard(ctx, conn.NetConn(), func(context.Context) (*Peer, error) {
		if err := c.check(); err != nil {
			return nil, err
		}
		cs := conn.ConnectionState()
		if !cs.HandshakeComplete {
			return nil, errors.New("handshake is not complete")
		}
		// The caller chose the TLS configuration, so do not rely on it.
		if err := checkPolicy(cs); err != nil {
			return nil, err
		}
		peer, err := c.readProof(conn, &cs, pki.RoleClient)
		if err != nil {
			return nil, err
		}
		if err := c.Authorize(peer); err != nil {
			return nil, fmt.Errorf("client %s not authorized: %w", peer.Serial, err)
		}
		return peer, c.sendProof(conn, &cs, pki.RoleServer)
	})
}

// Client authenticates an outgoing connection. On an error raw is closed.
func Client(ctx context.Context, raw net.Conn, c *Config) (*tls.Conn, *Peer, error) {
	var conn *tls.Conn
	peer, err := guard(ctx, raw, func(ctx context.Context) (*Peer, error) {
		if err := c.check(); err != nil {
			return nil, err
		}
		if c.ServerName == "" {
			return nil, errors.New("no ServerName configured")
		}
		if t := c.Identity.NotAfter; time.Now().After(t) {
			return nil, fmt.Errorf("this identity expired on %s", t.Format(time.DateOnly))
		}
		cfg := c.tlsConfig()
		cfg.VerifyConnection = c.checkServer
		conn = tls.Client(raw, cfg)
		if err := conn.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		cs := conn.ConnectionState()
		if err := c.sendProof(conn, &cs, pki.RoleClient); err != nil {
			return nil, err
		}
		peer, err := c.readProof(conn, &cs, pki.RoleServer)
		if err != nil {
			return nil, err
		}
		return peer, c.Authorize(peer)
	})
	if err != nil {
		return nil, nil, err
	}
	return conn, peer, nil
}

// guard runs fn under the authentication deadline. Closing raw is what
// unblocks fn when the context ends. On any error raw is closed and no
// identity is returned.
func guard(ctx context.Context, raw net.Conn, fn func(context.Context) (*Peer, error)) (*Peer, error) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	peer, err := fn(ctx)
	if !stop() {
		err = ctx.Err()
	}
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("authentication failed: %w", err)
	}
	return peer, nil
}

// proof is sent as a 4-byte big-endian length and strict JSON.
type proof struct {
	Cert []byte `json:"cert"` // P-384 certificate, DER
	Sig  []byte `json:"sig"`  // ECDSA with SHA-384 over transcript(), ASN.1
}

// transcript is what the P-384 key signs. After the NUL-terminated label every
// field has a fixed length, so the encoding is unambiguous. The exporter is
// unique per session and covers the key exchange and the server certificate.
// It does not cover the client certificate, so both ML-DSA certificates are
// hashed in explicitly. The role stops a proof from being sent back.
func transcript(cs *tls.ConnectionState, signer string, self, peer *x509.Certificate) ([]byte, error) {
	exporter, err := cs.ExportKeyingMaterial(exporterLabel, nil, 48)
	if err != nil {
		return nil, err
	}
	server, client := self, peer
	if signer == pki.RoleClient {
		server, client = peer, self
	}
	hs, hc := sha512.Sum384(server.Raw), sha512.Sum384(client.Raw)
	return slices.Concat([]byte(proofLabel), []byte(signer), exporter, hs[:], hc[:]), nil
}

func (c *Config) sendProof(w io.Writer, cs *tls.ConnectionState, self string) error {
	msg, err := transcript(cs, self, c.Identity.Pair.PQ.Leaf, cs.PeerCertificates[0])
	if err != nil {
		return err
	}
	key, ok := c.Identity.Pair.Classic.PrivateKey.(crypto.Signer)
	if !ok {
		return errors.New("identity has no P-384 key")
	}
	sig, err := crypto.SignMessage(key, rand.Reader, msg, crypto.SHA384)
	if err != nil {
		return err
	}
	body, err := json.Marshal(proof{c.Identity.Pair.Classic.Leaf.Raw, sig})
	if err != nil {
		return err
	}
	if len(body) > maxProof {
		return errors.New("own proof is too large")
	}
	_, err = w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...))
	return err
}

func (c *Config) readProof(r io.Reader, cs *tls.ConnectionState, peer string) (*Peer, error) {
	p, err := readProofMessage(r)
	if errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s proof: %w", peer, ErrNoProof)
	}
	if err != nil {
		return nil, fmt.Errorf("%s proof: %w", peer, err)
	}
	out, err := c.verifyProof(p, cs, peer)
	if err != nil {
		return nil, fmt.Errorf("%s proof: %w", peer, err)
	}
	return out, nil
}

// readProofMessage reads exactly one message: the next byte belongs to INIT.
func readProofMessage(r io.Reader) (*proof, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > maxProof {
		return nil, errors.New("bad message size")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	var p proof
	// The JSON error could quote the message, so do not pass it on.
	if json.Unmarshal(body, &p, json.RejectUnknownMembers(true)) != nil || len(p.Cert) == 0 || len(p.Sig) == 0 {
		return nil, errors.New("malformed message")
	}
	return &p, nil
}

func (c *Config) verifyProof(p *proof, cs *tls.ConnectionState, role string) (*Peer, error) {
	classic, err := x509.ParseCertificate(p.Cert)
	if err != nil {
		return nil, errors.New("malformed certificate")
	}
	pq := cs.PeerCertificates[0]
	e, err := c.Identity.Trust.VerifyPair(pq, classic, role, time.Now())
	if err != nil {
		return nil, err
	}
	msg, err := transcript(cs, role, pq, c.Identity.Pair.PQ.Leaf)
	if err != nil {
		return nil, err
	}
	if err := classic.CheckSignature(x509.ECDSAWithSHA384, msg, p.Sig); err != nil {
		return nil, fmt.Errorf("bad signature: %w", err)
	}
	if role == pki.RoleServer {
		// crypto/tls checked the ML-DSA half, and VerifyPair that both halves
		// have the same names. Checked again because it is the whole point.
		if err := classic.VerifyHostname(c.ServerName); err != nil {
			return nil, err
		}
		// Both keys have to come from the same pin.
		if !slices.Contains(c.Identity.ServerPins, e.Pin()) {
			return nil, errNotPinned
		}
	}
	return &Peer{Name: e.Name, Serial: e.Serial, Domains: e.Domains, NotAfter: e.NotAfter,
		PQKeyHash: e.PQKeyHash, ClassicKeyHash: e.ClassicKeyHash}, nil
}
