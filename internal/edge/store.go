package edge

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/okbrainhq/okproxy/internal/acme"
)

const maxStateFile = 256 << 10

// store keeps everything in plain files:
//
//	account.key              the ACME account; the CA finds the rest by this key
//	<domain>/cert.pem        chain, leaf first
//	<domain>/key.pem
//	<domain>/meta.json       a record
type store struct{ dir string }

// record is the durable retry state of one domain. An attempt is recorded
// before the CA is contacted, so a crash or restart loop backs off as well.
type record struct {
	Version     int       `json:"version"`
	Directory   string    `json:"directory,omitempty"` // CA of the stored certificate; empty if imported
	Failures    int       `json:"failures"`
	NextAttempt time.Time `json:"nextAttempt,omitzero"`
	LastError   string    `json:"lastError,omitempty"`
}

const recordVersion = 1

func (s store) path(domain, file string) string { return filepath.Join(s.dir, domain, file) }

// accountKey loads the account key, or creates it on first use. A damaged key
// is set aside: a new account costs nothing, while no account means no HTTPS.
func (s store) accountKey() (key *ecdsa.PrivateKey, damaged error, err error) {
	path := filepath.Join(s.dir, "account.key")
	data, err := readFile(path)
	if err == nil {
		key, damaged = parseAccountKey(data)
		if damaged == nil {
			return key, nil, nil
		}
		if err := os.Rename(path, path+".damaged"); err != nil {
			return nil, damaged, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}
	key, err = newKey()
	if err != nil {
		return nil, damaged, err
	}
	data, err = keyPEM(key)
	if err != nil {
		return nil, damaged, err
	}
	return key, damaged, writeFile(path, data)
}

func parseAccountKey(data []byte) (*ecdsa.PrivateKey, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("not a single PEM private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P384() {
		return nil, errors.New("not a P-384 key")
	}
	return key, nil
}

func newKey() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P384(), rand.Reader) }

func keyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func chainPEM(chain []*x509.Certificate) []byte {
	var b bytes.Buffer
	for _, cert := range chain {
		pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	return b.Bytes()
}

// parseCertificate checks a chain and its key for domain. It does not look at
// the validity dates.
func parseCertificate(domain string, certPEM, keyPEM []byte) (*tls.Certificate, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM) // also checks that they match
	if err != nil {
		return nil, err
	}
	chain, err := acme.ParseChain(certPEM)
	if err != nil {
		return nil, err
	}
	if err := acme.CheckChain(chain, chain[0].PublicKey, domain); err != nil {
		return nil, err
	}
	cert.Leaf = chain[0]
	return &cert, nil
}

// certificate returns nil without an error if none is stored.
func (s store) certificate(domain string) (*tls.Certificate, error) {
	key, err := readFile(s.path(domain, "key.pem"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	chain, err := readFile(s.path(domain, "cert.pem"))
	if err == nil {
		var cert *tls.Certificate
		if cert, err = parseCertificate(domain, chain, key); err == nil {
			return cert, nil
		}
	}
	// saveCertificate may have stopped between its two renames.
	newPath := s.path(domain, "cert.pem.new")
	if chain, newErr := readFile(newPath); newErr == nil {
		if cert, newErr := parseCertificate(domain, chain, key); newErr == nil {
			return cert, os.Rename(newPath, s.path(domain, "cert.pem"))
		}
	}
	return nil, err
}

func (s store) saveCertificate(domain string, certPEM, keyPEM []byte, r record) error {
	if err := os.MkdirAll(filepath.Join(s.dir, domain), 0o700); err != nil {
		return err
	}
	// Two files cannot be replaced in one step. Both new files are on disk
	// before the first rename, and certificate finishes an interrupted pair.
	certPath, keyPath := s.path(domain, "cert.pem"), s.path(domain, "key.pem")
	if err := writeNew(certPath, certPEM); err != nil {
		return err
	}
	if err := writeNew(keyPath, keyPEM); err != nil {
		return err
	}
	for _, path := range []string{keyPath, certPath} {
		if err := os.Rename(path+".new", path); err != nil {
			return err
		}
		if err := syncDir(path); err != nil {
			return err
		}
	}
	return s.saveRecord(domain, r)
}

// record returns the zero record if none is stored.
func (s store) record(domain string) (record, error) {
	data, err := readFile(s.path(domain, "meta.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return record{}, nil
	}
	if err != nil {
		return record{}, err
	}
	var r record
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return record{}, err
	}
	if r.Version != recordVersion || r.Failures < 0 {
		return record{}, errors.New("unknown version or bad values")
	}
	return r, nil
}

func (s store) saveRecord(domain string, r record) error {
	r.Version = recordVersion
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(s.dir, domain), 0o700); err != nil {
		return err
	}
	return writeFile(s.path(domain, "meta.json"), append(data, '\n'))
}

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxStateFile+1))
	if err == nil && len(data) > maxStateFile {
		err = fmt.Errorf("%s is too large", path)
	}
	return data, err
}

// writeFile replaces path atomically and durably.
func writeFile(path string, data []byte) error {
	if err := writeNew(path, data); err != nil {
		return err
	}
	if err := os.Rename(path+".new", path); err != nil {
		return err
	}
	return syncDir(path)
}

// writeNew writes path+".new" with mode 0600 and syncs it.
func writeNew(path string, data []byte) error {
	path += ".new"
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return syncDir(path)
}

func syncDir(path string) error {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
