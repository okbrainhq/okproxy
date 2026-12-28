package pki

import (
	"bytes"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
)

const maxRegistrySize = 8 << 20

// ErrOwned means that another active client has the name or one of the domains.
var ErrOwned = errors.New("already has this name or one of these domains")

// Entry describes one issued identity. It contains no secrets.
type Entry struct {
	Serial, Name, Role        string
	Domains                   []string // sorted; for a server its one host
	PQKeyHash, ClassicKeyHash [48]byte // SHA-384 of SubjectPublicKeyInfo
	NotAfter                  time.Time
	Revoked                   bool
}

// Active reports whether the entry is neither revoked nor expired.
func (e Entry) Active(now time.Time) bool { return !e.Revoked && now.Before(e.NotAfter) }

func (e Entry) check() error {
	if !serialPattern.MatchString(e.Serial) {
		return fmt.Errorf("bad serial %q", e.Serial)
	}
	if err := checkName(e.Name); err != nil {
		return err
	}
	switch {
	case e.Role == RoleClient:
		if err := checkDomains(e.Domains); err != nil {
			return err
		}
	case e.Role != RoleServer:
		return fmt.Errorf("unknown role %q", e.Role)
	case len(e.Domains) != 1:
		return errors.New("a server needs exactly one host name or address")
	default:
		if h, err := normalizeHost(e.Domains[0]); err != nil || h != e.Domains[0] {
			return fmt.Errorf("host %q is not in normal form", e.Domains[0])
		}
	}
	if e.PQKeyHash == ([48]byte{}) || e.ClassicKeyHash == ([48]byte{}) || e.NotAfter.IsZero() {
		return errors.New("missing key hash or expiry")
	}
	return nil
}

// Registry lists every identity the CA ever issued. The server accepts only
// listed keys, so a client certificate forged with a stolen CA key is useless.
//
// A Registry is immutable and safe for concurrent use. Every change makes a
// new one with a higher Generation.
type Registry struct {
	Generation uint64

	entries  []Entry // in the order of issuance
	bySerial map[string]int
	byDomain map[string]int // clients that are not revoked
}

// NewRegistry returns the registry of a new CA.
func NewRegistry() *Registry { return &Registry{Generation: 1} }

func newRegistry(generation uint64, entries []Entry) (*Registry, error) {
	if generation == 0 {
		return nil, errors.New("generation must be positive")
	}
	r := &Registry{Generation: generation, entries: entries, bySerial: map[string]int{}, byDomain: map[string]int{}}
	for i, e := range entries {
		if err := e.check(); err != nil {
			return nil, fmt.Errorf("entry %d: %w", i+1, err)
		}
		if _, dup := r.bySerial[e.Serial]; dup {
			return nil, fmt.Errorf("serial %s is listed twice", e.Serial)
		}
		r.bySerial[e.Serial] = i
		if e.Revoked || e.Role != RoleClient {
			continue
		}
		// Expired owners count too. The rule then does not depend on the
		// clock, and Add revokes an expired owner that gets a successor.
		for _, d := range e.Domains {
			if _, dup := r.byDomain[d]; dup {
				return nil, fmt.Errorf("domain %s has two owners", d)
			}
			r.byDomain[d] = i
		}
	}
	return r, nil
}

func (r *Registry) entry(i int) Entry {
	e := r.entries[i]
	e.Domains = slices.Clone(e.Domains)
	return e
}

// Lookup finds an identity by serial, also when it is revoked or expired.
func (r *Registry) Lookup(serial string) (Entry, bool) {
	i, ok := r.bySerial[serial]
	if !ok {
		return Entry{}, false
	}
	return r.entry(i), true
}

// Owner returns the one client that may serve the normalized domain now.
func (r *Registry) Owner(domain string) (Entry, bool) {
	i, ok := r.byDomain[domain]
	if !ok || !r.entries[i].Active(time.Now()) {
		return Entry{}, false
	}
	return r.entry(i), true
}

// Domains returns the sorted names that have an owner now.
func (r *Registry) Domains() []string {
	var out []string
	now := time.Now()
	for d, i := range r.byDomain {
		if r.entries[i].Active(now) {
			out = append(out, d)
		}
	}
	slices.Sort(out)
	return out
}

// Entries returns all identities in the order of issuance.
func (r *Registry) Entries() []Entry {
	out := make([]Entry, len(r.entries))
	for i := range r.entries {
		out[i] = r.entry(i)
	}
	return out
}

// Add registers a new identity. A client name and a domain have at most one
// owner: if e takes over either from an active entry, that is ErrOwned unless
// replace is set. The old entries are revoked in the same step and returned.
//
// Names are exclusive because a client locks its identity by name: two
// identities with one name could not run on the same machine.
func (r *Registry) Add(e Entry, replace bool, now time.Time) (*Registry, []Entry, error) {
	entries := r.Entries()
	var revoked []Entry
	for i := range entries {
		old := &entries[i]
		if e.Role != RoleClient || old.Role != RoleClient || old.Revoked || !overlap(*old, e) {
			continue
		}
		if old.Active(now) && !replace {
			return nil, nil, fmt.Errorf("client %s (%s, serial %s) %w", old.Name, strings.Join(old.Domains, ", "), old.Serial, ErrOwned)
		}
		old.Revoked = true
		revoked = append(revoked, *old)
	}
	e.Domains = slices.Clone(e.Domains)
	next, err := newRegistry(r.Generation+1, append(entries, e))
	return next, revoked, err
}

func overlap(a, b Entry) bool {
	return a.Name == b.Name || slices.ContainsFunc(a.Domains, func(d string) bool { return slices.Contains(b.Domains, d) })
}

// Revoke marks an identity as revoked. There is no way back.
func (r *Registry) Revoke(serial string) (*Registry, error) {
	i, ok := r.bySerial[serial]
	if !ok {
		return nil, fmt.Errorf("unknown serial %q", serial)
	}
	if r.entries[i].Revoked {
		return nil, fmt.Errorf("serial %s is already revoked", serial)
	}
	entries := r.Entries()
	entries[i].Revoked = true
	return newRegistry(r.Generation+1, entries)
}

type registryFile struct {
	Version    int         `json:"okproxyRegistry"`
	Generation uint64      `json:"generation"`
	Entries    []entryFile `json:"entries"`
}

// Status is a word, not a flag, so that a missing field cannot mean "not revoked".
type entryFile struct {
	Serial         string    `json:"serial"`
	Name           string    `json:"name"`
	Role           string    `json:"role"`
	Status         string    `json:"status"` // valid | revoked
	Domains        []string  `json:"domains"`
	NotAfter       time.Time `json:"notAfter"`
	PQKeyHash      string    `json:"pqKeySHA384"`
	ClassicKeyHash string    `json:"classicKeySHA384"`
}

// Encode returns the file contents. The same registry always gives the same bytes.
func (r *Registry) Encode() ([]byte, error) {
	f := registryFile{Version: 1, Generation: r.Generation, Entries: []entryFile{}}
	for _, e := range r.entries {
		status := "valid"
		if e.Revoked {
			status = "revoked"
		}
		f.Entries = append(f.Entries, entryFile{e.Serial, e.Name, e.Role, status, e.Domains, e.NotAfter.UTC(),
			hex.EncodeToString(e.PQKeyHash[:]), hex.EncodeToString(e.ClassicKeyHash[:])})
	}
	return encodeFile(f)
}

// ParseRegistry decodes and checks a registry file. Any problem is an error:
// a damaged list must never look like a list without revocations.
func ParseRegistry(data []byte) (*Registry, error) {
	if len(data) > maxRegistrySize {
		return nil, errors.New("registry is too large")
	}
	var f registryFile
	if err := json.Unmarshal(data, &f, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("not a registry file: %w", err)
	}
	if f.Version != 1 || f.Entries == nil {
		return nil, errors.New("not a registry file of version 1")
	}
	entries := make([]Entry, len(f.Entries))
	for i, e := range f.Entries {
		if e.Status != "valid" && e.Status != "revoked" {
			return nil, fmt.Errorf("entry %d: bad status %q", i+1, e.Status)
		}
		entries[i] = Entry{Serial: e.Serial, Name: e.Name, Role: e.Role, Domains: e.Domains, NotAfter: e.NotAfter, Revoked: e.Status == "revoked"}
		for _, h := range []struct {
			out *[48]byte
			hex string
		}{{&entries[i].PQKeyHash, e.PQKeyHash}, {&entries[i].ClassicKeyHash, e.ClassicKeyHash}} {
			b, err := hex.DecodeString(h.hex)
			if err != nil || len(b) != len(h.out) {
				return nil, fmt.Errorf("entry %d: bad key hash", i+1)
			}
			copy(h.out[:], b)
		}
	}
	return newRegistry(f.Generation, entries)
}

// LoadRegistry reads a registry file. It refuses files that group or others
// can write, because whoever writes the registry decides who gets in.
func LoadRegistry(path string) (*Registry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s: must be a regular file that only its owner can write (mode %04o)", path, st.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRegistrySize+1))
	if err != nil {
		return nil, err
	}
	r, err := ParseRegistry(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

// Reload reads path for a running server. It returns r itself if nothing
// changed. On an error, including a lower generation, keep using r.
func (r *Registry) Reload(path string) (*Registry, error) {
	next, err := LoadRegistry(path)
	if err != nil {
		return nil, err
	}
	if next.Generation > r.Generation {
		return next, nil
	}
	if next.Generation < r.Generation {
		return nil, fmt.Errorf("%s: generation %d is older than the running %d", path, next.Generation, r.Generation)
	}
	a, err := r.Encode()
	if err != nil {
		return nil, err
	}
	b, err := next.Encode()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(a, b) {
		return nil, fmt.Errorf("%s: differs from the running registry but has the same generation %d", path, r.Generation)
	}
	return r, nil
}

// WriteRegistry atomically replaces path with a file of mode 0644.
func WriteRegistry(path string, r *Registry) error {
	data, err := r.Encode()
	if err != nil {
		return err
	}
	return writeFile(path, data, 0o644)
}
