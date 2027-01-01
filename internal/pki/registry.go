package pki

import (
	"bytes"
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

// MaxAliases is how many aliases a client may have.
const MaxAliases = 1

// ErrServerExists means that the host has a server identity that is not revoked.
var ErrServerExists = errors.New("already has a server identity")

// Entry describes one issued identity. It contains no secrets.
type Entry struct {
	Serial, Name, Role        string
	Domains                   []string // sorted; for a server its one host
	Aliases                   []string // client: more names that the registry lets it serve, sorted; see AddAlias
	PQKeyHash, ClassicKeyHash [48]byte // SHA-384 of SubjectPublicKeyInfo
	NotAfter                  time.Time
	Revoked                   bool
	ServerPins                []ServerPin // client: the server keys in its identity file
}

// Pin returns the keys of a server entry in the form that clients pin.
func (e Entry) Pin() ServerPin { return ServerPin{e.PQKeyHash, e.ClassicKeyHash} }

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
		if err := checkAliases(e.Aliases, e.Domains); err != nil {
			return err
		}
	case e.Role != RoleServer:
		return fmt.Errorf("unknown role %q", e.Role)
	case len(e.Domains) != 1:
		return errors.New("a server needs exactly one host name or address")
	case len(e.Aliases) != 0:
		return errors.New("a server cannot have an alias")
	default:
		if h, err := NormalizeHost(e.Domains[0]); err != nil || h != e.Domains[0] {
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
	byDomain map[string]int // domains and aliases of clients that are not revoked
}

// NewRegistry returns the registry of a new CA.
func NewRegistry() *Registry { return &Registry{Generation: 1} }

func newRegistry(generation uint64, entries []Entry) (*Registry, error) {
	if generation == 0 {
		return nil, errors.New("generation must be positive")
	}
	r := &Registry{Generation: generation, entries: entries, bySerial: map[string]int{}, byDomain: map[string]int{}}
	hosts, serverKeys := map[string]int{}, map[[48]byte]bool{} // of servers that are not revoked
	for i, e := range entries {
		err := e.check()
		if err == nil {
			err = checkPins(e.Role, e.ServerPins)
		}
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", i+1, err)
		}
		if _, dup := r.bySerial[e.Serial]; dup {
			return nil, fmt.Errorf("serial %s is listed twice", e.Serial)
		}
		r.bySerial[e.Serial] = i
		if e.Revoked {
			continue
		}
		if e.Role == RoleServer {
			// One entry for each key pair, so that revoking it is enough to
			// withdraw the keys, and never more for a host than a client can pin.
			if serverKeys[e.PQKeyHash] || serverKeys[e.ClassicKeyHash] {
				return nil, fmt.Errorf("entry %d: another valid server has the same key", i+1)
			}
			serverKeys[e.PQKeyHash], serverKeys[e.ClassicKeyHash] = true, true
			host := e.Domains[0]
			if hosts[host]++; hosts[host] > maxServerPins {
				return nil, fmt.Errorf("host %s would have more than %d valid server identities: revoke the oldest first", host, maxServerPins)
			}
			continue
		}
		// Expired owners count too. The rule then does not depend on the
		// clock, and Add revokes an expired owner that gets a successor.
		for _, names := range [][]string{e.Domains, e.Aliases} {
			for _, d := range names {
				if _, dup := r.byDomain[d]; dup {
					return nil, fmt.Errorf("domain %s has two owners", d)
				}
				r.byDomain[d] = i
			}
		}
	}
	return r, nil
}

func (r *Registry) entry(i int) Entry {
	e := r.entries[i]
	e.Domains, e.Aliases, e.ServerPins = slices.Clone(e.Domains), slices.Clone(e.Aliases), slices.Clone(e.ServerPins)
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

// Owner returns the one client that may serve the normalized domain now. The
// domain is in its certificate, or it is one of its aliases.
func (r *Registry) Owner(domain string) (Entry, bool) {
	i, ok := r.byDomain[domain]
	if !ok || !r.entries[i].Active(time.Now()) {
		return Entry{}, false
	}
	return r.entry(i), true
}

// Domains returns the sorted names that have an owner now, aliases included.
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

// Add registers a new identity. The entries it takes over from are revoked in
// the same step and returned.
//
// A client name and a domain have at most one owner: if e takes over either
// from an active entry, that is ErrOwned unless replace is set. Names are
// exclusive because a client locks its identity by name: two identities with
// one name could not run on the same machine.
//
// A client that takes over from an entry of the same name also takes its
// aliases: renewing an identity must not take a website down. Other aliases
// end with the entry they belong to. A domain that is the alias of a client
// which stays is refused, also with replace.
//
// A server with the keys of a valid entry is its renewal. Other keys for a host
// that has a server are ErrServerExists unless replace is set, also when that
// server is expired: its clients would reject the new keys, so nobody should
// change them by accident. See AddNextServer for a planned change.
func (r *Registry) Add(e Entry, replace bool, now time.Time) (*Registry, []Entry, error) {
	entries := r.Entries()
	renewal := false
	if e.Role == RoleServer {
		_, renewal = r.ValidServer(e.Pin())
		if !renewal && r.knownServer(e.Pin()) {
			return nil, nil, errors.New("these server keys were revoked")
		}
	}
	var revoked []Entry
	for i := range entries {
		old := &entries[i]
		switch {
		case old.Revoked || old.Role != e.Role:
			continue
		case e.Role == RoleServer:
			if !slices.Equal(old.Domains, e.Domains) || renewal && old.Pin() != e.Pin() {
				continue
			}
			if !renewal && !replace {
				return nil, nil, fmt.Errorf("host %s (serial %s) %w", old.Domains[0], old.Serial, ErrServerExists)
			}
		default:
			if !overlap(*old, e) {
				if i := slices.IndexFunc(old.Aliases, func(a string) bool { return slices.Contains(e.Domains, a) }); i >= 0 {
					return nil, nil, fmt.Errorf("%s is an alias of client %s (serial %s): remove the alias first", old.Aliases[i], old.Name, old.Serial)
				}
				continue
			}
			if old.Active(now) && !replace {
				return nil, nil, fmt.Errorf("client %s (%s, serial %s) %w", old.Name, strings.Join(old.Domains, ", "), old.Serial, ErrOwned)
			}
			if old.Name == e.Name { // at most one entry: names are exclusive
				for _, a := range old.Aliases {
					if !slices.Contains(e.Domains, a) && !slices.Contains(e.Aliases, a) {
						e.Aliases = append(slices.Clone(e.Aliases), a)
					}
				}
				slices.Sort(e.Aliases)
			}
		}
		old.Revoked = true
		revoked = append(revoked, *old) // with its aliases, for the caller
		old.Aliases = nil
	}
	next, err := r.with(entries, e)
	return next, revoked, err
}

// AddNextServer registers a server with new keys and keeps the current one.
// Clients issued from now on pin both, until one of them is revoked.
func (r *Registry) AddNextServer(e Entry) (*Registry, error) {
	if e.Role != RoleServer || r.knownServer(e.Pin()) {
		return nil, errors.New("not a server with new keys")
	}
	return r.with(r.Entries(), e)
}

func (r *Registry) with(entries []Entry, e Entry) (*Registry, error) {
	e.Domains, e.Aliases, e.ServerPins = slices.Clone(e.Domains), slices.Clone(e.Aliases), slices.Clone(e.ServerPins)
	return newRegistry(r.Generation+1, append(entries, e))
}

func (r *Registry) knownServer(p ServerPin) bool {
	return slices.ContainsFunc(r.entries, func(e Entry) bool { return e.Role == RoleServer && e.Pin() == p })
}

// ValidServer returns the one server entry with these keys that is not revoked.
// It may be expired: then its keys can still be renewed.
func (r *Registry) ValidServer(p ServerPin) (Entry, bool) {
	i := slices.IndexFunc(r.entries, func(e Entry) bool { return e.Role == RoleServer && !e.Revoked && e.Pin() == p })
	if i < 0 {
		return Entry{}, false
	}
	return r.entry(i), true
}

// ValidServers counts the server entries of a normalized host that are not
// revoked. They may be expired.
func (r *Registry) ValidServers(host string) int {
	n := 0
	for _, e := range r.entries {
		if e.Role == RoleServer && !e.Revoked && e.Domains[0] == host {
			n++
		}
	}
	return n
}

// ServerPins returns the keys of the active servers of a normalized host, in
// the order of issuance. New clients pin exactly these.
func (r *Registry) ServerPins(host string, now time.Time) []ServerPin {
	var out []ServerPin
	for _, e := range r.entries {
		if e.Role == RoleServer && e.Domains[0] == host && e.Active(now) {
			out = append(out, e.Pin())
		}
	}
	return out
}

// Outdated returns the active clients of a server host that need a new identity
// file: they do not accept all its current keys, or still accept revoked ones.
func (r *Registry) Outdated(host string, now time.Time) []Entry {
	keys := map[ServerPin]bool{} // all that the host ever had; true if not revoked
	for _, e := range r.entries {
		if e.Role == RoleServer && e.Domains[0] == host {
			keys[e.Pin()] = keys[e.Pin()] || !e.Revoked
		}
	}
	current := r.ServerPins(host, now)
	var out []Entry
	for i, e := range r.entries {
		if e.Role != RoleClient || !e.Active(now) {
			continue
		}
		ours, outdated := false, false
		for _, p := range e.ServerPins {
			valid, known := keys[p]
			ours, outdated = ours || known, outdated || known && !valid
		}
		for _, p := range current {
			outdated = outdated || !slices.Contains(e.ServerPins, p)
		}
		if ours && outdated {
			out = append(out, r.entry(i))
		}
	}
	return out
}

func overlap(a, b Entry) bool {
	return a.Name == b.Name || slices.ContainsFunc(a.Domains, func(d string) bool { return slices.Contains(b.Domains, d) })
}

// AddAlias lets the client with this serial serve one more exact name, without
// a new identity: its certificate and keys stay as they are. The server routes
// the alias to the session of that client, and the client cannot ask for it.
// An alias is subject to the same rule as a domain: one owner.
func (r *Registry) AddAlias(serial, alias string, now time.Time) (*Registry, error) {
	i, ok := r.bySerial[serial]
	if !ok {
		return nil, fmt.Errorf("unknown serial %q", serial)
	}
	if e := r.entries[i]; e.Role != RoleClient || !e.Active(now) {
		return nil, fmt.Errorf("serial %s is not a valid client: only a client that is neither revoked nor expired can get an alias", serial)
	}
	names, err := normalizeDomains([]string{alias})
	if err != nil {
		return nil, err
	}
	alias = names[0]
	if j, taken := r.byDomain[alias]; taken {
		o := r.entries[j]
		return nil, fmt.Errorf("%s is already a domain or an alias of client %s (serial %s)", alias, o.Name, o.Serial)
	}
	entries := r.Entries()
	e := &entries[i]
	if len(e.Aliases) >= MaxAliases {
		return nil, fmt.Errorf("client %s already has the alias %s: remove it first", e.Name, strings.Join(e.Aliases, ", "))
	}
	e.Aliases = append(e.Aliases, alias)
	slices.Sort(e.Aliases)
	return newRegistry(r.Generation+1, entries)
}

// RemoveAlias takes an alias away and returns the client that had it.
func (r *Registry) RemoveAlias(alias string) (*Registry, Entry, error) {
	alias, err := NormalizeDomain(alias)
	if err != nil {
		return nil, Entry{}, err
	}
	i, ok := r.byDomain[alias]
	if !ok {
		return nil, Entry{}, fmt.Errorf("no client has the alias %s", alias)
	}
	entries := r.Entries()
	e := &entries[i]
	j := slices.Index(e.Aliases, alias)
	if j < 0 {
		return nil, Entry{}, fmt.Errorf("%s is a domain in the identity of client %s, not an alias", alias, e.Name)
	}
	e.Aliases = slices.Delete(e.Aliases, j, j+1)
	next, err := newRegistry(r.Generation+1, entries)
	return next, *e, err
}

// Revoke marks an identity as revoked. There is no way back. Its aliases end
// with it.
func (r *Registry) Revoke(serial string) (*Registry, error) {
	i, ok := r.bySerial[serial]
	if !ok {
		return nil, fmt.Errorf("unknown serial %q", serial)
	}
	if r.entries[i].Revoked {
		return nil, fmt.Errorf("serial %s is already revoked", serial)
	}
	entries := r.Entries()
	entries[i].Revoked, entries[i].Aliases = true, nil
	return newRegistry(r.Generation+1, entries)
}

type registryFile struct {
	Version    int         `json:"okproxyRegistry"`
	Generation uint64      `json:"generation"`
	Entries    []entryFile `json:"entries"`
}

// Status is a word, not a flag, so that a missing field cannot mean "not revoked".
type entryFile struct {
	Serial     string    `json:"serial"`
	Name       string    `json:"name"`
	Role       string    `json:"role"`
	Status     string    `json:"status"` // valid | revoked
	Domains    []string  `json:"domains"`
	Aliases    []string  `json:"aliases,omitempty"` // absent without one, so such a file is as it always was
	NotAfter   time.Time `json:"notAfter"`
	pinFile              // the keys of this identity
	ServerKeys []pinFile `json:"serverKeys"`
}

// Encode returns the file contents. The same registry always gives the same bytes.
func (r *Registry) Encode() ([]byte, error) {
	f := registryFile{Version: 1, Generation: r.Generation, Entries: []entryFile{}}
	for _, e := range r.entries {
		status := "valid"
		if e.Revoked {
			status = "revoked"
		}
		f.Entries = append(f.Entries, entryFile{e.Serial, e.Name, e.Role, status, e.Domains, e.Aliases, e.NotAfter.UTC(),
			encodePins([]ServerPin{e.Pin()})[0], encodePins(e.ServerPins)})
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
		own, err := e.pinFile.decode()
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", i+1, err)
		}
		pins, err := decodePins(e.ServerKeys)
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", i+1, err)
		}
		entries[i] = Entry{Serial: e.Serial, Name: e.Name, Role: e.Role, Domains: e.Domains, Aliases: e.Aliases, NotAfter: e.NotAfter,
			PQKeyHash: own.PQ, ClassicKeyHash: own.Classic, Revoked: e.Status == "revoked", ServerPins: pins}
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
