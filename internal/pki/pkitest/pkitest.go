// Package pkitest gives tests a throwaway CA, identities and a registry file.
package pkitest

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/pki"
)

const (
	year = 365 * 24 * time.Hour
	host = "127.0.0.1"
)

// Kit is one CA with everything it issued. Files are in a t.TempDir().
// Call its methods from the test goroutine only.
type Kit struct {
	CA           *pki.CA
	Server       *pki.Identity // for host 127.0.0.1, listed in the registry; clients pin its keys
	ServerPath   string        // identity file of Server
	Registry     *pki.Registry // current contents of RegistryPath
	RegistryPath string

	// ServerAddr goes into new client identities. Set it once the port of a
	// test server is known, or use the client's server override.
	ServerAddr string

	t   testing.TB
	dir string
}

// New creates a CA, a server identity and a registry with only that server.
func New(t testing.TB) *Kit {
	t.Helper()
	k := &Kit{t: t, dir: t.TempDir(), ServerAddr: "127.0.0.1:9443", Registry: pki.NewRegistry()}
	k.RegistryPath = filepath.Join(k.dir, "registry.json")
	var err error
	// An old CA can issue identities that expire at any chosen moment.
	if k.CA, err = pki.NewCA("test", time.Now().Add(-2*year)); err != nil {
		t.Fatal(err)
	}
	if k.Server, err = k.CA.IssueServer(host, time.Now()); err != nil {
		t.Fatal(err)
	}
	k.ServerPath = k.Write(k.Server)
	k.add(k.Server, false)
	return k
}

// Pins returns the server keys that new clients pin.
func (k *Kit) Pins() []pki.ServerPin { return k.Registry.ServerPins(host, time.Now()) }

// RenewServer gives Server new certificates for the same keys. Existing
// clients accept it.
func (k *Kit) RenewServer() {
	k.t.Helper()
	id, err := k.CA.RenewServer(k.Server, time.Now())
	if err != nil {
		k.t.Fatal(err)
	}
	k.add(id, false)
	k.Server, k.ServerPath = id, k.Write(id)
}

// ReplaceServer gives Server new keys, which existing clients reject. With
// keepOld the old identity stays valid too, and new clients accept both.
func (k *Kit) ReplaceServer(keepOld bool) {
	k.t.Helper()
	id, err := k.CA.IssueServer(host, time.Now())
	if err != nil {
		k.t.Fatal(err)
	}
	if keepOld {
		e, err := id.Entry()
		if err != nil {
			k.t.Fatal(err)
		}
		k.save(k.Registry.AddNextServer(e))
	} else {
		k.add(id, true)
	}
	k.Server, k.ServerPath = id, k.Write(id)
}

// Client issues an identity for one year and adds it to the registry file. It
// fails the test if another client owns the name or a domain. For an identity
// that the registry does not know, call k.CA.IssueClient with k.Pins() instead.
func (k *Kit) Client(name string, domains ...string) *pki.Identity {
	k.t.Helper()
	return k.issue(time.Now(), false, name, domains)
}

// ClientUntil is Client with an expiry at most one year away. It may be in the past.
func (k *Kit) ClientUntil(notAfter time.Time, name string, domains ...string) *pki.Identity {
	k.t.Helper()
	return k.issue(notAfter.Add(-year), false, name, domains)
}

// Replace is Client, but revokes earlier owners of the name or the domains in
// the same registry generation.
func (k *Kit) Replace(name string, domains ...string) *pki.Identity {
	k.t.Helper()
	return k.issue(time.Now(), true, name, domains)
}

// Revoke marks id as revoked in the registry file.
func (k *Kit) Revoke(id *pki.Identity) {
	k.t.Helper()
	next, err := k.Registry.Revoke(id.Serial)
	k.save(next, err)
}

// Alias lets id serve alias too, in the registry file. Its identity stays as it is.
func (k *Kit) Alias(id *pki.Identity, alias string) {
	k.t.Helper()
	k.save(k.Registry.AddAlias(id.Serial, alias, time.Now()))
}

// RemoveAlias takes alias away from the client that has it.
func (k *Kit) RemoveAlias(alias string) {
	k.t.Helper()
	next, _, err := k.Registry.RemoveAlias(alias)
	k.save(next, err)
}

// Write stores id as a 0600 file in the kit's directory and returns the path.
func (k *Kit) Write(id *pki.Identity) string {
	k.t.Helper()
	path := filepath.Join(k.dir, id.Name+"-"+id.Serial+".okproxy")
	if err := pki.WriteIdentity(path, id); err != nil {
		k.t.Fatal(err)
	}
	return path
}

func (k *Kit) issue(now time.Time, replace bool, name string, domains []string) *pki.Identity {
	k.t.Helper()
	id, err := k.CA.IssueClient(name, k.ServerAddr, domains, k.Pins(), now)
	if err != nil {
		k.t.Fatal(err)
	}
	k.add(id, replace)
	return id
}

func (k *Kit) add(id *pki.Identity, replace bool) {
	k.t.Helper()
	e, err := id.Entry()
	if err != nil {
		k.t.Fatal(err)
	}
	next, _, err := k.Registry.Add(e, replace, time.Now())
	k.save(next, err)
}

func (k *Kit) save(next *pki.Registry, err error) {
	k.t.Helper()
	if err == nil {
		err = pki.WriteRegistry(k.RegistryPath, next)
	}
	if err != nil {
		k.t.Fatal(err)
	}
	k.Registry = next
}
