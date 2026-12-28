package pkitest

import (
	"slices"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/pki"
)

func TestKit(t *testing.T) {
	k := New(t)
	onDisk := func() *pki.Registry {
		t.Helper()
		r, err := pki.LoadRegistry(k.RegistryPath)
		if err != nil || r.Generation != k.Registry.Generation {
			t.Fatal(r, err)
		}
		return r
	}
	if s, err := pki.LoadIdentity(k.ServerPath); err != nil || s.Serial != k.Server.Serial {
		t.Fatal(s, err)
	}
	if e, ok := onDisk().Lookup(k.Server.Serial); !ok || e.Role != pki.RoleServer {
		t.Fatal(e, ok)
	}
	a := k.Client("a", "a.example.test")
	if id, err := pki.LoadIdentity(k.Write(a)); err != nil || id.Server != k.ServerAddr {
		t.Fatal(id, err)
	}
	b := k.Replace("b", "a.example.test")
	if e, ok := onDisk().Owner("a.example.test"); !ok || e.Serial != b.Serial {
		t.Fatal(e, ok)
	}
	k.Revoke(b)
	if len(onDisk().Domains()) != 0 {
		t.Fatal("still owned")
	}
	// Clients pin the server that is current when they are issued.
	accepts := func(id *pki.Identity) bool {
		e, err := k.Server.Entry()
		return err == nil && slices.Contains(id.ServerPins, e.Pin())
	}
	first := k.Client("e", "e.example.test")
	k.RenewServer()
	if s, err := pki.LoadIdentity(k.ServerPath); err != nil || s.Serial != k.Server.Serial || !accepts(first) {
		t.Fatal("after renewal", err)
	}
	k.ReplaceServer(true)
	if both := k.Replace("e", "e.example.test"); len(both.ServerPins) != 2 || !accepts(both) || accepts(first) {
		t.Fatal("after a planned change")
	}
	k.ReplaceServer(false)
	last := k.Replace("e", "e.example.test")
	if len(last.ServerPins) != 1 || !accepts(last) || len(onDisk().Outdated("127.0.0.1", time.Now())) != 0 {
		t.Fatal("after a replacement")
	}
	k.Revoke(last)

	gone, soon := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	if id := k.ClientUntil(gone, "c", "c.example.test"); id.NotAfter.Sub(gone).Abs() > time.Second {
		t.Fatal(id.NotAfter)
	}
	k.ClientUntil(soon, "d", "d.example.test")
	if got := onDisk().Domains(); len(got) != 1 || got[0] != "d.example.test" {
		t.Fatal(got)
	}
}
