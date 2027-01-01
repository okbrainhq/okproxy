package pki

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRegistryAliases(t *testing.T) {
	now := time.Now()
	next := now.AddDate(1, 0, 0)
	r := NewRegistry()
	add := func(e Entry, replace bool) []Entry {
		t.Helper()
		n, revoked, err := r.Add(e, replace, now)
		if err != nil {
			t.Fatal(err)
		}
		r = n
		return revoked
	}
	a, b := entry("a", next, "a.test"), entry("b", next, "b.test", "c.test")
	add(a, false)
	add(b, false)
	plain := must(r.Encode())
	if bytes.Contains(plain, []byte("alias")) {
		t.Fatalf("a registry without aliases must look as it always did:\n%s", plain)
	}

	// The alias is written in its one spelling and has one owner, like a domain.
	generation := r.Generation
	r = must(r.AddAlias(a.Serial, " Alias.Test. ", now))
	if r.Generation != generation+1 {
		t.Fatal("generation", r.Generation)
	}
	if e, ok := r.Owner("alias.test"); !ok || e.Serial != a.Serial || !slices.Equal(e.Aliases, []string{"alias.test"}) || !slices.Equal(e.Domains, []string{"a.test"}) {
		t.Fatal(e, ok)
	}
	if got := r.Domains(); !slices.Equal(got, []string{"a.test", "alias.test", "b.test", "c.test"}) {
		t.Fatal(got)
	}
	if e, _ := r.Lookup(b.Serial); len(e.Aliases) != 0 {
		t.Fatal("the other client got it too:", e.Aliases)
	}

	before := must(r.Encode())
	for name, c := range map[string]struct{ serial, alias, want string }{
		"taken by the same client":    {a.Serial, "alias.test", "already a domain or an alias of client a"},
		"taken by another client":     {b.Serial, "ALIAS.test", "already a domain or an alias of client a"},
		"a domain of another client":  {a.Serial, "c.test", "already a domain or an alias of client b"},
		"a domain of the same client": {b.Serial, "b.test", "already a domain or an alias of client b"},
		"a second alias":              {a.Serial, "more.test", "already has the alias alias.test"},
		"a wildcard":                  {b.Serial, "*.b.test", "invalid domain"},
		"a port":                      {b.Serial, "x.test:443", "invalid domain"},
		"a path":                      {b.Serial, "x.test/a", "invalid domain"},
		"an address":                  {b.Serial, "192.0.2.1", "is an IP address"},
		"one label":                   {b.Serial, "localhost", "invalid domain"},
		"not ASCII":                   {b.Serial, "ä.test", "xn--"},
		"empty":                       {b.Serial, "", "invalid domain"},
		"an unknown serial":           {strings.Repeat("0", 32), "x.test", "unknown serial"},
	} {
		_, err := r.AddAlias(c.serial, c.alias, now)
		wantErr(t, name, err, c.want)
	}
	if !bytes.Equal(before, must(r.Encode())) {
		t.Fatal("a refused alias changed the registry")
	}

	// No client gets the alias as a domain, with or without --replace, and a
	// refused attempt revokes nobody.
	for _, replace := range []bool{false, true} {
		_, _, err := r.Add(entry("d", next, "alias.test"), replace, now)
		wantErr(t, "a domain that is an alias", err, "alias.test is an alias of client a")
	}
	if !bytes.Equal(before, must(r.Encode())) {
		t.Fatal("a refused Add changed the registry")
	}

	// The file keeps it, and refuses what AddAlias refuses.
	back := must(ParseRegistry(before))
	if e, ok := back.Owner("alias.test"); !ok || e.Serial != a.Serial || !bytes.Equal(must(back.Encode()), before) {
		t.Fatal("the alias did not survive the file")
	}
	text := string(before)
	if !strings.Contains(text, `"aliases": [`) && !strings.Contains(text, `"aliases":[`) {
		t.Fatalf("no aliases in\n%s", text)
	}
	for name, c := range map[string]struct{ old, new, want string }{
		"two owners":         {`"alias.test"`, `"c.test"`, "two owners"},
		"its own domain":     {`"alias.test"`, `"a.test"`, "also a domain of the same client"},
		"not in normal form": {`"alias.test"`, `"Alias.test"`, "not in normal form"},
		"two aliases":        {`"alias.test"`, `"alias.test", "more.test"`, "can have 1 alias"},
		"an address":         {`"alias.test"`, `"192.0.2.1"`, "not in normal form"},
	} {
		_, err := ParseRegistry([]byte(strings.Replace(text, c.old, c.new, 1)))
		wantErr(t, name, err, c.want)
	}

	// Removing it needs its name only.
	for name, c := range map[string]struct{ alias, want string }{
		"unknown":  {"nobody.test", "no client has the alias"},
		"a domain": {"b.test", "is a domain in the identity of client b, not an alias"},
		"invalid":  {"*", "invalid domain"},
	} {
		_, _, err := r.RemoveAlias(c.alias)
		wantErr(t, name, err, c.want)
	}
	withAlias := r
	without, owner, err := r.RemoveAlias("ALIAS.test.")
	if err != nil || owner.Serial != a.Serial || len(owner.Aliases) != 0 || without.Generation != r.Generation+1 {
		t.Fatal(owner, err)
	}
	if _, ok := without.Owner("alias.test"); ok {
		t.Fatal("the alias still has an owner")
	}
	if e, ok := without.Owner("a.test"); !ok || e.Serial != a.Serial || e.Revoked {
		t.Fatal("removing the alias touched the client:", e)
	}
	if e, _ := withAlias.Owner("alias.test"); e.Serial != a.Serial {
		t.Fatal("the older snapshot changed")
	}
	// Free again, for another client too.
	if moved := must(without.AddAlias(b.Serial, "alias.test", now)); !slices.Equal(moved.Domains(), []string{"a.test", "alias.test", "b.test", "c.test"}) {
		t.Fatal(moved.Domains())
	}

	// Callers cannot change the registry through what they get.
	e, _ := r.Lookup(a.Serial)
	e.Aliases[0] = "evil.test"
	if e, _ := r.Lookup(a.Serial); e.Aliases[0] != "alias.test" {
		t.Fatal("entries are not immutable")
	}
}

// An alias ends with its client, except when the client only gets a new identity.
func TestAliasFollowsTheClient(t *testing.T) {
	now := time.Now()
	next := now.AddDate(1, 0, 0)
	start := func() (*Registry, Entry) {
		t.Helper()
		a := entry("a", next, "a.test")
		r, _, err := NewRegistry().Add(a, false, now)
		if err != nil {
			t.Fatal(err)
		}
		return must(r.AddAlias(a.Serial, "alias.test", now)), a
	}

	// Revoked: gone, and free for others.
	r, a := start()
	r = must(r.Revoke(a.Serial))
	if _, ok := r.Owner("alias.test"); ok {
		t.Fatal("a revoked client still has its alias")
	}
	if e, _ := r.Lookup(a.Serial); len(e.Aliases) != 0 {
		t.Fatal("the revoked entry keeps", e.Aliases)
	}
	if _, _, err := r.Add(entry("d", next, "alias.test"), false, now); err != nil {
		t.Fatal("the name is not free:", err)
	}

	// A new identity for the same name keeps it.
	r, a = start()
	renewed := entry("a", next, "a.test")
	r, revoked, err := r.Add(renewed, true, now)
	if err != nil || len(revoked) != 1 || !slices.Equal(revoked[0].Aliases, []string{"alias.test"}) {
		t.Fatal(revoked, err)
	}
	if e, ok := r.Owner("alias.test"); !ok || e.Serial != renewed.Serial {
		t.Fatal("the alias did not move to the new identity:", e, ok)
	}
	if e, _ := r.Lookup(a.Serial); !e.Revoked || len(e.Aliases) != 0 {
		t.Fatal("the old entry:", e)
	}

	// Also when the old identity had expired, which needs no --replace.
	r, a = start()
	later := next.Add(time.Hour)
	renewed = entry("a", later.AddDate(1, 0, 0), "a.test")
	if r, _, err = r.Add(renewed, false, later); err != nil {
		t.Fatal(err)
	}
	if e, ok := r.Owner("alias.test"); !ok || e.Serial != renewed.Serial {
		t.Fatal("the alias did not move to the new identity:", e, ok)
	}

	// The new identity may have the name as a domain of its own instead.
	r, _ = start()
	renewed = entry("a", next, "a.test", "alias.test")
	if r, _, err = r.Add(renewed, true, now); err != nil {
		t.Fatal(err)
	}
	if e, ok := r.Owner("alias.test"); !ok || e.Serial != renewed.Serial || len(e.Aliases) != 0 {
		t.Fatal(e, ok)
	}

	// Another client that takes the domain does not inherit the alias.
	r, _ = start()
	d := entry("d", next, "a.test")
	if r, revoked, err = r.Add(d, true, now); err != nil || len(revoked) != 1 {
		t.Fatal(revoked, err)
	}
	if _, ok := r.Owner("alias.test"); ok {
		t.Fatal("a client of another name got the alias")
	}

	// An expired client has no alias in force, and cannot get one.
	r, a = start()
	expired := entry("old", now.Add(-time.Hour), "old.test")
	expired.Aliases = []string{"old-alias.test"}
	if r, _, err = r.Add(expired, false, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Owner("old-alias.test"); ok {
		t.Fatal("an expired client serves its alias")
	}
	_, err = r.AddAlias(expired.Serial, "x.test", now)
	wantErr(t, "alias for an expired client", err, "not a valid client")
	_, err = must(r.Revoke(a.Serial)).AddAlias(a.Serial, "x.test", now)
	wantErr(t, "alias for a revoked client", err, "not a valid client")

	// A server has none.
	s := serverEntry(7, next, "tunnel.test")
	if r, _, err = r.Add(s, false, now); err != nil {
		t.Fatal(err)
	}
	_, err = r.AddAlias(s.Serial, "x.test", now)
	wantErr(t, "alias for a server", err, "not a valid client")
	s = serverEntry(9, next, "other.test")
	s.Aliases = []string{"x.test"}
	_, _, err = r.Add(s, false, now)
	wantErr(t, "server entry with an alias", err, "a server cannot have an alias")
}
