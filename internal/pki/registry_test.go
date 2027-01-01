package pki

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// entry returns a made-up but valid client entry.
func entry(name string, notAfter time.Time, domains ...string) Entry {
	e := Entry{Serial: fmt.Sprintf("%032x", newSerial()), Name: name, Role: RoleClient, Domains: domains, NotAfter: notAfter.UTC().Truncate(time.Second)}
	e.PQKeyHash[0], e.ClassicKeyHash[0] = 1, 2
	e.ServerPins = []ServerPin{{e.PQKeyHash, e.ClassicKeyHash}}
	return e
}

// serverEntry returns a made-up but valid server entry with the given keys.
func serverEntry(key byte, notAfter time.Time, host string) Entry {
	e := entry("server", notAfter, host)
	e.Role, e.ServerPins = RoleServer, nil
	e.PQKeyHash[0], e.ClassicKeyHash[0] = key, key+1
	return e
}

func TestRegistryServers(t *testing.T) {
	now := time.Now()
	next, past := now.AddDate(1, 0, 0), now.Add(-time.Hour)
	const host = "t.example.test"
	r := NewRegistry()
	apply := func(e Entry, replace bool, wantRevoked ...string) {
		t.Helper()
		n, revoked, err := r.Add(e, replace, now)
		if err != nil {
			t.Fatal(err)
		}
		var serials []string
		for _, e := range revoked {
			serials = append(serials, e.Serial)
		}
		if !slices.Equal(serials, wantRevoked) || n.Generation != r.Generation+1 {
			t.Fatalf("revoked %v, want %v, generation %d", serials, wantRevoked, n.Generation)
		}
		r = must(ParseRegistry(must(n.Encode())))
	}
	refuse := func(e Entry, replace bool, part string) {
		t.Helper()
		_, _, err := r.Add(e, replace, now)
		wantErr(t, "Add", err, part)
	}
	pins := func(want ...Entry) {
		t.Helper()
		var p []ServerPin
		for _, e := range want {
			p = append(p, e.Pin())
		}
		if got := r.ServerPins(host, now); !slices.Equal(got, p) {
			t.Fatalf("pins %x, want %x", got, p)
		}
	}
	outdated := func(want ...string) {
		t.Helper()
		var got []string
		for _, e := range r.Outdated(host, now) {
			got = append(got, e.Name)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("outdated %v, want %v", got, want)
		}
	}
	client := func(name string) {
		t.Helper()
		e := entry(name, next, name+".test")
		e.ServerPins = r.ServerPins(host, now)
		apply(e, true, func() (old []string) {
			for _, o := range r.Entries() {
				if o.Name == name && !o.Revoked {
					old = append(old, o.Serial)
				}
			}
			return old
		}()...)
	}

	pins() // no server yet
	a := serverEntry(10, next, host)
	apply(a, false)
	apply(serverEntry(20, next, "other.example.test"), false) // another host is independent
	pins(a)
	other := entry("other", next, "other.test")
	other.ServerPins = r.ServerPins("other.example.test", now)
	apply(other, false) // never outdated by what happens to host
	client("one")
	client("two")
	gone := entry("gone", past, "gone.test")
	gone.ServerPins = r.ServerPins(host, now)
	apply(gone, false)
	outdated()

	// Renewal: the same keys, one valid entry, nothing for clients to do.
	a2 := serverEntry(10, next, host)
	apply(a2, false, a.Serial)
	pins(a)
	outdated()
	if e, ok := r.ValidServer(a.Pin()); !ok || e.Serial != a2.Serial || r.ValidServers(host) != 1 {
		t.Fatal("after renewal", e, ok)
	}

	// Other keys are never an accident, also not when the server has expired.
	b := serverEntry(30, next, host)
	if _, _, err := r.Add(b, false, now); !errors.Is(err, ErrServerExists) {
		t.Fatal("not refused:", err)
	}
	if _, _, err := r.Add(b, false, next.Add(time.Hour)); !errors.Is(err, ErrServerExists) {
		t.Fatal("not refused after expiry:", err)
	}

	// Planned change: both are valid, then the first is revoked.
	r = must(r.AddNextServer(b))
	pins(a, b)
	outdated("one", "two")
	client("one")
	outdated("two")
	_, err := r.AddNextServer(serverEntry(40, next, host))
	wantErr(t, "third server", err, "revoke the oldest")
	_, err = r.AddNextServer(serverEntry(10, next, "new.example.test"))
	wantErr(t, "AddNextServer with known keys", err, "not a server with new keys")
	_, err = r.AddNextServer(entry("x", next, "x.test"))
	wantErr(t, "AddNextServer with a client", err, "not a server with new keys")
	a3 := serverEntry(10, next, host)
	apply(a3, false, a2.Serial) // the older one can still be renewed
	pins(b, a)
	outdated("two")
	r = must(r.Revoke(a3.Serial))
	pins(b)
	outdated("one", "two") // "one" still accepts the revoked keys
	client("one")
	outdated("two")
	if _, ok := r.ValidServer(a.Pin()); ok {
		t.Fatal("revoked keys are valid")
	}

	// Revoked keys stay out, whatever the command.
	refuse(serverEntry(10, next, host), false, "keys were revoked")
	refuse(serverEntry(10, next, host), true, "keys were revoked")
	refuse(serverEntry(30, next, "third.example.test"), true, "same key")
	mixed := serverEntry(50, next, "third.example.test")
	mixed.ClassicKeyHash = b.ClassicKeyHash
	refuse(mixed, true, "same key")

	// Emergency change: the old keys are gone in the same step.
	c := serverEntry(60, next, host)
	apply(c, true, b.Serial)
	pins(c)
	outdated("one", "two")

	// Expired servers give no pins, but do not make clients outdated.
	r = NewRegistry()
	apply(serverEntry(10, next, host), false)
	client("one")
	if got := r.ServerPins(host, next); len(got) != 0 || r.ValidServers(host) != 1 {
		t.Fatal("an expired server still gives pins", got)
	}
}

func TestOutdatedIgnoresExpiredServer(t *testing.T) {
	now := time.Now()
	const host = "t.example.test"
	s := serverEntry(10, now.Add(-time.Hour), host)
	c := entry("one", now.AddDate(1, 0, 0), "one.test")
	c.ServerPins = []ServerPin{s.Pin()}
	r, err := newRegistry(1, []Entry{s, c})
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Outdated(host, now); len(got) != 0 {
		t.Fatal("the keys can still be renewed, but outdated:", got)
	}
	if got := must(r.Revoke(s.Serial)).Outdated(host, now); len(got) != 1 {
		t.Fatal("accepts revoked keys, but not outdated")
	}
}

func TestRegistryOwnership(t *testing.T) {
	now := time.Now()
	next := now.AddDate(1, 0, 0)
	r := NewRegistry()
	add := func(e Entry, replace bool) (revoked []Entry) {
		t.Helper()
		n, revoked, err := r.Add(e, replace, now)
		if err != nil {
			t.Fatal(err)
		}
		if n.Generation != r.Generation+1 {
			t.Fatal("generation", n.Generation)
		}
		r = n
		return revoked
	}
	a := entry("a", next, "a.test", "b.test")
	add(a, false)
	add(entry("c", next, "c.test"), false)
	if got := r.Domains(); !slices.Equal(got, []string{"a.test", "b.test", "c.test"}) {
		t.Fatal(got)
	}
	if e, ok := r.Owner("b.test"); !ok || e.Name != "a" {
		t.Fatal(e, ok)
	}
	if _, ok := r.Owner("B.test"); ok {
		t.Fatal("Owner expects the normalized form")
	}

	// A second owner needs --replace, and a failed attempt changes nothing.
	before := must(r.Encode())
	for _, e := range []Entry{entry("d", next, "b.test"), entry("a", next, "other.test")} {
		if _, _, err := r.Add(e, false, now); !errors.Is(err, ErrOwned) {
			t.Fatal("not refused:", err)
		}
	}
	if !bytes.Equal(before, must(r.Encode())) {
		t.Fatal("a refused Add changed the registry")
	}
	old := r
	d := entry("d", next, "b.test", "c.test")
	if revoked := add(d, true); len(revoked) != 2 || revoked[0].Name != "a" || revoked[1].Name != "c" {
		t.Fatal("revoked", revoked)
	}
	if e, _ := r.Owner("b.test"); e.Serial != d.Serial {
		t.Fatal("owner", e)
	}
	if _, ok := r.Owner("a.test"); ok {
		t.Fatal("a.test still has its revoked owner")
	}
	if e, ok := r.Lookup(a.Serial); !ok || !e.Revoked {
		t.Fatal("the replaced entry must stay, revoked:", e, ok)
	}
	if e, _ := old.Lookup(a.Serial); e.Revoked {
		t.Fatal("the older snapshot changed")
	}

	// Callers cannot change the registry through what they get.
	e, _ := r.Lookup(d.Serial)
	e.Domains[0], e.ServerPins[0] = "evil.test", ServerPin{}
	r.Entries()[2].Domains[0] = "evil.test"
	if e, _ := r.Lookup(d.Serial); e.Domains[0] != "b.test" || e.ServerPins[0] != d.ServerPins[0] {
		t.Fatal("entries are not immutable")
	}

	r = must(r.Revoke(d.Serial))
	if len(r.Domains()) != 0 {
		t.Fatal(r.Domains())
	}
	if _, err := r.Revoke(d.Serial); err == nil {
		t.Fatal("revoked twice")
	}
	if _, err := r.Revoke(strings.Repeat("0", 32)); err == nil {
		t.Fatal("revoked an unknown serial")
	}
	if _, _, err := r.Add(a, false, now); err == nil {
		t.Fatal("a revoked serial came back")
	}
	add(entry("e", next, "b.test"), false) // free again
}

func TestRegistryExpiry(t *testing.T) {
	t.Parallel()
	now := time.Now()
	old, _, err := NewRegistry().Add(entry("a", now.Add(-time.Minute), "a.test"), false, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := old.Owner("a.test"); ok || len(old.Domains()) != 0 {
		t.Fatal("an expired identity still owns its domain")
	}
	// An expired owner needs no --replace, but is revoked, so that the file
	// is valid whatever the server's clock says.
	r, revoked, err := old.Add(entry("b", now.AddDate(1, 0, 0), "a.test"), false, now)
	if err != nil || len(revoked) != 1 {
		t.Fatal(revoked, err)
	}
	if e, ok := must(ParseRegistry(must(r.Encode()))).Owner("a.test"); !ok || e.Name != "b" {
		t.Fatal(e, ok)
	}
	// Expiry takes effect without a reload.
	soon, _, err := NewRegistry().Add(entry("s", now.Add(2*time.Second), "s.test"), false, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := soon.Owner("s.test"); !ok {
		t.Skip("machine too slow")
	}
	time.Sleep(2100 * time.Millisecond)
	if _, ok := soon.Owner("s.test"); ok {
		t.Fatal("still the owner after expiry")
	}
}

func TestRegistryServersOwnNothing(t *testing.T) {
	w := shared()
	e := must(w.server.Entry())
	r, _, err := NewRegistry().Add(e, false, w.now)
	if err != nil {
		t.Fatal(err)
	}
	// A client may even serve the tunnel's own name on the public port.
	r, _, err = r.Add(entry("a", w.now.AddDate(1, 0, 0), "tunnel.example.test"), false, w.now)
	if err != nil {
		t.Fatal(err)
	}
	if o, ok := r.Owner("tunnel.example.test"); !ok || o.Role != RoleClient {
		t.Fatal(o, ok)
	}
	if got, ok := r.Lookup(w.server.Serial); !ok || got.Role != RoleServer || got.PQKeyHash != KeyHash(w.server.Pair.PQ.Leaf) {
		t.Fatal(got, ok)
	}
}

func TestParseRegistryRejects(t *testing.T) {
	now := time.Now()
	r, _, err := NewRegistry().Add(entry("a", now.AddDate(1, 0, 0), "a.test"), false, now)
	if err != nil {
		t.Fatal(err)
	}
	if r, _, err = r.Add(entry("b", now.AddDate(1, 0, 0), "b.test"), false, now); err != nil {
		t.Fatal(err)
	}
	good := must(r.Encode())
	replace := func(old, new string) []byte {
		out := bytes.Replace(good, []byte(old), []byte(new), 1)
		if bytes.Equal(out, good) {
			t.Fatal("nothing replaced:", old)
		}
		return out
	}
	edit := func(e func(*registryFile)) []byte {
		var f registryFile
		if err := json.Unmarshal(good, &f); err != nil {
			t.Fatal(err)
		}
		e(&f)
		return must(json.Marshal(f))
	}
	if _, err := ParseRegistry(edit(func(*registryFile) {})); err != nil {
		t.Fatal("control failed:", err)
	}
	for name, data := range map[string][]byte{
		"empty file":        nil,
		"spaces":            []byte(" \n"),
		"null":              []byte("null"),
		"empty object":      []byte("{}"),
		"truncated":         good[:len(good)-10],
		"trailing data":     append(slices.Clone(good), "{}"...),
		"version":           replace(`"okproxyRegistry": 1`, `"okproxyRegistry": 2`),
		"no version":        replace(`"okproxyRegistry": 1,`, ``),
		"generation zero":   replace(`"generation": 3`, `"generation": 0`),
		"no generation":     replace(`"generation": 3,`, ``),
		"bad generation":    replace(`"generation": 3`, `"generation": -1`),
		"unknown field":     replace(`"generation"`, `"x": 1, "generation"`),
		"unknown in entry":  replace(`"serial"`, `"x": 1, "serial"`),
		"duplicate field":   replace(`"generation"`, `"generation": 9, "generation"`),
		"duplicate status":  replace(`"status"`, `"status": "revoked", "status"`),
		"other case":        replace(`"status"`, `"Status"`),
		"no status":         replace(`"status": "valid",`, ``),
		"unknown status":    replace(`"status": "valid"`, `"status": "ok"`),
		"no entries":        []byte(`{"okproxyRegistry":1,"generation":3}`),
		"null entries":      []byte(`{"okproxyRegistry":1,"generation":3,"entries":null}`),
		"duplicate serial":  edit(func(f *registryFile) { f.Entries[1].Serial = f.Entries[0].Serial }),
		"two owners":        edit(func(f *registryFile) { f.Entries[1].Domains = f.Entries[0].Domains }),
		"short serial":      edit(func(f *registryFile) { f.Entries[0].Serial = "12" }),
		"upper-case serial": edit(func(f *registryFile) { f.Entries[0].Serial = strings.Repeat("A", 32) }),
		"no name":           edit(func(f *registryFile) { f.Entries[0].Name = "" }),
		"bad role":          edit(func(f *registryFile) { f.Entries[0].Role = "admin" }),
		"no domains":        edit(func(f *registryFile) { f.Entries[0].Domains = nil }),
		"raw domain":        edit(func(f *registryFile) { f.Entries[0].Domains = []string{"A.test"} }),
		"unsorted domains":  edit(func(f *registryFile) { f.Entries[0].Domains = []string{"z.test", "y.test"} }),
		"no expiry":         edit(func(f *registryFile) { f.Entries[0].NotAfter = time.Time{} }),
		"short key hash":    edit(func(f *registryFile) { f.Entries[0].PQ = "00" }),
		"no key hash":       edit(func(f *registryFile) { f.Entries[0].Classic = "" }),
		"client, no pins":   edit(func(f *registryFile) { f.Entries[0].ServerKeys = nil }),
		"client, three pins": edit(func(f *registryFile) {
			f.Entries[0].ServerKeys = encodePins([]ServerPin{serverEntry(10, now, "").Pin(), serverEntry(20, now, "").Pin(), serverEntry(30, now, "").Pin()})
		}),
		"short pin": edit(func(f *registryFile) { f.Entries[0].ServerKeys[0].PQ = "00" }),
		"server with pins": edit(func(f *registryFile) {
			f.Entries[0].Role = RoleServer
		}),
		"two servers with one key": edit(func(f *registryFile) {
			for i := range f.Entries {
				f.Entries[i].Role, f.Entries[i].ServerKeys = RoleServer, nil
			}
		}),
		"zero key hash": edit(func(f *registryFile) { f.Entries[0].PQ = strings.Repeat("0", 96) }),
	} {
		if r, err := ParseRegistry(data); err == nil || r != nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRegistryFile(t *testing.T) {
	now := time.Now()
	path := filepath.Join(t.TempDir(), "registry.json")
	if _, err := LoadRegistry(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing file:", err)
	}
	v1 := NewRegistry()
	a := entry("a", now.AddDate(1, 0, 0), "a.test")
	v2, _, err := v1.Add(a, false, now)
	if err != nil {
		t.Fatal(err)
	}
	v3 := must(v2.Revoke(a.Serial))
	write := func(r *Registry) {
		t.Helper()
		if err := WriteRegistry(path, r); err != nil {
			t.Fatal(err)
		}
	}

	write(v1) // no entries yet is fine
	if m := must(os.Stat(path)).Mode(); m != 0o644 {
		t.Fatal("mode", m)
	}
	run := must(LoadRegistry(path))
	write(v2)
	if run = must(run.Reload(path)); run.Generation != 2 {
		t.Fatal("generation", run.Generation)
	}
	if same := must(run.Reload(path)); same != run {
		t.Fatal("an unchanged file must return the same snapshot")
	}
	write(v3)
	run = must(run.Reload(path))
	if e, ok := run.Lookup(a.Serial); !ok || !e.Revoked {
		t.Fatal("revocation did not arrive")
	}

	// Nothing may bring the revoked identity back.
	write(v2)
	_, err = run.Reload(path)
	wantErr(t, "older generation", err, "older than the running")
	fork, _, err := v2.Add(entry("b", now.AddDate(1, 0, 0), "b.test"), false, now)
	if err != nil {
		t.Fatal(err)
	}
	write(fork)
	_, err = run.Reload(path)
	wantErr(t, "same generation, other contents", err, "same generation")
	for name, data := range map[string]string{"empty": "", "damaged": "{"} {
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := run.Reload(path); err == nil {
			t.Error(name, "file accepted")
		}
	}

	write(v3)
	for _, mode := range []os.FileMode{0o664, 0o646} {
		os.Chmod(path, mode)
		_, err := LoadRegistry(path)
		wantErr(t, mode.String(), err, "only its owner can write")
	}
	if _, err := LoadRegistry(filepath.Dir(path)); err == nil {
		t.Error("directory accepted")
	}
}

func TestWriteFileDistinguishesDirSync(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	v1 := NewRegistry()
	v2, _, err := v1.Add(entry("a", now.AddDate(1, 0, 0), "a.test"), false, now)
	if err != nil {
		t.Fatal(err)
	}

	// Pre-rename failure: target is a non-empty directory, so rename fails.
	blocked := filepath.Join(dir, "blocked")
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blocked, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = WriteRegistry(blocked, v2)
	if err == nil {
		t.Fatal("expected pre-rename error")
	}
	if errors.Is(err, ErrDirSync) {
		t.Fatalf("pre-rename error must not wrap ErrDirSync: %v", err)
	}
	if temps, _ := filepath.Glob(filepath.Join(dir, ".okproxy-*")); len(temps) != 0 {
		t.Fatalf("leftover temp files: %v", temps)
	}

	// Post-rename failure: rename succeeds, then directory sync reports EIO.
	path := filepath.Join(dir, "registry.json")
	if err := WriteRegistry(path, v1); err != nil {
		t.Fatal(err)
	}
	origSyncDir := syncDir
	syncDir = func(string) error { return syscall.EIO }
	t.Cleanup(func() { syncDir = origSyncDir })

	err = WriteRegistry(path, v2)
	if !errors.Is(err, ErrDirSync) || !errors.Is(err, syscall.EIO) {
		t.Fatalf("post-rename sync error = %v, want ErrDirSync wrapping EIO", err)
	}
	got, loadErr := LoadRegistry(path)
	if loadErr != nil || got.Generation != v2.Generation {
		t.Fatalf("expected renamed generation %d on disk, got %v (err %v)", v2.Generation, got, loadErr)
	}
}

func FuzzParseRegistry(f *testing.F) {
	w := shared()
	r, _, err := NewRegistry().Add(must(w.server.Entry()), false, w.now)
	if err != nil {
		f.Fatal(err)
	}
	if r, _, err = r.Add(must(w.client.Entry()), false, w.now); err != nil {
		f.Fatal(err)
	}
	f.Add(must(r.Encode()))
	f.Add(must(must(r.Revoke(w.client.Serial)).Encode()))
	f.Add(must(must(r.AddAlias(w.client.Serial, "alias.example.test", w.now)).Encode()))
	f.Add([]byte(`{"okproxyRegistry":1,"generation":1,"entries":[]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := ParseRegistry(data)
		if err != nil {
			return
		}
		again, err := ParseRegistry(must(r.Encode()))
		if err != nil || !bytes.Equal(must(r.Encode()), must(again.Encode())) {
			t.Fatal("accepted a registry that does not survive a round trip:", err)
		}
	})
}
