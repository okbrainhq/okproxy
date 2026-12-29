package app

import (
	"bytes"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/pki"
	"github.com/okbrainhq/okproxy/internal/pki/pkitest"
)

func writeKeyFile(t *testing.T, path string, data []byte, mode os.FileMode) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestIdentityPathRules(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	k := pkitest.New(t)
	k.ServerAddr = "tunnel.example.com:9443"
	good := file(t, k, k.Client("app1", "app1.example.com"))

	a, _ := open(t, t.TempDir())

	// Empty and relative paths are rejected.
	for _, bad := range []string{"", "   ", "relative/app1.okproxy", "~other/app1.okproxy", "/tmp/bad\x00path.okproxy"} {
		if err := a.addIdentity(bad); err == nil {
			t.Errorf("accepted invalid path %q", bad)
		}
	}

	// Missing file.
	if err := a.addIdentity(filepath.Join(home, "does-not-exist.okproxy")); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("missing file: %v", err)
	}

	// Symlink is refused.
	realFile := writeKeyFile(t, filepath.Join(home, "real.okproxy"), good, 0o600)
	linkPath := filepath.Join(home, "link.okproxy")
	must(t, os.Symlink(realFile, linkPath))
	if err := a.addIdentity(linkPath); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlink: %v", err)
	}

	// FIFO (named pipe) is refused immediately without blocking.
	fifoPath := filepath.Join(home, "pipe.okproxy")
	must(t, syscall.Mkfifo(fifoPath, 0o600))
	done := make(chan error, 1)
	go func() { done <- a.addIdentity(fifoPath) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("fifo: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("addIdentity blocked on a FIFO")
	}

	// Directory is refused.
	dirPath := filepath.Join(home, "dir.okproxy")
	must(t, os.Mkdir(dirPath, 0o700))
	if err := a.addIdentity(dirPath); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("directory: %v", err)
	}

	// Mode readable by group or others is refused with chmod 600 guidance.
	for _, perm := range []os.FileMode{0o644, 0o640, 0o604, 0o620} {
		openPath := writeKeyFile(t, filepath.Join(home, "open.okproxy"), good, perm)
		if err := a.addIdentity(openPath); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Fatalf("mode %04o: %v", perm, err)
		}
	}

	// Wrong owner is refused with chown guidance (simulated via currentEuid hook).
	origEuid := currentEuid
	currentEuid = func() int { return os.Geteuid() + 1 }
	err := a.addIdentity(realFile)
	currentEuid = origEuid
	if err == nil || !strings.Contains(err.Error(), "not owned") || !strings.Contains(err.Error(), "chown") {
		t.Fatalf("wrong owner: %v", err)
	}
	// Also verify against a real root-owned file if running non-root.
	if os.Geteuid() != 0 {
		if _, statErr := os.Stat("/etc/hosts"); statErr == nil {
			if err := a.addIdentity("/etc/hosts"); err == nil || !strings.Contains(err.Error(), "not owned") {
				t.Fatalf("root-owned file: %v", err)
			}
		}
	}

	// Server identity is refused.
	srvPath := writeKeyFile(t, filepath.Join(home, "server.okproxy"), file(t, k, k.Server), 0o600)
	if err := a.addIdentity(srvPath); err == nil || !strings.Contains(err.Error(), "server identity") {
		t.Fatalf("server identity: %v", err)
	}

	// Oversized file is refused.
	big := bytes.Repeat([]byte("a"), identityMax+10)
	bigPath := writeKeyFile(t, filepath.Join(home, "big.okproxy"), big, 0o600)
	if err := a.addIdentity(bigPath); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized file: %v", err)
	}

	// Invalid file contents are refused and never echoed in the error.
	secretNeedle := "SUPER_SECRET_PRIVATE_KEY_MATERIAL_DO_NOT_ECHO"
	badPath := writeKeyFile(t, filepath.Join(home, "bad.okproxy"), []byte(secretNeedle), 0o600)
	if err := a.addIdentity(badPath); err == nil || strings.Contains(err.Error(), secretNeedle) {
		t.Fatalf("invalid file leaked contents or succeeded: %v", err)
	}

	// Expired client identity is refused on add with UTC timestamp.
	expID := k.ClientUntil(time.Now().Add(-time.Hour), "expired", "exp.example.com")
	expPath := writeKeyFile(t, filepath.Join(home, "exp.okproxy"), file(t, k, expID), 0o600)
	if err := a.addIdentity(expPath); err == nil || !strings.Contains(err.Error(), "expired") || !strings.Contains(err.Error(), "UTC") {
		t.Fatalf("expired identity: %v", err)
	}

	// Valid ~/ path succeeds, expands ~/, sets active, and exposes both SHA-384 key fingerprints.
	must(t, a.addIdentity("~/real.okproxy"))
	// Duplicate path is refused.
	if err := a.addIdentity(realFile); err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Fatalf("duplicate path: %v", err)
	}

	st := a.state()
	if len(st.Identities) != 1 {
		t.Fatalf("want 1 identity, got %+v", st.Identities)
	}
	e := st.Identities[0]
	idObj, err := pki.ParseIdentity(good)
	must(t, err)
	wantPQ := pki.KeyHash(idObj.Pair.PQ.Leaf)
	wantClassic := pki.KeyHash(idObj.Pair.Classic.Leaf)
	if e.Path != realFile || e.Managed || !e.Active || e.State != keyStateOK || e.Error != "" ||
		e.Name != "app1" || e.Server != k.ServerAddr || !slices.Equal(e.Domains, []string{"app1.example.com"}) ||
		e.Serial != idObj.Serial || e.ServerState != serverStateUnchecked || len(e.Keys) != 2 ||
		e.Keys[0].Algorithm != "ML-DSA-87" || e.Keys[0].Fingerprint != hex.EncodeToString(wantPQ[:]) ||
		e.Keys[1].Algorithm != "ECDSA P-384" || e.Keys[1].Fingerprint != hex.EncodeToString(wantClassic[:]) {
		t.Fatalf("unexpected entry: %+v", e)
	}
}

func TestMigrationFromExistingStateDir(t *testing.T) {
	dir := t.TempDir()
	k := pkitest.New(t)
	k.ServerAddr = "edge.example.com:9443"
	idBytes := file(t, k, k.Client("legacy-laptop", "a.example.com", "b.example.com"))
	idPath := writeKeyFile(t, filepath.Join(dir, "identity.okproxy"), idBytes, 0o600)

	// Write an old-format settings.json with no identities field.
	oldSettings := `{"server":"custom.example.com:9443","target":"localhost:4100","domains":["a.example.com"],"preserveHost":true,"multipath":true,"parallelSockets":2,"targetTimeoutMs":15000,"targetKeepaliveMs":60000,"autostart":true}`
	must(t, os.WriteFile(filepath.Join(dir, "settings.json"), []byte(oldSettings), 0o600))

	a, _ := open(t, dir)
	st := a.state()
	if len(st.Identities) != 1 {
		t.Fatalf("expected 1 migrated identity, got %+v", st.Identities)
	}
	entry := st.Identities[0]
	if entry.ID != legacyManagedID || entry.Path != idPath || !entry.Managed || !entry.Active ||
		entry.State != keyStateOK || entry.Name != "legacy-laptop" || entry.Target != "localhost:4100" || entry.ServerState != serverStateUnchecked {
		t.Fatalf("bad migrated entry: %+v", entry)
	}
	if st.Settings.Server != "custom.example.com:9443" || st.Settings.Target != "localhost:4100" ||
		!slices.Equal(st.Settings.Domains, []string{"a.example.com"}) || !st.Settings.Multipath || !st.Autostart {
		t.Fatalf("settings not preserved: %+v", st.Settings)
	}

	// Adding a second key by path must not steal the migrated settings or active state.
	secondPath := writeKeyFile(t, filepath.Join(t.TempDir(), "second.okproxy"), file(t, k, k.Client("second", "c.example.com")), 0o600)
	must(t, a.addIdentity(secondPath))
	st = a.state()
	if len(st.Identities) != 2 || !st.Identities[0].Active || st.Identities[1].Active {
		t.Fatalf("active changed unexpectedly: %+v", st.Identities)
	}
	// Switching to second key while stopped stays allowed even without a target,
	// giving blank per-key target/server/domains while global settings remain.
	must(t, a.useIdentity(st.Identities[1].ID, ""))
	st = a.state()
	if st.Settings.Target != "" || st.Settings.Server != "" || len(st.Settings.Domains) != 0 ||
		!st.Settings.Multipath || !st.Settings.PreserveHost || st.Settings.ParallelSockets != 2 {
		t.Fatalf("per-key/global split wrong: %+v", st.Settings)
	}

	// Reopening from disk preserves migration, both keys, and per-key settings.
	b, _ := open(t, dir)
	must(t, b.useIdentity(legacyManagedID, ""))
	st = b.state()
	if st.Settings.Server != "custom.example.com:9443" || st.Settings.Target != "localhost:4100" ||
		!slices.Equal(st.Settings.Domains, []string{"a.example.com"}) {
		t.Fatalf("migrated per-key settings lost on reopen: %+v", st.Settings)
	}
}

func TestPerKeySettingsSwitchRefusalRenewalAndRemove(t *testing.T) {
	k := pkitest.New(t)
	k.ServerAddr = "edge.example.com:9443"
	keyDir := t.TempDir()
	key1Data := file(t, k, k.Client("app1", "a1.example.com", "a2.example.com"))
	key2Data := file(t, k, k.Client("app2", "b1.example.com"))
	key1Path := writeKeyFile(t, filepath.Join(keyDir, "app1.okproxy"), key1Data, 0o600)
	key2Path := writeKeyFile(t, filepath.Join(keyDir, "app2.okproxy"), key2Data, 0o600)

	a, f := open(t, t.TempDir())
	must(t, a.addIdentity(key1Path))
	must(t, a.addIdentity(key2Path))
	st := a.state()
	id1, id2 := st.Identities[0].ID, st.Identities[1].ID
	if !st.Identities[0].Active || st.Identities[1].Active {
		t.Fatalf("first key should be active: %+v", st.Identities)
	}

	// Configure key 1 and start tunnel.
	must(t, a.updateSettings([]byte(`{"target":"localhost:3001","server":"s1.example.com:9443","domains":["a1.example.com"],"multipath":true}`)))
	must(t, a.start())
	if f.count() != 1 {
		t.Fatalf("expected 1 run, got %d", f.count())
	}
	if cfg := f.last().cfg; cfg.Identity.Name != "app1" || cfg.Target != "localhost:3001" || cfg.Server != "s1.example.com:9443" || !slices.Equal(cfg.Domains, []string{"a1.example.com"}) {
		t.Fatalf("key1 config: %+v", cfg)
	}
	eventually(t, "key1 accepted", func() bool { return a.state().Identities[0].ServerState == serverStateAccepted })

	// Refused switch: break key2's mode, try switching while key1 runs -> refused, tunnel stays up!
	must(t, os.Chmod(key2Path, 0o644))
	if err := a.useIdentity(id2, ""); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("expected refused switch on insecure key2, got: %v", err)
	}
	if f.count() != 1 || !a.state().Running || !a.state().Identities[0].Active {
		t.Fatalf("refused switch disturbed running tunnel: count=%d state=%+v", f.count(), a.state())
	}
	select {
	case <-f.last().stopped:
		t.Fatal("running tunnel was stopped by a refused switch")
	default:
	}

	// Restore key2 mode. Switching while key1 runs WITHOUT a target is refused
	// so the live tunnel stays up and never drops for a predictable error.
	must(t, os.Chmod(key2Path, 0o600))
	if err := a.useIdentity(id2, ""); err == nil || !strings.Contains(err.Error(), "Set the local target for app2 first") {
		t.Fatalf("expected refused switch on missing target, got: %v", err)
	}
	if f.count() != 1 || !a.state().Running || !a.state().Identities[0].Active || a.state().Settings.Target != "localhost:3001" {
		t.Fatalf("missing-target switch disturbed running tunnel: count=%d state=%+v", f.count(), a.state())
	}
	select {
	case <-f.last().stopped:
		t.Fatal("running tunnel was stopped by missing-target switch")
	default:
	}

	// Switching with an invalid target is also refused and leaves the live tunnel up.
	if err := a.useIdentity(id2, "bad-target"); err == nil || !strings.Contains(err.Error(), "Local target:") {
		t.Fatalf("expected refused switch on invalid target, got: %v", err)
	}
	if f.count() != 1 || !a.state().Running || !a.state().Identities[0].Active {
		t.Fatalf("invalid-target switch disturbed running tunnel: count=%d state=%+v", f.count(), a.state())
	}

	// Switching WITH a valid target saves it for key2 and restarts with key2's config (no key1 settings leaked).
	run1 := f.last()
	must(t, a.useIdentity(id2, "localhost:3002"))
	<-run1.stopped
	if s := a.state(); !s.Running || !s.Identities[1].Active || s.Identities[1].Target != "localhost:3002" ||
		s.Identities[0].Target != "localhost:3001" || !s.Settings.Multipath {
		t.Fatalf("switch with target failed: %+v", s)
	}
	if f.count() != 2 || f.last().cfg.Identity.Name != "app2" || f.last().cfg.Target != "localhost:3002" || f.last().cfg.Server != "" || len(f.last().cfg.Domains) != 0 {
		t.Fatalf("key2 config wrong: %+v", f.last().cfg)
	}
	must(t, a.updateSettings([]byte(`{"domains":["b1.example.com"]}`)))
	if f.count() != 3 || !slices.Equal(f.last().cfg.Domains, []string{"b1.example.com"}) {
		t.Fatalf("key2 domain update wrong: %+v", f.last().cfg)
	}

	// Simulate server refusal on key2 -> serverState becomes "refused".
	f.last().fail <- errors.New("the server refused this identity: revoked")
	eventually(t, "key2 refused", func() bool { return a.state().Identities[1].ServerState == serverStateRefused })

	// Switch back to key1 (while key2 is failed/wanted): restarts with key1's own target/server/domains.
	must(t, a.useIdentity(id1, ""))
	if f.count() != 4 || f.last().cfg.Identity.Name != "app1" || f.last().cfg.Target != "localhost:3001" || f.last().cfg.Server != "s1.example.com:9443" {
		t.Fatalf("key1 config not restored: %+v", f.last().cfg)
	}

	// Removing active key while running is refused.
	if err := a.removeIdentity(id1); err == nil || !strings.Contains(err.Error(), "Stop the tunnel") {
		t.Fatalf("removing active running key: %v", err)
	}

	// Removing inactive by-path key unregisters it and NEVER deletes the file on disk.
	must(t, a.removeIdentity(id2))
	if got, err := os.ReadFile(key2Path); err != nil || !bytes.Equal(got, key2Data) {
		t.Fatalf("remove modified or deleted by-path file: err=%v", err)
	}

	// Renew key1 on disk in place: after stop + start, the new serial is loaded and serverState resets.
	renewed := k.Replace("app1", "a1.example.com", "a2.example.com")
	renewedData := file(t, k, renewed)
	must(t, a.stop())
	writeKeyFile(t, key1Path, renewedData, 0o600)
	if s := a.state(); s.Identities[0].Serial != renewed.Serial || s.Identities[0].ServerState != serverStateUnchecked {
		t.Fatalf("renewed key not detected: %+v", s.Identities[0])
	}
	must(t, a.start())
	if f.last().cfg.Identity.Serial != renewed.Serial {
		t.Fatalf("tunnel did not reload renewed path file: got %s want %s", f.last().cfg.Identity.Serial, renewed.Serial)
	}

	// Stop and remove active by-path key: file still intact on disk.
	must(t, a.stop())
	must(t, a.removeIdentity(id1))
	if got, err := os.ReadFile(key1Path); err != nil || !bytes.Equal(got, renewedData) {
		t.Fatalf("remove modified or deleted active by-path file: err=%v", err)
	}
	if len(a.state().Identities) != 0 {
		t.Fatalf("identities should be empty: %+v", a.state().Identities)
	}

	// Managed import removal DOES delete the managed copy inside stateDir.
	_, err := a.importIdentity(key2Data)
	must(t, err)
	managedEntry := a.state().Identities[0]
	if !managedEntry.Managed {
		t.Fatalf("expected managed entry: %+v", managedEntry)
	}
	must(t, a.removeIdentity(managedEntry.ID))
	if _, err := os.Stat(managedEntry.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("managed copy was not deleted: %v", err)
	}
}

func TestIdentitiesHTTPAndDiscovery(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	k := pkitest.New(t)
	k.ServerAddr = "edge.example.com:9443"

	// Put unregistered files in ~/, ~/.okproxy-keys/, plus files that MUST be ignored.
	pHome := writeKeyFile(t, filepath.Join(home, "home-app.okproxy"), file(t, k, k.Client("home-app", "home.example.com")), 0o600)
	pKeys := writeKeyFile(t, filepath.Join(home, ".okproxy-keys", "keys-app.okproxy"), file(t, k, k.Client("keys-app", "keys.example.com")), 0o600)
	pOpen := writeKeyFile(t, filepath.Join(home, ".okproxy-keys", "open-app.okproxy"), file(t, k, k.Client("open-app", "open.example.com")), 0o644)
	// Must NOT be scanned: Downloads, Desktop, Documents, nested subdirs, server identity, symlinks.
	writeKeyFile(t, filepath.Join(home, "Downloads", "dl.okproxy"), file(t, k, k.Client("dl", "dl.example.com")), 0o600)
	writeKeyFile(t, filepath.Join(home, "Desktop", "desk.okproxy"), file(t, k, k.Client("desk", "desk.example.com")), 0o600)
	writeKeyFile(t, filepath.Join(home, "Documents", "doc.okproxy"), file(t, k, k.Client("doc", "doc.example.com")), 0o600)
	writeKeyFile(t, filepath.Join(home, ".okproxy-keys", "nested", "deep.okproxy"), file(t, k, k.Client("deep", "deep.example.com")), 0o600)
	writeKeyFile(t, filepath.Join(home, "server.okproxy"), file(t, k, k.Server), 0o600)
	must(t, os.Symlink(pHome, filepath.Join(home, "sym.okproxy")))

	s, _ := page(t)

	// Guards reject unauthenticated POST to new endpoints.
	for _, endpoint := range []string{"/api/identities", "/api/identities/use", "/api/identities/remove"} {
		w := call(s, "POST", endpoint, `{}`, func(h http.Header, _ *http.Request) { h.Del(tokenHeader) })
		if w.Code != 403 {
			t.Errorf("%s without token: got %d, want 403", endpoint, w.Code)
		}
	}

	// GET /api/identities/found returns only ~/ and ~/.okproxy-keys/ client keys.
	w := call(s, "GET", "/api/identities/found", "", nil)
	if w.Code != 200 {
		t.Fatalf("found: %d %s", w.Code, w.Body)
	}
	var foundResp struct {
		Found []FoundIdentity `json:"found"`
	}
	must(t, json.Unmarshal(w.Body.Bytes(), &foundResp))
	var foundPaths []string
	for _, item := range foundResp.Found {
		foundPaths = append(foundPaths, item.Path)
	}
	slices.Sort(foundPaths)
	wantPaths := []string{pHome, pKeys, pOpen}
	slices.Sort(wantPaths)
	if !slices.Equal(foundPaths, wantPaths) {
		t.Fatalf("found paths = %v, want %v", foundPaths, wantPaths)
	}

	// Register pHome via POST /api/identities.
	w = call(s, "POST", "/api/identities", `{"path":"~/home-app.okproxy"}`, nil)
	if w.Code != 200 {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	var st State
	must(t, json.Unmarshal(w.Body.Bytes(), &st))
	if len(st.Identities) != 1 || st.Identities[0].Path != pHome || !st.Identities[0].Active {
		t.Fatalf("after add: %+v", st.Identities)
	}

	// pHome must no longer appear in /api/identities/found.
	w = call(s, "GET", "/api/identities/found", "", nil)
	must(t, json.Unmarshal(w.Body.Bytes(), &foundResp))
	for _, item := range foundResp.Found {
		if item.Path == pHome {
			t.Fatalf("registered path %s still appeared in found", pHome)
		}
	}

	// Add pKeys, switch to it via POST /api/identities/use, then remove pHome via POST /api/identities/remove.
	w = call(s, "POST", "/api/identities", `{"path":"~/.okproxy-keys/keys-app.okproxy"}`, nil)
	if w.Code != 200 {
		t.Fatalf("add 2: %d %s", w.Code, w.Body)
	}
	must(t, json.Unmarshal(w.Body.Bytes(), &st))
	id1, id2 := st.Identities[0].ID, st.Identities[1].ID

	w = call(s, "POST", "/api/identities/use", `{"id":"`+id2+`","target":"localhost:4321"}`, nil)
	if w.Code != 200 {
		t.Fatalf("use: %d %s", w.Code, w.Body)
	}
	must(t, json.Unmarshal(w.Body.Bytes(), &st))
	if !st.Identities[1].Active || st.Identities[0].Active || st.Identities[1].Target != "localhost:4321" || st.Settings.Target != "localhost:4321" {
		t.Fatalf("after use with target: %+v settings=%+v", st.Identities, st.Settings)
	}

	w = call(s, "POST", "/api/identities/remove", `{"id":"`+id1+`"}`, nil)
	if w.Code != 200 {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	must(t, json.Unmarshal(w.Body.Bytes(), &st))
	if len(st.Identities) != 1 || st.Identities[0].ID != id2 {
		t.Fatalf("after remove: %+v", st.Identities)
	}
}

func TestUseIdentityRefusalLiveTunnelForDomainsAndTarget(t *testing.T) {
	k := pkitest.New(t)
	k.ServerAddr = "edge.example.com:9443"
	keyDir := t.TempDir()
	key1Path := writeKeyFile(t, filepath.Join(keyDir, "app1.okproxy"), file(t, k, k.Client("app1", "a1.example.com")), 0o600)
	key2Path := writeKeyFile(t, filepath.Join(keyDir, "app2.okproxy"), file(t, k, k.Client("app2", "b1.example.com", "b2.example.com")), 0o600)

	dir := t.TempDir()
	a, f := open(t, dir)
	must(t, a.addIdentity(key1Path))
	must(t, a.addIdentity(key2Path))
	st := a.state()
	id1, id2 := st.Identities[0].ID, st.Identities[1].ID

	// Configure key2 with a target and domain b2.example.com while stopped.
	must(t, a.useIdentity(id2, "localhost:3002"))
	must(t, a.updateSettings([]byte(`{"domains":["b2.example.com"]}`)))
	// Switch back to key1, set its target, and start the tunnel.
	must(t, a.useIdentity(id1, "localhost:3001"))
	must(t, a.start())
	run1 := f.last()
	if f.count() != 1 || run1.cfg.Identity.Name != "app1" {
		t.Fatalf("app1 did not start: count=%d cfg=%+v", f.count(), run1.cfg)
	}

	// Renew key2 on disk WITHOUT b2.example.com so its saved domain override no longer matches.
	writeKeyFile(t, key2Path, file(t, k, k.Replace("app2", "b1.example.com")), 0o600)

	// Switching to key2 while app1 is live MUST be refused and leave app1 running.
	if err := a.useIdentity(id2, ""); err == nil || !strings.Contains(err.Error(), "b2.example.com") {
		t.Fatalf("expected domain mismatch refusal, got: %v", err)
	}
	if f.count() != 1 || !a.state().Running || !a.state().Identities[0].Active || a.state().Identities[1].Active {
		t.Fatalf("domain mismatch switch disturbed running tunnel: count=%d state=%+v", f.count(), a.state())
	}
	select {
	case <-run1.stopped:
		t.Fatal("running tunnel was stopped by domain-mismatch switch")
	default:
	}

	// Add a third key with no target; switching to it while live MUST also be refused without stopping app1.
	key3Path := writeKeyFile(t, filepath.Join(keyDir, "app3.okproxy"), file(t, k, k.Client("app3", "c1.example.com")), 0o600)
	must(t, a.addIdentity(key3Path))
	id3 := a.state().Identities[2].ID
	if err := a.useIdentity(id3, ""); err == nil || !strings.Contains(err.Error(), "Set the local target for app3 first") {
		t.Fatalf("expected missing target refusal, got: %v", err)
	}
	select {
	case <-run1.stopped:
		t.Fatal("running tunnel was stopped by missing-target switch")
	default:
	}

	// Passing a valid target for app3 switches cleanly and persists it to disk.
	must(t, a.useIdentity(id3, "localhost:3003"))
	<-run1.stopped
	if f.count() != 2 || f.last().cfg.Identity.Name != "app3" || f.last().cfg.Target != "localhost:3003" {
		t.Fatalf("switch to app3 with target failed: count=%d cfg=%+v", f.count(), f.last().cfg)
	}

	// Reopening from disk confirms app3's target was saved in the same write.
	must(t, a.stop())
	b, _ := open(t, dir)
	bst := b.state()
	if !bst.Identities[2].Active || bst.Identities[2].Target != "localhost:3003" || bst.Settings.Target != "localhost:3003" {
		t.Fatalf("persisted switch-with-target lost on reopen: %+v %+v", bst.Identities, bst.Settings)
	}
}

func TestB1ImportNeverOverwritesUntrackedOrLegacyPath(t *testing.T) {
	dir := t.TempDir()
	k := pkitest.New(t)
	k.ServerAddr = "edge.example.com:9443"
	aBytes := file(t, k, k.Client("alice", "a.example.com"))
	bBytes := file(t, k, k.Client("bob", "b.example.com"))

	// Place A at <state>/identity.okproxy while an explicit identities list exists,
	// register it by path, unregister it, then import unrelated B.
	a, _ := open(t, dir)
	// First establish an explicit empty identities list by adding and removing another key.
	otherPath := writeKeyFile(t, filepath.Join(t.TempDir(), "other.okproxy"), file(t, k, k.Client("other", "o.example.com")), 0o600)
	must(t, a.addIdentity(otherPath))
	must(t, a.removeIdentity(a.state().Identities[0].ID))

	legacyPos := writeKeyFile(t, filepath.Join(dir, "identity.okproxy"), aBytes, 0o600)
	must(t, a.addIdentity(legacyPos))
	must(t, a.removeIdentity(a.state().Identities[0].ID))

	_, err := a.importIdentity(bBytes)
	must(t, err)

	// A at <state>/identity.okproxy MUST stay byte-for-byte untouched!
	gotA, err := os.ReadFile(legacyPos)
	must(t, err)
	if !bytes.Equal(gotA, aBytes) {
		t.Fatal("B1 regression: importing B overwrote untracked identity.okproxy")
	}
	entries := a.state().Identities
	if len(entries) != 1 || !entries[0].Managed || filepath.Dir(entries[0].Path) != filepath.Join(dir, "identities") {
		t.Fatalf("imported copy not placed exclusively under identities/: %+v", entries)
	}
	// settings.json must store only the filename for managed copies, not an absolute path.
	rawSettings, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	must(t, err)
	if strings.Contains(string(rawSettings), filepath.Join(dir, "identities")) {
		t.Fatalf("settings.json persisted an absolute path for a managed copy: %s", rawSettings)
	}
}

func TestB2SettingsSaveRejectsStaleIdentityID(t *testing.T) {
	k := pkitest.New(t)
	k.ServerAddr = "edge.example.com:9443"
	keyDir := t.TempDir()
	pA := writeKeyFile(t, filepath.Join(keyDir, "a.okproxy"), file(t, k, k.Client("alice", "a.example.com")), 0o600)
	pB := writeKeyFile(t, filepath.Join(keyDir, "b.okproxy"), file(t, k, k.Client("bob", "b.example.com")), 0o600)

	s, f := page(t)
	must(t, s.app.addIdentity(pA))
	must(t, s.app.addIdentity(pB))
	st := s.app.state()
	idA, idB := st.Identities[0].ID, st.Identities[1].ID

	// Configure A=1111 and B=2222, then start A.
	must(t, s.app.updateSettings([]byte(`{"identityId":"`+idA+`","target":"localhost:1111"}`)))
	must(t, s.app.useIdentity(idB, "localhost:2222"))
	must(t, s.app.useIdentity(idA, ""))
	must(t, s.app.start())

	// Switch to B (simulating a menu bar switch while the web page holds A's draft).
	must(t, s.app.useIdentity(idB, ""))
	if f.last().cfg.Identity.Name != "bob" || f.last().cfg.Target != "localhost:2222" {
		t.Fatalf("expected bob at 2222: %+v", f.last().cfg)
	}

	// Stale settings save made for A must be rejected with 409 and leave B untouched.
	w := call(s, "POST", "/api/settings", `{"identityId":"`+idA+`","target":"localhost:1111","parallelSockets":2}`, nil)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for stale identityId, got %d: %s", w.Code, w.Body)
	}
	if cur := s.app.state(); cur.Settings.Target != "localhost:2222" || cur.Identities[1].Target != "localhost:2222" || f.last().cfg.Target != "localhost:2222" {
		t.Fatalf("B2 regression: stale draft modified B: settings=%+v entries=%+v cfg=%+v", cur.Settings, cur.Identities, f.last().cfg)
	}

	// Saving with the current active ID succeeds.
	w = call(s, "POST", "/api/settings", `{"identityId":"`+idB+`","target":"localhost:2222","parallelSockets":2}`, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("save with matching identityId failed: %d %s", w.Code, w.Body)
	}

	// Removing B and submitting a draft for B must also be rejected with 409.
	must(t, s.app.stop())
	must(t, s.app.removeIdentity(idB))
	w = call(s, "POST", "/api/settings", `{"identityId":"`+idB+`","target":"localhost:2222"}`, nil)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict after active key removed, got %d: %s", w.Code, w.Body)
	}
}

func TestB3PathSwapDifferentClientRefused(t *testing.T) {
	k := pkitest.New(t)
	k.ServerAddr = "edge.example.com:9443"
	otherCA := pkitest.New(t)
	otherCA.ServerAddr = "edge.example.com:9443"

	keyDir := t.TempDir()
	aData := file(t, k, k.Client("alice", "a.example.com"))
	bData := file(t, k, k.Client("bob", "b.example.com"))
	aOtherCAData := file(t, otherCA, otherCA.Client("alice", "a.example.com"))
	aPath := writeKeyFile(t, filepath.Join(keyDir, "alice.okproxy"), aData, 0o600)

	a, f := open(t, t.TempDir())
	must(t, a.addIdentity(aPath))
	idA := a.state().Identities[0].ID
	must(t, a.updateSettings([]byte(`{"identityId":"`+idA+`","target":"localhost:1111"}`)))
	must(t, a.start())
	runA := f.last()

	// Replace alice's file on disk with bob from the SAME CA while alice is running.
	writeKeyFile(t, aPath, bData, 0o600)

	// Live runner stays up serving alice; state distinguishes live alice from invalid file on disk.
	st := a.state()
	if !st.Running || st.Identity == nil || st.Identity.Name != "alice" {
		t.Fatalf("B3 regression: live state changed to wrong client: running=%v id=%+v", st.Running, st.Identity)
	}
	if st.Identities[0].State != keyStateInvalid || st.Identities[0].Name != "alice" || !strings.Contains(st.Identities[0].Error, `"bob"`) || !strings.Contains(st.Identities[0].Error, `"alice"`) {
		t.Fatalf("B3 regression: mismatch not flagged clearly: %+v", st.Identities[0])
	}
	select {
	case <-runA.stopped:
		t.Fatal("live runner was stopped when file on disk changed")
	default:
	}

	// Saving tunnel settings while live must refuse rather than running bob at 1111.
	if err := a.updateSettings([]byte(`{"identityId":"` + idA + `","parallelSockets":2}`)); err == nil || !strings.Contains(err.Error(), `"bob"`) {
		t.Fatalf("expected mismatch refusal on live settings save, got: %v", err)
	}
	select {
	case <-runA.stopped:
		t.Fatal("refused live settings save stopped alice")
	default:
	}

	// Stop and attempt start -> MUST refuse (never start bob at localhost:1111!).
	must(t, a.stop())
	if err := a.start(); err == nil || !strings.Contains(err.Error(), `"bob"`) {
		t.Fatalf("B3 regression: start accepted swapped client: %v", err)
	}
	if f.count() != 1 {
		t.Fatalf("bob runner should never have started: count=%d", f.count())
	}

	// Replace with "alice" from a DIFFERENT CA -> MUST also be refused!
	writeKeyFile(t, aPath, aOtherCAData, 0o600)
	if err := a.start(); err == nil || !strings.Contains(err.Error(), "different certificate authority") {
		t.Fatalf("B3 regression: different CA with same name accepted: %v", err)
	}

	// Replace with a renewed cert for "alice" from the SAME CA -> succeeds!
	renewed := k.Replace("alice", "a.example.com")
	writeKeyFile(t, aPath, file(t, k, renewed), 0o600)
	must(t, a.start())
	if f.count() != 2 || f.last().cfg.Identity.Serial != renewed.Serial || f.last().cfg.Target != "localhost:1111" {
		t.Fatalf("same-client renewal failed: count=%d cfg=%+v", f.count(), f.last().cfg)
	}
}

func TestB4NoTopLevelRoutingCopyInSettings(t *testing.T) {
	dir := t.TempDir()
	k := pkitest.New(t)
	k.ServerAddr = "edge.example.com:9443"
	a, _ := open(t, dir)

	_, err := a.importIdentity(file(t, k, k.Client("alice", "a.example.com")))
	must(t, err)
	idA := a.state().Identities[0].ID
	must(t, a.updateSettings([]byte(`{"identityId":"`+idA+`","target":"localhost:1111","server":"s1.example.com:9443","domains":["a.example.com"],"autostart":true}`)))

	pB := writeKeyFile(t, filepath.Join(t.TempDir(), "b.okproxy"), file(t, k, k.Client("bob", "b.example.com")), 0o600)
	must(t, a.addIdentity(pB))
	idB := a.state().Identities[1].ID
	must(t, a.useIdentity(idB, "localhost:2222"))

	// Raw settings.json must NOT contain top-level server, target or domains.
	raw, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	must(t, err)
	var top map[string]any
	must(t, json.Unmarshal(raw, &top))
	for _, forbidden := range []string{"server", "target", "domains"} {
		if _, exists := top[forbidden]; exists {
			t.Fatalf("B4 regression: top-level %q still present in settings.json: %s", forbidden, raw)
		}
	}
	// Reading into legacy Settings shape must see empty target/server/domains.
	var oldShape Settings
	must(t, json.Unmarshal(raw, &oldShape))
	if oldShape.Target != "" || oldShape.Server != "" || len(oldShape.Domains) != 0 {
		t.Fatalf("B4 regression: legacy Settings read got routing fields: %+v", oldShape)
	}
}

func TestM1CopiedStateDirNeverModifiesOriginal(t *testing.T) {
	k := pkitest.New(t)
	k.ServerAddr = "edge.example.com:9443"
	dir1 := t.TempDir()
	origData := file(t, k, k.Client("alice", "a.example.com"))

	a1, _ := open(t, dir1)
	_, err := a1.importIdentity(origData)
	must(t, err)
	origEntry := a1.state().Identities[0]
	origKeyPath := origEntry.Path

	// Copy dir1 (including settings.json and identities/) into dir2.
	dir2 := t.TempDir()
	copyFile := func(src, dst string) {
		t.Helper()
		b, err := os.ReadFile(src)
		must(t, err)
		writeKeyFile(t, dst, b, 0o600)
	}
	copyFile(filepath.Join(dir1, "settings.json"), filepath.Join(dir2, "settings.json"))
	copyFile(origKeyPath, filepath.Join(dir2, "identities", filepath.Base(origKeyPath)))

	// Open dir2 and import a same-CA/name renewal.
	a2, _ := open(t, dir2)
	renewed := k.Replace("alice", "a.example.com")
	renewedData := file(t, k, renewed)
	_, err = a2.importIdentity(renewedData)
	must(t, err)

	// dir1's file MUST be completely unchanged!
	gotOrig, err := os.ReadFile(origKeyPath)
	must(t, err)
	if !bytes.Equal(gotOrig, origData) {
		t.Fatal("M1 regression: renewing in copied state dir modified original state dir")
	}
	// dir2's entry must point inside dir2/identities/ and have the renewed serial.
	e2 := a2.state().Identities[0]
	if e2.Serial != renewed.Serial || filepath.Dir(e2.Path) != filepath.Join(dir2, "identities") {
		t.Fatalf("dir2 entry unexpected: %+v", e2)
	}

	// Legacy 47423f1 settings.json with absolute path pointing at dir1/identities/...
	// must rebase cleanly into dir3 and never touch dir1!
	dir3 := t.TempDir()
	copyFile(origKeyPath, filepath.Join(dir3, "identities", filepath.Base(origKeyPath)))
	legacyJSON := fmt.Sprintf(`{"activeIdentity":"old1","identities":[{"id":"old1","path":%q,"managed":true}]}`, origKeyPath)
	writeKeyFile(t, filepath.Join(dir3, "settings.json"), []byte(legacyJSON), 0o600)
	a3, _ := open(t, dir3)
	if e3 := a3.state().Identities[0]; e3.State != keyStateOK || filepath.Dir(e3.Path) != filepath.Join(dir3, "identities") {
		t.Fatalf("M1 rebase failed: %+v", e3)
	}
	_, err = a3.importIdentity(renewedData)
	must(t, err)
	gotOrigAfter3, err := os.ReadFile(origKeyPath)
	must(t, err)
	if !bytes.Equal(gotOrigAfter3, origData) {
		t.Fatal("M1 regression: rebased legacy state dir modified original dir1")
	}

	// Ambiguous external path marked managed=true must be refused and never deleted!
	dir4 := t.TempDir()
	extPath := writeKeyFile(t, filepath.Join(t.TempDir(), "external.okproxy"), origData, 0o600)
	ambigJSON := fmt.Sprintf(`{"activeIdentity":"amb1","identities":[{"id":"amb1","path":%q,"managed":true}]}`, extPath)
	writeKeyFile(t, filepath.Join(dir4, "settings.json"), []byte(ambigJSON), 0o600)
	a4, _ := open(t, dir4)
	if e4 := a4.state().Identities[0]; e4.State != keyStateInvalid {
		t.Fatalf("ambiguous external managed path should be invalid: %+v", e4)
	}
	must(t, a4.removeIdentity("amb1"))
	if _, err := os.Stat(extPath); err != nil {
		t.Fatalf("ambiguous external path was deleted by removeIdentity: %v", err)
	}
}

func TestM2ManagedRenewalChecksBeforeWriteAndPreservesOnSaveFail(t *testing.T) {
	k := pkitest.New(t)
	k.ServerAddr = "edge.example.com:9443"
	dir := t.TempDir()
	a, f := open(t, dir)

	origData := file(t, k, k.Client("alice", "a1.example.com", "a2.example.com"))
	_, err := a.importIdentity(origData)
	must(t, err)
	idA := a.state().Identities[0].ID
	origPath := a.state().Identities[0].Path
	must(t, a.updateSettings([]byte(`{"identityId":"`+idA+`","target":"localhost:3001","domains":["a1.example.com"]}`)))
	must(t, a.start())
	run1 := f.last()

	// 1. Replacement omitting the active domain override while live MUST fail BEFORE
	// writing or stopping the live tunnel.
	badRenewal := file(t, k, k.Replace("alice", "a2.example.com"))
	if _, err := a.importIdentity(badRenewal); err == nil || !strings.Contains(err.Error(), "a1.example.com") {
		t.Fatalf("M2 regression: incompatible live renewal accepted: %v", err)
	}
	if f.count() != 1 || !a.state().Running {
		t.Fatalf("M2 regression: failed renewal disturbed live tunnel: count=%d state=%+v", f.count(), a.state())
	}
	select {
	case <-run1.stopped:
		t.Fatal("M2 regression: live runner stopped on incompatible renewal")
	default:
	}
	gotOrig, err := os.ReadFile(origPath)
	must(t, err)
	if !bytes.Equal(gotOrig, origData) {
		t.Fatal("M2 regression: original managed file changed on refused renewal")
	}

	// 2. Force settings.json rename to fail by placing a non-empty directory at settings.json.
	goodRenewal := file(t, k, k.Replace("alice", "a1.example.com", "a2.example.com"))
	settingsPath := filepath.Join(dir, "settings.json")
	savedSettingsBytes, err := os.ReadFile(settingsPath)
	must(t, err)
	must(t, os.Remove(settingsPath))
	must(t, os.Mkdir(settingsPath, 0o700))
	must(t, os.WriteFile(filepath.Join(settingsPath, "blocker"), []byte("x"), 0o600))

	if _, err := a.importIdentity(goodRenewal); err == nil {
		t.Fatal("M2 regression: importIdentity succeeded despite settings.json write failure")
	}
	// Restore settings.json and verify old managed file is untouched and staged file was cleaned up!
	must(t, os.RemoveAll(settingsPath))
	must(t, os.WriteFile(settingsPath, savedSettingsBytes, 0o600))

	gotOrig, err = os.ReadFile(origPath)
	must(t, err)
	if !bytes.Equal(gotOrig, origData) {
		t.Fatal("M2 regression: old managed file overwritten when settings save failed")
	}
	entries, err := os.ReadDir(filepath.Join(dir, "identities"))
	must(t, err)
	if len(entries) != 1 || entries[0].Name() != filepath.Base(origPath) {
		t.Fatalf("M2 regression: staged file leaked on settings save failure: %v", entries)
	}
	select {
	case <-run1.stopped:
		t.Fatal("M2 regression: live runner stopped when settings save failed")
	default:
	}

	// 3. Sibling check: clearing target while live via updateSettings must fail before saving!
	if err := a.updateSettings([]byte(`{"identityId":"` + idA + `","target":""}`)); err == nil || !strings.Contains(err.Error(), "local target") {
		t.Fatalf("clearing target while live should be refused: %v", err)
	}
	if !a.state().Running || a.state().Settings.Target != "localhost:3001" {
		t.Fatalf("clearing target while live disturbed running tunnel: %+v", a.state())
	}
}

func TestM3RemoveManagedCopyFailureTrackedAndRetriable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0500 does not prevent root from unlinking files")
	}
	k := pkitest.New(t)
	k.ServerAddr = "edge.example.com:9443"
	dir := t.TempDir()
	s, _ := page(t)
	s.app.logs.close()
	s.app, _ = open(t, dir)

	_, err := s.app.importIdentity(file(t, k, k.Client("alice", "a.example.com")))
	must(t, err)
	_, err = s.app.importIdentity(file(t, k, k.Client("bob", "b.example.com")))
	must(t, err)
	st := s.app.state()
	idB, pathB := st.Identities[1].ID, st.Identities[1].Path

	identitiesDir := filepath.Join(dir, "identities")
	must(t, os.Chmod(identitiesDir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(identitiesDir, 0o700) })

	// Removing bob while identities/ is read-only MUST return an error naming pathB
	// and record pendingDeletes durably.
	err = s.app.removeIdentity(idB)
	if err == nil || !strings.Contains(err.Error(), pathB) {
		t.Fatalf("M3 regression: removeIdentity did not report unlink failure with path: %v", err)
	}
	if _, statErr := os.Stat(pathB); statErr != nil {
		t.Fatalf("expected file to still exist while dir is 0500: %v", statErr)
	}
	after := s.app.state()
	if len(after.Identities) != 1 || !slices.Equal(after.PendingDeletes, []string{pathB}) || !strings.Contains(after.Warning, pathB) {
		t.Fatalf("M3 regression: pending delete not surfaced: identities=%d pending=%v warning=%q", len(after.Identities), after.PendingDeletes, after.Warning)
	}

	// Reopening while still 0500 preserves the pending deletion record!
	reopened, _ := open(t, dir)
	if !slices.Equal(reopened.state().PendingDeletes, []string{pathB}) {
		t.Fatalf("pendingDeletes lost across restart: %+v", reopened.state().PendingDeletes)
	}

	// Restoring directory permissions allows HTTP cleanup retry to remove the file.
	must(t, os.Chmod(identitiesDir, 0o700))
	w := call(s, "POST", "/api/identities/cleanup", `{}`, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("cleanup endpoint failed: %d %s", w.Code, w.Body)
	}
	if _, statErr := os.Stat(pathB); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("cleanup did not delete pending file: %v", statErr)
	}
	if len(s.app.state().PendingDeletes) != 0 {
		t.Fatalf("pendingDeletes not cleared: %+v", s.app.state().PendingDeletes)
	}
}

func TestM6LiveSwitchUsesCheckedSnapshotWithoutSecondRead(t *testing.T) {
	k := pkitest.New(t)
	k.ServerAddr = "edge.example.com:9443"
	keyDir := t.TempDir()
	aData := file(t, k, k.Client("alice", "a.example.com"))
	bData := file(t, k, k.Client("bob", "b.example.com"))
	pA := writeKeyFile(t, filepath.Join(keyDir, "a.okproxy"), aData, 0o600)
	pB := writeKeyFile(t, filepath.Join(keyDir, "b.okproxy"), bData, 0o600)

	var failNextBob atomic.Bool
	var bobParses atomic.Int32
	o, f := options(t, t.TempDir())
	o.ParseIdentity = func(data []byte) (*pki.Identity, error) {
		if bytes.Equal(data, bData) {
			n := bobParses.Add(1)
			if failNextBob.Load() && n > 2 {
				return nil, errors.New("simulated mid-write truncated file on second read")
			}
		}
		return pki.ParseIdentity(data)
	}
	a, err := newApp(o)
	must(t, err)
	t.Cleanup(func() { a.stop(); a.logs.close() })

	must(t, a.addIdentity(pA))
	must(t, a.addIdentity(pB)) // parse #1 of B
	st := a.state()
	idA, idB := st.Identities[0].ID, st.Identities[1].ID
	must(t, a.updateSettings([]byte(`{"identityId":"`+idA+`","target":"localhost:1111"}`)))
	must(t, a.start())

	// Allow parse #2 of B (the preflight read in useIdentity), fail any subsequent read!
	failNextBob.Store(true)
	must(t, a.useIdentity(idB, "localhost:2222"))

	if f.count() != 2 || f.last().cfg.Identity.Name != "bob" || f.last().cfg.Target != "localhost:2222" {
		t.Fatalf("M6 regression: switch did not start from checked snapshot: count=%d cfg=%+v", f.count(), f.last().cfg)
	}
	if bobParses.Load() != 2 {
		t.Fatalf("M6 regression: useIdentity parsed bob %d times (expected 2 total: 1 on add + 1 on preflight)", bobParses.Load())
	}
}

func TestM7StateSnapshotNeverMixesTwoActiveKeys(t *testing.T) {
	k := pkitest.New(t)
	k.ServerAddr = "edge.example.com:9443"
	keyDir := t.TempDir()
	aData := file(t, k, k.Client("alice", "a.example.com"))
	aData2 := file(t, k, k.Replace("alice", "a.example.com"))
	bData := file(t, k, k.Client("bob", "b.example.com"))
	pA := writeKeyFile(t, filepath.Join(keyDir, "a.okproxy"), aData, 0o600)
	pB := writeKeyFile(t, filepath.Join(keyDir, "b.okproxy"), bData, 0o600)

	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var pauseOnAlice2 atomic.Bool

	o, _ := options(t, t.TempDir())
	o.ParseIdentity = func(data []byte) (*pki.Identity, error) {
		if pauseOnAlice2.Load() && bytes.Equal(data, aData2) {
			pauseOnAlice2.Store(false)
			entered <- struct{}{}
			<-release
		}
		return pki.ParseIdentity(data)
	}
	a, err := newApp(o)
	must(t, err)
	t.Cleanup(func() { a.stop(); a.logs.close() })

	must(t, a.addIdentity(pA))
	must(t, a.addIdentity(pB))
	st := a.state()
	idA, idB := st.Identities[0].ID, st.Identities[1].ID
	must(t, a.updateSettings([]byte(`{"identityId":"`+idA+`","target":"localhost:1111"}`)))
	must(t, a.useIdentity(idB, "localhost:2222"))
	must(t, a.useIdentity(idA, ""))

	// Replace alice's file with renewed alice so state() must re-parse it, and pause inside parser.
	writeKeyFile(t, pA, aData2, 0o600)
	pauseOnAlice2.Store(true)

	gotCh := make(chan State, 1)
	go func() { gotCh <- a.state() }()

	<-entered
	// Complete switching to Bob while state() is paused on Alice's probe.
	must(t, a.useIdentity(idB, ""))
	close(release)

	got := <-gotCh
	if got.Identity == nil || got.Identity.Name != "bob" || got.Settings.Target != "localhost:2222" {
		t.Fatalf("M7 regression: active identity/settings mismatch: id=%+v settings=%+v", got.Identity, got.Settings)
	}
	if len(got.Identities) != 2 || got.Identities[0].Active || !got.Identities[1].Active {
		t.Fatalf("M7 regression: mixed active entries with new active identity: %+v", got.Identities)
	}
}

func TestM9MaxRegisteredIdentitiesLimitAndStatusSize(t *testing.T) {
	k := pkitest.New(t)
	k.ServerAddr = "edge.example.com:9443"
	keyDir := t.TempDir()
	a, _ := open(t, t.TempDir())

	// Register 1 managed key + 63 by-path keys = 64 total.
	managed0Data := file(t, k, k.Client("client-00", "c00.example.com"))
	_, err := a.importIdentity(managed0Data)
	must(t, err)
	for i := 1; i < maxRegisteredIdentities; i++ {
		name := fmt.Sprintf("client-%02d", i)
		p := writeKeyFile(t, filepath.Join(keyDir, name+".okproxy"), file(t, k, k.Client(name, name+".example.com")), 0o600)
		must(t, a.addIdentity(p))
	}
	st := a.state()
	if len(st.Identities) != maxRegisteredIdentities {
		t.Fatalf("expected %d identities, got %d", maxRegisteredIdentities, len(st.Identities))
	}

	// 65th addIdentity is refused with a plain message.
	extraPath := writeKeyFile(t, filepath.Join(keyDir, "client-64.okproxy"), file(t, k, k.Client("client-64", "c64.example.com")), 0o600)
	if err := a.addIdentity(extraPath); err == nil || !strings.Contains(err.Error(), "at most 64") {
		t.Fatalf("M9 regression: 65th addIdentity should fail with plain limit message, got: %v", err)
	}

	// 65th new importIdentity is ALSO refused with a plain message.
	extraData := file(t, k, k.Client("client-65", "c65.example.com"))
	if _, err := a.importIdentity(extraData); err == nil || !strings.Contains(err.Error(), "at most 64") {
		t.Fatalf("M9 regression: 65th importIdentity should fail with plain limit message, got: %v", err)
	}

	// Replacing an existing managed copy when already at 64 still succeeds!
	renewed0 := file(t, k, k.Replace("client-00", "c00.example.com"))
	if _, err := a.importIdentity(renewed0); err != nil {
		t.Fatalf("replacing existing managed copy at limit should succeed: %v", err)
	}

	// Check serialized menuStatus size for 64 registered keys.
	line, err := json.Marshal(menuStatus{Status: st.Status, Autostart: st.Autostart, Identities: st.Identities})
	must(t, err)
	t.Logf("64-key menuStatus JSON size: %d bytes", len(line))
	if len(line) > 2<<20 {
		t.Fatalf("64-key status line exceeded 2 MiB budget: %d bytes", len(line))
	}
}
