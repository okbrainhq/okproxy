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

func TestLegacyIdentityDiscoveredNotMigratedAndMissingBindingRefused(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := t.TempDir()
	k := pkitest.New(t)
	k.ServerAddr = "edge.example.com:9443"
	idAData := file(t, k, k.Client("legacy-laptop", "a.example.com", "b.example.com"))
	idBData := file(t, k, k.Client("other-client", "c.example.com"))
	idPath := writeKeyFile(t, filepath.Join(dir, "identity.okproxy"), idAData, 0o600)

	// Old-build settings.json with top-level target and autostart, plus identity.okproxy.
	oldSettings := `{"server":"custom.example.com:9443","target":"localhost:1111","domains":["a.example.com"],"preserveHost":true,"multipath":true,"parallelSockets":2,"targetTimeoutMs":15000,"targetKeepaliveMs":60000,"autostart":true}`
	must(t, os.WriteFile(filepath.Join(dir, "settings.json"), []byte(oldSettings), 0o600))

	a, f := open(t, dir)
	st := a.state()
	// B3: identity.okproxy is NOT auto-migrated and top-level target is NOT carried over.
	if len(st.Identities) != 0 {
		t.Fatalf("legacy identity.okproxy must not be auto-migrated, got %+v", st.Identities)
	}
	if st.Settings.Target != "" || st.Settings.Server != "" || len(st.Settings.Domains) != 0 || st.Autostart {
		t.Fatalf("legacy routing/autostart must not carry over: target=%q server=%q domains=%v autostart=%v", st.Settings.Target, st.Settings.Server, st.Settings.Domains, st.Autostart)
	}
	// Must not autostart by itself.
	a.autostart()
	if f.count() != 0 {
		t.Fatalf("legacy identity auto-started unexpectedly: count=%d", f.count())
	}

	// Older identity.okproxy in the state directory is listed under found key files for one-click Add.
	found := a.discoverIdentities()
	if len(found) != 1 || found[0].Path != idPath || found[0].Name != "legacy-laptop" || found[0].State != keyStateOK {
		t.Fatalf("expected state-dir identity.okproxy in found list, got %+v", found)
	}

	// One-click Add registers it by path with empty target (user must set target) and records clientName+CA.
	must(t, a.addIdentity(idPath))
	st = a.state()
	if len(st.Identities) != 1 || st.Identities[0].Managed || !st.Identities[0].Active || st.Identities[0].Target != "" || st.Settings.Target != "" {
		t.Fatalf("unexpected state after adding legacy identity.okproxy: %+v settings=%+v", st.Identities, st.Settings)
	}
	if !st.Settings.Multipath || !st.Settings.PreserveHost || st.Settings.ParallelSockets != 2 {
		t.Fatalf("global settings lost: %+v", st.Settings)
	}
	// Once added, it is no longer listed in found.
	if rem := a.discoverIdentities(); len(rem) != 0 {
		t.Fatalf("registered identity.okproxy still in found: %+v", rem)
	}
	// User explicitly sets target and starts; swapping the file to another client is refused.
	idKey := st.Identities[0].ID
	must(t, a.updateSettings([]byte(`{"identityId":"`+idKey+`","target":"localhost:4100"}`)))
	must(t, a.start())
	must(t, a.stop())
	writeKeyFile(t, idPath, idBData, 0o600)
	if err := a.start(); err == nil || !strings.Contains(err.Error(), `"other-client"`) {
		t.Fatalf("swapped client at legacy path should be refused: %v", err)
	}

	// B3 recheck: a registration in settings.json missing clientName/CA MUST be
	// refused from routing even when the file on disk is valid and a target is set.
	dirNoBind := t.TempDir()
	keyA := writeKeyFile(t, filepath.Join(t.TempDir(), "a.okproxy"), idAData, 0o600)
	unpinned := fmt.Sprintf(`{"activeIdentity":"u1","identities":[{"id":"u1","path":%q,"managed":false,"target":"localhost:1111"}]}`, keyA)
	must(t, os.WriteFile(filepath.Join(dirNoBind, "settings.json"), []byte(unpinned), 0o600))
	b, fb := open(t, dirNoBind)
	bst := b.state()
	if len(bst.Identities) != 1 || bst.Identities[0].State != keyStateInvalid || !strings.Contains(bst.Identities[0].Error, "missing its recorded client name or certificate authority") {
		t.Fatalf("B3 regression: unpinned registration should be invalid: %+v", bst.Identities)
	}
	if _, _, _, _, err := b.config(); err == nil {
		t.Fatal("B3 regression: config() allowed routing without recorded clientName/CA")
	}
	if err := b.start(); err == nil {
		t.Fatal("B3 regression: start() allowed routing without recorded clientName/CA")
	}
	if err := b.useIdentity("u1", ""); err == nil {
		t.Fatal("B3 regression: useIdentity() allowed switching to unpinned registration")
	}
	if fb.count() != 0 {
		t.Fatalf("unpinned registration started a tunnel: count=%d", fb.count())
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
	// plus recorded clientName/CA must rebase cleanly into dir3 and never touch dir1!
	dir3 := t.TempDir()
	copyFile(origKeyPath, filepath.Join(dir3, "identities", filepath.Base(origKeyPath)))
	parsedOrig, err := pki.ParseIdentity(origData)
	must(t, err)
	caPQ, caClassic := caFingerprints(parsedOrig)
	legacyJSON := fmt.Sprintf(`{"activeIdentity":"old1","identities":[{"id":"old1","path":%q,"managed":true,"clientName":"alice","caPq":%q,"caClassic":%q}]}`, origKeyPath, caPQ, caClassic)
	writeKeyFile(t, filepath.Join(dir3, "settings.json"), []byte(legacyJSON), 0o600)
	a3, _ := open(t, dir3)
	if e3 := a3.state().Identities[0]; e3.State != keyStateOK || filepath.Dir(e3.Path) != filepath.Join(dir3, "identities") {
		t.Fatalf("M1 rebase failed: %+v", e3)
	}
	view3, err := a3.importIdentity(renewedData)
	must(t, err)
	// Old rebased entry had no recorded contentSha256, so dir3's old copy is left untouched and reported.
	if !strings.Contains(view3.Warning, filepath.Join(dir3, "identities", filepath.Base(origKeyPath))) {
		t.Fatalf("expected leftover path warning when digest absent, got %+v", view3)
	}
	gotOrigAfter3, err := os.ReadFile(origKeyPath)
	must(t, err)
	if !bytes.Equal(gotOrigAfter3, origData) {
		t.Fatal("M1 regression: rebased legacy state dir modified original dir1")
	}

	// M1 recheck: copied state dir whose identities/ is a symlink to dir1/identities
	// MUST reject reads and NEVER delete files in dir1/identities on removeIdentity!
	dirLink := t.TempDir()
	copyFile(filepath.Join(dir1, "settings.json"), filepath.Join(dirLink, "settings.json"))
	must(t, os.Symlink(filepath.Join(dir1, "identities"), filepath.Join(dirLink, "identities")))
	aLink, _ := open(t, dirLink)
	eLink := aLink.state().Identities[0]
	if eLink.State != keyStateInsecure || !strings.Contains(eLink.Error, "symbolic link") {
		t.Fatalf("M1 symlinked identities/ should be rejected on read: %+v", eLink)
	}
	if err := aLink.start(); err == nil {
		t.Fatal("M1 symlinked identities/ allowed start()")
	}
	expectedLeftPath := filepath.Join(dirLink, "identities", filepath.Base(origKeyPath))
	err = aLink.removeIdentity(eLink.ID)
	if err == nil || !strings.Contains(err.Error(), expectedLeftPath) {
		t.Fatalf("M1 regression: removeIdentity on symlinked identities/ must report left path %s, got: %v", expectedLeftPath, err)
	}
	if len(aLink.state().Identities) != 0 {
		t.Fatalf("removeIdentity should still finish unregistering: %+v", aLink.state().Identities)
	}
	if !strings.Contains(aLink.state().Warning, expectedLeftPath) {
		t.Fatalf("state warning missing left path %s: %q", expectedLeftPath, aLink.state().Warning)
	}
	gotOrigAfterLink, err := os.ReadFile(origKeyPath)
	must(t, err)
	if !bytes.Equal(gotOrigAfterLink, origData) {
		t.Fatal("M1 regression: removeIdentity through symlinked identities/ deleted or altered original key in dir1")
	}

	// M1 recheck: internal relative symlink (dirRel/identities -> realdir) MUST also be rejected.
	dirRel := t.TempDir()
	copyFile(filepath.Join(dir1, "settings.json"), filepath.Join(dirRel, "settings.json"))
	relReal := filepath.Join(dirRel, "realdir", filepath.Base(origKeyPath))
	copyFile(origKeyPath, relReal)
	must(t, os.Symlink("realdir", filepath.Join(dirRel, "identities")))
	aRel, _ := open(t, dirRel)
	if eRel := aRel.state().Identities[0]; eRel.State != keyStateInsecure {
		t.Fatalf("internal relative symlink identities/ should be rejected on read: %+v", eRel)
	}
	if err := aRel.removeIdentity(origEntry.ID); err == nil || !strings.Contains(err.Error(), filepath.Join(dirRel, "identities", filepath.Base(origKeyPath))) {
		t.Fatalf("removeIdentity on internal relative symlink should leave file and report path: %v", err)
	}
	if _, err := os.Stat(relReal); err != nil {
		t.Fatalf("internal relative symlink target was deleted: %v", err)
	}

	// Ambiguous external path marked managed=true must be refused and never deleted!
	dir4 := t.TempDir()
	extPath := writeKeyFile(t, filepath.Join(t.TempDir(), "external.okproxy"), origData, 0o600)
	ambigJSON := fmt.Sprintf(`{"activeIdentity":"amb1","identities":[{"id":"amb1","path":%q,"managed":true,"clientName":"alice","caPq":%q,"caClassic":%q}]}`, extPath, caPQ, caClassic)
	writeKeyFile(t, filepath.Join(dir4, "settings.json"), []byte(ambigJSON), 0o600)
	a4, _ := open(t, dir4)
	if e4 := a4.state().Identities[0]; e4.State != keyStateInvalid {
		t.Fatalf("ambiguous external managed path should be invalid: %+v", e4)
	}
	if err := a4.removeIdentity("amb1"); err == nil || !strings.Contains(err.Error(), extPath) {
		t.Fatalf("removing ambiguous external managed path should report untouched path %s: %v", extPath, err)
	}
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

func TestM3AndRecheckGuardedManagedDeletion(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0500 does not prevent root from unlinking files")
	}
	k := pkitest.New(t)
	k.ServerAddr = "edge.example.com:9443"

	// 1. M3 + New Blocker 1: 0500 unlink failure leaves file alone, finishes
	// unregistering, reports exact path, does NOT record pendingDeletes, has no
	// /api/identities/cleanup endpoint, and reopening after replacing the file
	// with a new by-path key NEVER deletes the new key.
	dir1 := t.TempDir()
	s, _ := page(t)
	s.app.logs.close()
	s.app, _ = open(t, dir1)

	aliceData := file(t, k, k.Client("alice", "a.example.com"))
	bobData := file(t, k, k.Client("bob", "b.example.com"))
	charlieData := file(t, k, k.Client("charlie", "c.example.com"))
	_, err := s.app.importIdentity(aliceData)
	must(t, err)
	_, err = s.app.importIdentity(bobData)
	must(t, err)
	st := s.app.state()
	idB, pathB := st.Identities[1].ID, st.Identities[1].Path

	identitiesDir := filepath.Join(dir1, "identities")
	must(t, os.Chmod(identitiesDir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(identitiesDir, 0o700) })

	err = s.app.removeIdentity(idB)
	if err == nil || !strings.Contains(err.Error(), pathB) {
		t.Fatalf("M3 regression: removeIdentity did not report left file path %s: %v", pathB, err)
	}
	if _, statErr := os.Stat(pathB); statErr != nil {
		t.Fatalf("expected file to still exist while dir is 0500: %v", statErr)
	}
	after := s.app.state()
	if len(after.Identities) != 1 || !strings.Contains(after.Warning, pathB) {
		t.Fatalf("M3 regression: remove did not finish or warn with path: identities=%d warning=%q", len(after.Identities), after.Warning)
	}
	// settings.json must NOT contain pendingDeletes, and /api/identities/cleanup must be gone.
	rawSettings, err := os.ReadFile(filepath.Join(dir1, "settings.json"))
	must(t, err)
	if strings.Contains(string(rawSettings), "pendingDeletes") {
		t.Fatalf("pendingDeletes should be removed from settings.json: %s", rawSettings)
	}
	if w := call(s, "POST", "/api/identities/cleanup", `{}`, nil); w.Code != http.StatusNotFound {
		t.Fatalf("/api/identities/cleanup should be removed (404), got %d", w.Code)
	}

	// Restore permissions, replace pathB with charlie, register pathB by path, and reopen:
	// charlie MUST remain on disk (no startup pending-delete!).
	must(t, os.Chmod(identitiesDir, 0o700))
	writeKeyFile(t, pathB, charlieData, 0o600)
	must(t, s.app.addIdentity(pathB))
	reopened, _ := open(t, dir1)
	if got, rerr := os.ReadFile(pathB); rerr != nil || !bytes.Equal(got, charlieData) {
		t.Fatalf("New blocker 1 regression: reopening deleted or altered later by-path key at %s: err=%v", pathB, rerr)
	}
	if rst := reopened.state(); len(rst.Identities) != 2 || rst.Identities[1].State != keyStateOK || rst.Identities[1].Name != "charlie" {
		t.Fatalf("later by-path key not intact after reopen: %+v", rst.Identities)
	}

	// 2. New Blocker 2: renewal MUST NOT delete a different occupant at the old managed file.
	dir2 := t.TempDir()
	a2, _ := open(t, dir2)
	_, err = a2.importIdentity(aliceData)
	must(t, err)
	oldPathA := a2.state().Identities[0].Path
	// Replace alice's managed file on disk with bob.
	writeKeyFile(t, oldPathA, bobData, 0o600)
	// Re-import original alice (renewal).
	view, err := a2.importIdentity(aliceData)
	must(t, err)
	// Renewal finished with a fresh managed file, bob's file at oldPathA is untouched,
	// and BOTH view.Warning and state.Warning tell the user the exact path left behind.
	newPathA := a2.state().Identities[0].Path
	if newPathA == oldPathA || a2.state().Identities[0].State != keyStateOK {
		t.Fatalf("renewal did not switch to a fresh managed copy: old=%s new=%s state=%+v", oldPathA, newPathA, a2.state().Identities[0])
	}
	if got, rerr := os.ReadFile(oldPathA); rerr != nil || !bytes.Equal(got, bobData) {
		t.Fatalf("New blocker 2 regression: renewal deleted or altered different occupant at %s: err=%v", oldPathA, rerr)
	}
	if !strings.Contains(view.Warning, oldPathA) || !strings.Contains(a2.state().Warning, oldPathA) {
		t.Fatalf("renewal did not report left path %s: view.Warning=%q state.Warning=%q", oldPathA, view.Warning, a2.state().Warning)
	}

	// 3. Removing a managed copy whose contents changed or that is referenced by another
	// registration (via hardlink) or replaced by a symlink leaves it alone and reports exact path.
	dir3 := t.TempDir()
	a3, _ := open(t, dir3)
	_, err = a3.importIdentity(aliceData)
	must(t, err)
	managedPath := a3.state().Identities[0].Path
	managedID := a3.state().Identities[0].ID
	// Add a hardlink to the same file as a separate by-path registration.
	aliasPath := filepath.Join(t.TempDir(), "alias.okproxy")
	must(t, os.Link(managedPath, aliasPath))
	must(t, a3.addIdentity(aliasPath))
	err = a3.removeIdentity(managedID)
	if err == nil || !strings.Contains(err.Error(), managedPath) {
		t.Fatalf("removing managed copy shared with another registration should leave it and report %s: %v", managedPath, err)
	}
	if got, rerr := os.ReadFile(managedPath); rerr != nil || !bytes.Equal(got, aliceData) {
		t.Fatalf("shared managed copy was deleted: err=%v", rerr)
	}

	// Replace a managed copy with a symlink -> remove must leave both symlink and target untouched.
	dir4 := t.TempDir()
	a4, _ := open(t, dir4)
	_, err = a4.importIdentity(aliceData)
	must(t, err)
	symManagedPath := a4.state().Identities[0].Path
	symID := a4.state().Identities[0].ID
	victim := writeKeyFile(t, filepath.Join(t.TempDir(), "victim.okproxy"), bobData, 0o600)
	must(t, os.Remove(symManagedPath))
	must(t, os.Symlink(victim, symManagedPath))
	err = a4.removeIdentity(symID)
	if err == nil || !strings.Contains(err.Error(), symManagedPath) {
		t.Fatalf("removing symlinked managed file should leave it and report %s: %v", symManagedPath, err)
	}
	if _, lerr := os.Lstat(symManagedPath); lerr != nil {
		t.Fatalf("symlink at managed path was removed: %v", lerr)
	}
	if got, rerr := os.ReadFile(victim); rerr != nil || !bytes.Equal(got, bobData) {
		t.Fatalf("symlink target victim was affected: err=%v", rerr)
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
