package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/okbrainhq/okproxy/internal/client"
	"github.com/okbrainhq/okproxy/internal/pki"
	"github.com/okbrainhq/okproxy/internal/pki/pkitest"
	"github.com/okbrainhq/okproxy/web"
)

// fakeRunner is connected at once and runs until it is stopped or told to fail.
type fakeRunner struct {
	cfg     client.Config
	fail    chan error
	changed chan struct{}
	stopped chan struct{}
}

func (f *fakeRunner) Changed() <-chan struct{} { return f.changed }
func (f *fakeRunner) Status() client.Status {
	return client.Status{Version: 1, State: client.StateConnected, Target: f.cfg.Target, Lanes: []client.Lane{}}
}
func (f *fakeRunner) Run(ctx context.Context) error {
	defer close(f.stopped)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-f.fail:
		return err
	}
}

// fleet records the runners that were started and never lets two overlap.
type fleet struct {
	t    *testing.T
	mu   sync.Mutex
	runs []*fakeRunner
	err  error
}

func (f *fleet) new(c client.Config, _ *slog.Logger) (Runner, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	if n := len(f.runs); n > 0 {
		select {
		case <-f.runs[n-1].stopped:
		default:
			f.t.Error("a runner was created while the previous one still runs")
		}
	}
	r := &fakeRunner{c, make(chan error, 1), make(chan struct{}, 1), make(chan struct{})}
	f.runs = append(f.runs, r)
	return r, nil
}

func (f *fleet) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.runs)
}

func (f *fleet) last() *fakeRunner {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.runs[len(f.runs)-1]
}

func options(t *testing.T, dir string) (Options, *fleet) {
	f := &fleet{t: t}
	return Options{
		Dir: dir, Version: "test", Assets: web.Files, NewRunner: f.new,
		LoadIdentity: pki.LoadIdentity, ParseIdentity: pki.ParseIdentity, NormalizeDomain: pki.NormalizeDomain,
	}, f
}

func open(t *testing.T, dir string) (*App, *fleet) {
	t.Helper()
	o, f := options(t, dir)
	a, err := newApp(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.stop(); a.logs.close() })
	return a, f
}

func file(t *testing.T, k *pkitest.Kit, id *pki.Identity) []byte {
	t.Helper()
	data, err := os.ReadFile(k.Write(id))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("timed out: " + what)
}

func TestSettings(t *testing.T) {
	k := pkitest.New(t)
	dir := t.TempDir()
	a, _ := open(t, dir)
	// Per-key routing settings cannot be saved before a client key is registered.
	if err := a.updateSettings([]byte(`{"target":"localhost:3000"}`)); err == nil {
		t.Fatal("target was accepted before any key was registered")
	}
	_, err := a.importIdentity(file(t, k, k.Client("laptop", "a.example.com")))
	must(t, err)
	must(t, a.updateSettings([]byte(`{"target":" localhost:3000 ","domains":["A.Example.com.","a.example.com",""],"targetTimeoutMs":-7}`)))
	must(t, a.updateSettings([]byte(`{"multipath":true}`))) // other fields stay
	want := defaultSettings()
	want.Target, want.Domains, want.TargetTimeoutMs, want.Multipath = "localhost:3000", []string{"a.example.com"}, -1, true
	if !a.settings.equal(want) {
		t.Fatalf("got %+v", a.settings)
	}
	for field, bad := range map[string][]string{
		"target":            {`{"target":"localhost"}`, `{"target":"::1:3000"}`, `{"target":"http://x:80"}`, `{"target":"x:0"}`, `{"target":"x:70000"}`, `{"target":":3000"}`},
		"server":            {`{"server":"a b:1"}`},
		"domains":           {`{"domains":["nodot"]}`, `{"domains":["*.example.com"]}`},
		"parallelSockets":   {`{"parallelSockets":0}`, `{"parallelSockets":33}`},
		"targetTimeoutMs":   {`{"targetTimeoutMs":0}`, `{"targetTimeoutMs":604800001}`},
		"targetKeepaliveMs": {`{"targetKeepaliveMs":0}`},
		"":                  {`{"unknown":1}`, `null`, `[]`, ``, `{}{}`, `{"target":5}`, `{"target":"a:1","target":"b:1"}`},
	} {
		for _, body := range bad {
			var u *userError
			if err := a.updateSettings([]byte(body)); !errors.As(err, &u) || u.field != field {
				t.Errorf("%s: %v", body, err)
			}
		}
	}
	// Autostart still cannot be switched on without an identity.
	emptyApp, _ := open(t, t.TempDir())
	var u *userError
	if err := emptyApp.updateSettings([]byte(`{"autostart":true}`)); !errors.As(err, &u) || u.field != "autostart" {
		t.Fatalf("autostart without identity: %v", err)
	}
	if !a.settings.equal(want) {
		t.Fatalf("a refused change was applied: %+v", a.settings)
	}
	path := filepath.Join(dir, "settings.json")
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal(st, err)
	}
	if again, _ := open(t, dir); !again.settings.equal(want) || again.warning != "" {
		t.Fatalf("not kept: %+v %q", again.settings, again.warning)
	}

	must(t, os.WriteFile(path, []byte(`{"target":`), 0o600))
	damaged, _ := open(t, dir)
	if damaged.warning == "" || !damaged.settings.equal(defaultSettings()) {
		t.Fatal("damaged settings were accepted or hidden")
	}
	if kept, _ := os.ReadFile(path + ".damaged"); string(kept) != `{"target":` {
		t.Fatal("the damaged file was lost")
	}
	// Unknown future fields and top-level target are ignored; global settings still load.
	must(t, os.WriteFile(path, []byte(`{"target":"h:1","multipath":true,"fromTheFuture":true}`), 0o600))
	if later, _ := open(t, dir); later.settings.Target != "" || !later.settings.Multipath || later.settings.ParallelSockets != 1 {
		t.Fatalf("%+v", later.settings)
	}
}

func TestSettingsBecomeClientConfig(t *testing.T) {
	c := client.DefaultConfig()
	defaultSettings().apply(&c)
	if d := client.DefaultConfig(); c.TargetTimeout != d.TargetTimeout || c.TargetKeepAlive != d.TargetKeepAlive || c.ParallelSockets != 1 {
		t.Fatalf("%+v", c)
	}
	s := defaultSettings()
	s.TargetTimeoutMs, s.Server, s.PreserveHost = -1, "s:1", true
	s.apply(&c)
	if c.TargetTimeout >= 0 || c.Server != "s:1" || !c.PreserveHost {
		t.Fatalf("%+v", c)
	}
}

func TestImportIdentity(t *testing.T) {
	k := pkitest.New(t)
	k.ServerAddr = "tunnel.example.com:9443"
	dir := t.TempDir()
	a, f := open(t, dir)
	good := file(t, k, k.Client("laptop", "b.example.com", "a.example.com"))
	view, err := a.importIdentity(good)
	must(t, err)
	if view.Name != "laptop" || !slices.Equal(view.Domains, []string{"a.example.com", "b.example.com"}) || view.Server != k.ServerAddr ||
		view.CAFingerprints.PQ != pki.Fingerprint(k.CA.PQ.Leaf) || view.CAFingerprints.Classic != pki.Fingerprint(k.CA.Classic.Leaf) {
		t.Fatalf("%+v", view)
	}
	wantLoggedExpiry := "expires=" + view.Expires.UTC().Format(time.RFC3339)
	logged := a.logs.after(0)
	if !slices.ContainsFunc(logged, func(l logLine) bool {
		return strings.Contains(l.Text, "identity imported") && strings.Contains(l.Text, wantLoggedExpiry)
	}) {
		t.Fatalf("import log lacks explicit RFC3339 UTC expiry %q: %+v", wantLoggedExpiry, logged)
	}
	identities := a.state().Identities
	if len(identities) != 1 || !identities[0].Managed {
		t.Fatalf("expected 1 managed identity: %+v", identities)
	}
	path := identities[0].Path
	if filepath.Dir(path) != filepath.Join(dir, "identities") {
		t.Fatalf("new import should be inside identities/, got %s", path)
	}
	if _, err := os.Lstat(filepath.Join(dir, "identity.okproxy")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fresh import should not use legacy identity.okproxy: %v", err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal(st, err)
	}
	expiredID := k.ClientUntil(time.Now().Add(-time.Hour), "old", "old.example.com")
	if _, err := a.importIdentity(file(t, k, expiredID)); err == nil || !strings.Contains(err.Error(), "UTC") {
		t.Fatalf("expired identity error should include UTC zone, got: %v", err)
	}
	for name, bad := range map[string][]byte{
		"empty": nil, "text": []byte("hello"), "json": []byte("{}"), "cut": good[:len(good)/2],
		"server role": file(t, k, k.Server), "expired": file(t, k, expiredID),
	} {
		var u *userError
		if _, err := a.importIdentity(bad); !errors.As(err, &u) || u.field != "identity" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if kept, _ := os.ReadFile(path); !bytes.Equal(kept, good) {
		t.Fatal("a refused file replaced the identity")
	}

	// Limiting the domains works only within the identity.
	if err := a.updateSettings([]byte(`{"domains":["c.example.com"]}`)); err == nil {
		t.Fatal("foreign domain accepted")
	}
	must(t, a.updateSettings([]byte(`{"domains":["b.example.com"],"target":"localhost:3000"}`)))
	must(t, a.start())
	// Replacing the same managed identity takes over at once.
	_, err = a.importIdentity(file(t, k, k.Replace("laptop", "b.example.com")))
	must(t, err)
	if f.count() != 2 || f.last().cfg.Identity.Domains[0] != "b.example.com" {
		t.Fatal("the tunnel did not restart with the new identity")
	}
	// Importing a different identity registers it without switching away from the active one.
	_, err = a.importIdentity(file(t, k, k.Client("other", "z.example.com")))
	must(t, err)
	if s := a.state(); !s.Running || len(s.Identities) != 2 || f.last().cfg.Identity.Name != "laptop" {
		t.Fatalf("unexpected state after registering second identity: %+v", s)
	}
	var otherID string
	for _, entry := range a.state().Identities {
		if entry.Name == "other" {
			otherID = entry.ID
		}
	}
	if otherID == "" {
		t.Fatal("second imported identity missing from list")
	}
	// Switching to a second identity without a target while the tunnel is live
	// is refused so the working tunnel stays up.
	if err := a.useIdentity(otherID, ""); err == nil || !strings.Contains(err.Error(), "Set the local target for other first") {
		t.Fatalf("expected refused switch for missing target, got: %v", err)
	}
	if s := a.state(); !s.Running || f.count() != 2 || f.last().cfg.Identity.Name != "laptop" {
		t.Fatalf("refused switch disturbed running tunnel: count=%d %+v", f.count(), s.Status)
	}
	// Passing a target switches cleanly and never reuses the first identity's domains.
	must(t, a.useIdentity(otherID, "localhost:3001"))
	if s := a.state(); !s.Running || f.last().cfg.Identity.Name != "other" || f.last().cfg.Target != "localhost:3001" || len(f.last().cfg.Domains) != 0 {
		t.Fatalf("%+v %+v", s.Status, f.last().cfg)
	}

	// Updating the managed file's mode to 0644 on disk is detected on reopen.
	path = a.state().Identities[0].Path
	must(t, os.Chmod(path, 0o644))
	if b, _ := open(t, dir); b.state().Identities[0].State != keyStateInsecure || !strings.Contains(b.state().Identities[0].Error, "chmod 600") {
		t.Fatalf("an identity file that others can read was accepted: %+v", b.state().Identities[0])
	}
}

func TestTunnelLife(t *testing.T) {
	k := pkitest.New(t)
	a, f := open(t, t.TempDir())
	if err := a.start(); err == nil {
		t.Fatal("started without an identity")
	}
	_, err := a.importIdentity(file(t, k, k.Client("laptop", "a.example.com")))
	must(t, err)
	if err := a.start(); err == nil {
		t.Fatal("started without a target")
	}
	must(t, a.updateSettings([]byte(`{"target":"localhost:3000"}`)))
	if f.count() != 0 {
		t.Fatal("saving settings started a stopped tunnel")
	}
	must(t, a.start())
	must(t, a.start()) // twice is once
	must(t, a.setAutostart(true))
	if f.count() != 1 {
		t.Fatal("restarted for nothing")
	}
	if c := f.last().cfg; c.Owner != "OkProxy Go" || c.TargetTimeout != 30*time.Second {
		t.Fatalf("%+v", c)
	}
	must(t, a.updateSettings([]byte(`{"target":"localhost:4000"}`)))
	if f.count() != 2 || f.last().cfg.Target != "localhost:4000" {
		t.Fatal("new settings were not applied")
	}
	f.last().fail <- errors.New("revoked")
	eventually(t, "failure shown", func() bool {
		s := a.state()
		return s.Status.State == "failed" && s.Status.Error == "revoked" && !s.Running
	})
	must(t, a.stop())
	if s := a.state().Status; s.State != client.StateStopped || s.Error != "" || s.Target != "localhost:4000" || s.Domains[0] != "a.example.com" {
		t.Fatalf("%+v", s)
	}
	f.err = client.ErrIdentityInUse
	must(t, a.start())
	if s := a.state().Status; s.State != client.StateFailed || !strings.Contains(s.Error, "in use") {
		t.Fatalf("%+v", s)
	}
}

func TestImportLegacy(t *testing.T) {
	k := pkitest.New(t)
	dir := t.TempDir()
	a, f := open(t, dir)
	must(t, a.importLegacy(legacySettings{Server: "old.example.com:9443", Target: "devbox:3000", Domains: []string{"a.example.com"}, PreserveHost: true, Multipath: true, Autostart: true}))
	s := a.state()
	// Legacy server, target and domains are never carried over to unspecified future keys;
	// only global preferences are imported.
	if s.Settings.Server != "" || s.Settings.Target != "" || len(s.Settings.Domains) != 0 || !s.Settings.Multipath || !s.Settings.PreserveHost {
		t.Fatalf("%+v", s.Settings)
	}
	if s.Autostart || s.Settings.Autostart {
		t.Fatal("autostart is on without an identity")
	}
	a.autostart()
	if f.count() != 0 {
		t.Fatal("started without an identity")
	}
	must(t, a.importLegacy(legacySettings{Multipath: false}))
	if !a.settings.Multipath {
		t.Fatal("a second import changed the settings")
	}
	_, err := a.importIdentity(file(t, k, k.Client("laptop", "a.example.com")))
	must(t, err)
	if a.state().Settings.Target != "" {
		t.Fatalf("importing an identity must not inherit a legacy target: %+v", a.state().Settings)
	}
	if !a.state().Autostart {
		t.Fatal("the old autostart choice was forgotten")
	}
	if got := a.state().Status.Server; got != k.ServerAddr {
		t.Fatalf("status server = %q, want identity server %q", got, k.ServerAddr)
	}
	must(t, a.updateSettings([]byte(`{"target":"devbox:3000"}`)))
	b, g := open(t, dir)
	b.autostart()
	if g.count() != 1 || !b.state().Running || g.last().cfg.Server != "" || g.last().cfg.Target != "devbox:3000" {
		t.Fatal("autostart did not work or overrode identity server after setting target")
	}
	fresh, _ := open(t, t.TempDir())
	if fresh.settings.Server != "" || fresh.saved {
		t.Fatalf("fresh app should not require legacy state or preset server: %+v saved=%v", fresh.settings, fresh.saved)
	}
	must(t, fresh.importLegacy(legacySettings{Server: "localhost:9443", Target: "localhost:3000"}))
	if fresh.settings.Server != "" || fresh.settings.Target != "" {
		t.Fatal("legacy server or target overrode fresh state")
	}
}

func TestLogRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "okproxy.log")
	b, err := openLogBook(path, func() {})
	must(t, err)
	log := b.logger()
	pad := strings.Repeat("x", 100<<10)
	for i := range 80 { // 8 MB
		log.Info("line", "i", i, "pad", pad)
	}
	files, _ := filepath.Glob(path + "*")
	if len(files) != 1+logRotations {
		t.Fatal(files)
	}
	for _, f := range files {
		if st, _ := os.Stat(f); st.Size() > logLimit || st.Size() == 0 || st.Mode().Perm() != 0o600 {
			t.Fatal(f, st.Size(), st.Mode())
		}
	}
	for range 3 * logKeep {
		log.Info("short\nforged line")
	}
	lines := b.after(0)
	if len(lines) > logKeep || strings.Contains(lines[len(lines)-1].Text, "\n") {
		t.Fatal(len(lines))
	}
	last := lines[len(lines)-1].N
	if len(b.after(last)) != 0 || len(b.after(last-3)) != 3 || len(b.after(last+99)) != 0 {
		t.Fatal("wrong lines after a position")
	}
	b.close()
	again, err := openLogBook(path, func() {})
	must(t, err)
	defer again.close()
	if old := again.after(0); len(old) == 0 || !strings.HasPrefix(old[0].Text, "time=") {
		t.Fatal("the end of the previous log is not shown")
	}
}

// ---- HTTP ----

func page(t *testing.T) (*server, *fleet) {
	a, f := open(t, t.TempDir())
	return newServer(a, 4781), f
}

func call(s *server, verb, path, body string, change func(http.Header, *http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(verb, path, strings.NewReader(body))
	r.Host = s.address
	if verb == "POST" {
		r.Header.Set("Origin", "http://"+s.address)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set(tokenHeader, s.token)
	}
	if change != nil {
		change(r.Header, r)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestGuards(t *testing.T) {
	s, f := page(t)
	other, _ := page(t)
	if len(s.token) != 64 || s.token == other.token {
		t.Fatal("the token is not made for this launch")
	}
	type edit = func(http.Header, *http.Request)
	set := func(name, value string) edit { return func(h http.Header, _ *http.Request) { h.Set(name, value) } }
	add := func(name, value string) edit { return func(h http.Header, _ *http.Request) { h.Add(name, value) } }
	del := func(name string) edit { return func(h http.Header, _ *http.Request) { h.Del(name) } }
	host := func(v string) edit { return func(_ http.Header, r *http.Request) { r.Host = v } }
	for name, tc := range map[string]struct {
		verb, path string
		change     edit
		status     int
	}{
		"page":                  {"GET", "/", nil, 200},
		"state":                 {"GET", "/api/state", nil, 200},
		"localhost":             {"GET", "/api/state", host("LOCALHOST:4781"), 200},
		"rebinding":             {"GET", "/api/state", host("evil.example:4781"), 403},
		"rebinding page":        {"GET", "/", host("evil.example"), 403},
		"other port":            {"GET", "/", host("127.0.0.1:4782"), 403},
		"no port":               {"GET", "/", host("127.0.0.1"), 403},
		"absolute target":       {"GET", "http://127.0.0.1:4781/", nil, 403},
		"foreign origin read":   {"GET", "/api/state", set("Origin", "http://evil.example"), 403},
		"null origin":           {"GET", "/api/state", set("Origin", "null"), 403},
		"cross-site read":       {"GET", "/api/state", set("Sec-Fetch-Site", "cross-site"), 403},
		"cross-site events":     {"GET", "/api/events", set("Sec-Fetch-Site", "cross-site"), 403},
		"same-site read":        {"GET", "/api/state", set("Sec-Fetch-Site", "same-site"), 403},
		"two sites":             {"GET", "/api/state", func(h http.Header, _ *http.Request) { h["Sec-Fetch-Site"] = []string{"same-origin", "cross-site"} }, 403},
		"cross-site script tag": {"GET", "/app.js", set("Sec-Fetch-Site", "cross-site"), 403},
		"cross-site fetch page": {"GET", "/", set("Sec-Fetch-Site", "cross-site"), 403},
		"link to the page": {"GET", "/", func(h http.Header, _ *http.Request) {
			h.Set("Sec-Fetch-Site", "cross-site")
			h.Set("Sec-Fetch-Mode", "navigate")
		}, 200},
		"stop":                {"POST", "/api/stop", nil, 200},
		"no token":            {"POST", "/api/stop", del(tokenHeader), 403},
		"wrong token":         {"POST", "/api/stop", set(tokenHeader, other.token), 403},
		"two tokens":          {"POST", "/api/stop", add(tokenHeader, s.token), 403},
		"no origin":           {"POST", "/api/stop", del("Origin"), 403},
		"two origins":         {"POST", "/api/stop", add("Origin", "http://evil.example"), 403},
		"foreign origin":      {"POST", "/api/stop", set("Origin", "http://evil.example"), 403},
		"origin of localhost": {"POST", "/api/stop", set("Origin", "http://localhost:4781"), 403}, // the Host is 127.0.0.1
		"https origin":        {"POST", "/api/stop", set("Origin", "https://127.0.0.1:4781"), 403},
		"cross-site":          {"POST", "/api/stop", set("Sec-Fetch-Site", "cross-site"), 403},
		"form post":           {"POST", "/api/stop", set("Content-Type", "text/plain"), 415},
		"no type":             {"POST", "/api/identity", del("Content-Type"), 415},
		"wrong method":        {"GET", "/api/stop", nil, 405},
		"wrong method 2":      {"POST", "/api/state", nil, 405},
		"preflight":           {"OPTIONS", "/api/stop", set("Origin", "http://"+s.address), 403},
		"unknown":             {"GET", "/api/nothing", nil, 404},
		"not listed":          {"GET", "/vendor/okcore/SHA256SUMS", nil, 404},
		"traversal":           {"GET", "/%2e%2e/go.mod", nil, 404},
		"post to page":        {"POST", "/", nil, 404},
	} {
		w := call(s, tc.verb, tc.path, "{}", tc.change)
		if name == "cross-site events" && w.Code == 200 {
			t.Fatal(name)
		}
		if w.Code != tc.status {
			t.Errorf("%s: got %d, want %d: %.80s", name, w.Code, tc.status, w.Body)
		}
		h := w.Header()
		csp := h.Get("Content-Security-Policy")
		if h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "no-referrer" ||
			h.Get("Access-Control-Allow-Origin") != "" || !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe") {
			t.Errorf("%s: headers %v", name, h)
		}
	}
	for path, limit := range map[string]int{"/api/settings": settingsMax, "/api/identity": identityMax, "/api/start": settingsMax} {
		if w := call(s, "POST", path, strings.Repeat(" ", limit+1), nil); w.Code != 413 {
			t.Errorf("%s: a large body gave %d", path, w.Code)
		}
	}
	if f.count() != 0 {
		t.Fatal("a refused request started the tunnel")
	}
}

func TestAssets(t *testing.T) {
	s, _ := page(t)
	for name, contentType := range assets {
		if w := call(s, "GET", "/"+name, "", nil); w.Code != 200 || w.Body.Len() == 0 || w.Header().Get("Content-Type") != contentType {
			t.Errorf("%s: %d %v", name, w.Code, w.Header())
		}
	}
	html := call(s, "GET", "/", "", nil).Body.String()
	if strings.Count(html, s.token) != 1 || strings.Contains(html, tokenMark) {
		t.Fatal("the page did not get the token")
	}
	if w := call(s, "HEAD", "/", "", nil); w.Body.Len() != 0 || w.Code != 200 {
		t.Fatal(w)
	}
	s.app.opts.Assets = fstest.MapFS{}
	if w := call(s, "GET", "/", "", nil); w.Code != 500 {
		t.Fatal(w.Code)
	}
}

func TestAPI(t *testing.T) {
	s, f := page(t)
	k := pkitest.New(t)
	secret := file(t, k, k.Client("laptop", "a.example.com"))
	w := call(s, "POST", "/api/start", "{}", nil)
	if w.Code != 400 || !strings.Contains(w.Body.String(), `"field":"identity"`) {
		t.Fatal(w.Code, w.Body)
	}
	w = call(s, "POST", "/api/identity", string(secret), nil)
	var view identityView
	if err := json.Unmarshal(w.Body.Bytes(), &view); w.Code != 200 || err != nil || view.Name != "laptop" || len(view.CAFingerprints.PQ) != 64 {
		t.Fatal(w.Code, w.Body)
	}
	bodies := w.Body.String()
	w = call(s, "POST", "/api/settings", `{"target":"nonsense"}`, nil)
	if w.Code != 400 || !strings.Contains(w.Body.String(), `"field":"target"`) {
		t.Fatal(w.Code, w.Body)
	}
	for _, step := range []struct{ path, body, want string }{
		{"/api/settings", `{"target":"localhost:3000"}`, `"state":"stopped"`},
		{"/api/start", `{}`, `"state":"connected"`},
		{"/api/stop", ``, `"state":"stopped"`},
	} {
		w = call(s, "POST", step.path, step.body, nil)
		if w.Code != 200 || !strings.Contains(w.Body.String(), step.want) {
			t.Fatal(step, w.Code, w.Body)
		}
		bodies += w.Body.String()
	}
	if f.count() != 1 {
		t.Fatal(f.count())
	}
	bodies += call(s, "GET", "/api/state", "", nil).Body.String()
	for _, line := range s.app.logs.after(0) {
		bodies += line.Text
	}
	var raw struct{ PQ, Classic struct{ Key string } }
	must(t, json.Unmarshal(secret, &raw, json.MatchCaseInsensitiveNames(true)))
	if raw.PQ.Key == "" || strings.Contains(bodies, raw.PQ.Key) || strings.Contains(bodies, raw.Classic.Key) {
		t.Fatal("a private key is in an answer or in the log")
	}
}

// start runs the whole app and returns its URL.
func start(t *testing.T, o Options) (url string, quit context.CancelFunc, done chan error) {
	t.Helper()
	ctx, quit := context.WithCancel(t.Context())
	ready := make(chan string, 1)
	done = make(chan error, 1)
	o.Ready = func(u string) { ready <- u }
	go func() { done <- Run(ctx, o) }()
	select {
	case url = <-ready:
	case err := <-done:
		select {
		case url = <-ready: // and it has already ended
			done <- err
		default:
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("not ready")
	}
	return url, quit, done
}

func ended(t *testing.T, done chan error) {
	t.Helper()
	select {
	case err := <-done:
		must(t, err)
	case <-time.After(20 * time.Second):
		t.Fatal("the app did not end")
	}
}

type event struct{ name, data string }

func readEvents(t *testing.T, body io.Reader) chan event {
	events := make(chan event, 100)
	go func() {
		defer close(events)
		lines := bufio.NewScanner(body)
		lines.Buffer(nil, 1<<20)
		var e event
		for lines.Scan() {
			name, value, _ := strings.Cut(lines.Text(), ": ")
			switch name {
			case "event":
				e.name = value
			case "data":
				e.data = value
				events <- e
			}
		}
	}()
	return events
}

func waitEvent(t *testing.T, events chan event, name, part string) event {
	t.Helper()
	timeout := time.After(20 * time.Second)
	for {
		select {
		case e, ok := <-events:
			if !ok {
				t.Fatalf("stream ended before %s %q", name, part)
			}
			if e.name == name && strings.Contains(e.data, part) {
				return e
			}
		case <-timeout:
			t.Fatalf("no %s event with %q", name, part)
		}
	}
}

func TestEventsAndLock(t *testing.T) {
	dir := t.TempDir()
	k := pkitest.New(t)
	setup, _ := open(t, dir)
	_, err := setup.importIdentity(file(t, k, k.Client("laptop", "a.example.com")))
	must(t, err)
	must(t, setup.updateSettings([]byte(`{"target":"localhost:3000","autostart":true}`)))
	setup.logs.close()
	o, f := options(t, dir)
	url, quit, done := start(t, o)
	if !strings.HasPrefix(url, "http://127.0.0.1:") {
		t.Fatal(url)
	}
	second, giveUp := context.WithTimeout(t.Context(), 5*time.Second)
	defer giveUp()
	if err := Run(second, o); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("a second app got %v", err)
	}
	resp, err := http.Get(url + "api/events")
	must(t, err)
	defer resp.Body.Close()
	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal(resp.Header)
	}
	events := readEvents(t, resp.Body)
	waitEvent(t, events, "state", `"target":"localhost:3000"`)
	waitEvent(t, events, "log", `"first":true`)
	eventually(t, "autostart", func() bool { return f.count() == 1 })
	f.last().fail <- errors.New("domain-active")
	waitEvent(t, events, "state", `"error":"domain-active"`)
	waitEvent(t, events, "log", "tunnel failed")
	quit()
	ended(t, done) // also with an open stream
	if _, open := <-events; open {
		for range events {
		}
	}
	unlock, err := lockState(dir)
	must(t, err)
	unlock()
}

func TestMenuPipe(t *testing.T) {
	dir := t.TempDir()
	k := pkitest.New(t)
	keyPath := filepath.Join(t.TempDir(), "laptop.okproxy")
	must(t, os.WriteFile(keyPath, file(t, k, k.Client("laptop", "a.example.com")), 0o600))
	o, f := options(t, dir)
	in, commands := io.Pipe()
	out, answers := io.Pipe()
	o.MenuIn, o.MenuOut = in, answers
	type message struct {
		URL        string          `json:"url"`
		Error      string          `json:"error"`
		Status     *client.Status  `json:"status"`
		Autostart  *bool           `json:"autostart"`
		Identities []IdentityEntry `json:"identities"`
	}
	messages := make(chan message, 100)
	go func() {
		lines := bufio.NewScanner(out)
		for lines.Scan() {
			var m message
			if err := json.Unmarshal(lines.Bytes(), &m, json.RejectUnknownMembers(true)); err != nil {
				t.Errorf("%s: %v", lines.Text(), err)
			}
			messages <- m
		}
	}()
	wait := func(what string, ok func(message) bool) message {
		t.Helper()
		timeout := time.After(20 * time.Second)
		for {
			select {
			case m := <-messages:
				if ok(m) {
					return m
				}
			case <-timeout:
				t.Fatal("no message: " + what)
			}
		}
	}
	say := func(line string) { t.Helper(); _, err := io.WriteString(commands, line+"\n"); must(t, err) }

	url, quit, done := start(t, o)
	defer quit()
	if m := <-messages; m.URL != url {
		t.Fatalf("the first line is %+v", m)
	}
	wait("status", func(m message) bool { return m.Status != nil && m.Status.State == "stopped" && !*m.Autostart })
	say(`{"cmd":"import-legacy","settings":{"target":"localhost:3000","server":"t.example.com:9443","domains":[],"preserveHost":true,"multipath":false,"autostart":false}}`)
	addCmd, _ := json.Marshal(map[string]string{"cmd": "add-identity", "path": keyPath})
	say(string(addCmd))
	added := wait("added", func(m message) bool { return len(m.Identities) == 1 && m.Identities[0].Active })
	keyID := added.Identities[0].ID
	say(`{"cmd":"start"}`)
	wait("no target", func(m message) bool { return strings.Contains(m.Error, "target") })
	useCmd, _ := json.Marshal(map[string]string{"cmd": "use-identity", "id": keyID, "target": "localhost:3000"})
	say(string(useCmd))
	wait("target", func(m message) bool { return m.Status != nil && m.Status.Target == "localhost:3000" })
	say(`{"cmd":"start"}`)
	wait("connected", func(m message) bool { return m.Status != nil && m.Status.State == "connected" })
	say(`{"cmd":"autostart","value":true}`)
	wait("autostart", func(m message) bool { return m.Autostart != nil && *m.Autostart })
	say(`{"cmd":"format-disk"}`)
	wait("unknown command", func(m message) bool { return m.Error != "" })
	say(`not json`)
	wait("bad line", func(m message) bool { return m.Error != "" })
	say(`{"cmd":"stop"}`)
	wait("stopped", func(m message) bool { return m.Status != nil && m.Status.State == "stopped" })
	say(`{"cmd":"start"}`)
	eventually(t, "second run", func() bool { return f.count() == 2 })
	commands.Close() // the menu bar app is gone
	ended(t, done)
	<-f.last().stopped
}

func TestMenuReaderGone(t *testing.T) {
	o, _ := options(t, t.TempDir())
	in, commands := io.Pipe()
	defer commands.Close()
	out, answers := io.Pipe()
	out.Close()
	o.MenuIn, o.MenuOut = in, answers
	_, quit, done := start(t, o)
	defer quit()
	ended(t, done)
}

func TestMockRunner(t *testing.T) {
	k := pkitest.New(t)
	c := client.DefaultConfig()
	c.Identity, c.Target, c.Multipath, c.ParallelSockets = k.Client("laptop", "a.example.com"), "localhost:3000", true, 2
	for _, scenario := range MockScenarios {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			r, err := NewMockRunner(scenario)(c, slog.New(slog.DiscardHandler))
			must(t, err)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- r.Run(ctx) }()
			if scenario == "failed" {
				if <-done == nil {
					t.Fatal("did not fail")
				}
				cancel()
				return
			}
			eventually(t, scenario, func() bool { s := r.Status(); return s.State == scenario && len(s.Lanes) == 4 })
			cancel()
			must(t, <-done)
		})
	}
}
