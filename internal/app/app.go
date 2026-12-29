// Package app is the desktop app without its window: a loopback HTTP server
// with the web UI, the settings, the registered client keys and one supervised
// tunnel. Menu bar apps talk to it over a pipe (--menu) or a Unix stream socket
// (--menu-socket).
package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/okbrainhq/okproxy/internal/client"
	"github.com/okbrainhq/okproxy/internal/pki"
)

// Options connect the app to the outside. Only MenuIn, MenuOut, MenuSocket and Ready are optional.
type Options struct {
	Dir     string // state directory, created if missing
	Port    int    // 0 picks a free one
	Version string
	Dev     bool
	Mock    bool
	Assets  fs.FS

	// From package pki; tests use fakes.
	LoadIdentity    func(path string) (*pki.Identity, error)
	ParseIdentity   func(data []byte) (*pki.Identity, error)
	NormalizeDomain func(string) (string, error)

	NewRunner func(client.Config, *slog.Logger) (Runner, error)

	MenuIn     io.Reader // both nil without a menu pipe
	MenuOut    io.Writer
	MenuSocket string // Unix stream socket path; cannot be combined with MenuIn/MenuOut
	Ready      func(url string)
}

func (o Options) name() string {
	if o.Dev {
		return "OkProxy Go-Dev"
	}
	return "OkProxy Go"
}

// App is one running instance. Its lock order is op, then mu.
type App struct {
	opts   Options
	launch int64
	log    *slog.Logger
	logs   *logBook
	hub    hub
	tunnel *tunnel

	op     sync.Mutex // serialises everything that changes something; may be held for seconds
	closed bool       // guarded by op

	mu            sync.Mutex // guards the fields below, never held for long
	settings      Settings
	identities    []storedIdentity
	activeID      string
	identity      *pki.Identity
	identityError string
	cache         map[string]cachedIdentity
	serverStates  map[string]serverVerdict
	warning       string
	saved         bool // settings.json exists
}

// Run serves until ctx ends or, with a menu pipe, until its input ends.
func Run(ctx context.Context, o Options) error {
	if (o.MenuIn != nil || o.MenuOut != nil) && strings.TrimSpace(o.MenuSocket) != "" {
		return errors.New("--menu and --menu-socket cannot be combined")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return err
	}
	unlock, err := lockState(o.Dir)
	if err != nil {
		return err
	}
	defer unlock()

	var sockLn *net.UnixListener
	if strings.TrimSpace(o.MenuSocket) != "" {
		var closeSock func()
		sockLn, closeSock, err = listenMenuSocket(o.MenuSocket)
		if err != nil {
			return err
		}
		defer closeSock()
	}

	a, err := newApp(o)
	if err != nil {
		return err
	}
	defer a.logs.close()

	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(o.Port)))
	if err != nil {
		return fmt.Errorf("cannot open the local page: %w", err)
	}
	web := newServer(a, listener.Addr().(*net.TCPAddr).Port)
	server := &http.Server{
		Handler: web, MaxHeaderBytes: 32 << 10, DisableGeneralOptionsHandler: true,
		ReadTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute, // the event stream sets its own write deadlines
		BaseContext: func(net.Listener) context.Context { return ctx },
		ErrorLog:    slog.NewLogLogger(a.log.Handler(), slog.LevelWarn),
	}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	a.log.Info("app started", "version", o.Version, "url", web.url(), "dir", o.Dir)
	if o.Ready != nil {
		o.Ready(web.url())
	}
	if o.MenuIn != nil {
		m := &menu{app: a, out: o.MenuOut, errors: make(chan string, 16)}
		go m.write(ctx, cancel, web.url())
		go m.read(o.MenuIn, cancel)
	}
	var waitSock func()
	if sockLn != nil {
		waitSock = serveMenuSocket(ctx, a, sockLn, web.url())
	}
	a.autostart()

	select {
	case <-ctx.Done():
		err = nil
	case err = <-served:
	}
	cancel()
	server.Close()
	if waitSock != nil {
		waitSock()
	}
	a.op.Lock() // wait for a change in progress; later ones are refused
	defer a.op.Unlock()
	a.closed = true
	err = errors.Join(err, a.tunnel.stop())
	a.log.Info("app stopped")
	return err
}

func newApp(o Options) (*App, error) {
	a := &App{
		opts:         o,
		launch:       time.Now().UnixMilli(),
		cache:        map[string]cachedIdentity{},
		serverStates: map[string]serverVerdict{},
	}
	var err error
	if a.logs, err = openLogBook(filepath.Join(o.Dir, "logs", "okproxy.log"), a.hub.notify); err != nil {
		return nil, err
	}
	a.log = a.logs.logger()
	a.tunnel = &tunnel{
		newRunner: o.NewRunner,
		log:       a.log,
		changed:   a.hub.notify,
		onStatus:  a.observeTunnelStatus,
		ended:     client.Status{State: client.StateStopped, Since: time.Now()},
	}

	var hasIdentities bool
	a.settings, a.activeID, a.identities, hasIdentities, a.saved, a.warning = loadStoredSettings(a.settingsPath(), o.NormalizeDomain)
	if a.warning != "" {
		a.log.Warn(a.warning)
	}
	if !hasIdentities {
		a.identities = []storedIdentity{}
		// Migrate an existing identity.okproxy from an older version without losing it.
		if _, statErr := os.Lstat(a.identityPath()); statErr == nil {
			migrated := storedIdentity{
				ID:      legacyManagedID,
				Path:    a.identityPath(),
				Managed: true,
				Server:  a.settings.Server,
				Target:  a.settings.Target,
				Domains: slices.Clone(a.settings.Domains),
			}
			if migrated.Domains == nil {
				migrated.Domains = []string{}
			}
			a.identities = []storedIdentity{migrated}
			a.activeID = migrated.ID
			if a.saved {
				if err := saveStoredSettings(a.settingsPath(), a.settings, a.activeID, a.identities); err != nil {
					a.log.Warn("cannot save migrated settings", "error", err)
				}
			}
		}
	}
	a.probeAll(false)
	if a.identityError != "" {
		a.log.Error("cannot load the active identity", "error", a.identityError)
	}
	return a, nil
}

func (a *App) settingsPath() string { return filepath.Join(a.opts.Dir, "settings.json") }
func (a *App) identityPath() string { return filepath.Join(a.opts.Dir, "identity.okproxy") }

// userError is a problem the user can solve. Its text is shown on the page.
type userError struct {
	message string
	field   string // the setting to correct, if any
}

func (e *userError) Error() string { return e.message }

func (a *App) observeTunnelStatus(identityID, serial string, st client.Status) {
	var nextState string
	switch {
	case st.State == client.StateConnected:
		nextState = serverStateAccepted
	case isServerRefusedIdentity(st.Error):
		nextState = serverStateRefused
	default:
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if slices.ContainsFunc(a.identities, func(item storedIdentity) bool { return item.ID == identityID }) {
		a.serverStates[identityID] = serverVerdict{serial: serial, state: nextState}
	}
}

// probeAll inspects every registered identity file once and returns the public entries.
// File I/O runs without holding a.mu so concurrent readers never stall.
func (a *App) probeAll(forceRead bool) []IdentityEntry {
	a.mu.Lock()
	items := cloneStoredIdentities(a.identities)
	activeID := a.activeID
	cacheSnap := make(map[string]cachedIdentity, len(a.cache))
	for k, v := range a.cache {
		cacheSnap[k] = v
	}
	verdicts := make(map[string]serverVerdict, len(a.serverStates))
	for k, v := range a.serverStates {
		verdicts[k] = v
	}
	a.mu.Unlock()

	now := time.Now()
	type probed struct {
		stored storedIdentity
		id     *pki.Identity
		meta   fileMeta
		state  string
		errMsg string
	}
	results := make([]probed, len(items))
	for i, item := range items {
		var prev *cachedIdentity
		if c, ok := cacheSnap[item.ID]; ok {
			prev = &c
		}
		id, meta, st, errMsg := probeIdentityFile(item.Path, a.opts.ParseIdentity, prev, forceRead, now)
		results[i] = probed{item, id, meta, st, errMsg}
	}

	entries := make([]IdentityEntry, 0, len(results))
	a.mu.Lock()
	defer a.mu.Unlock()
	var activeIdentity *pki.Identity
	var activeErr string
	foundActive := false
	for _, r := range results {
		stillExists := slices.ContainsFunc(a.identities, func(it storedIdentity) bool { return it.ID == r.stored.ID })
		if stillExists {
			if r.id != nil {
				a.cache[r.stored.ID] = cachedIdentity{meta: r.meta, id: r.id}
			} else {
				delete(a.cache, r.stored.ID)
			}
		}
		isActive := r.stored.ID == activeID
		if isActive {
			foundActive = true
			if r.state == keyStateOK || r.state == keyStateExpired {
				activeIdentity = r.id
			}
			activeErr = r.errMsg
		}
		entries = append(entries, makeIdentityEntry(r.stored, isActive, r.id, r.state, r.errMsg, verdicts[r.stored.ID]))
	}
	if a.activeID == activeID {
		if foundActive {
			a.identity = activeIdentity
			a.identityError = activeErr
		} else {
			a.identity = nil
			a.identityError = ""
		}
	}
	return entries
}

// reloadActive re-reads the active identity file from disk without caching.
// A key added by path is read again on every start so renewals take effect.
func (a *App) reloadActive() (activeID string, id *pki.Identity, err error) {
	a.mu.Lock()
	activeID = a.activeID
	var activeItem storedIdentity
	found := false
	for _, item := range a.identities {
		if item.ID == activeID {
			activeItem = item
			found = true
			break
		}
	}
	a.mu.Unlock()
	if !found {
		return "", nil, &userError{"Import or add a client key file first.", "identity"}
	}

	parsed, meta, st, errMsg := probeIdentityFile(activeItem.Path, a.opts.ParseIdentity, nil, true, time.Now())
	a.mu.Lock()
	if a.activeID == activeID {
		if parsed != nil {
			a.cache[activeID] = cachedIdentity{meta: meta, id: parsed}
		} else {
			delete(a.cache, activeID)
		}
		if st == keyStateOK || st == keyStateExpired {
			a.identity = parsed
		} else {
			a.identity = nil
		}
		a.identityError = errMsg
	}
	a.mu.Unlock()
	if st != keyStateOK {
		a.hub.notify()
		return activeID, nil, &userError{errMsg, "identity"}
	}
	return activeID, parsed, nil
}

// config re-reads the active key file, checks that the tunnel can start, and
// returns its configuration together with the active identity id and serial.
func (a *App) config() (activeID, serial string, cfg client.Config, err error) {
	activeID, id, err := a.reloadActive()
	if err != nil {
		return "", "", client.Config{}, err
	}
	a.mu.Lock()
	s := a.settings
	a.mu.Unlock()
	if s.Target == "" {
		return "", "", client.Config{}, &userError{"Set the local target first.", "target"}
	}
	if err := checkDomains(s, id); err != nil {
		return "", "", client.Config{}, err
	}
	c := client.DefaultConfig()
	c.Identity, c.Owner = id, a.opts.name()
	s.apply(&c)
	return activeID, id.Serial, c, nil
}

func checkDomains(s Settings, id *pki.Identity) error {
	for _, d := range s.Domains {
		if id != nil && !slices.Contains(id.Domains, d) {
			return &userError{fmt.Sprintf("The identity does not include %s. Change the domains in the connection settings.", d), "domains"}
		}
	}
	return nil
}

// begin takes the op lock for one change.
func (a *App) begin() error {
	a.op.Lock()
	if a.closed {
		a.op.Unlock()
		return &userError{message: "OkProxy is closing."}
	}
	return nil
}

func (a *App) start() error {
	if err := a.begin(); err != nil {
		return err
	}
	defer a.op.Unlock()
	activeID, serial, c, err := a.config()
	if err != nil {
		return err
	}
	if _, live, _ := a.tunnel.status(); live {
		return nil
	}
	a.tunnel.start(activeID, serial, c) // its error is part of the status
	return nil
}

func (a *App) stop() error {
	if err := a.begin(); err != nil {
		return err
	}
	defer a.op.Unlock()
	return a.tunnel.stop()
}

// restart applies new settings or a new identity, if the user wants the tunnel up.
func (a *App) restart() {
	if _, _, wanted := a.tunnel.status(); wanted {
		a.up()
	}
}

// up starts the tunnel with the current configuration, or shows why it cannot.
func (a *App) up() {
	activeID, serial, c, err := a.config()
	if err == nil {
		a.tunnel.start(activeID, serial, c) // its error is part of the status
		return
	}
	a.log.Warn("tunnel cannot start", "reason", err)
	a.tunnel.fail(err)
}

func (a *App) autostart() {
	if a.state().Autostart && a.begin() == nil {
		defer a.op.Unlock()
		a.up()
	}
}

// change applies edit to a copy of the settings, then checks and stores it.
func (a *App) change(edit func(*Settings) error) error {
	if err := a.begin(); err != nil {
		return err
	}
	defer a.op.Unlock()
	return a.changeLocked(edit)
}

func (a *App) changeLocked(edit func(*Settings) error) error {
	a.mu.Lock()
	old, id := a.settings, a.identity
	activeID := a.activeID
	identities := cloneStoredIdentities(a.identities)
	a.mu.Unlock()

	next := old
	next.Domains = slices.Clone(old.Domains)
	if err := edit(&next); err != nil {
		return err
	}
	if err := next.normalize(a.opts.NormalizeDomain); err != nil {
		return err
	}
	if !slices.Equal(next.Domains, old.Domains) {
		if err := checkDomains(next, id); err != nil {
			return err
		}
	}
	for i := range identities {
		if identities[i].ID == activeID {
			identities[i].Server = next.Server
			identities[i].Target = next.Target
			identities[i].Domains = slices.Clone(next.Domains)
			break
		}
	}
	if err := saveStoredSettings(a.settingsPath(), next, activeID, identities); err != nil {
		return fmt.Errorf("cannot save the settings: %w", err)
	}
	a.mu.Lock()
	a.settings, a.identities, a.saved, a.warning = next, identities, true, ""
	a.mu.Unlock()
	if !next.sameTunnel(old) {
		a.log.Info("settings changed")
		a.restart()
	}
	a.hub.notify()
	return nil
}

// updateSettings takes a JSON object with the fields to change.
func (a *App) updateSettings(data []byte) error {
	return a.change(func(s *Settings) error {
		if json.Unmarshal(data, s, json.RejectUnknownMembers(true)) != nil || !strings.HasPrefix(strings.TrimSpace(string(data)), "{") {
			return &userError{message: "The settings are not in the expected form."}
		}
		return a.checkAutostart(data, s)
	})
}

// checkAutostart refuses to switch it on without an identity. A wish that came
// from the old app may already be stored and stays there.
func (a *App) checkAutostart(data []byte, s *Settings) error {
	var asked struct {
		Autostart *bool `json:"autostart"`
	}
	json.Unmarshal(data, &asked)
	a.mu.Lock()
	defer a.mu.Unlock()
	if asked.Autostart != nil && *asked.Autostart && a.identity == nil {
		return &userError{"Import or add a client key file before you switch this on.", "autostart"}
	}
	return nil
}

func (a *App) setAutostart(on bool) error {
	return a.updateSettings(fmt.Appendf(nil, `{"autostart":%t}`, on))
}

// legacySettings are the preferences of the old Mac app.
type legacySettings struct {
	Server       string   `json:"server"`
	Target       string   `json:"target"`
	Domains      []string `json:"domains"`
	PreserveHost bool     `json:"preserveHost"`
	Multipath    bool     `json:"multipath"`
	Autostart    bool     `json:"autostart"`
}

// importLegacy fills in settings on the first start only: later the user's own
// choices count, so the menu bar app may send the command every time. A value
// that is not valid here is skipped; the others are still worth having.
func (a *App) importLegacy(l legacySettings) error {
	if err := a.begin(); err != nil {
		return err
	}
	defer a.op.Unlock()
	a.mu.Lock()
	saved := a.saved
	a.mu.Unlock()
	if saved {
		return nil
	}
	return a.changeLocked(func(s *Settings) error {
		keep := func(name string, set func(*Settings)) {
			try := *s
			set(&try)
			if err := try.normalize(a.opts.NormalizeDomain); err != nil {
				a.log.Warn("skipped a setting of the old app", "setting", name, "reason", err)
				return
			}
			*s = try
		}
		// Never copy a legacy server host: the fresh .okproxy identity supplies
		// the server address, so importing old preferences cannot silently
		// redirect the client back to an old server.
		if strings.TrimSpace(l.Server) != "" {
			a.log.Info("ignored legacy server host so the identity file sets the server")
		}
		keep("target", func(s *Settings) { s.Target = l.Target })
		keep("domains", func(s *Settings) { s.Domains = l.Domains })
		s.PreserveHost, s.Multipath, s.Autostart = l.PreserveHost, l.Multipath, l.Autostart
		a.log.Info("imported the settings of the old app")
		return nil
	})
}

// addIdentity registers an existing client key file in place by path.
func (a *App) addIdentity(rawPath string) error {
	path, err := expandIdentityPath(rawPath)
	if err != nil {
		return err
	}
	id, meta, st, errMsg := probeIdentityFile(path, a.opts.ParseIdentity, nil, true, time.Now())
	if st != keyStateOK {
		return &userError{message: errMsg, field: "path"}
	}
	if err := a.begin(); err != nil {
		return err
	}
	defer a.op.Unlock()

	a.mu.Lock()
	identities := cloneStoredIdentities(a.identities)
	activeID := a.activeID
	nextSettings := a.settings
	nextSettings.Domains = slices.Clone(a.settings.Domains)
	a.mu.Unlock()

	for _, existing := range identities {
		if filepath.Clean(existing.Path) == path {
			return &userError{"This key file is already registered.", "path"}
		}
	}

	entry := storedIdentity{
		ID:      newIdentityID(),
		Path:    path,
		Managed: false,
		Domains: []string{},
	}
	makeActive := len(identities) == 0
	if makeActive {
		entry.Server = nextSettings.Server
		entry.Target = nextSettings.Target
		entry.Domains = slices.Clone(nextSettings.Domains)
		if entry.Domains == nil {
			entry.Domains = []string{}
		}
		activeID = entry.ID
	}
	identities = append(identities, entry)
	if err := saveStoredSettings(a.settingsPath(), nextSettings, activeID, identities); err != nil {
		return fmt.Errorf("cannot save the settings: %w", err)
	}

	a.mu.Lock()
	a.identities = identities
	a.activeID = activeID
	a.settings = nextSettings
	a.saved = true
	a.cache[entry.ID] = cachedIdentity{meta: meta, id: id}
	if makeActive {
		a.identity = id
		a.identityError = ""
	}
	a.mu.Unlock()

	a.log.Info("identity registered", "name", id.Name, "serial", id.Serial, "path", path, "active", makeActive)
	a.hub.notify()
	return nil
}

// useIdentity switches the active client key, optionally setting its local
// target in the same write. It runs every check that config() does before
// saving or stopping a live tunnel: if the tunnel is running and any check
// fails, the switch is refused and the running tunnel stays up. When the tunnel
// is stopped, switching to a key without a target remains allowed so the user
// can configure it next.
func (a *App) useIdentity(targetID, rawTarget string) error {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return &userError{"Choose a registered client key.", "identity"}
	}
	newTarget := strings.TrimSpace(rawTarget)
	if newTarget != "" {
		if err := checkHostPort(newTarget); err != nil {
			return &userError{"Local target: " + err.Error(), "target"}
		}
	}
	if err := a.begin(); err != nil {
		return err
	}
	defer a.op.Unlock()

	a.mu.Lock()
	identities := cloneStoredIdentities(a.identities)
	activeID := a.activeID
	curSettings := a.settings
	a.mu.Unlock()

	idx := slices.IndexFunc(identities, func(item storedIdentity) bool { return item.ID == targetID })
	if idx < 0 {
		return &userError{"That client key is not registered.", "identity"}
	}
	target := identities[idx]

	id, meta, st, errMsg := probeIdentityFile(target.Path, a.opts.ParseIdentity, nil, true, time.Now())
	if st != keyStateOK {
		a.mu.Lock()
		if id != nil {
			a.cache[target.ID] = cachedIdentity{meta: meta, id: id}
		} else {
			delete(a.cache, target.ID)
		}
		a.mu.Unlock()
		a.hub.notify()
		return &userError{message: "Cannot switch to this key: " + errMsg, field: "identity"}
	}

	if target.ID == activeID && (newTarget == "" || newTarget == target.Target) {
		a.mu.Lock()
		a.cache[target.ID] = cachedIdentity{meta: meta, id: id}
		a.identity = id
		a.identityError = ""
		a.mu.Unlock()
		a.hub.notify()
		return nil
	}

	nextSettings := curSettings
	nextSettings.Server = target.Server
	nextSettings.Target = target.Target
	if newTarget != "" {
		nextSettings.Target = newTarget
	}
	nextSettings.Domains = slices.Clone(target.Domains)
	if nextSettings.Domains == nil {
		nextSettings.Domains = []string{}
	}
	if err := nextSettings.normalize(a.opts.NormalizeDomain); err != nil {
		return err
	}
	identities[idx].Target = nextSettings.Target

	if _, live, _ := a.tunnel.status(); live {
		label := id.Name
		if label == "" {
			label = filepath.Base(target.Path)
		}
		if nextSettings.Target == "" {
			return &userError{
				message: fmt.Sprintf("Set the local target for %s first: open settings and choose Use there.", label),
				field:   "target",
			}
		}
		if err := checkDomains(nextSettings, id); err != nil {
			return &userError{
				message: fmt.Sprintf("Cannot switch to %s: %s", label, err.Error()),
				field:   "domains",
			}
		}
	}

	if err := saveStoredSettings(a.settingsPath(), nextSettings, target.ID, identities); err != nil {
		return fmt.Errorf("cannot save the settings: %w", err)
	}

	a.mu.Lock()
	a.identities = identities
	a.activeID = target.ID
	a.settings = nextSettings
	a.identity = id
	a.identityError = ""
	a.cache[target.ID] = cachedIdentity{meta: meta, id: id}
	a.saved = true
	a.mu.Unlock()

	a.log.Info("active identity changed", "name", id.Name, "serial", id.Serial, "path", target.Path)
	a.restart()
	a.hub.notify()
	return nil
}

// removeIdentity unregisters a key. Files added by path are never deleted or
// changed; managed copies inside the state directory are removed on disk.
func (a *App) removeIdentity(targetID string) error {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return &userError{"Choose a registered client key to remove.", "identity"}
	}
	if err := a.begin(); err != nil {
		return err
	}
	defer a.op.Unlock()

	a.mu.Lock()
	identities := cloneStoredIdentities(a.identities)
	activeID := a.activeID
	nextSettings := a.settings
	nextSettings.Domains = slices.Clone(a.settings.Domains)
	a.mu.Unlock()

	idx := slices.IndexFunc(identities, func(item storedIdentity) bool { return item.ID == targetID })
	if idx < 0 {
		return &userError{"That client key is not registered.", "identity"}
	}
	target := identities[idx]
	removingActive := target.ID == activeID
	if removingActive {
		if _, live, _ := a.tunnel.status(); live {
			return &userError{"Stop the tunnel before removing the active key.", "identity"}
		}
	}

	identities = slices.Delete(identities, idx, idx+1)
	if removingActive {
		activeID = ""
		nextSettings.Server = ""
		nextSettings.Target = ""
		nextSettings.Domains = []string{}
	}
	if err := saveStoredSettings(a.settingsPath(), nextSettings, activeID, identities); err != nil {
		return fmt.Errorf("cannot save the settings: %w", err)
	}

	if target.Managed && isInsideDir(a.opts.Dir, target.Path) {
		if err := os.Remove(target.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			a.log.Warn("cannot remove managed identity copy", "path", target.Path, "error", err)
		}
	}

	a.mu.Lock()
	a.identities = identities
	a.activeID = activeID
	a.settings = nextSettings
	a.saved = true
	delete(a.cache, target.ID)
	delete(a.serverStates, target.ID)
	if removingActive {
		a.identity = nil
		a.identityError = ""
	}
	a.mu.Unlock()

	if removingActive {
		_ = a.tunnel.stop()
	}
	a.log.Info("identity removed", "id", target.ID, "managed", target.Managed, "path", target.Path)
	a.hub.notify()
	return nil
}

// importIdentity checks and stores an uploaded identity file inside the state
// directory. Replacing an existing managed copy with the same identity updates
// it in place; otherwise the first key becomes active and later ones register.
func (a *App) importIdentity(data []byte) (*identityView, error) {
	id, err := a.opts.ParseIdentity(data)
	if err != nil {
		return nil, &userError{"This file cannot be used: " + err.Error(), "identity"}
	}
	if id.Server == "" {
		return nil, &userError{"This is the identity of a server. Import the file that was made for this client.", "identity"}
	}
	if !id.NotAfter.After(time.Now()) {
		return nil, &userError{"This identity expired at " + id.NotAfter.UTC().Format("2006-01-02 15:04:05 UTC") + ". Ask for a new one.", "identity"}
	}
	if err := a.begin(); err != nil {
		return nil, err
	}
	defer a.op.Unlock()

	a.mu.Lock()
	identities := cloneStoredIdentities(a.identities)
	activeID := a.activeID
	nextSettings := a.settings
	nextSettings.Domains = slices.Clone(a.settings.Domains)
	cacheSnap := make(map[string]cachedIdentity, len(a.cache))
	for k, v := range a.cache {
		cacheSnap[k] = v
	}
	a.mu.Unlock()

	// Check if this replaces an existing managed identity with the same (CA, name).
	replaceIdx := -1
	for i, item := range identities {
		if !item.Managed {
			continue
		}
		existing := cacheSnap[item.ID].id
		if existing == nil {
			existing, _, _, _ = probeIdentityFile(item.Path, a.opts.ParseIdentity, nil, false, time.Now())
		}
		if sameLogicalIdentity(existing, id) {
			replaceIdx = i
			break
		}
	}

	var entryID, destPath string
	var isActive bool
	if replaceIdx >= 0 {
		entryID = identities[replaceIdx].ID
		destPath = identities[replaceIdx].Path
		isActive = entryID == activeID
		if err := writeFile(destPath, data); err != nil {
			return nil, fmt.Errorf("cannot save the identity: %w", err)
		}
	} else {
		entryID = newIdentityID()
		destPath = a.identityPath()
		if slices.ContainsFunc(identities, func(item storedIdentity) bool { return filepath.Clean(item.Path) == filepath.Clean(destPath) }) {
			dir := filepath.Join(a.opts.Dir, "identities")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("cannot create the identities directory: %w", err)
			}
			destPath = filepath.Join(dir, entryID+".okproxy")
		}
		if err := writeFile(destPath, data); err != nil {
			return nil, fmt.Errorf("cannot save the identity: %w", err)
		}
		entry := storedIdentity{
			ID:      entryID,
			Path:    destPath,
			Managed: true,
			Domains: []string{},
		}
		if len(identities) == 0 {
			isActive = true
			activeID = entryID
			entry.Server = nextSettings.Server
			entry.Target = nextSettings.Target
			entry.Domains = slices.Clone(nextSettings.Domains)
			if entry.Domains == nil {
				entry.Domains = []string{}
			}
		}
		identities = append(identities, entry)
	}

	if err := saveStoredSettings(a.settingsPath(), nextSettings, activeID, identities); err != nil {
		return nil, fmt.Errorf("cannot save the settings: %w", err)
	}

	parsed, meta, _, _ := probeIdentityFile(destPath, a.opts.ParseIdentity, nil, true, time.Now())
	if parsed != nil {
		id = parsed
	}
	a.mu.Lock()
	a.identities = identities
	a.activeID = activeID
	a.settings = nextSettings
	a.saved = true
	a.cache[entryID] = cachedIdentity{meta: meta, id: id}
	if isActive {
		a.identity = id
		a.identityError = ""
	}
	a.mu.Unlock()

	a.log.Info("identity imported", "name", id.Name, "serial", id.Serial, "expires", id.NotAfter.UTC().Format(time.RFC3339), "active", isActive)
	if isActive {
		a.restart()
	}
	a.hub.notify()
	return viewIdentity(id), nil
}

// identityView has only public data.
type identityView struct {
	Name           string       `json:"name"`
	Serial         string       `json:"serial"`
	Domains        []string     `json:"domains"`
	Server         string       `json:"server"`
	Expires        time.Time    `json:"expires"`
	CAFingerprints fingerprints `json:"caFingerprints"`
}

type fingerprints struct { // SHA-256 of the CA certificates, hex
	PQ      string `json:"pq"`
	Classic string `json:"classic"`
}

func viewIdentity(id *pki.Identity) *identityView {
	if id == nil {
		return nil
	}
	v := &identityView{Name: id.Name, Serial: id.Serial, Domains: id.Domains, Server: id.Server, Expires: id.NotAfter}
	if t := id.Trust; t != nil && t.PQRoot != nil && t.ClassicRoot != nil {
		pq, classic := sha256.Sum256(t.PQRoot.Raw), sha256.Sum256(t.ClassicRoot.Raw)
		v.CAFingerprints = fingerprints{hex.EncodeToString(pq[:]), hex.EncodeToString(classic[:])}
	}
	return v
}

// State is the answer of GET /api/state and the "state" event.
type State struct {
	App struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Dev     bool   `json:"dev"`
		Mock    bool   `json:"mock"`
		LogFile string `json:"logFile"`
		Launch  int64  `json:"launch"` // differs after a restart: the page must reload for a new token
	} `json:"app"`
	Status        client.Status   `json:"status"`
	Running       bool            `json:"running"` // false after a failure
	Autostart     bool            `json:"autostart"`
	Settings      Settings        `json:"settings"`
	Identity      *identityView   `json:"identity"`
	IdentityError string          `json:"identityError,omitempty"`
	Identities    []IdentityEntry `json:"identities"`
	Warning       string          `json:"warning,omitempty"`
}

func (a *App) state() State {
	entries := a.probeAll(false)
	var s State
	s.Status, s.Running, _ = a.tunnel.status()
	a.mu.Lock()
	defer a.mu.Unlock()
	s.App.Name, s.App.Version = a.opts.name(), a.opts.Version
	s.App.Dev, s.App.Mock, s.App.LogFile = a.opts.Dev, a.opts.Mock, a.logs.path
	s.App.Launch = a.launch
	s.Settings, s.Identity = a.settings, viewIdentity(a.identity)
	s.Identities = entries
	s.Autostart = a.settings.Autostart && a.identity != nil
	s.Settings.Autostart = s.Autostart
	s.IdentityError, s.Warning = a.identityError, a.warning
	if !s.Running { // describe what a start would use
		st := &s.Status
		st.Version = client.StatusVersion
		st.Target, st.Server, st.Domains = a.settings.Target, a.settings.Server, a.settings.Domains
		if id := a.identity; id != nil {
			st.Name, st.CertExpires = id.Name, id.NotAfter
			if st.Server == "" {
				st.Server = id.Server
			}
			if len(st.Domains) == 0 {
				st.Domains = id.Domains
			}
		}
	}
	return s
}

// hub wakes readers that something changed. They fetch the news themselves,
// so a slow one misses steps but never the last state, and blocks nobody.
type hub struct {
	mu   sync.Mutex
	subs map[chan struct{}]bool
}

func (h *hub) notify() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.subs {
		select {
		case c <- struct{}{}:
		default:
		}
	}
}

func (h *hub) subscribe() (c chan struct{}, cancel func()) {
	c = make(chan struct{}, 1)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.subs == nil {
		h.subs = map[chan struct{}]bool{}
	}
	h.subs[c] = true
	return c, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		delete(h.subs, c)
	}
}
