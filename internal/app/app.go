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

	mu             sync.Mutex // guards the fields below, never held for long
	stateVer       uint64     // incremented on every mutation to settings/identities/activeID/pendingDeletes
	settings       Settings
	identities     []storedIdentity
	activeID       string
	identity       *pki.Identity
	identityError  string
	cache          map[string]cachedIdentity
	serverStates   map[string]serverVerdict
	pendingDeletes []string
	warning        string
	saved          bool // settings.json exists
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
	a.settings, a.activeID, a.identities, a.pendingDeletes, hasIdentities, a.saved, a.warning = loadStoredSettings(o.Dir, a.settingsPath(), o.NormalizeDomain)
	if a.warning != "" {
		a.log.Warn(a.warning)
	}
	migrated := false
	if !hasIdentities {
		a.identities = []storedIdentity{}
		// Migrate an existing identity.okproxy from an older version without losing it.
		if _, statErr := os.Lstat(a.identityPath()); statErr == nil {
			item := storedIdentity{
				ID:      legacyManagedID,
				File:    legacyManagedFile,
				Managed: true,
				Server:  a.settings.Server,
				Target:  a.settings.Target,
				Domains: slices.Clone(a.settings.Domains),
			}
			if item.Domains == nil {
				item.Domains = []string{}
			}
			a.identities = []storedIdentity{item}
			a.activeID = item.ID
			migrated = true
		}
	}

	// Retry any pending managed-copy deletions left by an earlier failure or crash.
	if len(a.pendingDeletes) > 0 {
		remaining := make([]string, 0, len(a.pendingDeletes))
		changed := false
		for _, name := range a.pendingDeletes {
			fullPath, perr := managedFilePath(o.Dir, name)
			if perr != nil {
				changed = true
				continue
			}
			if rerr := os.Remove(fullPath); rerr == nil || errors.Is(rerr, fs.ErrNotExist) {
				changed = true
			} else {
				a.log.Warn("pending managed key delete failed on startup", "path", fullPath, "error", rerr)
				remaining = append(remaining, name)
			}
		}
		if changed {
			a.pendingDeletes = remaining
			if a.saved {
				if err := saveStoredSettings(a.settingsPath(), a.settings, a.activeID, a.identities, a.pendingDeletes); err != nil {
					a.log.Warn("cannot save updated pending deletes", "error", err)
				}
			}
		}
	}

	// Probe all registered identities and backfill persisted clientName/CA for
	// migrated or pre-B3 registrations so later client swaps are detected.
	backfilled := a.probeAndBackfillOnStartup()
	if (migrated || backfilled) && a.saved {
		if err := saveStoredSettings(a.settingsPath(), a.settings, a.activeID, a.identities, a.pendingDeletes); err != nil {
			a.log.Warn("cannot save migrated settings", "error", err)
		}
	}
	if a.identityError != "" {
		a.log.Error("cannot load the active identity", "error", a.identityError)
	}
	return a, nil
}

func (a *App) probeAndBackfillOnStartup() bool {
	now := time.Now()
	backfilled := false
	for i := range a.identities {
		item := &a.identities[i]
		id, meta, st, errMsg := a.probeStoredIdentity(*item, nil, false, now)
		if id != nil {
			a.cache[item.ID] = cachedIdentity{meta: meta, id: id}
			if item.ClientName == "" && recordClientIdentity(item, id) {
				backfilled = true
			}
		}
		if item.ID == a.activeID {
			if st == keyStateOK || st == keyStateExpired {
				a.identity = id
			} else {
				a.identity = nil
			}
			a.identityError = errMsg
		}
	}
	return backfilled
}

func (a *App) settingsPath() string { return filepath.Join(a.opts.Dir, "settings.json") }
func (a *App) identityPath() string { return filepath.Join(a.opts.Dir, legacyManagedFile) }

// userError is a problem the user can solve. Its text is shown on the page.
type userError struct {
	message string
	field   string // the setting to correct, if any
	status  int    // optional HTTP status code (defaults to 400)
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

// probeStoredIdentity resolves item's path inside the owning state directory
// (for managed copies) or on disk (for by-path entries), validates the file
// descriptor and contents, and verifies the logical client (name + CA) matches.
func (a *App) probeStoredIdentity(item storedIdentity, cache *cachedIdentity, forceRead bool, now time.Time) (id *pki.Identity, meta fileMeta, state, errMsg string) {
	resolved, err := resolveStoredIdentityPath(a.opts.Dir, item)
	if err != nil {
		return nil, fileMeta{}, keyStateInvalid, err.Error()
	}
	id, meta, state, errMsg = probeIdentityFile(resolved, a.opts.ParseIdentity, cache, forceRead, now)
	if id != nil {
		if ok, mismatch := matchesExpectedClient(item, resolved, id); !ok {
			return nil, fileMeta{}, keyStateInvalid, mismatch
		}
	}
	return id, meta, state, errMsg
}

// reloadActive re-reads the active identity file from disk without caching.
// A key added by path is read again on every start so renewals take effect.
func (a *App) reloadActive() (activeID string, id *pki.Identity, err error) {
	a.mu.Lock()
	ver := a.stateVer
	activeID = a.activeID
	var activeItem storedIdentity
	found := false
	for _, item := range a.identities {
		if item.ID == activeID {
			activeItem = item.clone()
			found = true
			break
		}
	}
	a.mu.Unlock()
	if !found {
		return "", nil, &userError{message: "Import or add a client key file first.", field: "identity"}
	}

	parsed, meta, st, errMsg := a.probeStoredIdentity(activeItem, nil, true, time.Now())
	a.mu.Lock()
	if a.stateVer == ver && a.activeID == activeID {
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
		return activeID, nil, &userError{message: errMsg, field: "identity"}
	}
	return activeID, parsed, nil
}

func (a *App) buildClientConfig(id *pki.Identity, s Settings) client.Config {
	c := client.DefaultConfig()
	c.Identity, c.Owner = id, a.opts.name()
	s.apply(&c)
	return c
}

// config re-reads the active key file, checks that the tunnel can start, and
// returns its configuration together with the active identity id, identity and serial.
func (a *App) config() (activeID, serial string, id *pki.Identity, cfg client.Config, err error) {
	activeID, id, err = a.reloadActive()
	if err != nil {
		return "", "", nil, client.Config{}, err
	}
	a.mu.Lock()
	s := a.settings
	s.Domains = slices.Clone(a.settings.Domains)
	a.mu.Unlock()
	if s.Target == "" {
		return "", "", nil, client.Config{}, &userError{message: "Set the local target first.", field: "target"}
	}
	if err := checkDomains(s, id); err != nil {
		return "", "", nil, client.Config{}, err
	}
	return activeID, id.Serial, id, a.buildClientConfig(id, s), nil
}

func checkDomains(s Settings, id *pki.Identity) error {
	for _, d := range s.Domains {
		if id != nil && !slices.Contains(id.Domains, d) {
			return &userError{message: fmt.Sprintf("The identity does not include %s. Change the domains in the connection settings.", d), field: "domains"}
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
	activeID, serial, id, c, err := a.config()
	if err != nil {
		return err
	}
	if _, live, _ := a.tunnel.status(); live {
		return nil
	}
	a.tunnel.start(activeID, serial, id, c) // its error is part of the status
	return nil
}

func (a *App) stop() error {
	if err := a.begin(); err != nil {
		return err
	}
	defer a.op.Unlock()
	return a.tunnel.stop()
}

// up starts the tunnel with the current configuration, or shows why it cannot.
func (a *App) up() {
	activeID, serial, id, c, err := a.config()
	if err == nil {
		a.tunnel.start(activeID, serial, id, c) // its error is part of the status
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

// changeLocked applies edit to a copy of the settings, validates everything
// (including expected active key ID and live-tunnel preflight checks), saves
// settings.json, and restarts from the exact checked snapshot if needed.
func (a *App) changeLocked(expectedID *string, edit func(*Settings) error) error {
	a.mu.Lock()
	old, id := a.settings, a.identity
	old.Domains = slices.Clone(a.settings.Domains)
	activeID := a.activeID
	identities := cloneStoredIdentities(a.identities)
	pendingDeletes := slices.Clone(a.pendingDeletes)
	a.mu.Unlock()

	if expectedID != nil && *expectedID != activeID {
		return &userError{
			message: "The active client key changed before these settings were saved. Your draft was not applied; review the active key or discard your changes.",
			status:  http.StatusConflict,
		}
	}

	next := old
	next.Domains = slices.Clone(old.Domains)
	if err := edit(&next); err != nil {
		return err
	}
	if err := next.normalize(a.opts.NormalizeDomain); err != nil {
		return err
	}

	var activeItem storedIdentity
	activeIdx := slices.IndexFunc(identities, func(item storedIdentity) bool { return item.ID == activeID })
	if activeIdx >= 0 {
		activeItem = identities[activeIdx]
	}

	tunnelChanged := !next.sameTunnel(old)
	_, live, wanted := a.tunnel.status()

	var checkedID *pki.Identity
	var checkedMeta fileMeta
	var checkedCfg client.Config
	hasCheckedCfg := false

	if tunnelChanged && live {
		if activeIdx < 0 {
			return &userError{message: "Import or add a client key file first.", field: "identity"}
		}
		if next.Target == "" {
			return &userError{message: "Set the local target first, or stop the tunnel before clearing it.", field: "target"}
		}
		parsed, meta, st, errMsg := a.probeStoredIdentity(activeItem, nil, true, time.Now())
		if st != keyStateOK {
			return &userError{message: errMsg, field: "identity"}
		}
		if err := checkDomains(next, parsed); err != nil {
			return err
		}
		checkedID = parsed
		checkedMeta = meta
		checkedCfg = a.buildClientConfig(parsed, next)
		hasCheckedCfg = true
	} else {
		if !slices.Equal(next.Domains, old.Domains) {
			if err := checkDomains(next, id); err != nil {
				return err
			}
		}
		if tunnelChanged && wanted && activeIdx >= 0 && next.Target != "" {
			parsed, meta, st, _ := a.probeStoredIdentity(activeItem, nil, true, time.Now())
			if st == keyStateOK && checkDomains(next, parsed) == nil {
				checkedID = parsed
				checkedMeta = meta
				checkedCfg = a.buildClientConfig(parsed, next)
				hasCheckedCfg = true
			}
		}
	}

	if activeIdx >= 0 {
		identities[activeIdx].Server = next.Server
		identities[activeIdx].Target = next.Target
		identities[activeIdx].Domains = slices.Clone(next.Domains)
	}
	if err := saveStoredSettings(a.settingsPath(), next, activeID, identities, pendingDeletes); err != nil {
		return fmt.Errorf("cannot save the settings: %w", err)
	}

	a.mu.Lock()
	a.settings, a.identities, a.saved, a.warning = next, identities, true, ""
	if checkedID != nil {
		a.cache[activeID] = cachedIdentity{meta: checkedMeta, id: checkedID}
		a.identity = checkedID
		a.identityError = ""
	}
	a.stateVer++
	a.mu.Unlock()

	if tunnelChanged {
		a.log.Info("settings changed")
		if hasCheckedCfg {
			a.tunnel.start(activeID, checkedID.Serial, checkedID, checkedCfg)
		} else if wanted {
			a.up()
		}
	}
	a.hub.notify()
	return nil
}

// updateSettings takes a JSON object with the fields to change and an optional
// identityId binding the edit to the active key it was prepared for.
func (a *App) updateSettings(data []byte) error {
	if !strings.HasPrefix(strings.TrimSpace(string(data)), "{") {
		return &userError{message: "The settings are not in the expected form."}
	}
	var presence struct {
		IdentityID *string `json:"identityId"`
	}
	if json.Unmarshal(data, &presence) != nil {
		return &userError{message: "The settings are not in the expected form."}
	}

	if err := a.begin(); err != nil {
		return err
	}
	defer a.op.Unlock()
	return a.changeLocked(presence.IdentityID, func(s *Settings) error {
		req := struct {
			Settings
			IdentityID *string `json:"identityId"`
		}{Settings: *s}
		if json.Unmarshal(data, &req, json.RejectUnknownMembers(true)) != nil {
			return &userError{message: "The settings are not in the expected form."}
		}
		*s = req.Settings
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
		return &userError{message: "Import or add a client key file before you switch this on.", field: "autostart"}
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
	activeID := a.activeID
	a.mu.Unlock()
	if saved {
		return nil
	}
	return a.changeLocked(&activeID, func(s *Settings) error {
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
	pendingDeletes := slices.Clone(a.pendingDeletes)
	a.mu.Unlock()

	for _, existing := range identities {
		if resolved, rerr := resolveStoredIdentityPath(a.opts.Dir, existing); rerr == nil && filepath.Clean(resolved) == path {
			return &userError{message: "This key file is already registered.", field: "path"}
		}
	}
	if len(identities) >= maxRegisteredIdentities {
		return &userError{
			message: fmt.Sprintf("You can register at most %d client keys. Remove an unused key before adding another.", maxRegisteredIdentities),
			field:   "path",
		}
	}

	entry := storedIdentity{
		ID:      newIdentityID(),
		Path:    path,
		Managed: false,
		Domains: []string{},
	}
	recordClientIdentity(&entry, id)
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
	if err := saveStoredSettings(a.settingsPath(), nextSettings, activeID, identities, pendingDeletes); err != nil {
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
	a.stateVer++
	a.mu.Unlock()

	a.log.Info("identity registered", "name", id.Name, "serial", id.Serial, "path", path, "active", makeActive)
	a.hub.notify()
	return nil
}

// useIdentity switches the active client key, optionally setting its local
// target in the same write. It validates the candidate key file (including its
// expected logical client), local target, and domain overrides once before
// saving or stopping a live tunnel, and starts the tunnel from that exact
// checked snapshot without re-reading the file.
func (a *App) useIdentity(targetID, rawTarget string) error {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return &userError{message: "Choose a registered client key.", field: "identity"}
	}
	newTarget := strings.TrimSpace(rawTarget)
	if newTarget != "" {
		if err := checkHostPort(newTarget); err != nil {
			return &userError{message: "Local target: " + err.Error(), field: "target"}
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
	curSettings.Domains = slices.Clone(a.settings.Domains)
	pendingDeletes := slices.Clone(a.pendingDeletes)
	a.mu.Unlock()

	idx := slices.IndexFunc(identities, func(item storedIdentity) bool { return item.ID == targetID })
	if idx < 0 {
		return &userError{message: "That client key is not registered.", field: "identity"}
	}
	target := identities[idx]

	id, meta, st, errMsg := a.probeStoredIdentity(target, nil, true, time.Now())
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
	if identities[idx].ClientName == "" {
		recordClientIdentity(&identities[idx], id)
	}

	_, live, wanted := a.tunnel.status()
	var checkedCfg client.Config
	startChecked := false
	stopWanted := false

	label := id.Name
	if label == "" {
		label = filepath.Base(displayStoredPath(a.opts.Dir, target))
	}
	if live {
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
		checkedCfg = a.buildClientConfig(id, nextSettings)
		startChecked = true
	} else if wanted {
		if nextSettings.Target != "" && checkDomains(nextSettings, id) == nil {
			checkedCfg = a.buildClientConfig(id, nextSettings)
			startChecked = true
		} else {
			stopWanted = true
		}
	}

	if err := saveStoredSettings(a.settingsPath(), nextSettings, target.ID, identities, pendingDeletes); err != nil {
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
	a.stateVer++
	a.mu.Unlock()

	a.log.Info("active identity changed", "name", id.Name, "serial", id.Serial, "path", displayStoredPath(a.opts.Dir, target))
	if startChecked {
		a.tunnel.start(target.ID, id.Serial, id, checkedCfg)
	} else if stopWanted {
		_ = a.tunnel.stop()
	}
	a.hub.notify()
	return nil
}

// removeIdentity unregisters a key. Files added by path are never deleted or
// changed. Managed copies inside the state directory are recorded in
// pendingDeletes before unlinking so a crash or read-only directory never loses
// track of an unremoved private key file.
func (a *App) removeIdentity(targetID string) error {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return &userError{message: "Choose a registered client key to remove.", field: "identity"}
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
	pendingDeletes := slices.Clone(a.pendingDeletes)
	a.mu.Unlock()

	idx := slices.IndexFunc(identities, func(item storedIdentity) bool { return item.ID == targetID })
	if idx < 0 {
		return &userError{message: "That client key is not registered.", field: "identity"}
	}
	target := identities[idx]
	removingActive := target.ID == activeID
	if removingActive {
		if _, live, _ := a.tunnel.status(); live {
			return &userError{message: "Stop the tunnel before removing the active key.", field: "identity"}
		}
	}

	identities = slices.Delete(identities, idx, idx+1)
	if removingActive {
		activeID = ""
		nextSettings.Server = ""
		nextSettings.Target = ""
		nextSettings.Domains = []string{}
	}

	var managedPath string
	var managedName string
	if target.Managed && target.File != "" {
		if p, err := managedFilePath(a.opts.Dir, target.File); err == nil {
			managedPath = p
			managedName = target.File
			if !slices.Contains(pendingDeletes, managedName) {
				pendingDeletes = append(pendingDeletes, managedName)
			}
		}
	}

	if err := saveStoredSettings(a.settingsPath(), nextSettings, activeID, identities, pendingDeletes); err != nil {
		return fmt.Errorf("cannot save the settings: %w", err)
	}

	a.mu.Lock()
	a.identities = identities
	a.activeID = activeID
	a.settings = nextSettings
	a.pendingDeletes = slices.Clone(pendingDeletes)
	a.saved = true
	delete(a.cache, target.ID)
	delete(a.serverStates, target.ID)
	if removingActive {
		a.identity = nil
		a.identityError = ""
	}
	a.stateVer++
	a.mu.Unlock()

	if removingActive {
		_ = a.tunnel.stop()
	}

	var unlinkErr error
	if managedPath != "" {
		if err := os.Remove(managedPath); err == nil || errors.Is(err, fs.ErrNotExist) {
			pendingDeletes = slices.DeleteFunc(pendingDeletes, func(n string) bool { return n == managedName })
			if serr := saveStoredSettings(a.settingsPath(), nextSettings, activeID, identities, pendingDeletes); serr != nil {
				a.log.Warn("cannot clear pending delete after removing managed copy", "path", managedPath, "error", serr)
			} else {
				a.mu.Lock()
				a.pendingDeletes = slices.Clone(pendingDeletes)
				a.stateVer++
				a.mu.Unlock()
			}
		} else {
			unlinkErr = err
			a.log.Warn("cannot remove managed identity copy", "path", managedPath, "error", err)
		}
	}

	a.log.Info("identity removed", "id", target.ID, "managed", target.Managed, "path", displayStoredPath(a.opts.Dir, target))
	a.hub.notify()
	if unlinkErr != nil {
		return &userError{
			message: fmt.Sprintf("The key was unregistered, but OkProxy could not delete its copied private key file at %s: %v. Fix permissions on that directory and retry delete, or remove the file manually.", managedPath, unlinkErr),
			field:   "identity",
		}
	}
	return nil
}

// cleanupPendingDeletes retries deleting any managed key copies whose earlier
// unlink failed or was interrupted by a crash.
func (a *App) cleanupPendingDeletes() error {
	if err := a.begin(); err != nil {
		return err
	}
	defer a.op.Unlock()

	a.mu.Lock()
	pending := slices.Clone(a.pendingDeletes)
	settings := a.settings
	settings.Domains = slices.Clone(a.settings.Domains)
	activeID := a.activeID
	identities := cloneStoredIdentities(a.identities)
	a.mu.Unlock()

	if len(pending) == 0 {
		return nil
	}
	remaining := make([]string, 0, len(pending))
	var failedPaths []string
	var lastErr error
	for _, name := range pending {
		fullPath, perr := managedFilePath(a.opts.Dir, name)
		if perr != nil {
			continue
		}
		if err := os.Remove(fullPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
			remaining = append(remaining, name)
			failedPaths = append(failedPaths, fullPath)
			lastErr = err
		}
	}

	if !slices.Equal(remaining, pending) {
		if err := saveStoredSettings(a.settingsPath(), settings, activeID, identities, remaining); err != nil {
			return fmt.Errorf("cannot save the settings: %w", err)
		}
		a.mu.Lock()
		a.pendingDeletes = remaining
		a.stateVer++
		a.mu.Unlock()
		a.hub.notify()
	}

	if len(failedPaths) > 0 {
		return &userError{
			message: fmt.Sprintf("Could not delete %s: %v. Fix permissions on that directory and retry, or remove the file manually.", strings.Join(failedPaths, ", "), lastErr),
			field:   "identity",
		}
	}
	return nil
}

// importIdentity checks and stores an uploaded identity file inside the state
// directory under identities/<random>.okproxy using O_EXCL so it never
// overwrites any file it did not create. Replacing an existing managed copy
// validates compatibility with any live tunnel before writing, stages a fresh
// managed file, commits settings.json atomically, cleans up the prior copy
// (recording it in pendingDeletes on failure), and restarts from the checked
// config snapshot.
func (a *App) importIdentity(data []byte) (*identityView, error) {
	id, err := a.opts.ParseIdentity(data)
	if err != nil {
		return nil, &userError{message: "This file cannot be used: " + err.Error(), field: "identity"}
	}
	if id.Server == "" {
		return nil, &userError{message: "This is the identity of a server. Import the file that was made for this client.", field: "identity"}
	}
	if !id.NotAfter.After(time.Now()) {
		return nil, &userError{message: "This identity expired at " + id.NotAfter.UTC().Format("2006-01-02 15:04:05 UTC") + ". Ask for a new one.", field: "identity"}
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
	pendingDeletes := slices.Clone(a.pendingDeletes)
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
		if existing == nil && item.ClientName == "" && item.File != "" {
			if p, perr := managedFilePath(a.opts.Dir, item.File); perr == nil {
				existing, _, _, _ = probeIdentityFile(p, a.opts.ParseIdentity, nil, false, time.Now())
			}
		}
		if storedMatchesIdentity(item, existing, id) {
			replaceIdx = i
			break
		}
	}

	if replaceIdx < 0 && len(identities) >= maxRegisteredIdentities {
		return nil, &userError{
			message: fmt.Sprintf("You can register at most %d client keys. Remove an unused key before importing another.", maxRegisteredIdentities),
			field:   "identity",
		}
	}

	var entryID, oldFile, oldFullPath string
	var isActive bool
	_, live, wanted := a.tunnel.status()
	var checkedCfg client.Config
	startChecked := false

	if replaceIdx >= 0 {
		if identities[replaceIdx].File == "" {
			return nil, &userError{
				message: "Cannot replace this managed entry because it points outside the state directory. Remove it and import the file again.",
				field:   "identity",
			}
		}
		entryID = identities[replaceIdx].ID
		oldFile = identities[replaceIdx].File
		oldFullPath, _ = managedFilePath(a.opts.Dir, oldFile)
		isActive = entryID == activeID

		if isActive && (live || wanted) {
			if err := checkDomains(nextSettings, id); err != nil {
				if live {
					return nil, err
				}
			} else if nextSettings.Target != "" {
				checkedCfg = a.buildClientConfig(id, nextSettings)
				startChecked = true
			}
		}
	}

	newFile, newFullPath, meta, err := writeNewManagedFile(a.opts.Dir, data)
	if err != nil {
		return nil, fmt.Errorf("cannot save the identity: %w", err)
	}

	if replaceIdx >= 0 {
		identities[replaceIdx].File = newFile
		identities[replaceIdx].Path = ""
		recordClientIdentity(&identities[replaceIdx], id)
		if oldFile != "" && oldFile != newFile && !slices.Contains(pendingDeletes, oldFile) {
			pendingDeletes = append(pendingDeletes, oldFile)
		}
	} else {
		entryID = newIdentityID()
		entry := storedIdentity{
			ID:      entryID,
			File:    newFile,
			Managed: true,
			Domains: []string{},
		}
		recordClientIdentity(&entry, id)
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

	if err := saveStoredSettings(a.settingsPath(), nextSettings, activeID, identities, pendingDeletes); err != nil {
		_ = os.Remove(newFullPath)
		return nil, fmt.Errorf("cannot save the settings: %w", err)
	}

	// Best-effort cleanup of the replaced managed file; if it fails, it stays in
	// pendingDeletes so the user can retry or it cleans up on restart.
	if oldFullPath != "" && oldFile != newFile {
		if rerr := os.Remove(oldFullPath); rerr == nil || errors.Is(rerr, fs.ErrNotExist) {
			pendingDeletes = slices.DeleteFunc(pendingDeletes, func(n string) bool { return n == oldFile })
			if serr := saveStoredSettings(a.settingsPath(), nextSettings, activeID, identities, pendingDeletes); serr != nil {
				a.log.Warn("cannot clear pending delete after replacing managed copy", "path", oldFullPath, "error", serr)
			}
		} else {
			a.log.Warn("cannot remove replaced managed identity copy", "path", oldFullPath, "error", rerr)
		}
	}

	a.mu.Lock()
	a.identities = identities
	a.activeID = activeID
	a.settings = nextSettings
	a.pendingDeletes = slices.Clone(pendingDeletes)
	a.saved = true
	a.cache[entryID] = cachedIdentity{meta: meta, id: id}
	if isActive {
		a.identity = id
		a.identityError = ""
	}
	a.stateVer++
	a.mu.Unlock()

	a.log.Info("identity imported", "name", id.Name, "serial", id.Serial, "expires", id.NotAfter.UTC().Format(time.RFC3339), "active", isActive)
	if isActive && startChecked {
		a.tunnel.start(entryID, id.Serial, id, checkedCfg)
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
	Status         client.Status   `json:"status"`
	Running        bool            `json:"running"` // false after a failure
	Autostart      bool            `json:"autostart"`
	Settings       Settings        `json:"settings"`
	Identity       *identityView   `json:"identity"`
	IdentityError  string          `json:"identityError,omitempty"`
	Identities     []IdentityEntry `json:"identities"`
	PendingDeletes []string        `json:"pendingDeletes,omitempty"`
	Warning        string          `json:"warning,omitempty"`
}

// state builds a single self-consistent snapshot of all entries, active
// identity, settings and tunnel status. File I/O runs without holding a.mu; if
// any mutation changed stateVer while probing, stale probe results are
// discarded and the snapshot is retried.
func (a *App) state() State {
	for {
		a.mu.Lock()
		ver := a.stateVer
		items := cloneStoredIdentities(a.identities)
		activeID := a.activeID
		cacheSnap := make(map[string]cachedIdentity, len(a.cache))
		for k, v := range a.cache {
			cacheSnap[k] = v
		}
		a.mu.Unlock()

		now := time.Now()
		type probed struct {
			stored      storedIdentity
			displayPath string
			id          *pki.Identity
			meta        fileMeta
			state       string
			errMsg      string
		}
		results := make([]probed, len(items))
		for i, item := range items {
			var prev *cachedIdentity
			if c, ok := cacheSnap[item.ID]; ok {
				prev = &c
			}
			id, meta, st, errMsg := a.probeStoredIdentity(item, prev, false, now)
			results[i] = probed{
				stored:      item,
				displayPath: displayStoredPath(a.opts.Dir, item),
				id:          id,
				meta:        meta,
				state:       st,
				errMsg:      errMsg,
			}
		}

		tStatus, tRunning, _ := a.tunnel.status()
		runID, runIdentity := a.tunnel.runningIdentity()

		a.mu.Lock()
		if a.stateVer != ver {
			a.mu.Unlock()
			continue
		}

		entries := make([]IdentityEntry, 0, len(results))
		var activeIdentity *pki.Identity
		var activeErr string
		foundActive := false
		for _, r := range results {
			if r.id != nil {
				a.cache[r.stored.ID] = cachedIdentity{meta: r.meta, id: r.id}
			} else {
				delete(a.cache, r.stored.ID)
			}
			isActive := r.stored.ID == activeID
			if isActive {
				foundActive = true
				if r.state == keyStateOK || r.state == keyStateExpired {
					activeIdentity = r.id
				}
				activeErr = r.errMsg
			}
			entries = append(entries, makeIdentityEntry(r.stored, r.displayPath, isActive, r.id, r.state, r.errMsg, a.serverStates[r.stored.ID]))
		}
		if foundActive {
			a.identity = activeIdentity
			a.identityError = activeErr
		} else {
			a.identity = nil
			a.identityError = ""
		}

		var s State
		s.App.Name, s.App.Version = a.opts.name(), a.opts.Version
		s.App.Dev, s.App.Mock, s.App.LogFile = a.opts.Dev, a.opts.Mock, a.logs.path
		s.App.Launch = a.launch
		s.Status, s.Running = tStatus, tRunning
		s.Settings = a.settings
		s.Settings.Domains = slices.Clone(a.settings.Domains)
		if s.Settings.Domains == nil {
			s.Settings.Domains = []string{}
		}
		// While a live runner is serving the active key and the file on disk was
		// broken or swapped to a different client, keep Identity describing the
		// live runner while IdentityError and Identities flag the file on disk.
		viewID := a.identity
		if viewID == nil && tRunning && runID == activeID && runIdentity != nil {
			viewID = runIdentity
		}
		s.Identity = viewIdentity(viewID)
		s.Identities = entries
		s.Autostart = a.settings.Autostart && viewID != nil
		s.Settings.Autostart = s.Autostart
		s.IdentityError = a.identityError

		var pendingPaths []string
		for _, name := range a.pendingDeletes {
			if p, err := managedFilePath(a.opts.Dir, name); err == nil {
				pendingPaths = append(pendingPaths, p)
			}
		}
		if len(pendingPaths) > 0 {
			s.PendingDeletes = pendingPaths
		}
		warningParts := make([]string, 0, 2)
		if a.warning != "" {
			warningParts = append(warningParts, a.warning)
		}
		if len(pendingPaths) > 0 {
			warningParts = append(warningParts, fmt.Sprintf("Old imported private key copy could not be deleted and is still on disk: %s. Fix directory permissions and retry delete, or remove the file manually.", strings.Join(pendingPaths, ", ")))
		}
		s.Warning = strings.Join(warningParts, " ")

		if !s.Running { // describe what a start would use
			st := &s.Status
			st.Version = client.StatusVersion
			st.Target, st.Server, st.Domains = s.Settings.Target, s.Settings.Server, s.Settings.Domains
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
		a.mu.Unlock()
		return s
	}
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
