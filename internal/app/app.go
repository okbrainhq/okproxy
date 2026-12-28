// Package app is the desktop app without its window: a loopback HTTP server
// with the web UI, the settings, the identity and one supervised tunnel. The
// menu bar app starts it as a child process and talks to it over a pipe.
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

// Options connect the app to the outside. Only MenuIn, MenuOut and Ready are optional.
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

	MenuIn  io.Reader // both nil without a menu bar app
	MenuOut io.Writer
	Ready   func(url string)
}

func (o Options) name() string {
	if o.Dev {
		return "OkProxy Client-Dev"
	}
	return "OkProxy Client"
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
	identity      *pki.Identity
	identityError string
	warning       string
	saved         bool // settings.json exists
}

// Run serves until ctx ends or, with a menu pipe, until its input ends.
func Run(ctx context.Context, o Options) error {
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
	a.autostart()

	select {
	case <-ctx.Done():
		err = nil
	case err = <-served:
	}
	cancel()
	server.Close()
	a.op.Lock() // wait for a change in progress; later ones are refused
	defer a.op.Unlock()
	a.closed = true
	err = errors.Join(err, a.tunnel.stop())
	a.log.Info("app stopped")
	return err
}

func newApp(o Options) (*App, error) {
	a := &App{opts: o, launch: time.Now().UnixMilli()}
	var err error
	if a.logs, err = openLogBook(filepath.Join(o.Dir, "logs", "okproxy.log"), a.hub.notify); err != nil {
		return nil, err
	}
	a.log = a.logs.logger()
	a.tunnel = &tunnel{newRunner: o.NewRunner, log: a.log, changed: a.hub.notify,
		ended: client.Status{State: client.StateStopped, Since: time.Now()}}
	a.settings, a.saved, a.warning = loadSettings(a.settingsPath(), o.NormalizeDomain)
	if a.warning != "" {
		a.log.Warn(a.warning)
	}
	switch id, err := o.LoadIdentity(a.identityPath()); {
	case err == nil:
		a.identity = id
	case !errors.Is(err, fs.ErrNotExist):
		a.identityError = "The saved identity cannot be used: " + err.Error()
		a.log.Error("cannot load the identity", "error", err)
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

// config checks that the tunnel can start and returns its configuration.
func (a *App) config() (client.Config, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	id, s := a.identity, a.settings
	switch {
	case id == nil:
		return client.Config{}, &userError{"Import an identity file first.", "identity"}
	case !id.NotAfter.After(time.Now()):
		return client.Config{}, &userError{"The identity has expired. Import a new identity file.", "identity"}
	case s.Target == "":
		return client.Config{}, &userError{"Set the local target first.", "target"}
	}
	if err := checkDomains(s, id); err != nil {
		return client.Config{}, err
	}
	c := client.DefaultConfig()
	c.Identity, c.Owner = id, a.opts.name()
	s.apply(&c)
	return c, nil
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
	c, err := a.config()
	if err != nil {
		return err
	}
	if _, live, _ := a.tunnel.status(); live {
		return nil
	}
	a.tunnel.start(c) // its error is part of the status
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
	c, err := a.config()
	if err == nil {
		a.tunnel.start(c) // its error is part of the status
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
	if err := saveSettings(a.settingsPath(), next); err != nil {
		return fmt.Errorf("cannot save the settings: %w", err)
	}
	a.mu.Lock()
	a.settings, a.saved, a.warning = next, true, ""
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
		return &userError{"Import an identity file before you switch this on.", "autostart"}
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

// importIdentity checks and stores an identity file and starts using it.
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
	if err := writeFile(a.identityPath(), data); err != nil {
		return nil, fmt.Errorf("cannot save the identity: %w", err)
	}
	a.mu.Lock()
	a.identity, a.identityError = id, ""
	a.mu.Unlock()
	a.log.Info("identity imported", "name", id.Name, "serial", id.Serial, "expires", id.NotAfter.UTC().Format(time.RFC3339))
	a.restart()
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
	Status        client.Status `json:"status"`
	Running       bool          `json:"running"` // false after a failure
	Autostart     bool          `json:"autostart"`
	Settings      Settings      `json:"settings"`
	Identity      *identityView `json:"identity"`
	IdentityError string        `json:"identityError,omitempty"`
	Warning       string        `json:"warning,omitempty"`
}

func (a *App) state() State {
	var s State
	s.Status, s.Running, _ = a.tunnel.status()
	a.mu.Lock()
	defer a.mu.Unlock()
	s.App.Name, s.App.Version = a.opts.name(), a.opts.Version
	s.App.Dev, s.App.Mock, s.App.LogFile = a.opts.Dev, a.opts.Mock, a.logs.path
	s.App.Launch = a.launch
	s.Settings, s.Identity = a.settings, viewIdentity(a.identity)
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
