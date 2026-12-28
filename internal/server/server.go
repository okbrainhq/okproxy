package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/okbrainhq/okproxy/internal/dualauth"
	"github.com/okbrainhq/okproxy/internal/edge"
	"github.com/okbrainhq/okproxy/internal/pki"
)

const (
	askPath        = "/_okproxy/caddy-ask"
	maxHeaderBytes = 64 << 10
)

// Server is one tunnel server.
type Server struct {
	config   Config
	log      *slog.Logger
	identity *pki.Identity
	hub      *hub
	listener *listener
	router   *Router
	started  time.Time

	pollInterval time.Duration // registry, legacy files, expiry and status
	stopGrace    time.Duration // for requests that are running when the server stops

	stopWebSockets context.CancelFunc
}

// New reads all files. It fails if any of them is missing or damaged, because a
// server that starts without its list of revocations would let anybody back in.
func New(c Config, log *slog.Logger) (*Server, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	identity, err := pki.LoadIdentity(c.IdentityPath)
	if err != nil {
		return nil, fmt.Errorf("server identity: %w", err)
	}
	if identity.Server != "" {
		return nil, fmt.Errorf("server identity: %s belongs to a client", c.IdentityPath)
	}
	registry, err := pki.LoadRegistry(c.RegistryPath)
	if err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	var legacy *legacyTrust
	l := &listener{log: log, initTimeout: 10 * time.Second}
	if c.LegacyDir != "" {
		if legacy, err = loadLegacyTrust(c.LegacyDir); err != nil {
			return nil, err
		}
		if l.legacyTLS, err = legacyTLS(c.LegacyDir); err != nil {
			return nil, err
		}
	}
	h := newHub(registry, legacy, &c, log)
	l.hub = h
	l.dual = &dualauth.Config{Identity: identity, Authorize: h.authorize}
	l.dualTLS = l.dual.ServerTLS()

	stopping, stop := context.WithCancel(context.Background())
	s := &Server{
		config: c, log: log, identity: identity, hub: h, listener: l, started: time.Now(),
		router: &Router{
			hub: h, log: log, maxBodySize: c.MaxBodySize, streamTimeout: c.StreamTimeout, idleTimeout: 5 * time.Minute,
			stripOffers: c.StripWebSocketNegotiation, stopping: stopping,
		},
		pollInterval:   5 * time.Second,
		stopGrace:      5 * time.Second,
		stopWebSockets: stop,
	}
	s.checkIdentity(registry)
	return s, nil
}

// checkIdentity only warns. Clients may refuse such a server, but not those of
// a legacy directory, and they may be the only way in.
func (s *Server) checkIdentity(r *pki.Registry) {
	e, ok := r.Lookup(s.identity.Serial)
	left := time.Until(s.identity.NotAfter)
	switch {
	case !ok:
		s.log.Warn("the registry does not list this server: export it again, or it comes from another CA")
	case e.Revoked:
		s.log.Warn("this server identity is revoked")
	case left < 0:
		s.log.Error("this server identity has expired, clients refuse it", "expired", s.identity.NotAfter)
	case left < 30*24*time.Hour:
		s.log.Warn("this server identity expires soon", "expires", s.identity.NotAfter)
	}
}

// Run listens and serves until ctx ends. Then it stops within 10 seconds and
// returns nil.
func (s *Server) Run(ctx context.Context) error {
	tunnel, err := net.Listen("tcp", s.config.TunnelAddr)
	if err != nil {
		return err
	}
	if s.config.Edge != nil {
		return s.serve(ctx, tunnel, s.serveEdge)
	}
	public, err := net.Listen("tcp", s.config.HTTPAddr)
	if err != nil {
		tunnel.Close()
		return err
	}
	defer public.Close()
	return s.serve(ctx, tunnel, func(ctx context.Context) error { return s.serveProxy(ctx, public) })
}

// serve runs the tunnel side and the public side. The public side stops first,
// so that running requests can still use the tunnel.
func (s *Server) serve(ctx context.Context, tunnel net.Listener, servePublic func(context.Context) error) error {
	// Not before the ports are open: a server that cannot start must not look
	// ready, and must not replace the file of one that runs.
	if s.config.StatusPath != "" {
		if err := s.writeStatus(); err != nil {
			tunnel.Close()
			return fmt.Errorf("status file: %w", err)
		}
	}
	s.log.Info("tunnel server listening", "addr", tunnel.Addr().String(), "registry", s.hub.registry.Generation, "legacy", s.config.LegacyDir != "")
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	maintained := make(chan struct{})
	go func() {
		defer close(maintained)
		s.maintain(ctx)
	}()
	accepting := make(chan struct{})
	go func() {
		defer close(accepting)
		s.listener.serve(ctx, tunnel)
	}()
	context.AfterFunc(ctx, func() {
		tunnel.Close()
		s.stopWebSockets()
	})

	err := servePublic(ctx)
	cancel()
	<-accepting
	s.router.relays.Lock() // every WebSocket has said goodbye
	s.router.relays.Unlock()
	s.hub.close()
	<-maintained
	if s.config.StatusPath != "" { // a file that stays would look like a crash
		if e := os.Remove(s.config.StatusPath); !errors.Is(e, fs.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}
	s.log.Info("tunnel server stopped")
	return err
}

// maintain follows the files on disk and the clock, and writes the status.
func (s *Server) maintain(ctx context.Context) {
	tick := time.NewTicker(s.pollInterval)
	defer tick.Stop()
	var failed bool
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.hub.refresh(s.config.RegistryPath, s.config.LegacyDir)
		case <-s.hub.dirty:
		}
		if s.config.StatusPath == "" {
			continue
		}
		err := s.writeStatus()
		if err != nil && !failed {
			s.log.Error("cannot write the status file", "err", err)
		}
		failed = err != nil
	}
}

func (s *Server) writeStatus() error {
	status := &Status{Version: 1, PID: os.Getpid(), Mode: "behind-proxy", Started: s.started.UTC(), Updated: time.Now().UTC(), IdentityExpires: s.identity.NotAfter.UTC()}
	if s.config.Edge != nil {
		status.Mode = "edge"
	}
	s.hub.fill(status)
	return writeStatus(s.config.StatusPath, status)
}

// serveEdge serves browsers directly.
func (s *Server) serveEdge(ctx context.Context) error {
	c := *s.config.Edge
	c.Domains = s.hub.domains
	c.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := PublicInfo{RemoteIP: addrOf(r.RemoteAddr).String(), Proto: "https"}
		s.router.ServeHTTP(w, info.With(r))
	})
	return edge.Run(ctx, c, s.log)
}

// serveProxy serves a reverse proxy on this machine.
func (s *Server) serveProxy(ctx context.Context, ln net.Listener) error {
	s.log.Info("public server listening", "addr", ln.Addr().String())
	server := &http.Server{
		Handler:           http.HandlerFunc(s.behindProxy),
		ReadHeaderTimeout: s.config.HTTPHeaders,
		IdleTimeout:       s.config.HTTPKeepAlive,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
		// Targets answer "OPTIONS *" themselves.
		DisableGeneralOptionsHandler: true,
		// No ReadTimeout or WriteTimeout: they would cut long transfers.
	}
	failed := make(chan error, 1)
	go func() { failed <- server.Serve(ln) }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	grace, cancel := context.WithTimeout(context.Background(), s.stopGrace)
	defer cancel()
	if server.Shutdown(grace) != nil {
		server.Close()
	}
	return nil
}

func (s *Server) behindProxy(w http.ResponseWriter, r *http.Request) {
	// The proxy itself asks without this header. With it, the question comes
	// from a browser, and the path belongs to the target.
	if r.URL.Path == askPath && r.Header["X-Forwarded-For"] == nil && addrOf(r.RemoteAddr).IsLoopback() {
		s.ask(w, r)
		return
	}
	s.router.ServeHTTP(w, s.publicInfo(r).With(r))
}

// publicInfo believes only the proxy on this machine.
func (s *Server) publicInfo(r *http.Request) PublicInfo {
	peer := addrOf(r.RemoteAddr)
	info := PublicInfo{RemoteIP: peer.String(), Proto: "http"}
	if !peer.IsLoopback() {
		return info
	}
	if strings.EqualFold(lastOf(r.Header["X-Forwarded-Proto"]), "https") {
		info.Proto = "https"
	}
	if ip, err := netip.ParseAddr(lastOf(r.Header["X-Forwarded-For"])); err == nil && s.config.ForwardClientIP {
		info.RemoteIP = ip.Unmap().WithZone("").String()
	}
	return info
}

// lastOf returns the last element of a header list: the one that the nearest
// proxy has added.
func lastOf(lines []string) string {
	list := splitList(strings.Join(lines, ","))
	if len(list) == 0 {
		return ""
	}
	return list[len(list)-1]
}

// ask tells the proxy whether it may get a certificate for a domain.
func (s *Server) ask(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	domain, err := hostDomain(query.Get("domain"))
	if err != nil || !s.hub.allowed(domain) {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	w.Write([]byte("OK"))
}
