// Package edge terminates public HTTPS for okproxy. It obtains certificates
// with HTTP-01, redirects port 80 and hands requests to a handler.
//
// HTTPS needs TLS 1.3 with a post-quantum hybrid key exchange. The certificates
// themselves are classical, because no public CA issues other ones yet.
//
// The handler gets requests whose Host equals the TLS server name and is one of
// the configured domains. r.TLS and r.RemoteAddr describe the browser's own
// connection; forwarding headers from the browser are removed.
//
// To replace a certificate at once, for example because its key leaked, delete
// its directory below StateDir and restart.
package edge

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/okbrainhq/okproxy/internal/acme"
)

// Config configures Run.
type Config struct {
	Handler http.Handler    // gets every accepted request
	Domains func() []string // currently eligible names; polled every second, from several goroutines

	HTTPAddr, HTTPSAddr string // default ":80" and ":443"
	StateDir            string // account key and certificates; created with mode 0700
	DirectoryURL        string // ACME directory; default Let's Encrypt
	Contact             string // optional email address for the CA
	AcceptTOS           bool   // the operator agrees to the CA's terms of service
}

const (
	readHeaderTimeout = 10 * time.Second // also bounds the TLS handshake
	idleTimeout       = 5 * time.Minute
	maxHeaderBytes    = 64 << 10
	tickInterval      = time.Second
	shutdownGrace     = 5 * time.Second
)

type server struct {
	config        Config
	log           *slog.Logger
	manager       *manager
	tick          time.Duration
	headerTimeout time.Duration
}

// Run serves until ctx ends, and then returns nil. It returns an error at once
// if the configuration is wrong or an address cannot be bound. Failing to get a
// certificate is never fatal: it is logged and retried.
func Run(ctx context.Context, c Config, log *slog.Logger) error {
	if c.HTTPAddr == "" {
		c.HTTPAddr = ":80"
	}
	if c.HTTPSAddr == "" {
		c.HTTPSAddr = ":443"
	}
	s, err := newServer(c, log)
	if err != nil {
		return err
	}
	plain, err := net.Listen("tcp", c.HTTPAddr)
	if err != nil {
		return fmt.Errorf("edge: %w", err)
	}
	secure, err := net.Listen("tcp", c.HTTPSAddr)
	if err != nil {
		plain.Close()
		return fmt.Errorf("edge: %w", err)
	}
	return s.serve(ctx, plain, secure)
}

func newServer(c Config, log *slog.Logger) (*server, error) {
	if c.Handler == nil || c.Domains == nil || c.StateDir == "" {
		return nil, errors.New("edge: Handler, Domains and StateDir are required")
	}
	if !c.AcceptTOS {
		return nil, fmt.Errorf("edge: %w", acme.ErrTermsNotAccepted)
	}
	if c.DirectoryURL == "" {
		c.DirectoryURL = acme.LetsEncrypt
	}
	if err := errors.Join(acme.ValidateDirectoryURL(c.DirectoryURL), acme.ValidateContact(c.Contact)); err != nil {
		return nil, fmt.Errorf("edge: %w", err)
	}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("edge: %w", err)
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &server{
		config: c, log: log, tick: tickInterval, headerTimeout: readHeaderTimeout,
		manager: &manager{
			domains: c.Domains, directoryURL: c.DirectoryURL, store: store{c.StateDir}, log: log,
			client:      &acme.Client{DirectoryURL: c.DirectoryURL, Contact: c.Contact, AcceptTOS: c.AcceptTOS},
			now:         time.Now,
			backoffUnit: time.Minute,
			sites:       map[string]*site{},
			inflight:    map[string]bool{},
			challenges:  map[challengeKey]string{},
			rejected:    map[string]bool{},
		},
	}, nil
}

func (s *server) serve(ctx context.Context, plain, secure net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	plainServer := s.httpServer(http.HandlerFunc(s.servePlain))
	secureServer := s.httpServer(http.HandlerFunc(s.serveSecure))
	secureServer.TLSConfig = s.tlsConfig()
	secureServer.Protocols = new(http.Protocols)
	secureServer.Protocols.SetHTTP1(true)
	secureServer.Protocols.SetHTTP2(true)

	s.manager.tick(ctx) // stored certificates are ready before the first handshake
	s.manager.wg.Go(func() {
		ticker := time.NewTicker(s.tick)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				s.manager.tick(ctx)
			case <-ctx.Done():
				return
			}
		}
	})

	failed := make(chan error, 2)
	go func() { failed <- plainServer.Serve(plain) }()
	go func() { failed <- secureServer.ServeTLS(secure, "", "") }()
	s.log.Info("edge: serving", "http", plain.Addr().String(), "https", secure.Addr().String())

	var err error
	select {
	case <-ctx.Done():
	case err = <-failed:
		err = fmt.Errorf("edge: %w", err)
	}
	cancel()
	grace, stop := context.WithTimeout(context.Background(), shutdownGrace)
	defer stop()
	for _, server := range []*http.Server{plainServer, secureServer} {
		if server.Shutdown(grace) != nil {
			server.Close()
		}
	}
	s.manager.wg.Wait()
	return err
}

// httpServer sets no ReadTimeout or WriteTimeout: they are absolute and would
// cut long uploads, downloads and event streams. The handler owns those limits.
func (s *server) httpServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: s.headerTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(errorLog{s.log.Handler()}, slog.LevelWarn),
		// Go would answer "OPTIONS *" itself instead of asking the handler.
		DisableGeneralOptionsHandler: true,
	}
}

// tlsConfig accepts only post-quantum hybrid key exchange, so that recorded
// traffic stays secret even from a quantum computer. That needs TLS 1.3. The
// owner decided against a classical fallback and against an option for one:
// clients without ML-KEM cannot connect. See docs/pq-security.md.
func (s *server) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024},
		// Resumption would skip GetCertificate, and with it the checks that the
		// domain is still eligible and its certificate still valid.
		SessionTicketsDisabled: true,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			domain, err := acme.CanonicalDomain(hello.ServerName)
			if err != nil {
				return nil, nil
			}
			// nil makes crypto/tls refuse with "unrecognized name".
			return s.manager.certificate(domain), nil
		},
	}
}

// errorLog lowers the level of handshake errors: on a public port they are
// mostly scanners.
type errorLog struct{ slog.Handler }

func (h errorLog) Handle(ctx context.Context, r slog.Record) error {
	if strings.HasPrefix(r.Message, "http: TLS handshake error") {
		r.Level = slog.LevelDebug
		if !h.Enabled(ctx, r.Level) {
			return nil
		}
	}
	return h.Handler.Handle(ctx, r)
}
