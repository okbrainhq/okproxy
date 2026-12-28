// Package server is the public end of the tunnel. It accepts lanes from tunnel
// clients on one port, and passes requests from browsers to the client that
// owns the requested domain.
//
// Browsers reach it in one of two ways: through a reverse proxy on the same
// machine, or directly through package edge, which terminates HTTPS.
//
// Who may use which domain is decided in one place, the hub, under one lock. It
// combines the registry of new identities with the files of the old Node
// server, if a legacy directory is configured.
package server

import (
	"errors"
	"fmt"
	"time"

	"github.com/okbrainhq/okproxy/internal/edge"
	"github.com/okbrainhq/okproxy/internal/pki"
)

// Config describes one server. Start from DefaultConfig.
type Config struct {
	IdentityPath string // read at start
	RegistryPath string // read at start and every 5 seconds
	TunnelAddr   string // for tunnel clients

	// HTTPAddr is for a reverse proxy on this machine. It is not used with Edge.
	HTTPAddr string
	// Edge serves browsers directly. Handler and Domains are filled in.
	Edge *edge.Config

	// LegacyDir is a release directory of the Node server. Its clients are
	// accepted too. Empty means no.
	LegacyDir string
	// LegacyHandover names domains that a legacy client may keep serving while
	// their owner in the registry is not connected.
	LegacyHandover []string

	StatusPath string // optional

	// ForwardClientIP sends the last X-Forwarded-For address of the local proxy
	// to targets instead of the proxy's own address.
	ForwardClientIP bool
	// StripWebSocketNegotiation hides offered WebSocket subprotocols and
	// extensions from targets.
	StripWebSocketNegotiation bool

	MaxStreams  int   // concurrent requests per client; 1 to 4096
	MaxBodySize int64 // bytes per request

	StreamTimeout     time.Duration // request without any progress
	KeepAliveInterval time.Duration // PING to clients
	KeepAliveTimeout  time.Duration // no PONG for this long ends the session
	HTTPKeepAlive     time.Duration // idle connections of the proxy; 0 is unlimited
	HTTPHeaders       time.Duration // time to read a request header; at least HTTPKeepAlive + 5 s
}

// DefaultConfig returns the values of the Node server and the paths of an
// installed server.
func DefaultConfig() Config {
	return Config{
		IdentityPath:      "/var/lib/okproxy/server.okproxy",
		RegistryPath:      "/var/lib/okproxy/registry.json",
		TunnelAddr:        ":9443",
		HTTPAddr:          "127.0.0.1:8080",
		MaxStreams:        100,
		MaxBodySize:       220 << 20,
		StreamTimeout:     5 * time.Minute,
		KeepAliveInterval: 10 * time.Second,
		KeepAliveTimeout:  25 * time.Second,
		HTTPKeepAlive:     time.Hour,
	}
}

// check validates c and brings it into the form the rest of the package uses.
func (c *Config) check() error {
	if c.MaxStreams < 1 || c.MaxBodySize < 1 || c.StreamTimeout <= 0 || c.KeepAliveInterval <= 0 {
		return errors.New("limits, timeouts and intervals must be positive")
	}
	if c.KeepAliveTimeout <= c.KeepAliveInterval {
		return errors.New("the keep-alive timeout must be longer than the interval")
	}
	if c.HTTPKeepAlive < 0 || c.HTTPHeaders < 0 {
		return errors.New("HTTP timeouts must not be negative")
	}
	c.MaxStreams = min(c.MaxStreams, 4096) // the most a client accepts
	if c.HTTPKeepAlive > 0 {
		c.HTTPHeaders = max(c.HTTPHeaders, c.HTTPKeepAlive+5*time.Second)
	}
	if len(c.LegacyHandover) > 0 && c.LegacyDir == "" {
		return errors.New("a legacy handover needs a legacy directory")
	}
	var names []string
	for _, name := range c.LegacyHandover {
		domain, err := pki.NormalizeDomain(name)
		if err != nil {
			return fmt.Errorf("legacy handover: %w", err)
		}
		names = append(names, domain)
	}
	c.LegacyHandover = names
	return nil
}
