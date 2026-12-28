package client

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/okbrainhq/okproxy/internal/pki"
)

var targetHost = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)

// complete checks c and fills in what the caller left to us: the server, the
// lock directory and the owner. Server is then always set and in normal form.
func (c *Config) complete() error {
	id := c.Identity
	if id == nil {
		return errors.New("no identity")
	}
	if id.Server == "" {
		return errors.New("this is the identity of a server, not of a client")
	}
	if !time.Now().Before(id.NotAfter) {
		return expired(id)
	}
	if c.Server == "" {
		c.Server = id.Server
	}
	host, port, err := pki.SplitServer(c.Server)
	if err != nil {
		return err
	}
	c.Server = net.JoinHostPort(host, port)
	if err := checkTarget(c.Target); err != nil {
		return err
	}
	var domains []string
	for _, d := range c.Domains {
		d, err := pki.NormalizeDomain(d)
		if err != nil {
			return err
		}
		if !slices.Contains(id.Domains, d) {
			return fmt.Errorf("the identity does not include the domain %s", d)
		}
		if !slices.Contains(domains, d) { // the server refuses duplicates
			domains = append(domains, d)
		}
	}
	c.Domains = domains
	if c.ParallelSockets < 1 || c.ParallelSockets > maxParallel {
		return fmt.Errorf("parallel sockets: want 1 to %d, got %d", maxParallel, c.ParallelSockets)
	}
	if c.TargetTimeout == 0 || c.TargetKeepAlive == 0 {
		return errors.New("a zero timeout is ambiguous: use a negative one for no limit")
	}
	if c.LockDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("no place for the lock file: %w", err)
		}
		c.LockDir = filepath.Join(home, ".okproxy-locks")
	}
	if c.Owner == "" {
		c.Owner = "okproxy client"
	}
	return nil
}

func expired(id *pki.Identity) error {
	return fmt.Errorf("the identity has expired on %s", id.NotAfter.UTC().Format(time.DateOnly))
}

// checkTarget accepts host:port and [IPv6]:port.
func checkTarget(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil || !targetHost.MatchString(host) {
		return fmt.Errorf("target %q: want host:port, for example localhost:3000 or [::1]:3000", s)
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("target %q: the port must be a number from 1 to 65535", s)
	}
	return nil
}
