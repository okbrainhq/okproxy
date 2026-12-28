package client

import (
	"context"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"slices"
	"syscall"
	"time"

	"github.com/okbrainhq/okproxy/internal/dualauth"
	"github.com/okbrainhq/okproxy/internal/wire"
)

const (
	connectTimeout = 25 * time.Second // TCP, TLS and proof
	initTimeout    = 10 * time.Second // for the answer to INIT; the server may use some seconds
	minDelay       = 500 * time.Millisecond
	maxDelay       = 3 * time.Second
	maxRefused     = 60 * time.Second // after a failure that needs a human

	// handshakes is how many lanes of one interface connect at the same time.
	// The server allows 16 unauthenticated connections per address.
	handshakes = 4
)

// errOutdated means that a connection was made for a session that is over.
var errOutdated = errors.New("the session is over")

// refusal is a failure that will most likely repeat until somebody acts: the
// server said no, or the two sides could not prove who they are.
type refusal struct{ text string }

func (r refusal) Error() string { return r.text }

// useInterfaces keeps one set of lanes per interface for multipath. A lane that
// loses its interface takes the session with it, because it may hold the only
// copy of a frame.
func (c *Client) useInterfaces(ctx context.Context, active []iface) {
	c.mu.Lock()
	var missing []iface
	for _, i := range active {
		if !slices.ContainsFunc(c.lanes, func(l *lane) bool { return *l.via == i }) {
			missing = append(missing, i)
		}
	}
	lost := false
	c.lanes = slices.DeleteFunc(c.lanes, func(l *lane) bool {
		if slices.Contains(active, *l.via) {
			return false
		}
		c.log.Info("interface is gone or does not reach the server", "lane", l.name, "address", l.via.ip)
		lost = lost || l.up
		l.retired = true
		l.stop()
		return true
	})
	if lost {
		c.replaceLocked(c.session, "interface-retired")
	}
	c.mu.Unlock()
	for _, i := range missing {
		c.addLanes(ctx, i.name, &i)
	}
}

var notInLaneName = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// addLanes starts the lanes of one interface, or of the whole computer.
func (c *Client) addLanes(ctx context.Context, name string, via *iface) {
	// The server accepts only these characters and at most 64 of them.
	name = notInLaneName.ReplaceAllString(name[:min(len(name), 50)], "x")
	gate := make(chan struct{}, handshakes)
	c.mu.Lock()
	defer c.mu.Unlock()
	for n := range c.cfg.ParallelSockets {
		if c.session == nil || len(c.lanes) >= wire.MaxLanes {
			break
		}
		l := &lane{name: name, via: via, gate: gate, since: time.Now()}
		if c.cfg.ParallelSockets > 1 {
			l.name = fmt.Sprintf("%s#%d", name, n+1)
		}
		ctx, stop := context.WithCancel(ctx)
		l.stop = stop
		c.lanes = append(c.lanes, l)
		c.wg.Go(func() {
			defer stop()
			c.runLane(ctx, l)
		})
	}
	c.notify()
}

// runLane connects l again and again until ctx ends.
func (c *Client) runLane(ctx context.Context, l *lane) {
	delay := minDelay
	for {
		c.mu.Lock()
		s, kick := c.session, c.kick
		c.mu.Unlock()
		if s == nil {
			return
		}
		err := c.connect(ctx, s, l)
		if err == nil {
			delay = minDelay
			select {
			case <-s.ctx.Done():
			case <-ctx.Done():
				return
			}
		} else if ctx.Err() == nil && s.ctx.Err() == nil && err != errOutdated {
			c.report(l.name, err)
		}
		limit := maxDelay
		if _, refused := errors.AsType[refusal](err); refused {
			limit = maxRefused
		}
		delay = min(delay, limit)
		pause := time.NewTimer(delay)
		delay *= 2
		select {
		case <-pause.C:
		case <-kick: // closed: also if it happened during the attempt
			pause.Stop()
			delay = minDelay
		case <-ctx.Done():
			pause.Stop()
			return
		}
	}
}

// report shows a failed attempt, unless another lane is up.
func (c *Client) report(lane string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == nil {
		return
	}
	level := c.log.Debug
	if text := err.Error(); c.logged != text { // not on every attempt of every lane
		c.logged, level = text, c.log.Warn
	}
	level("no connection", "lane", lane, "error", err)
	if c.session.wire == nil && c.failure != err.Error() {
		c.failure = err.Error()
		c.notify()
	}
}

// connect makes one connection and adds it to s.
func (c *Client) connect(ctx context.Context, s *session, l *lane) error {
	if id := c.cfg.Identity; !time.Now().Before(id.NotAfter) {
		return refusal{expired(id).Error()}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(s.ctx, cancel)()
	select {
	case l.gate <- struct{}{}:
		defer func() { <-l.gate }()
	case <-ctx.Done():
		return ctx.Err()
	}

	conn, err := c.authenticate(ctx, l)
	if err != nil {
		return err
	}
	raw := conn.NetConn() // closing the TLS layer could wait for a dead network
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	ack, err := c.hello(conn, s, l)
	if !stop() {
		err = ctx.Err()
	}
	if err == nil {
		err = c.join(s, l, conn, ack)
	}
	if err != nil {
		raw.Close()
	}
	return err
}

// hello exchanges INIT, the first frame in each direction.
func (c *Client) hello(conn net.Conn, s *session, l *lane) (*wire.ServerInit, error) {
	domains := c.cfg.Domains
	if domains == nil {
		domains = []string{} // all of the identity
	}
	payload, err := json.Marshal(wire.ClientInit{
		Version: wire.Version, Capability: wire.Capability, ClientSession: s.nonce,
		Interface: l.name, MaxFrameSize: wire.MaxPayload, Domains: domains, Credit: wire.DefaultCredit,
	})
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(initTimeout))
	if _, err := conn.Write(wire.EncodeFrame(wire.Frame{Type: wire.TypeInit, Payload: payload})); err != nil {
		return nil, networkError(err)
	}
	f, err := wire.ReadFrame(conn)
	if err != nil {
		return nil, networkError(err)
	}
	conn.SetDeadline(time.Time{})
	return checkInit(f, s.nonce)
}

// refusals puts the server's reasons into words. web/view.js explains them to
// the user and knows them by these words; tests/web/client-errors.json keeps
// the two sides together.
var refusals = map[string]string{
	"revoked":       "revoked",
	"expired":       "the identity has expired",
	"unknown":       "unknown to the server",
	"domain-active": "domain-active, another client serves one of these domains",
	"limit":         "the connection limit is reached",
}

// checkInit accepts only an answer that belongs to our INIT.
func checkInit(f wire.Frame, nonce string) (*wire.ServerInit, error) {
	var a struct {
		wire.ServerInit
		wire.InitReject
	}
	if f.Stream != 0 || f.Type != wire.TypeInit || f.Seq != 0 || json.Unmarshal(f.Payload, &a) != nil {
		return nil, errors.New("the server gave an answer that is not okproxy")
	}
	if a.Error == "session-active" {
		// Mostly our own last connection, which the server still believes in,
		// so this goes away by itself.
		return nil, errors.New("session-active, a client with this identity is still connected")
	}
	if a.Error != "" {
		text, known := refusals[a.Error]
		if !known {
			text = printable(a.Error, 100)
		}
		return nil, refusal{"the server refused this identity: " + text}
	}
	if a.Version != wire.Version || a.Capability != wire.Capability || a.ClientSession != nonce || !wire.ValidNonce(a.ServerSession) ||
		a.MaxConcurrentStreams < 1 || a.MaxConcurrentStreams > 4096 || (a.Credit != 0 && a.Credit != wire.DefaultCredit) {
		return nil, errors.New("the server gave an answer that does not fit this version of okproxy")
	}
	return &a.ServerInit, nil
}

// authenticate connects to the server and proves both identities.
func (c *Client) authenticate(ctx context.Context, l *lane) (tlsConn, error) {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	raw, err := c.dial(ctx, l.via)
	if err != nil {
		return nil, networkError(err)
	}
	host, _, _ := net.SplitHostPort(c.cfg.Server) // checked by New
	conn, _, err := dualauth.Client(ctx, raw, &dualauth.Config{Identity: c.cfg.Identity, ServerName: host, Authorize: dualauth.AllowAny})
	if err != nil {
		return nil, authError(err)
	}
	return conn, nil
}

type tlsConn interface {
	net.Conn
	NetConn() net.Conn
}

// authError tells a broken connection from a peer that is not who it should be.
func authError(err error) error {
	var invalid x509.CertificateInvalidError
	switch {
	case errors.Is(err, context.Canceled):
		return err
	case errors.Is(err, dualauth.ErrNoProof):
		return refusal{"the server refused this identity: " + refusals["unknown"]}
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return refusal{"the server certificate is not valid at this time"}
	case isNetworkError(err):
		return networkError(err)
	}
	return refusal{"no proof of identity: " + err.Error()}
}

func isNetworkError(err error) bool {
	if op, ok := errors.AsType[*net.OpError](err); ok {
		return op.Op != "remote error" && op.Op != "local error" // those are TLS alerts
	}
	_, isErrno := errors.AsType[syscall.Errno](err)
	return isErrno || isTimeout(err) || isClosed(err)
}

func isTimeout(err error) bool {
	t, ok := errors.AsType[net.Error](err)
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) || ok && t.Timeout()
}

func isClosed(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, io.ErrClosedPipe) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// networkError keeps the cause and drops addresses and ports. They differ on
// every attempt, and the server is shown elsewhere.
func networkError(err error) error {
	var dns *net.DNSError
	errno, isErrno := errors.AsType[syscall.Errno](err)
	switch {
	case errors.Is(err, context.Canceled):
		return err
	case errors.As(err, &dns) && dns.IsNotFound:
		return errors.New("cannot connect: no such host")
	case isTimeout(err):
		return errors.New("cannot connect: timeout")
	case isClosed(err):
		return errors.New("the server closed the connection")
	case isErrno:
		return fmt.Errorf("cannot connect: %w", errno)
	}
	return fmt.Errorf("cannot connect: %w", err)
}
