package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/okbrainhq/okproxy/internal/wire"
)

const (
	maxParallel = 32 // sockets per interface

	pingInterval = 3 * time.Second
	pongTimeout  = 10 * time.Second
	wakeTimeout  = 3 * time.Second // for a PONG after sleep
)

// Client runs one tunnel: lanes to the server, one session over them, and a
// proxy that answers the requests of that session from the local target.
//
// A session lives exactly as long as all of its lanes. When it ends, for any
// reason, its requests are cancelled and the lanes connect again with a new
// nonce. Every request holds the stream it came from and every stream belongs
// to one wire.Session, so late work cannot reach a newer session.
type Client struct {
	cfg     Config
	log     *slog.Logger
	changed chan struct{}
	traffic traffic
	wg      sync.WaitGroup // everything that Run started

	// The outside world, replaced by tests.
	dial       func(context.Context, *iface) (net.Conn, error)
	interfaces func() ([]iface, error)
	wall       func() time.Time

	mu         sync.Mutex // may be held while calling into wire, never the other way round
	started    bool
	session    *session // nil before Run and after its end
	kick       chan struct{}
	lanes      []*lane // in the order they are shown
	state      string
	since      time.Time
	failure    string // why there is no connection
	logged     string // the last failure in the log
	reconnects int
}

// traffic counts what the requests carry, without protocol overhead.
type traffic struct {
	streams atomic.Int64
	in, out atomic.Uint64 // from and to the tunnel
}

// session is one generation of the tunnel. It exists before the first lane is
// up, because all lanes have to announce the same nonce.
type session struct {
	nonce string // ours

	ctx context.Context // ends with the session, also when it was never up
	end context.CancelFunc

	// Set when the server accepts the first lane.
	server string // the server's nonce
	wire   *wire.Session
	lanes  []*wire.Lane
}

// lane is a place for one connection. It outlives sessions.
type lane struct {
	name string
	via  *iface        // nil: the system chooses
	gate chan struct{} // limits handshakes, shared by the lanes of an interface
	stop context.CancelFunc

	// Guarded by Client.mu.
	up      bool
	retired bool
	since   time.Time
}

// New checks c. Its errors match ErrInvalidConfig.
func New(c Config, log *slog.Logger) (*Client, error) {
	if err := c.complete(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	client := &Client{
		cfg: c, log: log, changed: make(chan struct{}, 1), kick: make(chan struct{}),
		interfaces: systemInterfaces, wall: time.Now,
		state: StateConnecting, since: time.Now(),
	}
	client.dial = client.dialServer
	return client, nil
}

// Run keeps the tunnel up until ctx ends, and then returns nil. It returns an
// error only if trying again would not help: ErrIdentityInUse, or no access to
// the lock file. A Client runs once.
func (c *Client) Run(ctx context.Context) error {
	c.mu.Lock()
	again := c.started
	c.started = true
	c.mu.Unlock()
	if again {
		return errors.New("client: Run was called twice")
	}
	unlock, err := lockIdentity(c.cfg.LockDir, c.cfg.Identity, c.cfg.Owner)
	if err != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.failure = err.Error()
		c.setState(StateFailed)
		return err
	}
	defer unlock() // after everything else has ended

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.log.Info("connecting", "server", c.cfg.Server, "target", c.cfg.Target)
	c.mu.Lock()
	c.session = newSession()
	c.mu.Unlock()
	if !c.cfg.Multipath {
		c.addLanes(ctx, "default", nil)
	}
	c.wg.Go(func() { c.watchNetwork(ctx) })

	<-ctx.Done()
	c.mu.Lock()
	s := c.session
	c.session, c.lanes = nil, nil // nothing can join any more
	s.close("client stopped")
	c.failure = ""
	c.setState(StateStopped)
	c.mu.Unlock()
	c.wg.Wait()
	c.log.Info("stopped")
	return nil
}

func newSession() *session {
	s := &session{nonce: wire.NewNonce()}
	s.ctx, s.end = context.WithCancel(context.Background())
	return s
}

// close cancels the requests of s and closes its lanes, also those that are
// still connecting. Nothing is written to the tunnel.
func (s *session) close(reason string) {
	if s.wire != nil {
		s.wire.Fail(reason)
	}
	s.end()
}

// replace ends s and prepares the next session. It does nothing if s has been
// replaced already.
func (c *Client) replace(s *session, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.replaceLocked(s, reason)
}

func (c *Client) replaceLocked(s *session, reason string) {
	if c.session != s {
		return
	}
	s.close(reason) // first, so that old requests are gone before a new lane is up
	c.session = newSession()
	for _, l := range c.lanes {
		if l.up {
			l.up, l.since = false, time.Now()
		}
	}
	if s.wire != nil {
		c.reconnects++
		c.setState(StateReconnecting)
	}
}

// join adds an accepted connection to s. On an error conn still belongs to the
// caller.
func (c *Client) join(s *session, l *lane, conn net.Conn, ack *wire.ServerInit) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session != s || l.retired {
		return errOutdated
	}
	if s.wire != nil && s.server != ack.ServerSession {
		// The server has started over and numbers its streams from 1 again. The
		// old requests have to end before it can use the new lane.
		c.replaceLocked(s, "peer-session-changed")
		return errOutdated
	}
	first := s.wire == nil
	if first {
		s.server = ack.ServerSession
		s.wire = wire.NewSession(wire.RoleClient, wire.Limits{MaxStreams: ack.MaxConcurrentStreams, Credit: ack.Credit}, c.log)
	}
	w := wire.NewLane(l.name, conn)
	if err := s.wire.AddLane(w); err != nil {
		return errOutdated // the session has just failed
	}
	w.Ping() // shows the round trip time early
	s.lanes = append(s.lanes, w)
	l.up, l.since = true, time.Now()
	if first {
		c.failure, c.logged = "", ""
		c.setState(StateConnected)
		c.log.Info("connected", "server", c.cfg.Server, "lane", l.name, "streams", ack.MaxConcurrentStreams)
		c.wg.Go(func() { c.serve(s, newProxy(&c.cfg, ack.MaxConcurrentStreams, &c.traffic, c.log)) })
		c.wg.Go(func() { c.keepAlive(s) })
	} else {
		c.log.Debug("lane connected", "lane", l.name)
		c.notify()
	}
	return nil
}

// serve answers the streams of s until it ends.
func (c *Client) serve(s *session, p *proxy) {
	defer p.close()
	var streams sync.WaitGroup
	for {
		st, err := s.wire.Accept(s.ctx)
		if err != nil {
			break
		}
		c.traffic.streams.Add(1)
		streams.Go(func() {
			defer c.traffic.streams.Add(-1)
			p.serve(st)
		})
	}
	c.replace(s, "session-over") // it has failed already, with a reason of its own
	streams.Wait()
}

// keepAlive notices lanes that have died without a word.
func (c *Client) keepAlive(s *session) {
	tick := time.NewTicker(pingInterval)
	defer tick.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
		}
		if !answeredSince(s, time.Now().Add(-pongTimeout)) {
			c.replace(s, "pong-timeout")
			return
		}
		c.ping(s)
	}
}

func (c *Client) ping(s *session) {
	c.mu.Lock()
	lanes := slices.Clone(s.lanes)
	c.mu.Unlock()
	for _, l := range lanes {
		l.Ping()
	}
}

// answeredSince reports whether every lane of s got a PONG after t.
func answeredSince(s *session, t time.Time) bool {
	return !slices.ContainsFunc(s.wire.Lanes(), func(l wire.LaneInfo) bool { return l.LastPong.Before(t) })
}

// networkChanged gives up all connections: they may use an address that this
// computer no longer has.
func (c *Client) networkChanged() {
	c.log.Info("the network changed, connecting again")
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session != nil {
		c.replaceLocked(c.session, "network-changed")
	}
	c.hurry()
}

// awake checks the tunnel after sleep. The server drops a silent client after
// 25 seconds and its goodbye may not have reached us.
func (c *Client) awake() {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.session
	if s == nil {
		return
	}
	if s.wire == nil { // connection attempts from before the sleep lead nowhere
		c.replaceLocked(s, "woke-up")
	} else {
		c.wg.Go(func() { c.verify(s) })
	}
	c.hurry()
}

// verify ends s unless all lanes answer quickly.
func (c *Client) verify(s *session) {
	asked := time.Now()
	c.ping(s)
	select {
	case <-s.ctx.Done():
	case <-time.After(wakeTimeout):
		if !answeredSince(s, asked) {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.replaceLocked(s, "no-answer-after-sleep")
			c.hurry()
		}
	}
}

// hurry makes lanes that wait for their next attempt start at once. It needs mu.
func (c *Client) hurry() {
	close(c.kick)
	c.kick = make(chan struct{})
}

// Status returns a snapshot. It can be called at any time.
func (c *Client) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := c.cfg.Identity
	st := Status{
		Version: StatusVersion, State: c.state, Error: c.failure, Since: c.since, Reconnects: c.reconnects,
		Server: c.cfg.Server, Target: c.cfg.Target, Name: id.Name, Domains: slices.Clone(c.cfg.Domains), CertExpires: id.NotAfter,
		Lanes: []Lane{}, ActiveStreams: int(c.traffic.streams.Load()), BytesIn: c.traffic.in.Load(), BytesOut: c.traffic.out.Load(),
	}
	if len(st.Domains) == 0 {
		st.Domains = slices.Clone(id.Domains)
	}
	rtt := map[string]time.Duration{}
	if c.session != nil && c.session.wire != nil {
		for _, l := range c.session.wire.Lanes() {
			rtt[l.Name] = l.RTT
		}
	}
	for _, l := range c.lanes {
		s := Lane{Name: l.name, State: LaneConnecting, Since: l.since}
		if l.up {
			s.State, s.RTTMs = LaneConnected, float64(rtt[l.name].Microseconds())/1000
		}
		st.Lanes = append(st.Lanes, s)
	}
	return st
}

// Changed signals that the state, the error or a lane changed. Several changes
// may give one signal. Counters and round trip times change without one.
func (c *Client) Changed() <-chan struct{} { return c.changed }

func (c *Client) notify() {
	select {
	case c.changed <- struct{}{}:
	default:
	}
}

func (c *Client) setState(state string) {
	if c.state != state {
		c.state, c.since = state, time.Now()
	}
	c.notify()
}
