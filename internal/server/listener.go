package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/okbrainhq/okproxy/internal/dualauth"
	"github.com/okbrainhq/okproxy/internal/pki"
	"github.com/okbrainhq/okproxy/internal/wire"
)

const (
	maxUnauthenticated = 128 // connections that have not proved who they are
	maxPerSource       = 16  // the same, for one address
	refusalLinger      = time.Second
)

// listener accepts tunnel clients.
type listener struct {
	hub         *hub
	log         *slog.Logger
	dual        *dualauth.Config
	dualTLS     *tls.Config
	legacyTLS   *tls.Config // nil without a legacy directory
	gate        gate
	noise       quietLog
	initTimeout time.Duration
	wg          sync.WaitGroup
}

// serve accepts connections until ln is closed. Ending ctx closes those that
// are not lanes yet.
func (l *listener) serve(ctx context.Context, ln net.Listener) error {
	defer l.wg.Wait()
	delay := time.Duration(0)
	for {
		conn, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if err != nil { // such as too many open files, which passes
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			l.log.Error("cannot accept a tunnel connection", "err", err)
			time.Sleep(delay)
			continue
		}
		delay = 0
		leave, ok := l.gate.enter(conn.RemoteAddr())
		if !ok {
			conn.Close()
			l.noise.log(l.log, conn, errors.New("too many unauthenticated connections"))
			continue
		}
		l.wg.Go(func() {
			if err := l.handle(ctx, conn, leave); err != nil {
				conn.Close()
				l.noise.log(l.log, conn, err)
			}
		})
	}
}

// handle takes one connection from accept to a lane. On an error the caller
// closes it.
func (l *listener) handle(ctx context.Context, raw net.Conn, leave func()) error {
	defer leave()
	if tcp, ok := raw.(*net.TCPConn); ok {
		tcp.SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: 30 * time.Second})
	}
	authCtx, cancel := context.WithTimeout(ctx, dualauth.Timeout)
	defer cancel()
	conn, c, err := l.authenticate(authCtx, raw)
	if err != nil {
		return err
	}
	leave()

	release, ok := l.hub.reserve(c)
	if !ok {
		return l.refuse(conn, c, refusedLimit)
	}
	defer release()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	conn.SetReadDeadline(time.Now().Add(l.initTimeout))
	first, err := wire.ReadFrame(conn)
	if err != nil {
		return fmt.Errorf("client %s: no INIT: %w", c.key, err)
	}
	init, err := parseInit(first, c)
	if err != nil {
		return fmt.Errorf("client %s: %w", c.key, err)
	}
	conn.SetReadDeadline(time.Time{})
	if refusal := l.hub.admit(c, init, conn); refusal != "" {
		return l.refuse(conn, c, refusal)
	}
	return nil
}

// authenticate finds out who is calling. The ClientHello decides between the
// two kinds of client: only a dual client names a protocol.
func (l *listener) authenticate(ctx context.Context, raw net.Conn) (*tls.Conn, *credential, error) {
	conn := tls.Server(raw, &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		switch {
		case slices.Contains(hello.SupportedProtos, dualauth.ALPN):
			return l.dualTLS, nil
		case len(hello.SupportedProtos) == 0 && l.legacyTLS != nil:
			return l.legacyTLS, nil
		}
		return nil, errors.New("not a tunnel client")
	}})
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, nil, err
	}
	if cs := conn.ConnectionState(); cs.NegotiatedProtocol != dualauth.ALPN {
		c, err := legacyCredential(cs)
		if err != nil {
			return nil, nil, err
		}
		l.hub.mu.Lock()
		refusal := l.hub.standing(c)
		l.hub.mu.Unlock()
		if refusal != "" {
			return nil, nil, fmt.Errorf("client %s refused: %s", c.key, refusal)
		}
		return conn, c, nil
	}
	peer, err := l.dual.ServerProof(ctx, conn)
	if err != nil {
		return nil, nil, err
	}
	return conn, dualCredential(peer), nil
}

// refuse tells a dual client why it cannot connect. Node clients would not
// understand it.
func (l *listener) refuse(conn *tls.Conn, c *credential, refusal string) error {
	if c.dual() {
		conn.SetDeadline(time.Now().Add(refusalLinger))
		payload, _ := json.Marshal(wire.InitReject{Error: refusal})
		if _, err := conn.Write(wire.EncodeFrame(wire.Frame{Type: wire.TypeInit, Payload: payload})); err == nil {
			// Closing with unread input would reset the connection, and the
			// client could lose the answer.
			conn.CloseWrite()
			io.Copy(io.Discard, io.LimitReader(conn, wire.MaxPayload))
		}
	}
	return fmt.Errorf("client %s refused: %s", c.key, refusal)
}

// clientInit is the checked content of a client's INIT.
type clientInit struct {
	nonce   string
	lane    string
	domains []string // normalized
	credit  int      // 0 without the credit extension
}

var laneName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._#-]{0,63}$`)

func parseInit(f wire.Frame, c *credential) (*clientInit, error) {
	if f.Stream != 0 || f.Type != wire.TypeInit || f.Seq != 0 {
		return nil, errors.New("the first frame is not INIT")
	}
	// A map, because an absent field is fine and null is not.
	var m map[string]any
	if json.Unmarshal(f.Payload, &m) != nil {
		return nil, errors.New("INIT is not valid JSON")
	}
	init := &clientInit{lane: fmt.Sprintf("conn-%s-%d", c.serial, time.Now().UnixMilli())}
	init.nonce, _ = m["clientSession"].(string)
	if m["version"] != float64(wire.Version) || m["capability"] != wire.Capability || !wire.ValidNonce(init.nonce) {
		return nil, errors.New("INIT has an incompatible version")
	}
	if v, ok := m["maxFrameSize"]; ok {
		if n, ok := v.(float64); !ok || n < 1024 || n > 10<<20 {
			return nil, errors.New("INIT has a bad maxFrameSize")
		}
	}
	if v, ok := m["interface"]; ok {
		if init.lane, _ = v.(string); !laneName.MatchString(init.lane) {
			return nil, errors.New("INIT has a bad interface name")
		}
	}
	if v, ok := m["domains"]; ok {
		list, ok := v.([]any)
		if !ok || len(list) > pki.MaxDomains {
			return nil, errors.New("INIT has a bad domain list")
		}
		for _, v := range list {
			name, _ := v.(string)
			d, err := pki.NormalizeDomain(name)
			if err != nil || len(name) > 253 || slices.Contains(init.domains, d) {
				return nil, errors.New("INIT has a bad domain list")
			}
			init.domains = append(init.domains, d)
		}
	}
	if n, _ := m["credit"].(float64); c.dual() && n == float64(int(n)) && wire.ValidCredit(int(n)) {
		init.credit = int(n)
	}
	return init, nil
}

// gate limits how many unauthenticated connections there are at a time.
type gate struct {
	mu     sync.Mutex
	total  int
	source map[netip.Prefix]int
}

func (g *gate) enter(addr net.Addr) (leave func(), ok bool) {
	ip := addrOf(addr.String())
	bits := ip.BitLen()
	if ip.Is6() {
		bits = 64 // one customer usually has at least that many
	}
	source, _ := ip.Prefix(bits)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.total >= maxUnauthenticated || g.source[source] >= maxPerSource && !ip.IsLoopback() {
		return nil, false
	}
	if g.source == nil {
		g.source = map[netip.Prefix]int{}
	}
	g.total++
	g.source[source]++
	return sync.OnceFunc(func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.total--
		if g.source[source]--; g.source[source] == 0 {
			delete(g.source, source)
		}
	}), true
}

// addrOf returns the IP address in host:port, or the zero Addr.
func addrOf(hostPort string) netip.Addr {
	ap, _ := netip.ParseAddrPort(hostPort)
	return ap.Addr().Unmap().WithZone("")
}

// quietLog writes at most one line per second about refused connections: the
// port is public, and scanners must not fill the disk.
type quietLog struct {
	mu      sync.Mutex
	last    time.Time
	skipped int
}

func (q *quietLog) log(log *slog.Logger, conn net.Conn, err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if time.Since(q.last) < time.Second {
		q.skipped++
		return
	}
	log.Info("tunnel connection refused", "remote", conn.RemoteAddr().String(), "err", err, "skipped", q.skipped)
	q.last, q.skipped = time.Now(), 0
}
