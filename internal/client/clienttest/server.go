// Package clienttest is a small tunnel server for tests of the client. It
// speaks the real protocol (dualauth, INIT, wire) but has no public side: the
// test opens streams itself, with Do or on Session.
package clienttest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/dualauth"
	"github.com/okbrainhq/okproxy/internal/pki/pkitest"
	"github.com/okbrainhq/okproxy/internal/wire"
)

// Server accepts the lanes of one client at a time.
type Server struct {
	Kit *pkitest.Kit
	// Addr is the address of the listener. Empty with NewUnbound.
	Addr string

	t  testing.TB
	ln net.Listener
	wg sync.WaitGroup

	mu         sync.Mutex
	closed     bool
	conns      map[net.Conn]bool
	inits      []wire.ClientInit
	session    *wire.Session
	lanes      []*wire.Lane
	client     string // nonces of the session
	server     string
	reject     string
	maxStreams int
	credit     bool
	editInit   func(*wire.ServerInit) []byte
	wrap       func(net.Conn) net.Conn
	authorize  func(*dualauth.Peer) error
	up         chan struct{} // closed when a session exists
}

// New starts a server on a free port of 127.0.0.1. New client identities of
// its Kit contain the address.
func New(t testing.TB) *Server {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := NewUnbound(t)
	s.ln, s.Addr = ln, ln.Addr().String()
	s.Kit.ServerAddr = s.Addr
	s.wg.Go(func() { s.accept(ln) })
	return s
}

// NewUnbound returns a server without a listener. Connections come from Handle,
// for example over a net.Pipe in a testing/synctest bubble.
func NewUnbound(t testing.TB) *Server {
	t.Helper()
	s := &Server{Kit: pkitest.New(t), t: t, conns: map[net.Conn]bool{}, maxStreams: 100, credit: true, up: make(chan struct{})}
	t.Cleanup(s.Close)
	return s
}

func (s *Server) accept(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		s.Handle(conn)
	}
}

// Close ends everything and waits for it.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	if s.ln != nil {
		s.ln.Close()
	}
	s.Drop()
	s.wg.Wait()
}

// Drop cuts all connections, like a restart of the server.
func (s *Server) Drop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		c.Close()
	}
	if s.session != nil {
		s.session.Fail("dropped by the test")
		s.forget()
	}
}

func (s *Server) forget() {
	s.session, s.lanes = nil, nil
	s.up = make(chan struct{})
}

// Set changes how the server behaves from now on.
func (s *Server) Set(options ...Option) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range options {
		o(s)
	}
}

type Option func(*Server)

// Reject answers INIT with a reason. Empty accepts again.
func Reject(reason string) Option { return func(s *Server) { s.reject = reason } }

// MaxStreams is the limit that INIT tells the client.
func MaxStreams(n int) Option { return func(s *Server) { s.maxStreams = n } }

// Credit switches the credit extension; it is on at first.
func Credit(on bool) Option { return func(s *Server) { s.credit = on } }

// EditInit replaces the payload of the answer to INIT.
func EditInit(f func(*wire.ServerInit) []byte) Option { return func(s *Server) { s.editInit = f } }

// Wrap puts f(conn) between the TLS layer and the session.
func Wrap(f func(net.Conn) net.Conn) Option { return func(s *Server) { s.wrap = f } }

// Authorize decides about clients after their proof.
func Authorize(f func(*dualauth.Peer) error) Option { return func(s *Server) { s.authorize = f } }

// Handle serves one connection in the background.
func (s *Server) Handle(raw net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		raw.Close()
		return
	}
	s.conns[raw] = true
	s.wg.Go(func() {
		if err := s.lane(raw); err != nil {
			raw.Close()
			s.t.Log("test server:", err)
		}
	})
}

func (s *Server) lane(raw net.Conn) error {
	ctx, cancel := context.WithTimeout(context.Background(), dualauth.Timeout)
	defer cancel()
	s.mu.Lock()
	cfg := &dualauth.Config{Identity: s.Kit.Server, Authorize: s.authorize}
	s.mu.Unlock()
	if cfg.Authorize == nil {
		cfg.Authorize = dualauth.AllowAny
	}
	conn := tls.Server(raw, cfg.ServerTLS())
	if err := conn.HandshakeContext(ctx); err != nil {
		if errors.Is(err, io.EOF) {
			return nil // a probe
		}
		return err
	}
	if _, err := cfg.ServerProof(ctx, conn); err != nil {
		return err
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	f, err := wire.ReadFrame(conn)
	if err != nil {
		return fmt.Errorf("INIT: %w", err)
	}
	conn.SetReadDeadline(time.Time{})
	var init wire.ClientInit
	if f.Type != wire.TypeInit || f.Stream != 0 || f.Seq != 0 || json.Unmarshal(f.Payload, &init) != nil ||
		init.Version != wire.Version || init.Capability != wire.Capability || !wire.ValidNonce(init.ClientSession) || init.Domains == nil {
		s.t.Errorf("bad INIT: %+v %s", f, f.Payload)
		return errors.New("bad INIT")
	}
	s.settle(init)
	return s.join(conn, init)
}

// settle gives up a session of an older nonce that does not answer within two
// seconds, like the real server. A client that has lost its network cannot say
// goodbye.
func (s *Server) settle(init wire.ClientInit) {
	s.mu.Lock()
	sess, lanes, other := s.session, slices.Clone(s.lanes), s.client != init.ClientSession
	s.mu.Unlock()
	if sess == nil || !other {
		return
	}
	asked := time.Now()
	for _, l := range lanes {
		l.Ping()
	}
	select {
	case <-sess.Failed():
	case <-time.After(2 * time.Second):
		if !slices.ContainsFunc(sess.Lanes(), func(l wire.LaneInfo) bool { return !l.LastPong.Before(asked) }) {
			sess.Fail("replaced")
		}
	}
}

func (s *Server) join(conn net.Conn, init wire.ClientInit) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inits = append(s.inits, init)
	refuse := func(reason string) error {
		payload, _ := json.Marshal(wire.InitReject{Error: reason})
		conn.SetWriteDeadline(time.Now().Add(time.Second))
		conn.Write(wire.EncodeFrame(wire.Frame{Type: wire.TypeInit, Payload: payload}))
		return errors.New("refused: " + reason)
	}
	if s.reject != "" {
		return refuse(s.reject)
	}
	if s.closed {
		return errors.New("closed")
	}
	if s.session != nil && s.session.Err() != nil {
		s.forget()
	}
	if s.session != nil && s.client != init.ClientSession {
		return refuse("session-active")
	}
	ack := wire.ServerInit{
		Version: wire.Version, Capability: wire.Capability, ClientSession: init.ClientSession, ServerSession: s.server,
		MaxFrameSize: wire.MaxPayload, MaxConcurrentStreams: s.maxStreams, Domains: init.Domains,
	}
	if s.credit {
		ack.Credit = init.Credit
	}
	if s.session == nil {
		s.client, s.server = init.ClientSession, wire.NewNonce()
		ack.ServerSession = s.server
	}
	payload, err := json.Marshal(ack)
	if s.editInit != nil {
		payload = s.editInit(&ack)
	}
	if err != nil {
		return err
	}
	if s.session == nil {
		s.session = wire.NewSession(wire.RoleServer, wire.Limits{MaxStreams: s.maxStreams, Credit: ack.Credit}, nil)
		close(s.up)
	}
	if s.wrap != nil {
		conn = s.wrap(conn)
	}
	l := wire.NewLane(init.Interface, conn)
	l.Preface = wire.EncodeFrame(wire.Frame{Type: wire.TypeInit, Payload: payload})
	s.lanes = append(s.lanes, l)
	return s.session.AddLane(l)
}

// Inits returns all INIT messages so far.
func (s *Server) Inits() []wire.ClientInit {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.inits)
}

// Session returns the live session and waits for one if necessary.
func (s *Server) Session() *wire.Session {
	s.t.Helper()
	limit := time.After(30 * time.Second)
	for {
		s.mu.Lock()
		sess, up := s.session, s.up
		if sess != nil && sess.Err() != nil {
			s.forget()
			sess, up = nil, s.up
		}
		s.mu.Unlock()
		if sess != nil {
			return sess
		}
		select {
		case <-up:
		case <-limit:
			s.t.Fatal("no client connected")
		}
	}
}

// Lanes waits until the session has n lanes.
func (s *Server) Lanes(n int) *wire.Session {
	s.t.Helper()
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if sess := s.Session(); len(sess.Lanes()) == n {
			return sess
		}
	}
	s.t.Fatalf("the client did not open %d lanes", n)
	return nil
}

// Request is the opening payload of a stream. Headers are strings or lists.
type Request struct {
	Method        string         `json:"method"`
	Path          string         `json:"path"`
	Headers       map[string]any `json:"headers"`
	PublicHost    string         `json:"publicHost,omitempty"`
	PublicProto   string         `json:"publicProto,omitempty"`
	RemoteAddress string         `json:"remoteAddress,omitempty"`
	ClientSerial  string         `json:"clientSerial,omitempty"`
	Protocol      string         `json:"protocol,omitempty"`
	TunnelMode    string         `json:"tunnelMode,omitempty"`
}

// Response is the answer to a Request. Every header value is a list.
type Response struct {
	Status  int
	Headers map[string][]string
	Body    []byte
}

// Open starts a request without a body.
func (s *Server) Open(r Request) *wire.Stream {
	s.t.Helper()
	typ := wire.TypeHeaders
	if r.Protocol != "" {
		typ = wire.TypeUpgrade
	}
	if r.Method == "" {
		r.Method = "GET"
	}
	if r.Headers == nil {
		r.Headers = map[string]any{}
	}
	st, err := s.Session().Open(r.TunnelMode == "single-flow")
	if err != nil {
		s.t.Fatal(err)
	}
	payload, err := json.Marshal(r)
	if err != nil {
		s.t.Fatal(err)
	}
	if err := st.Send(context.Background(), typ, payload); err != nil {
		s.t.Fatal(err)
	}
	return st
}

// Do sends a request and returns the complete answer. A nil body sends no DATA.
func (s *Server) Do(ctx context.Context, r Request, body io.Reader) (*Response, error) {
	s.t.Helper()
	st := s.Open(r)
	defer st.Close()
	sent := make(chan error, 1)
	go func() { sent <- Upload(ctx, st, body) }()
	resp, err := Read(ctx, st)
	if err != nil {
		return nil, err
	}
	st.Close()
	<-sent
	return resp, nil
}

// Upload sends body and FIN.
func Upload(ctx context.Context, st *wire.Stream, body io.Reader) error {
	buf := make([]byte, 64<<10)
	for body != nil {
		n, err := body.Read(buf)
		if n > 0 {
			if err := st.Send(ctx, wire.TypeData, buf[:n]); err != nil {
				return err
			}
		}
		if err != nil {
			break
		}
	}
	return st.Send(ctx, wire.TypeFin, nil)
}

// Read reads a complete answer.
func Read(ctx context.Context, st *wire.Stream) (*Response, error) {
	resp, err := Head(ctx, st)
	if err != nil {
		return nil, err
	}
	var body bytes.Buffer
	for {
		f, err := st.Recv(ctx)
		if err != nil {
			return nil, err
		}
		if f.Type == wire.TypeFin {
			resp.Body = body.Bytes()
			return resp, nil
		}
		body.Write(f.Payload)
	}
}

// Head reads the opening frame of an answer.
func Head(ctx context.Context, st *wire.Stream) (*Response, error) {
	f, err := st.Recv(ctx)
	if err != nil {
		return nil, err
	}
	var head struct {
		Status  int
		Headers map[string]any
	}
	if err := json.Unmarshal(f.Payload, &head); err != nil {
		return nil, fmt.Errorf("opening frame of type %d: %w", f.Type, err)
	}
	resp := &Response{Status: head.Status, Headers: map[string][]string{}}
	for name, value := range head.Headers {
		switch v := value.(type) {
		case string:
			resp.Headers[name] = []string{v}
		case []any:
			for _, one := range v {
				resp.Headers[name] = append(resp.Headers[name], one.(string))
			}
		default:
			return nil, fmt.Errorf("header %s: %T", name, value)
		}
	}
	return resp, nil
}
