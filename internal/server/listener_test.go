package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/dualauth"
	"github.com/okbrainhq/okproxy/internal/wire"
	"github.com/okbrainhq/okproxy/internal/wire/wiretest"
)

func TestInitAnswer(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ca := s.withLegacy()
	old, _ := ca.client(nil, "old.example.test")
	s.start()
	id := s.Client("a", other, domain)
	s.waitFor(id)

	c := s.connect(id, nil, func(o *connectOptions) { o.credit = wire.DefaultCredit })
	want := wire.ServerInit{
		Version: 2, Capability: "session-bound-no-wrap-v2", ClientSession: c.nonce, ServerSession: c.ack.ServerSession,
		MaxFrameSize: 1048576, MaxConcurrentStreams: 100, Domains: []string{domain, other}, Credit: wire.DefaultCredit,
	}
	if got := c.ack; !wire.ValidNonce(got.ServerSession) || !slices.Equal(got.Domains, want.Domains) {
		t.Errorf("answer = %+v, want %+v", got, want)
	} else if got.Domains, want.Domains = nil, nil; got.Version != want.Version || got.Capability != want.Capability ||
		got.ClientSession != want.ClientSession || got.MaxFrameSize != want.MaxFrameSize ||
		got.MaxConcurrentStreams != want.MaxConcurrentStreams || got.Credit != want.Credit {
		t.Errorf("answer = %+v, want %+v", got, want)
	}
	// A legacy client gets no credit, even if it asks.
	l := s.mustLegacy(ca, old, nil, func(o *connectOptions) { o.credit = wire.DefaultCredit })
	if l.ack.Credit != 0 || !slices.Equal(l.ack.Domains, []string{"old.example.test"}) {
		t.Errorf("legacy answer = %+v", l.ack)
	}
	answer := async(s.browser(false), "GET", "http://old.example.test/", nil)
	x := l.next()
	if got := x.open.ClientSerial; got != "03" { // hex, as Node reports it
		t.Errorf("clientSerial = %q", got)
	}
	x.reply(200, "")
	if r := <-answer; r.err != nil || r.StatusCode != 200 {
		t.Error(r)
	}
}

// parse runs parseInit on JSON text.
func parse(c *credential, text string) (*clientInit, error) {
	return parseInit(wire.Frame{Type: wire.TypeInit, Payload: []byte(text)}, c)
}

func TestParseInit(t *testing.T) {
	c := &credential{key: "legacy:26", serial: "1A"}
	nonce := strings.Repeat("0123456789abcdef", 4)
	const head = `{"version":2,"capability":"session-bound-no-wrap-v2","clientSession":"`
	long := strings.Repeat("a", 50) + "."
	var many []string
	for range 33 {
		many = append(many, `"`+strings.Repeat("x", len(many)+1)+`.example.test"`)
	}
	for _, tt := range []struct {
		fields string
		ok     bool
	}{
		{``, true},
		{`,"interface":"en0","maxFrameSize":1048576,"domains":[]`, true},
		{`,"interface":"en0#12"`, true},
		{`,"interface":"` + strings.Repeat("a", 64) + `"`, true},
		{`,"interface":"` + strings.Repeat("a", 65) + `"`, false},
		{`,"interface":""`, false},
		{`,"interface":"#1"`, false},
		{`,"interface":"a b"`, false},
		{`,"interface":"a\n"`, false},
		{`,"interface":1`, false},
		{`,"interface":null`, false},
		{`,"maxFrameSize":1024`, true},
		{`,"maxFrameSize":10485760`, true},
		{`,"maxFrameSize":1023`, false},
		{`,"maxFrameSize":10485761`, false},
		{`,"maxFrameSize":"1048576"`, false},
		{`,"maxFrameSize":null`, false},
		{`,"domains":["A.example.test."]`, true},
		{`,"domains":["a.example.test","A.example.test"]`, false},
		{`,"domains":["*.example.test"]`, false},
		{`,"domains":["localhost"]`, false},
		{`,"domains":[""]`, false},
		{`,"domains":[1]`, false},
		{`,"domains":"a.example.test"`, false},
		{`,"domains":null`, false},
		{`,"domains":["` + strings.Repeat(long, 5) + `test"]`, false},
		{`,"domains":[` + strings.Join(many[:32], ",") + `]`, true},
		{`,"domains":[` + strings.Join(many, ",") + `]`, false},
		{`,"future":{"a":1}`, true},
	} {
		init, err := parse(c, head+nonce+`"`+tt.fields+`}`)
		if (err == nil) != tt.ok {
			t.Errorf("INIT with %s: %v", tt.fields, err)
		}
		if err == nil && !strings.Contains(tt.fields, "interface") && !strings.HasPrefix(init.lane, "conn-1A-") {
			t.Errorf("INIT with %s: lane name %q", tt.fields, init.lane)
		}
	}
	for _, text := range []string{
		``, `null`, `[]`, `{}`, `{"version":2`,
		strings.Replace(head, "2", "1", 1) + nonce + `"}`,
		strings.Replace(head, "2", `"2"`, 1) + nonce + `"}`,
		strings.Replace(head, "wrap-v2", "wrap-v3", 1) + nonce + `"}`,
		head + strings.ToUpper(nonce) + `"}`, head + nonce[1:] + `"}`, head + nonce + `0"}`, head + `"}`,
	} {
		if _, err := parse(c, text); err == nil {
			t.Errorf("INIT %s was accepted", text)
		}
	}
	for _, f := range []wire.Frame{
		{Type: wire.TypeInit, Stream: 1}, {Type: wire.TypeInit, Seq: 1}, {Type: wire.TypePing}, {Type: wire.TypeHeaders, Stream: 1, Seq: 1},
	} {
		f.Payload = []byte(head + nonce + `"}`)
		if _, err := parseInit(f, c); err == nil {
			t.Errorf("frame %+v was accepted as INIT", f)
		}
	}
	// Credit counts only if it is valid, and never for a legacy client.
	dual := &credential{serial: "00", peer: &dualauth.Peer{}}
	for text, want := range map[string]int{"1048576": 1 << 20, "1": 0, "1048576.5": 0, `"1048576"`: 0, "-1": 0, "1e99": 0, "null": 0} {
		if init, err := parse(dual, head+nonce+`","credit":`+text+`}`); err != nil || init.credit != want {
			t.Errorf("credit %s: %+v, %v", text, init, err)
		}
	}
	if init, err := parse(c, head+nonce+`","credit":1048576}`); err != nil || init.credit != 0 {
		t.Errorf("legacy credit: %+v, %v", init, err)
	}
}

// A bad INIT closes the connection without an answer.
func TestBadInitIsClosedSilently(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain)
	s.start(func(s *Server) { s.listener.initTimeout = 2 * time.Second })
	huge := make([]byte, wire.HeaderSize)
	huge[4] = wire.TypeInit
	binary.BigEndian.PutUint32(huge[9:], wire.MaxPayload+1)
	for name, send := range map[string][]byte{
		"PING first": wire.EncodeFrame(wire.Frame{Type: wire.TypePing}),
		"bad JSON":   wire.EncodeFrame(wire.Frame{Type: wire.TypeInit, Payload: []byte("{")}),
		"oversized":  huge,
		"HTTP":       []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
		"nothing":    nil,
	} {
		start := time.Now()
		lane := s.dial(id)
		lane.Conn.Write(send)
		if f, err := lane.Next(soon); err == nil {
			t.Errorf("%s: got %+v", name, f)
		}
		if name == "nothing" && time.Since(start) < 2*time.Second {
			t.Errorf("closed without waiting for INIT")
		}
	}
	// The server lives on.
	s.connect(id, hi)
	s.want(domain, "/", 200, "hi")
}

func TestRefusals(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain, other)
	revoked := s.Client("b", "b.example.test")
	s.Revoke(revoked)
	unlisted, err := s.CA.IssueClient("d", s.ServerAddr, []string{"d.example.test"}, s.Pins(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	expired := s.ClientUntil(time.Now().Add(12*time.Second), "c", "c.example.test")
	s.start(func(s *Server) { s.listener.initTimeout = time.Minute })
	lane := s.dial(expired) // still valid during the handshake
	try := func(lane *wiretest.Conn, init map[string]any) string {
		t.Helper()
		r, err := hello(lane, init)
		if err != nil {
			t.Fatal(err)
		}
		// Refused means closed. An accepted lane stays open.
		if r.Error != "" {
			if f, err := lane.Next(soon); err != io.EOF {
				t.Errorf("after %q: %+v, %v", r.Error, f, err)
			}
		}
		return r.Error
	}

	if got := try(s.dial(revoked), helloInit(wire.NewNonce(), "x")); got != refusedRevoked {
		t.Errorf("revoked: %q", got)
	}
	time.Sleep(time.Until(expired.NotAfter.Add(50 * time.Millisecond)))
	if got := try(lane, helloInit(wire.NewNonce(), "x")); got != refusedExpired {
		t.Errorf("expired: %q", got)
	}
	// An unknown client learns nothing: the connection ends before any answer.
	if lane, err := s.tryDial(unlisted); err == nil {
		if r, err := hello(lane, helloInit(wire.NewNonce(), "x")); err == nil {
			t.Errorf("unlisted: %+v", r)
		}
	}
	if got := try(s.dial(id), helloInit(wire.NewNonce(), "x", "foreign.example.test")); got != refusedUnknown {
		t.Errorf("foreign domain: %q", got)
	}
	if n := len(s.status().Sessions); n != 0 {
		t.Errorf("%d sessions after refusals", n)
	}

	// The answer arrives even if the client is already sending more. Closing with
	// unread input would reset the connection.
	for range 10 {
		lane := s.dial(revoked)
		lane.Send(jsonFrame(wire.TypeInit, 0, 0, helloInit(wire.NewNonce(), "x")))
		for range 20 {
			lane.Send(wire.Frame{Type: wire.TypeData, Stream: 1, Seq: 1, Payload: make([]byte, 10000)})
		}
		time.Sleep(20 * time.Millisecond)
		var r initReply
		if err := readInit(lane, &r); err != nil || r.Error != refusedRevoked {
			t.Fatal(r, err)
		}
	}

	// Lanes of one session must agree with each other.
	nonce := wire.NewNonce()
	if got := try(s.dial(id), helloInit(nonce, "x", domain)); got != "" {
		t.Fatalf("refused: %q", got)
	}
	for name, init := range map[string]map[string]any{
		"same lane name": helloInit(nonce, "x", domain),
		"other domains":  helloInit(nonce, "y", domain, other),
	} {
		if got := try(s.dial(id), init); got != refusedSessionActive {
			t.Errorf("%s: %q", name, got)
		}
	}
	withCredit := helloInit(nonce, "y", domain)
	withCredit["credit"] = wire.DefaultCredit
	if got := try(s.dial(id), withCredit); got != refusedSessionActive {
		t.Errorf("other credit: %q", got)
	}
	if got := try(s.dial(id), helloInit(nonce, "y", domain)); got != "" {
		t.Errorf("second lane: %q", got)
	}
	if e := s.session(id); e == nil || len(e.Lanes) != 2 || !slices.Equal(e.Domains, []string{domain}) {
		t.Errorf("session: %+v", e)
	}
	s.want(other, "/", 502, "Tunnel client not connected for "+other)
}

func TestLaneLimit(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain)
	s.start(func(s *Server) { s.listener.initTimeout = time.Minute })
	nonce := wire.NewNonce()
	if r, err := hello(s.dial(id), helloInit(nonce, "first")); err != nil || r.Error != "" {
		t.Fatal(r, err)
	}
	// Connections that wait for INIT count too.
	waiting := make([]*wiretest.Conn, wire.MaxLanes-1)
	var wg sync.WaitGroup
	for i := range waiting {
		wg.Go(func() {
			lane, err := s.tryDial(id)
			if err != nil {
				t.Error(err)
			}
			waiting[i] = lane
		})
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	s.eventually("all reserved", func() bool {
		s.server.hub.mu.Lock()
		defer s.server.hub.mu.Unlock()
		return s.server.hub.pending[dualKey(id.Serial)] == len(waiting)
	})
	var r initReply
	if err := readInit(s.dial(id), &r); err != nil || r.Error != refusedLimit {
		t.Fatalf("connection 65: %+v, %v", r, err)
	}
	for i, lane := range waiting {
		if r, err := hello(lane, helloInit(nonce, "lane"+big.NewInt(int64(i)).String())); err != nil || r.Error != "" {
			t.Fatalf("lane %d: %+v, %v", i+2, r, err)
		}
	}
	if e := s.session(id); e == nil || len(e.Lanes) != wire.MaxLanes {
		t.Fatalf("session: %+v", e)
	}
	if err := readInit(s.dial(id), &r); err != nil || r.Error != refusedLimit {
		t.Fatalf("lane 65: %+v, %v", r, err)
	}
}

// readInit reads an answer that comes without asking.
func readInit(lane *wiretest.Conn, r *initReply) error {
	*r = initReply{}
	f, err := lane.Next(soon)
	if err != nil {
		return err
	}
	return jsonInto(f.Payload, r)
}

func TestUnauthenticatedLimits(t *testing.T) {
	var g gate
	enter := func(ip string) func() {
		leave, ok := g.enter(&net.TCPAddr{IP: net.ParseIP(ip), Port: 1})
		if !ok {
			return nil
		}
		return leave
	}
	var leaves []func()
	for i := range maxPerSource {
		leave := enter("192.0.2.1")
		if leave == nil {
			t.Fatal("refused at", i)
		}
		leaves = append(leaves, leave)
	}
	if enter("192.0.2.1") != nil || enter("::ffff:192.0.2.1") != nil {
		t.Fatal("one address got more than its share")
	}
	leaves[0]()
	leaves[0]() // counts once
	if enter("192.0.2.1") == nil || enter("192.0.2.1") != nil {
		t.Fatal("leaving must free exactly one place")
	}
	// IPv6 addresses of one /64 share a limit.
	for i := range maxPerSource {
		if enter("2001:db8::"+big.NewInt(int64(i)).Text(16)) == nil {
			t.Fatal("refused at", i)
		}
	}
	if enter("2001:db8::ffff") != nil || enter("2001:db8:0:1::1") == nil {
		t.Fatal("IPv6 sources are not grouped by /64")
	}
	// Loopback has no share, but the total holds for everybody.
	n := 0
	for enter("127.0.0.1") != nil {
		n++
	}
	if want := maxUnauthenticated - 2*maxPerSource - 1; n != want {
		t.Fatalf("%d from loopback, want %d", n, want)
	}
}

func TestSilentConnectionsDoNotBlockTheServer(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain)
	s.start()
	var conns []net.Conn
	for range maxUnauthenticated {
		conn, err := net.Dial("tcp", s.tunnel)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conns = append(conns, conn)
	}
	s.eventually("the gate is full", func() bool {
		g := &s.server.listener.gate
		g.mu.Lock()
		defer g.mu.Unlock()
		return g.total == maxUnauthenticated
	})
	if _, err := s.tryDial(id); err == nil {
		t.Fatal("connection 129 was accepted")
	}
	for _, conn := range conns[:5] {
		conn.Close()
	}
	s.eventually("a client gets in", func() bool {
		_, err := s.tryDial(id)
		return err == nil
	})
}

func TestWhoMayConnect(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ca := s.withLegacy()
	cert, _ := ca.client(nil, domain)
	expired, _ := ca.client(func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }, "expired.example.test")
	noDomain, _ := ca.client(nil)
	serverCert, _ := ca.issue(&x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{other}, NotAfter: ca.cert.NotAfter})
	strangerCA := newSite(t).withLegacy()
	stranger, _ := strangerCA.client(nil, domain)
	s.start()

	refused := func(name string, c *tls.Config) {
		t.Helper()
		lane, err := s.tryDialLegacy(c)
		if err != nil {
			return
		}
		if r, err := hello(lane, helloInit(wire.NewNonce(), "x")); err == nil {
			t.Errorf("%s: %+v", name, r)
		}
	}
	change := func(f func(*tls.Config)) *tls.Config {
		c := ca.tlsConfig(cert)
		f(c)
		return c
	}
	refused("no certificate", change(func(c *tls.Config) { c.Certificates = nil }))
	refused("TLS 1.2", change(func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }))
	refused("classical key exchange", change(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} }))
	refused("other ALPN", change(func(c *tls.Config) { c.NextProtos = []string{"h2"} }))
	refused("legacy certificate for a dual client", change(func(c *tls.Config) { c.NextProtos = []string{dualauth.ALPN} }))
	refused("expired", ca.tlsConfig(expired))
	refused("no domain", ca.tlsConfig(noDomain))
	refused("server certificate", ca.tlsConfig(serverCert))
	refused("other CA", ca.tlsConfig(stranger))
	if n := len(s.status().Sessions); n != 0 {
		t.Fatalf("%d sessions", n)
	}
	s.mustLegacy(ca, cert, hi)
	s.want(domain, "/", 200, "hi")

	// Without a legacy directory the same client is refused.
	s2 := newSite(t)
	s2.start()
	if _, err := s2.connectLegacy(ca, cert, hi); err == nil {
		t.Error("legacy client accepted without --legacy-dir")
	}
}

func TestPingPong(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.config.KeepAliveInterval, s.config.KeepAliveTimeout = 50*time.Millisecond, 2*time.Second
	id := s.Client("a", domain)
	s.start()
	lane := s.dial(id)
	if r, err := hello(lane, helloInit(wire.NewNonce(), "x")); err != nil || r.Error != "" {
		t.Fatal(r, err)
	}
	lane.Send(wire.Frame{Type: wire.TypePing})
	pings, pongs := 0, 0
	for pings < 3 || pongs < 1 {
		f, err := lane.Next(soon)
		if err != nil {
			t.Fatal(err)
		}
		if f.Stream != 0 || f.Seq != 0 || len(f.Payload) != 0 {
			t.Fatalf("control frame %+v", f)
		}
		switch f.Type {
		case wire.TypePing:
			pings++
			lane.Send(wire.Frame{Type: wire.TypePong})
		case wire.TypePong:
			pongs++
		}
	}
	if s.session(id) == nil {
		t.Fatal("session ended although every PING was answered")
	}
	// Without answers the session ends.
	start := time.Now()
	for {
		if _, err := lane.Next(soon); err != nil {
			break
		}
	}
	if d := time.Since(start); d < time.Second || d > 2*time.Second+soon {
		t.Errorf("the lane was closed after %v", d)
	}
	s.eventually("no session", func() bool { return s.session(id) == nil })
	s.want(domain, "/", 502, "Tunnel client not connected for "+domain)
}

// Frames that break the protocol end the session, not the server.
func TestMalformedFrames(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain)
	s.start()
	for name, f := range map[string]wire.Frame{
		"second INIT":  jsonFrame(wire.TypeInit, 0, 0, helloInit(wire.NewNonce(), "x")),
		"RESET_SEQ":    {Type: wire.TypeResetSeq},
		"stream 0":     {Type: wire.TypeData},
		"unknown type": {Type: 99, Stream: 1, Seq: 1},
		"huge":         {Type: wire.TypeData, Stream: 1, Seq: 1, Payload: make([]byte, wire.MaxPayload+1)},
	} {
		lane := s.dial(id)
		if r, err := hello(lane, helloInit(wire.NewNonce(), "x")); err != nil || r.Error != "" {
			t.Fatal(name, r, err)
		}
		if name == "unknown type" { // needs a stream
			async(s.browser(false), "GET", s.url("/"), nil)
			if got, err := lane.Next(soon); err != nil || got.Type != wire.TypeHeaders {
				t.Fatal(got, err)
			}
		}
		lane.Send(f)
		for {
			if _, err := lane.Next(soon); err != nil {
				if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "timeout") {
					t.Errorf("%s: the lane stays open", name)
				}
				break
			}
		}
		s.eventually("no session", func() bool { return s.session(id) == nil })
	}
	// Frames for streams that do not exist are ignored, up to a limit.
	lane := s.dial(id)
	if r, err := hello(lane, helloInit(wire.NewNonce(), "x")); err != nil || r.Error != "" {
		t.Fatal(r, err)
	}
	for i := range uint32(200) {
		lane.Send(wire.Frame{Type: wire.TypeData, Stream: 1000 + i, Seq: 1})
	}
	lane.Send(wire.Frame{Type: wire.TypePing})
	if f, err := lane.Next(soon); err != nil || f.Type != wire.TypePong {
		t.Fatal(f, err)
	}
	for i := range uint32(100) {
		lane.Send(wire.Frame{Type: wire.TypeData, Stream: 2000 + i, Seq: 1})
	}
	s.eventually("no session", func() bool { return s.session(id) == nil })
}

// After a network change the client comes back before the server has noticed
// that the old lanes are dead.
func TestStaleSessionIsReplaced(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain)
	s.start()
	silent := s.dial(id)
	if r, err := hello(silent, helloInit(wire.NewNonce(), "x")); err != nil || r.Error != "" {
		t.Fatal(r, err)
	}
	c := s.connect(id, hi)
	s.want(domain, "/", 200, "hi")

	// A living session is not replaced, so two processes with one identity do
	// not push each other out for ever.
	if r, err := hello(s.dial(id), helloInit(wire.NewNonce(), "x")); err != nil || r.Error != refusedSessionActive {
		t.Fatal(r, err)
	}
	if c.session.Err() != nil {
		t.Fatal("the living session ended")
	}
	s.want(domain, "/", 200, "hi")
}
