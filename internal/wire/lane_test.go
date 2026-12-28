package wire_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/okbrainhq/okproxy/internal/wire"
	"github.com/okbrainhq/okproxy/internal/wire/wiretest"
)

func TestAddLane(t *testing.T) {
	s, _ := solo(t, wire.RoleServer, wire.Limits{}, 1)
	near, far := wiretest.Pair(t)
	if err := s.AddLane(wire.NewLane("lane0", near)); err != wire.ErrLaneExists {
		t.Fatalf("second lane0: %v", err)
	}
	// A refused connection is still open, so the server can say why.
	near.Send(frame(wire.TypeInit, 0, `{"error":"limit"}`))
	next(t, far)
	for i := 1; i < wire.MaxLanes; i++ {
		addRaw(t, s, fmt.Sprint("lane", i))
	}
	if err := s.AddLane(wire.NewLane("one more", near)); err != wire.ErrLaneLimit {
		t.Fatalf("lane 65: %v", err)
	}
	wantAlive(t, s)
}

func TestPrefaceComesFirst(t *testing.T) {
	s, _ := solo(t, wire.RoleServer, wire.Limits{}, 1)
	near, far := wiretest.Pair(t)
	lane := wire.NewLane("a", near)
	ack := wire.Frame{Type: wire.TypeInit, Payload: []byte("{}")}
	lane.Preface = wire.EncodeFrame(ack)
	if err := s.AddLane(lane); err != nil {
		t.Fatal(err)
	}
	lane.Ping()
	send(t, open(t, s, false), headers, "")
	equalFrame(t, next(t, far), ack)
	equalFrame(t, next(t, far), wire.Frame{Type: wire.TypePing})
	equalFrame(t, next(t, far), frame(headers, 1, ""))
}

func TestAnyLostLaneFailsTheSession(t *testing.T) {
	for lost := range 3 {
		s, raw := solo(t, wire.RoleServer, wire.Limits{}, 3)
		st := open(t, s, true) // pinned to lane 0
		send(t, st, headers, "")
		raw[lost].Close()
		wantFailed(t, s, "transport-lane-lost")
		if _, err := st.Recv(t.Context()); err != s.Err() {
			t.Fatal(err)
		}
		for _, lane := range raw {
			if lane != raw[lost] {
				for {
					if _, err := lane.Next(10 * time.Second); err != nil {
						var timeout net.Error
						if errors.As(err, &timeout) && timeout.Timeout() {
							t.Fatal("a sibling lane is still open")
						}
						break
					}
				}
			}
		}
	}
}

func TestBroadcastAndSingleFlow(t *testing.T) {
	s, raw := solo(t, wire.RoleServer, wire.Limits{}, 3)
	all := open(t, s, false)
	send(t, all, headers, "")
	send(t, all, data, "x")
	for _, lane := range raw {
		equalFrame(t, next(t, lane), frame(headers, 1, ""))
		equalFrame(t, next(t, lane), frame(data, 2, "x"))
	}
	// Single-flow streams spread over the lanes and stay where they are.
	var pinned []*wire.Stream
	for i := range 6 {
		st := open(t, s, true)
		pinned = append(pinned, st)
		send(t, st, headers, "")
		send(t, st, data, "")
		for n, typ := range []byte{headers, data} {
			equalFrame(t, next(t, raw[i%3]), on(st.ID(), typ, uint32(n+1), ""))
		}
	}
	// The next one goes where streams have ended, not where the cursor is.
	pinned[1].Close()
	pinned[4].Close()
	for range 2 {
		st := open(t, s, true)
		send(t, st, headers, "")
		equalFrame(t, next(t, raw[1]), on(st.ID(), headers, 1, ""))
	}
	pinned[0].Abort("x")
	equalFrame(t, next(t, raw[0]), on(pinned[0].ID(), failure, 0, "x"))
	for _, lane := range raw {
		quiet(t, lane)
	}
}

func TestClientSingleFlow(t *testing.T) {
	c, raw := solo(t, wire.RoleClient, wire.Limits{}, 2)
	raw[1].Send(frame(headers, 1, ""), on(2, headers, 1, ""))
	a, b := accept(t, c), accept(t, c)
	a.SetSingleFlow(true)
	b.SetSingleFlow(true)
	send(t, a, headers, "")
	send(t, b, headers, "")
	equalFrame(t, next(t, raw[0]), frame(headers, 1, ""))
	equalFrame(t, next(t, raw[1]), on(2, headers, 1, ""))
	a.SetSingleFlow(false)
	send(t, a, data, "")
	equalFrame(t, next(t, raw[0]), frame(data, 2, ""))
	equalFrame(t, next(t, raw[1]), frame(data, 2, ""))
}

// A stream on all lanes goes on while any lane has room; a pinned stream waits
// for its own lane; new pinned streams avoid the congested lane.
func TestOneCongestedLane(t *testing.T) {
	s, raw := solo(t, wire.RoleServer, wire.Limits{}, 0)
	var near []*wiretest.Conn
	for i := range 2 {
		a, b := wiretest.Pair(t)
		if err := s.AddLane(wire.NewLane(fmt.Sprint(i), a)); err != nil {
			t.Fatal(err)
		}
		near, raw = append(near, a), append(raw, b)
	}
	go io.Copy(io.Discard, raw[1])
	near[0].StallWrites(true)
	pinned := open(t, s, true) // on lane 0
	send(t, pinned, headers, "")
	send(t, pinned, data, string(pattern(wire.SoftMark)))

	all := open(t, s, false)
	send(t, all, headers, "")
	for range 20 {
		send(t, all, data, string(pattern(64<<10)))
	}
	for range 3 {
		st := open(t, s, true) // would alternate otherwise
		send(t, st, headers, "")
		send(t, st, data, string(pattern(wire.SoftMark)))
		send(t, st, fin, "")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if err := pinned.Send(ctx, data, nil); err != context.DeadlineExceeded {
		t.Fatalf("pinned stream on a stalled lane: %v", err)
	}
	wantAlive(t, s)
	go io.Copy(io.Discard, raw[0])
	near[0].StallWrites(false)
	send(t, pinned, data, "")
	eventually(t, "empty queues", func() bool { l := s.Lanes(); return l[0].Queued+l[1].Queued == 0 })
}

func TestLaneQueueLimit(t *testing.T) {
	s := newSession(t, wire.RoleServer, wire.Limits{MaxLaneBytes: 1000})
	near, _ := wiretest.Pair(t)
	near.StallWrites(true)
	if err := s.AddLane(wire.NewLane("a", near)); err != nil {
		t.Fatal(err)
	}
	st := open(t, s, false)
	send(t, st, headers, string(pattern(900)))
	wantAlive(t, s)
	st.Abort(string(pattern(100))) // an ERROR does not wait for room
	wantFailed(t, s, "lane-buffer-limit")
}

// A lane that falls behind slows a stream that uses all lanes down before it
// fails the session. Streams on other lanes do not notice.
func TestSlowestLane(t *testing.T) {
	s, raw := solo(t, wire.RoleServer, wire.Limits{}, 1)
	go io.Copy(io.Discard, raw[0])
	near, far := wiretest.Pair(t)
	near.StallWrites(true)
	if err := s.AddLane(wire.NewLane("slow", near)); err != nil {
		t.Fatal(err)
	}
	st := open(t, s, false)
	sent := make(chan error, 1)
	const frames, size = 200, 64 << 10
	go func() {
		err := st.Send(context.Background(), headers, nil)
		for range frames {
			if err == nil {
				err = st.Send(context.Background(), data, pattern(size))
			}
		}
		sent <- err
	}()
	eventually(t, "a blocked sender", func() bool {
		_, _, waiting := s.Held()
		return waiting == 1 && s.Lanes()[1].Queued > 2<<20
	})
	if q := s.Lanes()[1].Queued; q > 2<<20+size+wire.HeaderSize {
		t.Fatalf("%d bytes behind", q)
	}
	pinned := open(t, s, true) // on the good lane
	send(t, pinned, headers, "")
	for range 50 {
		send(t, pinned, data, string(pattern(size)))
	}
	near.StallWrites(false)
	next(t, far)
	for i := range frames {
		if f := next(t, far); f.Stream != st.ID() || f.Seq != uint32(i+2) {
			t.Fatalf("got %s", describe(f))
		}
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	wantAlive(t, s)
}

// Before the client has answered, frames must not take a lane that never
// carried the opening frame: there they could arrive first.
func TestLateLane(t *testing.T) {
	s, raw := solo(t, wire.RoleServer, wire.Limits{}, 1)
	st, flow := open(t, s, false), open(t, s, false)
	send(t, st, headers, "")
	send(t, flow, headers, "")
	late := addRaw(t, s, "late")
	send(t, st, data, "early")
	flow.SetSingleFlow(true)
	send(t, flow, data, "early")
	quiet(t, late)
	raw[0].Send(frame(headers, 1, ""))
	recv(t, st, headers)
	send(t, st, data, "now")
	equalFrame(t, next(t, late), frame(data, 3, "now"))
	fresh := open(t, s, false)
	send(t, fresh, headers, "")
	equalFrame(t, next(t, late), on(3, headers, 1, ""))
}

// A lane that joins while a stream waits for room helps at once.
func TestNewLaneWakesSenders(t *testing.T) {
	c := newSession(t, wire.RoleClient, wire.Limits{})
	near, far := wiretest.Pair(t)
	near.StallWrites(true)
	if err := c.AddLane(wire.NewLane("stuck", near)); err != nil {
		t.Fatal(err)
	}
	far.Send(frame(headers, 1, ""))
	st := accept(t, c)
	send(t, st, headers, "")
	send(t, st, data, string(pattern(wire.SoftMark)))
	sent := make(chan error, 1)
	go func() { sent <- st.Send(context.Background(), data, []byte("x")) }()
	eventually(t, "a blocked sender", func() bool { _, _, waiting := c.Held(); return waiting == 1 })
	late := addRaw(t, c, "late")
	equalFrame(t, next(t, late), frame(data, 3, "x"))
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
}

func TestPing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSession(t, wire.RoleServer, wire.Limits{})
		near, far := wiretest.Pipe(t)
		lane := wire.NewLane("a", near)
		if err := s.AddLane(lane); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if l := s.Lanes()[0]; l.Name != "a" || !l.Since.Equal(start) || !l.LastPong.Equal(start) || l.RTT != 0 || l.Queued != 0 {
			t.Fatalf("new lane %+v", l)
		}
		for _, rtt := range []time.Duration{70 * time.Millisecond, 20 * time.Millisecond} {
			lane.Ping()
			equalFrame(t, next(t, far), wire.Frame{Type: wire.TypePing})
			time.Sleep(rtt)
			far.Send(wire.Frame{Type: wire.TypePong})
			synctest.Wait()
			if l := s.Lanes()[0]; l.RTT != rtt || time.Since(l.LastPong) != 0 {
				t.Fatalf("after the PONG %+v", l)
			}
		}
		// Answers are bounded if the peer does not read them.
		for range 1000 {
			far.Send(wire.Frame{Type: wire.TypePing})
		}
		synctest.Wait()
		if q := s.Lanes()[0].Queued; q > 40*wire.HeaderSize {
			t.Fatalf("%d bytes of PONGs queued", q)
		}
		equalFrame(t, next(t, far), wire.Frame{Type: wire.TypePong})
		wantAlive(t, s)
	})
}

// Keep-alives and credit pass bulk data that is waiting in the queue.
func TestControlPassesData(t *testing.T) {
	s := newSession(t, wire.RoleServer, wire.Limits{Credit: wire.DefaultCredit})
	near, far := wiretest.Pair(t)
	near.StallWrites(true)
	lane := wire.NewLane("a", near)
	if err := s.AddLane(lane); err != nil {
		t.Fatal(err)
	}
	st := open(t, s, false)
	send(t, st, headers, "")
	eventually(t, "the writer to be busy", func() bool { return s.Lanes()[0].Queued > 0 })
	time.Sleep(10 * time.Millisecond)
	for range 4 {
		send(t, st, data, string(pattern(64<<10-1)))
	}
	far.Send(wire.Frame{Type: wire.TypePing}, frame(headers, 1, ""), frame(data, 2, string(pattern(wire.DefaultCredit/4))))
	recv(t, st, headers)
	recv(t, st, data)
	lane.Ping()
	if q := s.Lanes()[0].Queued; q != 4*(64<<10-1)+8*wire.HeaderSize+8 {
		t.Fatalf("%d bytes queued", q)
	}
	near.StallWrites(false)
	for _, want := range []byte{headers, wire.TypePong, wire.TypePing, wire.TypeWindow, data} {
		if f := next(t, far); f.Type != want {
			t.Fatalf("got %s, want type %d", describe(f), want)
		}
	}
}

// The defaults of section 10, on a fake clock.
func TestLaneTimeouts(t *testing.T) {
	tests := []struct {
		name  string
		role  wire.Role
		write bool // the lane blocks on write, otherwise it is silent
		after time.Duration
	}{
		{"client write", wire.RoleClient, true, 8 * time.Second},
		{"server write", wire.RoleServer, true, 25 * time.Second},
		{"client read", wire.RoleClient, false, 35 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newSession(t, tt.role, wire.Limits{})
				near, far := wiretest.Pipe(t)
				lane := wire.NewLane("a", near)
				if err := s.AddLane(lane); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if tt.write {
					lane.Ping() // nobody reads
				} else {
					time.Sleep(30 * time.Second)
					far.Send(on(wire.MaxStreamID+1, data, 1, "")) // any frame counts
				}
				time.Sleep(tt.after - time.Millisecond)
				wantAlive(t, s)
				time.Sleep(2 * time.Millisecond)
				wantFailed(t, s, "transport-lane-lost")
			})
		})
	}
	synctest.Test(t, func(t *testing.T) { // the server relies on PONGs instead
		s := newSession(t, wire.RoleServer, wire.Limits{})
		near, _ := wiretest.Pipe(t)
		if err := s.AddLane(wire.NewLane("a", near)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour)
		wantAlive(t, s)
	})
}

// Faulty lanes under real sessions: the bodies must be identical, or the
// session must fail.
func TestDisturbedLanes(t *testing.T) {
	body := pattern(2 << 20)
	for _, credit := range []int{0, wire.DefaultCredit} {
		l := wire.Limits{Credit: credit}
		run := func(t *testing.T, s, c *wire.Session) {
			t.Helper()
			var wg sync.WaitGroup
			for i := range 6 {
				wg.Go(func() {
					got, err := exchange(limited(t), s, i%2 == 0, body, 10_000)
					if err != nil || !bytes.Equal(got, body) {
						t.Errorf("stream %d: %d of %d bytes, %v", i, len(got), len(body), err)
					}
				})
			}
			wg.Wait()
			if t.Failed() {
				t.Fatalf("server: %v, client: %v", s.Err(), c.Err())
			}
		}
		t.Run(fmt.Sprint("copies and disorder, credit ", credit), func(t *testing.T) {
			s, c, sl, cl := link(t, 2, l, l)
			for i := range 2 {
				sl[i].SetRule(wiretest.Shuffle(5, uint64(i)))
				cl[i].SetRule(wiretest.Shuffle(5, uint64(10+i)))
			}
			go echo(c)
			run(t, s, c)
			sl[1].SetRule(wiretest.Duplicate())
			cl[1].SetRule(wiretest.Duplicate())
			run(t, s, c)
		})
		t.Run(fmt.Sprint("unequal delay, credit ", credit), func(t *testing.T) {
			s, c, sl, cl := link(t, 2, l, l)
			sl[0].SetDelay(20 * time.Millisecond)
			cl[1].SetDelay(5 * time.Millisecond)
			go echo(c)
			run(t, s, c)
		})
	}
	t.Run("loss on one lane is covered by the other", func(t *testing.T) {
		s, c, sl, _ := link(t, 2, wire.Limits{}, wire.Limits{})
		sl[0].SetRule(wiretest.Drop(func(f wire.Frame) bool { return f.Type == data }))
		go echo(c)
		got, err := exchange(limited(t), s, false, body, 10_000)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("%d of %d bytes, %v", len(got), len(body), err)
		}
	})
	t.Run("loss of the only copy", func(t *testing.T) {
		s, c, _, cl := link(t, 1, wire.Limits{}, wire.Limits{})
		cl[0].SetRule(wiretest.Drop(func(f wire.Frame) bool { return f.Type == data && f.Seq == 3 }))
		go echo(c)
		got, err := exchange(limited(t), s, false, pattern(50_000), 10_000)
		if err == nil {
			t.Fatalf("a response with a hole ended normally, %d bytes", len(got))
		}
		wantFailed(t, s, "ordering-gap-timeout")
	})
}

// Session failure must not wait for a TLS close alert on a stuck connection.
func TestTLSLanes(t *testing.T) {
	noLeaks(t)
	a, b := tlsPair(t)
	l := wire.Limits{Credit: wire.DefaultCredit}
	s, c := newSession(t, wire.RoleServer, l), newSession(t, wire.RoleClient, l)
	join(t, s, c, "a", a, b)
	go echo(c)
	body := pattern(3 << 20)
	if got, err := exchange(limited(t), s, false, body, 64<<10); err != nil || !bytes.Equal(got, body) {
		t.Fatalf("%d bytes, %v", len(got), err)
	}
	a.NetConn().(*wiretest.Conn).StallWrites(true)
	st := open(t, s, false)
	send(t, st, headers, "")
	eventually(t, "the writer to be stuck", func() bool { return s.Lanes()[0].Queued > 0 })
	start := time.Now()
	s.Fail("evicted")
	s.Wait()
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("teardown took %v", took)
	}
	wantFailed(t, c, "transport-lane-lost")
}

func tlsPair(t testing.TB) (server, client *tls.Conn) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	a, b := wiretest.Pair(t)
	server = tls.Server(a, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	client = tls.Client(b, &tls.Config{RootCAs: roots, ServerName: "localhost"})
	done := make(chan error, 1)
	go func() { done <- server.Handshake() }()
	if err := errors.Join(client.Handshake(), <-done); err != nil {
		t.Fatal(err)
	}
	return server, client
}
