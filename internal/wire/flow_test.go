package wire_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/okbrainhq/okproxy/internal/wire"
	"github.com/okbrainhq/okproxy/internal/wire/wiretest"
)

// healthy checks that other streams and keep-alives still work.
func healthy(t *testing.T, s, c *wire.Session, lane *wire.Lane) {
	t.Helper()
	body := pattern(300_000)
	got, err := exchange(limited(t), s, false, body, 64<<10)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("another stream: %d of %d bytes, %v", len(got), len(body), err)
	}
	before := lastPong(s)
	lane.Ping()
	eventually(t, "PONG", func() bool { return lastPong(s).After(before) })
	wantAlive(t, s)
	wantAlive(t, c)
}

func lastPong(s *wire.Session) time.Time {
	var last time.Time
	for _, l := range s.Lanes() {
		last = l.LastPong
	}
	return last
}

// slowConsumer links two sessions whose server never reads the first stream,
// and sends size bytes on it from the client.
func slowConsumer(t *testing.T, credit, size int) (s, c *wire.Session, lane *wire.Lane, slow *wire.Stream, sent chan error) {
	l := wire.Limits{Credit: credit}
	s, c = newSession(t, wire.RoleServer, l), newSession(t, wire.RoleClient, l)
	a, b := wiretest.Pair(t)
	lane = wire.NewLane("a", a)
	if err := s.AddLane(lane); err != nil {
		t.Fatal(err)
	}
	if err := c.AddLane(wire.NewLane("a", b)); err != nil {
		t.Fatal(err)
	}
	slow = open(t, s, false)
	send(t, slow, headers, "{}")
	peer := accept(t, c)
	go echo(c)
	sent = make(chan error, 1)
	go func() {
		ctx := context.Background()
		body := pattern(size)
		err := peer.Send(ctx, headers, []byte("{}"))
		for at := 0; err == nil && at < size; at += 64 << 10 {
			err = peer.Send(ctx, data, body[at:min(size, at+64<<10)])
		}
		sent <- err
	}()
	return s, c, lane, slow, sent
}

// Without credit a consumer that is 4 MiB behind loses its stream. In Node the
// whole session went down.
func TestOverflowAbortsOneStream(t *testing.T) {
	s, c, lane, slow, sent := slowConsumer(t, 0, 64<<20)
	if err := <-sent; err != (wire.ErrStreamAborted{Msg: "flow-buffer-limit"}) {
		t.Fatalf("sender: %v", err)
	}
	if _, err := slow.Recv(t.Context()); err != (wire.ErrStreamAborted{Msg: "flow-buffer-limit"}) {
		t.Fatalf("consumer: %v", err)
	}
	healthy(t, s, c, lane)
	if _, held, _ := s.Held(); held != 0 {
		t.Fatalf("%d bytes still held", held)
	}
}

// The same with many small frames: 512 is the limit.
func TestFrameCountOverflow(t *testing.T) {
	s, raw := solo(t, wire.RoleServer, wire.Limits{}, 1)
	st, other := open(t, s, false), open(t, s, false)
	send(t, st, headers, "")
	next(t, raw[0])
	raw[0].Send(frame(headers, 1, ""))
	for i := range 511 {
		raw[0].Send(frame(data, uint32(i+2), "x"))
	}
	raw[0].Send(on(2, headers, 1, ""))
	recv(t, other, headers)
	if _, held, _ := s.Held(); held != 13+511*14 {
		t.Fatalf("%d bytes held", held)
	}
	raw[0].Send(frame(data, 513, "x"), frame(data, 514, "ignored"), on(2, data, 2, ""))
	equalFrame(t, next(t, raw[0]), frame(failure, 0, "flow-buffer-limit"))
	wantAborted(t, st, "flow-buffer-limit")
	recv(t, other, data)
	wantAlive(t, s)
}

// The session budget is shared. The stream that filled it goes, not the one
// that happens to need the last bytes.
func TestSessionBudget(t *testing.T) {
	s, raw := solo(t, wire.RoleServer, wire.Limits{MaxSessionBytes: 1000}, 1)
	hog, small, fresh := open(t, s, false), open(t, s, false), open(t, s, false)
	for _, st := range []*wire.Stream{hog, small, fresh} {
		send(t, st, headers, "")
		next(t, raw[0])
	}
	raw[0].Send(on(1, headers, 1, ""), on(1, data, 3, string(pattern(700))), // held for reordering, counts as well
		on(2, headers, 1, string(pattern(100))), on(3, headers, 1, string(pattern(300))))
	equalFrame(t, next(t, raw[0]), on(1, failure, 0, "flow-buffer-limit"))
	recv(t, small, headers)
	recv(t, fresh, headers)
	wantAborted(t, hog, "flow-buffer-limit")
	wantAlive(t, s)
	if _, held, _ := s.Held(); held != 0 {
		t.Fatalf("%d bytes held", held)
	}
}

// A stream is stalled after 10 s without a Recv, however slow the consumer was
// before. With credit there is no such rule.
func TestStall(t *testing.T) {
	for _, credit := range []int{0, wire.DefaultCredit} {
		t.Run(fmt.Sprint("credit ", credit), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newSession(t, wire.RoleServer, wire.Limits{Credit: credit})
				near, far := wiretest.Pipe(t)
				if err := s.AddLane(wire.NewLane("a", near)); err != nil {
					t.Fatal(err)
				}
				st, other := open(t, s, false), open(t, s, false)
				far.Send(frame(headers, 1, ""), frame(data, 2, "a"), frame(data, 3, "b"), frame(data, 4, "c"), on(2, headers, 1, ""))
				synctest.Wait()
				if _, err := other.Recv(t.Context()); err != nil {
					t.Fatal(err)
				}
				for range 3 { // progress, although the last frame waits 27 s
					time.Sleep(9 * time.Second)
					if _, err := st.Recv(t.Context()); err != nil {
						t.Fatal(err)
					}
				}
				time.Sleep(9 * time.Second)
				if n, _, _ := s.Held(); n != 2 {
					t.Fatal("aborted too early")
				}
				time.Sleep(2 * time.Second)
				_, err := st.Recv(t.Context())
				if credit > 0 && err != nil {
					t.Fatal(err)
				}
				if credit == 0 && err != (wire.ErrStreamAborted{Msg: "flow-control-timeout"}) {
					t.Fatal(err)
				}
				time.Sleep(time.Minute) // an empty inbox is no stall
				if n, _, _ := s.Held(); n != 1+min(credit, 1) {
					t.Fatalf("%d streams", n)
				}
				wantAlive(t, s)
			})
		})
	}
}

// With credit the sender waits for the consumer, and nothing is lost.
func TestCreditWaitsForSlowConsumer(t *testing.T) {
	const size = 8 << 20
	s, c, lane, slow, sent := slowConsumer(t, wire.DefaultCredit, size)
	eventually(t, "a full window", func() bool { _, held, _ := s.Held(); return held >= wire.DefaultCredit })
	healthy(t, s, c, lane)
	select {
	case err := <-sent:
		t.Fatalf("the sender did not wait: %v", err)
	default:
	}
	if _, held, _ := s.Held(); held > wire.DefaultCredit+64<<10+100*wire.HeaderSize {
		t.Fatalf("%d bytes held, more than a window and a frame", held)
	}
	recv(t, slow, headers)
	var got []byte
	for len(got) < size {
		got = append(got, recv(t, slow, data).Payload...)
	}
	if !bytes.Equal(got, pattern(size)) {
		t.Fatal("different bytes")
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
}

// A window of tiny frames must fit in the inbox of 512 frames.
func TestCreditWithTinyFrames(t *testing.T) {
	l := wire.Limits{Credit: wire.DefaultCredit}
	s, c, _, _ := link(t, 1, l, l)
	st := open(t, s, false)
	send(t, st, headers, "")
	peer := accept(t, c)
	const frames = 5000
	sent := make(chan error, 1)
	go func() {
		for i := range frames {
			if err := st.Send(context.Background(), data, []byte{byte(i)}); err != nil {
				sent <- err
				return
			}
		}
		sent <- st.Send(context.Background(), fin, nil)
	}()
	eventually(t, "a blocked sender", func() bool { _, _, waiting := s.Held(); return waiting == 1 })
	recv(t, peer, headers)
	for i := range frames {
		if f := recv(t, peer, data); f.Payload[0] != byte(i) {
			t.Fatalf("frame %d has %d", i, f.Payload[0])
		}
	}
	recv(t, peer, fin)
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	wantAlive(t, c)
}

// The bytes of the extension: when a WINDOW is sent, what it contains, and what
// copies and old totals do.
func TestWindowFrames(t *testing.T) {
	const window = 64 << 10 // so a quarter is 16 KiB and the minimum cost 256
	report := func(total uint64) wire.Frame {
		return frame(wire.TypeWindow, 0, string(binary.BigEndian.AppendUint64(nil, total)))
	}

	s, raw := solo(t, wire.RoleServer, wire.Limits{Credit: window}, 2)
	st := open(t, s, false)
	raw[0].Send(frame(headers, 1, string(pattern(20_000))), // free
		frame(data, 2, string(pattern(16_000))), frame(data, 3, "x"), frame(data, 4, "y"), frame(data, 5, string(pattern(20_000))),
		frame(data, 6, string(pattern(20_000))), frame(fin, 7, ""))
	recv(t, st, headers)
	recv(t, st, data)
	recv(t, st, data)
	quiet(t, raw[0])
	recv(t, st, data)
	// 16,000 + 2 * 256 passes 16 KiB. But the request is complete, so there is
	// nothing left to grant.
	quiet(t, raw[0])

	st = open(t, s, false)
	raw[0].Send(on(2, headers, 1, ""), on(2, data, 2, string(pattern(16_000))), on(2, data, 3, "x"), on(2, data, 4, ""), on(2, data, 5, string(pattern(20_000))))
	recv(t, st, headers)
	for range 4 {
		recv(t, st, data)
	}
	for _, lane := range raw { // on every lane
		for _, total := range []uint64{16_512, 36_512} {
			want := report(total)
			want.Stream = 2
			equalFrame(t, next(t, lane), want)
		}
	}

	c, raw := solo(t, wire.RoleClient, wire.Limits{Credit: window}, 1)
	raw[0].Send(frame(upgrade, 1, ""))
	st = accept(t, c)
	send(t, st, upgrade, "")
	next(t, raw[0])
	send(t, st, data, string(pattern(window-1)))
	send(t, st, data, string(pattern(50_000))) // one byte of credit is enough to start a frame
	next(t, raw[0])
	next(t, raw[0])
	blocked := func(why string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		if err := st.Send(ctx, data, []byte("z")); err != context.DeadlineExceeded {
			t.Fatalf("%s: %v", why, err)
		}
	}
	blocked("no report yet")
	raw[0].Send(report(49_999)) // sent 115,535 = 49,999 + window
	blocked("still a whole window ahead")
	raw[0].Send(report(50_000), report(49_999), report(50_000), report(0), wire.Frame{Type: wire.TypePing})
	equalFrame(t, next(t, raw[0]), wire.Frame{Type: wire.TypePong}) // all handled
	send(t, st, data, "z")
	equalFrame(t, next(t, raw[0]), frame(data, 4, "z")) // cancelled sends used no number
	blocked("old totals must not add up")
	send(t, st, fin, "") // needs no credit
	next(t, raw[0])
	wantAlive(t, c)
}

// The inbox bound still holds against a peer that ignores its credit.
func TestCreditIsEnforced(t *testing.T) {
	s, raw := solo(t, wire.RoleServer, wire.Limits{Credit: wire.DefaultCredit}, 1)
	st := open(t, s, false)
	send(t, st, headers, "")
	next(t, raw[0])
	raw[0].Send(frame(headers, 1, ""))
	for i := range 5 {
		raw[0].Send(frame(data, uint32(i+2), string(pattern(1<<20))))
	}
	<-st.Done() // reading earlier would make room, and that is fine
	wantAborted(t, st, "flow-buffer-limit")
	wantAlive(t, s)
}

// More streams than the lane queue could take one frame each from.
func TestManySendersShareALane(t *testing.T) {
	s, c, sl, _ := link(t, 1, wire.Limits{}, wire.Limits{})
	sl[0].StallWrites(true)
	const streams, size = 100, 128 << 10 // 12.5 MiB: over the lane limit, within the receive budget
	sent := make(chan error, streams)
	for range streams {
		st := open(t, s, false)
		go func() {
			err := st.Send(context.Background(), headers, nil)
			if err == nil {
				err = st.Send(context.Background(), data, pattern(size))
			}
			if err == nil {
				err = st.Send(context.Background(), fin, nil)
			}
			sent <- err
		}()
	}
	eventually(t, "blocked senders", func() bool { _, _, waiting := s.Held(); return waiting >= streams-1 })
	if q := s.Lanes()[0].Queued; q > wire.SoftMark+size+streams*20 {
		t.Fatalf("%d bytes queued", q)
	}
	sl[0].StallWrites(false)
	for range streams {
		st := accept(t, c)
		recv(t, st, headers)
		if f := recv(t, st, data); !bytes.Equal(f.Payload, pattern(size)) {
			t.Fatal("different bytes")
		}
		recv(t, st, fin)
	}
	for range streams {
		if err := <-sent; err != nil {
			t.Fatal(err)
		}
	}
}

// Whatever ends the stream also ends a Send that waits.
func TestBlockedSend(t *testing.T) {
	ends := map[string]struct {
		end  func(s *wire.Session, st *wire.Stream, raw *wiretest.Conn, cancel func())
		want error
	}{
		"context": {func(_ *wire.Session, _ *wire.Stream, _ *wiretest.Conn, cancel func()) { cancel() }, context.Canceled},
		"abort":   {func(_ *wire.Session, st *wire.Stream, _ *wiretest.Conn, _ func()) { st.Abort("x") }, wire.ErrStreamAborted{Msg: "x"}},
		"close":   {func(_ *wire.Session, st *wire.Stream, _ *wiretest.Conn, _ func()) { st.Close() }, wire.ErrStreamClosed},
		"peer":    {func(_ *wire.Session, _ *wire.Stream, raw *wiretest.Conn, _ func()) { raw.Send(frame(failure, 0, "y")) }, wire.ErrStreamAborted{Msg: "y"}},
		"session": {func(s *wire.Session, _ *wire.Stream, _ *wiretest.Conn, _ func()) { s.Fail("z") }, wire.ErrSessionFailed{Reason: "z"}},
	}
	for name, tt := range ends {
		t.Run(name, func(t *testing.T) {
			s := newSession(t, wire.RoleServer, wire.Limits{})
			near, far := wiretest.Pair(t)
			near.StallWrites(true)
			if err := s.AddLane(wire.NewLane("a", near)); err != nil {
				t.Fatal(err)
			}
			st := open(t, s, false)
			send(t, st, headers, "")
			send(t, st, data, string(pattern(wire.SoftMark)))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			errs := make(chan error, 2)
			for range 2 { // the second waits for the first
				go func() { errs <- st.Send(ctx, data, []byte("blocked")) }()
			}
			eventually(t, "a blocked sender", func() bool { _, _, waiting := s.Held(); return waiting == 1 })
			tt.end(s, st, far, cancel)
			for range 2 {
				if err := <-errs; err != tt.want {
					t.Fatalf("Send: %v, want %v", err, tt.want)
				}
			}
			if _, _, waiting := s.Held(); waiting != 0 {
				t.Fatalf("%d senders still waiting", waiting)
			}
		})
	}
}
