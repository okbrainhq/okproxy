package wire_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/okbrainhq/okproxy/internal/wire"
	"github.com/okbrainhq/okproxy/internal/wire/wiretest"
)

// Defaults are the table in section 10 of the parity checklist.
func TestDefaultLimits(t *testing.T) {
	want := wire.Limits{
		MaxStreams: 100, MaxSessionStreams: 65536, MaxOrderedFrames: 512, MaxOrderedGap: 4096,
		MaxStreamBytes: 4 << 20, MaxSessionBytes: 16 << 20, MaxLaneBytes: 4 << 20,
		GapTimeout: time.Second, StallTimeout: 10 * time.Second, WriteTimeout: 25 * time.Second,
	}
	if got := wire.NewSession(wire.RoleServer, wire.Limits{}, nil).Limits(); got != want {
		t.Errorf("server %+v", got)
	}
	want.WriteTimeout, want.ReadTimeout = 8*time.Second, 35*time.Second
	if got := wire.NewSession(wire.RoleClient, wire.Limits{Credit: 1}, nil).Limits(); got != want {
		t.Errorf("client %+v", got)
	}
}

// Every violation of the protocol fails the whole session, with the reason that
// Node gives.
func TestViolationsFailTheSession(t *testing.T) {
	early := func(n int) (frames []wire.Frame) {
		for i := range n {
			frames = append(frames, frame(data, uint32(i+3), ""))
		}
		return frames
	}
	unknown := func(n int, id uint32) (frames []wire.Frame) {
		for i := range n {
			frames = append(frames, on(id+uint32(i), data, 2, "x"))
		}
		return frames
	}
	credit := wire.Limits{Credit: wire.DefaultCredit}
	server, client := wire.RoleServer, wire.RoleClient
	tests := []struct {
		name   string
		role   wire.Role
		limits wire.Limits
		frames []wire.Frame
		reason string
	}{
		{"RESET_SEQ", server, wire.Limits{}, []wire.Frame{frame(headers, 1, ""), frame(data, 3, "gap"), on(0, wire.TypeResetSeq, 0, `{"epoch":1}`)}, "unexpected-control-or-RESET_SEQ"},
		{"RESET_SEQ on a stream", server, wire.Limits{}, []wire.Frame{frame(wire.TypeResetSeq, 0, "")}, "RESET_SEQ-forbidden-in-v2"},
		{"RESET_SEQ to client", client, wire.Limits{}, []wire.Frame{on(9, wire.TypeResetSeq, 0, "")}, "RESET_SEQ-forbidden-in-v2"},
		{"second INIT", server, wire.Limits{}, []wire.Frame{on(0, wire.TypeInit, 0, "{}")}, "unexpected-control-or-RESET_SEQ"},
		{"PING with payload", client, wire.Limits{}, []wire.Frame{on(0, wire.TypePing, 0, "x")}, "unexpected-control-or-RESET_SEQ"},
		{"PONG with sequence", server, wire.Limits{}, []wire.Frame{on(0, wire.TypePong, 1, "")}, "unexpected-control-or-RESET_SEQ"},
		{"PING on a stream", server, wire.Limits{}, []wire.Frame{frame(wire.TypePing, 1, "")}, "invalid-frame-type"},
		{"unknown type", server, wire.Limits{}, []wire.Frame{frame(0x42, 1, "")}, "invalid-frame-type"},
		{"ERROR with sequence", server, wire.Limits{}, []wire.Frame{frame(failure, 1, "x")}, "invalid-cancellation"},
		{"sequence 0", server, wire.Limits{}, []wire.Frame{frame(data, 0, "")}, "ordering-sequence-boundary"},
		{"sequence beyond the end", server, wire.Limits{}, []wire.Frame{frame(data, wire.MaxSeq+1, "")}, "ordering-sequence-boundary"},
		{"DATA first", server, wire.Limits{}, []wire.Frame{frame(data, 1, "")}, "invalid-stream-order"},
		{"FIN first", server, wire.Limits{}, []wire.Frame{frame(fin, 1, "")}, "invalid-stream-order"},
		{"second HEADERS", server, wire.Limits{}, []wire.Frame{frame(headers, 1, ""), frame(headers, 2, "")}, "invalid-stream-order"},
		{"UPGRADE after HEADERS", client, wire.Limits{}, []wire.Frame{frame(headers, 1, ""), frame(upgrade, 2, "")}, "invalid-stream-order"},
		{"DATA after FIN", server, wire.Limits{}, []wire.Frame{frame(headers, 1, ""), frame(fin, 2, ""), frame(data, 3, "")}, "invalid-stream-order"},
		{"wide gap", server, wire.Limits{}, []wire.Frame{frame(headers, 1, ""), frame(data, 2+4097, "")}, "ordering-overflow"},
		{"513 early frames", server, wire.Limits{}, append([]wire.Frame{frame(headers, 1, "")}, early(513)...), "ordering-overflow"},
		{"gap", server, wire.Limits{GapTimeout: 10 * time.Millisecond}, []wire.Frame{frame(headers, 1, ""), frame(data, 3, "x")}, "ordering-gap-timeout"},
		{"257 unsolicited streams", server, wire.Limits{}, unknown(wire.MaxUnsolicited+1, 2), "unsolicited-stream-ids"},
		{"257 impossible streams", client, wire.Limits{}, unknown(wire.MaxUnsolicited+1, wire.MaxStreamID+1), "unsolicited-stream-ids"},
		{"DATA before HEADERS", client, wire.Limits{}, []wire.Frame{frame(data, 2, "PREFIX"), frame(headers, 1, "{}"), frame(data, 3, "SUFFIX"), frame(fin, 4, "")}, "unallocated-frame-before-headers"},
		{"HEADERS not first", client, wire.Limits{}, []wire.Frame{frame(headers, 2, "")}, "unallocated-frame-before-headers"},
		{"ERROR for unknown stream", client, wire.Limits{}, []wire.Frame{frame(failure, 0, "")}, "unallocated-frame-before-headers"},
		{"stream ID budget", client, wire.Limits{MaxSessionStreams: 2}, []wire.Frame{on(1, headers, 1, ""), on(2, headers, 1, ""), on(1, failure, 0, ""), on(3, headers, 1, "")}, "stream-allocation-limit"},
		{"WINDOW without credit", server, wire.Limits{}, []wire.Frame{frame(wire.TypeWindow, 0, "\x00\x00\x00\x00\x00\x00\x00\x00")}, "invalid-frame-type"},
		{"WINDOW for unsent bytes", server, credit, []wire.Frame{frame(wire.TypeWindow, 0, "\x00\x00\x00\x00\x00\x00\x00\x01")}, "invalid-window"},
		{"short WINDOW", server, credit, []wire.Frame{frame(wire.TypeWindow, 0, "\x00")}, "invalid-window"},
		{"WINDOW with sequence", server, credit, []wire.Frame{frame(wire.TypeWindow, 1, "\x00\x00\x00\x00\x00\x00\x00\x00")}, "invalid-window"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, raw := solo(t, tt.role, tt.limits, 2)
			var st *wire.Stream
			if tt.role == server {
				st = open(t, s, false)
			}
			raw[0].Send(tt.frames...)
			wantFailed(t, s, tt.reason)
			if st != nil {
				if _, err := st.Recv(t.Context()); err != s.Err() {
					t.Errorf("Recv: %v", err)
				}
				if n := st.Timers(); n != 0 {
					t.Errorf("%d timers left", n)
				}
			}
			// The healthy lane is closed too, and nothing was written to it.
			if f, err := raw[1].Next(10 * time.Second); err == nil {
				t.Errorf("got %s after the failure", describe(f))
			}
		})
	}
}

func TestToleratedFrames(t *testing.T) {
	s, raw := solo(t, wire.RoleServer, wire.Limits{}, 1)
	st := open(t, s, false)
	// As many frames for unknown streams as allowed, and any number of copies.
	for i := range wire.MaxUnsolicited {
		raw[0].Send(on(uint32(100+i), headers, 1, "x"))
	}
	for range 2 * wire.MaxUnsolicited {
		raw[0].Send(frame(headers, 1, "{}"))
	}
	raw[0].Send(frame(failure, 0, "first"), frame(failure, 0, "second"))
	wantAborted(t, st, "first")
	for range 2 * wire.MaxUnsolicited { // the stream is over, not unknown
		raw[0].Send(frame(data, 2, "late"), frame(failure, 0, "late"))
	}
	raw[0].Send(wire.Frame{Type: wire.TypePing})
	if f := next(t, raw[0]); f.Type != wire.TypePong {
		t.Fatalf("got %s", describe(f))
	}
	wantAlive(t, s)
	if n, _, _ := s.Held(); n != 0 {
		t.Fatalf("%d streams for unsolicited frames", n)
	}
}

func TestOversizedFrameEndsTheLane(t *testing.T) {
	s, raw := solo(t, wire.RoleServer, wire.Limits{}, 1)
	st := open(t, s, false)
	h := wire.EncodeFrame(frame(headers, 1, ""))
	binary.BigEndian.PutUint32(h[9:], wire.MaxPayload+1)
	raw[0].Conn.Write(append(h, wire.EncodeFrame(frame(headers, 1, "later input"))...))
	wantFailed(t, s, "transport-lane-lost")
	if f, err := st.Recv(t.Context()); err == nil {
		t.Fatalf("delivered %s", describe(f))
	}
}

// All orders of a small response, with a copy after every step and the copies
// on another lane.
func TestEveryOrder(t *testing.T) {
	frames := []wire.Frame{frame(headers, 1, "{}"), frame(data, 2, "PRE"), frame(data, 3, ""), frame(data, 4, "FIX"), frame(fin, 5, "")}
	orders := permutations(len(frames))
	if len(orders) != 120 {
		t.Fatalf("%d orders", len(orders))
	}
	s, raw := solo(t, wire.RoleServer, wire.Limits{MaxStreams: 200}, 2)
	for i, order := range orders {
		st := open(t, s, false)
		var a, b []wire.Frame
		for n, k := range order {
			f, again := frames[k], frames[order[(i+n)%(n+1)]]
			f.Stream, again.Stream = st.ID(), st.ID()
			a = append(a, f, again)
			b = append(b, again)
		}
		raw[0].Send(a...)
		raw[1].Send(b...)
		for _, want := range frames {
			got := recv(t, st, want.Type)
			want.Stream = st.ID()
			equalFrame(t, got, want)
		}
		if _, err := st.Recv(t.Context()); err != io.EOF {
			t.Fatalf("order %v: after FIN: %v", order, err)
		}
		if _, held, _ := s.Held(); held != 0 { // copies were not charged
			t.Fatalf("order %v: %d bytes held", order, held)
		}
		st.Close()
	}
	wantAlive(t, s)
}

// The client can do the same once it has seen the opening frame.
func TestEveryOrderClient(t *testing.T) {
	frames := []wire.Frame{frame(data, 2, "a"), frame(data, 3, "b"), frame(data, 4, "c"), frame(fin, 5, "")}
	c, raw := solo(t, wire.RoleClient, wire.Limits{}, 1)
	for i, order := range permutations(len(frames)) {
		id := uint32(i + 1)
		batch := []wire.Frame{on(id, upgrade, 1, "")}
		for _, k := range order {
			f := frames[k]
			f.Stream = id
			batch = append(batch, f, on(id, upgrade, 1, "again"), f)
		}
		raw[0].Send(batch...)
		st := accept(t, c)
		recv(t, st, upgrade)
		body := ""
		for range 3 {
			body += string(recv(t, st, data).Payload)
		}
		recv(t, st, fin)
		if body != "abc" {
			t.Fatalf("order %v: %q", order, body)
		}
		send(t, st, upgrade, "")
		send(t, st, fin, "")
	}
	wantAlive(t, c)
}

func permutations(n int) [][]int {
	if n == 0 {
		return [][]int{nil}
	}
	var out [][]int
	for _, p := range permutations(n - 1) {
		for at := range n {
			q := append(append(append([]int(nil), p[:at]...), n-1), p[at:]...)
			out = append(out, q)
		}
	}
	return out
}

// The timer measures how long one frame is missing, not how long there has been
// any gap.
func TestGapTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSession(t, wire.RoleServer, wire.Limits{})
		near, far := wiretest.Pipe(t)
		if err := s.AddLane(wire.NewLane("a", near)); err != nil {
			t.Fatal(err)
		}
		st := open(t, s, false)
		far.Send(frame(headers, 1, ""), frame(data, 3, ""), frame(data, 5, ""), frame(data, 7, ""))
		for _, missing := range []uint32{2, 4} {
			time.Sleep(900 * time.Millisecond)
			far.Send(frame(data, missing, ""))
		}
		time.Sleep(900 * time.Millisecond)
		wantAlive(t, s)
		if n := st.Timers(); n != 2 { // gap and stall
			t.Fatalf("%d timers", n)
		}
		time.Sleep(200 * time.Millisecond)
		wantFailed(t, s, "ordering-gap-timeout")
	})
}

func TestErrorIsOutOfBand(t *testing.T) {
	s, raw := solo(t, wire.RoleServer, wire.Limits{}, 1)
	st := open(t, s, false)
	send(t, st, headers, "{}")
	next(t, raw[0])
	raw[0].Send(frame(headers, 1, ""), frame(data, 2, "queued"), frame(data, 4, "after a gap"), frame(failure, 0, "Target error"))
	eventually(t, "release", func() bool { n, held, _ := s.Held(); return n == 0 && held == 0 })
	if _, err := st.Recv(t.Context()); err != (wire.ErrStreamAborted{Msg: "Target error"}) {
		t.Fatalf("Recv: %v, want the abort and not the queued data", err)
	}
	if err := st.Send(t.Context(), data, nil); err != (wire.ErrStreamAborted{Msg: "Target error"}) {
		t.Fatalf("Send: %v", err)
	}
	st.Abort("no answer to an ERROR")
	quiet(t, raw[0])
	wantAlive(t, s)
}

func TestAbort(t *testing.T) {
	s, raw := solo(t, wire.RoleServer, wire.Limits{}, 1)

	unsent := open(t, s, false)
	unsent.Abort("the client has never heard of this stream")
	quiet(t, raw[0])

	st := open(t, s, false)
	send(t, st, headers, "")
	next(t, raw[0])
	st.Abort("Stream timeout")
	st.Abort("again")
	st.Close()
	equalFrame(t, next(t, raw[0]), on(2, failure, 0, "Stream timeout"))
	quiet(t, raw[0])
	if _, err := st.Recv(t.Context()); err != (wire.ErrStreamAborted{Msg: "Stream timeout"}) {
		t.Fatal(err)
	}

	st = open(t, s, false)
	send(t, st, headers, "")
	next(t, raw[0])
	st.Close()
	st.Abort("closed already")
	quiet(t, raw[0])
	if _, err := st.Recv(t.Context()); err != wire.ErrStreamClosed {
		t.Fatal(err)
	}
	wantAlive(t, s)
}

func TestSendOrder(t *testing.T) {
	tests := []struct {
		name  string
		types []byte // the last one is refused
	}{
		{"DATA first", []byte{data}},
		{"FIN first", []byte{fin}},
		{"two openings", []byte{headers, upgrade}},
		{"DATA after FIN", []byte{headers, fin, data}},
		{"two FINs", []byte{headers, data, fin, fin}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, _ := solo(t, wire.RoleServer, wire.Limits{}, 1)
			other := open(t, s, false)
			st := open(t, s, false)
			last := len(tt.types) - 1
			for _, typ := range tt.types[:last] {
				send(t, st, typ, "")
			}
			if err := st.Send(t.Context(), tt.types[last], nil); err != (wire.ErrStreamAborted{Msg: "invalid-outbound-order"}) {
				t.Fatal(err)
			}
			send(t, other, headers, "") // only the one stream is gone
			wantAlive(t, s)
		})
	}
	s, _ := solo(t, wire.RoleServer, wire.Limits{}, 1)
	st := open(t, s, false)
	if err := st.Send(t.Context(), failure, nil); err == nil {
		t.Error("Send accepted ERROR")
	}
	if err := st.Send(t.Context(), headers, make([]byte, wire.MaxPayload+1)); err != wire.ErrFrameTooLarge {
		t.Errorf("large HEADERS: %v", err)
	}
	send(t, st, headers, "") // neither did any harm
}

// A client's FIN must not hide that the request never arrived completely.
func TestResponseBeforeRequestComplete(t *testing.T) {
	tests := []struct {
		name     string
		opening  byte
		response string
		complete bool
		ok       bool
	}{
		{"200 while incomplete", headers, `{"status":200}`, false, false},
		{"no status", headers, `{}`, false, false},
		{"bad JSON", headers, `{`, false, false},
		{"600", headers, `{"status":600}`, false, false},
		{"400", headers, `{"status":400}`, false, true},
		{"599", headers, `{"status":599}`, false, true},
		{"200 when complete", headers, `{"status":200}`, true, true},
		{"WebSocket", upgrade, `{"status":101}`, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, raw := solo(t, wire.RoleClient, wire.Limits{}, 1)
			raw[0].Send(frame(tt.opening, 1, ""), on(2, headers, 1, ""))
			st, other := accept(t, c), accept(t, c)
			if tt.complete {
				raw[0].Send(frame(fin, 2, ""))
				recv(t, st, tt.opening)
				recv(t, st, fin)
			}
			send(t, st, tt.opening, tt.response)
			next(t, raw[0])
			err := st.Send(t.Context(), fin, nil)
			if tt.ok {
				if err != nil {
					t.Fatal(err)
				}
				equalFrame(t, next(t, raw[0]), frame(fin, 2, ""))
			} else {
				if err != (wire.ErrStreamAborted{Msg: "response-before-request-complete"}) {
					t.Fatal(err)
				}
				equalFrame(t, next(t, raw[0]), frame(failure, 0, "response-before-request-complete"))
			}
			send(t, other, headers, "{}")
			wantAlive(t, c)
		})
	}
}

// The client's slot is free before the server can see the FIN, so a server that
// always fills the limit never overshoots.
func TestStreamSlots(t *testing.T) {
	one, raw := solo(t, wire.RoleClient, wire.Limits{MaxStreams: 1}, 1)
	for id := uint32(1); id <= 3; id++ {
		raw[0].Send(on(id, upgrade, 1, ""))
		st := accept(t, one)
		send(t, st, upgrade, "")
		send(t, st, fin, "") // and no Close
		if _, err := st.Recv(t.Context()); err != wire.ErrStreamClosed {
			t.Fatalf("Recv after our FIN: %v", err)
		}
		equalFrame(t, next(t, raw[0]), on(id, upgrade, 1, ""))
		equalFrame(t, next(t, raw[0]), on(id, fin, 2, ""))
	}

	const limit = 4
	s, c, _, _ := link(t, 2, wire.Limits{MaxStreams: limit}, wire.Limits{MaxStreams: limit})
	go echo(c)
	var wg sync.WaitGroup
	for range limit {
		wg.Go(func() {
			for range 200 {
				if got, err := exchange(limited(t), s, false, []byte("x"), 1); err != nil || string(got) != "x" {
					t.Errorf("%q, %v", got, err)
					return
				}
			}
		})
	}
	wg.Wait()
	wantAlive(t, s)
	wantAlive(t, c)
}

func TestStreamLimit(t *testing.T) {
	s, _ := solo(t, wire.RoleServer, wire.Limits{MaxStreams: 2}, 1)
	a := open(t, s, false)
	open(t, s, false)
	if _, err := s.Open(false); err != wire.ErrStreamLimit {
		t.Fatalf("third stream: %v", err)
	}
	a.Close()
	if st := open(t, s, false); st.ID() != 3 {
		t.Fatalf("got ID %d, want a new one", st.ID())
	}
	wantAlive(t, s)

	// A client refuses only the stream that is too many.
	c, raw := solo(t, wire.RoleClient, wire.Limits{MaxStreams: 1}, 1)
	raw[0].Send(on(1, headers, 1, ""), on(2, headers, 1, ""), on(2, data, 2, ""))
	equalFrame(t, next(t, raw[0]), on(2, failure, 0, "stream-limit"))
	send(t, accept(t, c), headers, "")
	wantAlive(t, c)
}

func TestIDsRunOut(t *testing.T) {
	for name, tt := range map[string]struct {
		limit int
		last  uint32
	}{
		"session budget": {0, 65535},
		"last ID":        {1 << 40, wire.MaxStreamID - 1},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := solo(t, wire.RoleServer, wire.Limits{MaxSessionStreams: tt.limit}, 1)
			s.SkipIDs(tt.last)
			st := open(t, s, false)
			if st.ID() != tt.last+1 {
				t.Fatalf("ID %d", st.ID())
			}
			if _, err := s.Open(false); err != wire.ErrIDsExhausted {
				t.Fatal(err)
			}
			wantFailed(t, s, "stream-allocation-limit")
			if _, err := s.Open(false); err != s.Err() {
				t.Fatal(err)
			}
		})
	}
}

func TestSequenceRunsOut(t *testing.T) {
	s, raw := solo(t, wire.RoleServer, wire.Limits{}, 1)
	st := open(t, s, false)
	send(t, st, headers, "")
	st.SkipSeq(wire.MaxSeq - 1)
	send(t, st, data, "last")
	next(t, raw[0])
	equalFrame(t, next(t, raw[0]), frame(data, wire.MaxSeq, "last"))
	if err := st.Send(t.Context(), data, nil); err != (wire.ErrSessionFailed{Reason: "sequence-exhausted"}) {
		t.Fatal(err)
	}
	wantFailed(t, s, "sequence-exhausted")
}

// Finished streams leave nothing behind and do not count against the limit.
func TestManyStreams(t *testing.T) {
	s, c, _, _ := link(t, 1, wire.Limits{MaxStreams: 2}, wire.Limits{MaxStreams: 2})
	go echo(c)
	for range 4500 {
		if _, err := exchange(t.Context(), s, false, nil, 1); err != nil {
			t.Fatal(err)
		}
	}
	for _, x := range []*wire.Session{s, c} {
		eventually(t, "release", func() bool { n, bytes, _ := x.Held(); return n+bytes == 0 })
	}
}

func TestFail(t *testing.T) {
	s, c, _, _ := link(t, 2, wire.Limits{}, wire.Limits{})
	st := open(t, s, false)
	send(t, st, headers, "")
	peer := accept(t, c)
	recvd := make(chan error, 2)
	for _, x := range []*wire.Stream{st, peer} {
		go func() {
			for {
				if _, err := x.Recv(context.Background()); err != nil {
					recvd <- err
					return
				}
			}
		}()
	}
	accepted := make(chan error, 1)
	go func() { _, err := c.Accept(context.Background()); accepted <- err }()

	s.Fail("evicted")
	s.Fail("second reason")
	wantFailed(t, s, "evicted")
	wantFailed(t, c, "transport-lane-lost")
	<-recvd
	<-recvd
	if err := <-accepted; err != c.Err() {
		t.Fatalf("Accept: %v", err)
	}
	if len(s.Lanes()) != 0 {
		t.Fatal("a failed session has lanes")
	}
	if _, err := s.Open(false); err != s.Err() {
		t.Fatal(err)
	}
	near, _ := wiretest.Pair(t)
	if err := s.AddLane(wire.NewLane("late", near)); err != s.Err() {
		t.Fatal(err)
	}
	// A handler that is late cannot reach any newer session.
	st.Abort("late")
	st.Close()
	st.SetSingleFlow(true)
	if err := st.Send(t.Context(), data, nil); err != s.Err() {
		t.Fatal(err)
	}
}

func TestNoLane(t *testing.T) {
	s := newSession(t, wire.RoleServer, wire.Limits{})
	st := open(t, s, false)
	if err := st.Send(t.Context(), headers, nil); err != (wire.ErrSessionFailed{Reason: "no-writable-lane"}) {
		t.Fatal(err)
	}
}

func TestRoles(t *testing.T) {
	if _, err := newSession(t, wire.RoleClient, wire.Limits{}).Open(false); err == nil {
		t.Error("a client opened a stream")
	}
	if _, err := newSession(t, wire.RoleServer, wire.Limits{}).Accept(t.Context()); err == nil {
		t.Error("a server accepted a stream")
	}
}

func TestLargeDataIsSplit(t *testing.T) {
	s, raw := solo(t, wire.RoleServer, wire.Limits{}, 1)
	st := open(t, s, false)
	body := pattern(2*wire.MaxPayload + 5)
	go func() {
		st.Send(context.Background(), headers, nil)
		st.Send(context.Background(), data, body)
	}()
	next(t, raw[0])
	var got []byte
	for i, want := range []int{wire.MaxPayload, wire.MaxPayload, 5} {
		f := next(t, raw[0])
		if len(f.Payload) != want || f.Seq != uint32(i+2) {
			t.Fatalf("piece %d: %d bytes, sequence %d", i, len(f.Payload), f.Seq)
		}
		got = append(got, f.Payload...)
	}
	if !bytes.Equal(got, body) {
		t.Fatal("different bytes")
	}
}

func TestContext(t *testing.T) {
	s, c, _, _ := link(t, 1, wire.Limits{}, wire.Limits{})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Accept(ctx); err != context.Canceled {
		t.Errorf("Accept: %v", err)
	}
	st := open(t, s, false)
	if _, err := st.Recv(ctx); err != context.Canceled {
		t.Errorf("Recv: %v", err)
	}
	if err := st.Send(ctx, headers, nil); err != context.Canceled {
		t.Errorf("Send: %v", err)
	}
	send(t, st, headers, "still usable")
	if f := recv(t, accept(t, c), headers); f.Seq != 1 {
		t.Errorf("the cancelled Send used sequence 1")
	}
}

func TestInitValues(t *testing.T) {
	a, b := wire.NewNonce(), wire.NewNonce()
	if a == b || !wire.ValidNonce(a) || !wire.ValidNonce(b) {
		t.Errorf("nonces %q, %q", a, b)
	}
	for _, bad := range []string{"", "bad", strings.ToUpper(strings.Repeat("ab", 32)), a + "0", a[1:] + "g"} {
		if wire.ValidNonce(bad) {
			t.Errorf("%q is valid", bad)
		}
	}
	for n, want := range map[int]bool{0: false, -1: false, 1: false, 64 << 10: true, wire.DefaultCredit: true, 2 << 20: true, 2<<20 + 1: false} {
		if wire.ValidCredit(n) != want {
			t.Errorf("ValidCredit(%d) = %v", n, !want)
		}
	}
}

// Everything at once: streams in all states, many lanes, faults in between, and
// then the end from a random side.
func TestTeardownUnderLoad(t *testing.T) {
	noLeaks(t)
	for round := range 8 {
		credit := []int{0, wire.DefaultCredit}[round%2]
		s, c, sl, cl := link(t, 3, wire.Limits{Credit: credit}, wire.Limits{Credit: credit})
		go echo(c)
		var wg sync.WaitGroup
		var finished errGroup
		for i := range 40 {
			wg.Go(func() {
				for {
					_, err := exchange(context.Background(), s, i%3 == 0, pattern(200_000), 30_000)
					if s.Err() != nil {
						return
					}
					finished.add(err)
				}
			})
			wg.Go(func() { // never reads, sometimes aborts
				st, err := s.Open(false)
				if err != nil {
					return
				}
				for st.Send(context.Background(), headers, nil) == nil && st.Send(context.Background(), data, pattern(50_000)) == nil {
					if i%4 == 0 {
						st.Abort("enough")
					}
				}
			})
		}
		time.Sleep(time.Duration(20+10*round) * time.Millisecond)
		switch round % 4 {
		case 0:
			s.Fail("evicted")
		case 1:
			c.Fail("network change")
		case 2:
			sl[1].Close()
		case 3:
			cl[2].StallReads(true)
			cl[0].Close()
		}
		wg.Wait()
		s.Wait()
		c.Wait()
		finished.check(t)
	}
}

type errGroup struct {
	mu   sync.Mutex
	errs []error
}

func (g *errGroup) add(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	// Echoing streams that never read end with an abort without credit.
	if err != nil && !errors.As(err, new(wire.ErrStreamAborted)) && !errors.As(err, new(wire.ErrSessionFailed)) {
		g.errs = append(g.errs, err)
	}
}

func (g *errGroup) check(t *testing.T) {
	if len(g.errs) > 0 {
		t.Fatal(fmt.Sprint(len(g.errs), " errors, the first: ", g.errs[0]))
	}
}

// After the request's FIN there is nothing left to Recv, but the end of the
// stream must still reach a client that waits for its target.
func TestDone(t *testing.T) {
	over := func(st *wire.Stream) bool {
		select {
		case <-st.Done():
			return true
		default:
			return false
		}
	}
	for name, end := range map[string]func(s *wire.Session, st, peer *wire.Stream){
		"peer's ERROR":   func(_ *wire.Session, st, _ *wire.Stream) { st.Abort("Public client closed connection") },
		"own Abort":      func(_ *wire.Session, _, peer *wire.Stream) { peer.Abort("x"); peer.Abort("again") },
		"Close":          func(_ *wire.Session, _, peer *wire.Stream) { peer.Close(); peer.Close() },
		"session failed": func(s *wire.Session, _, _ *wire.Stream) { s.Fail("evicted") },
		"client's FIN": func(_ *wire.Session, _, peer *wire.Stream) {
			send(t, peer, headers, `{"status":200}`)
			send(t, peer, fin, "")
		},
	} {
		s, c, _, _ := link(t, 1, wire.Limits{}, wire.Limits{})
		st := open(t, s, false)
		send(t, st, headers, "")
		send(t, st, fin, "")
		peer := accept(t, c)
		recv(t, peer, headers)
		recv(t, peer, fin)
		if _, err := peer.Recv(t.Context()); err != io.EOF || over(peer) {
			t.Fatalf("%s: over too early, %v", name, err)
		}
		end(s, st, peer)
		eventually(t, name, func() bool { return over(peer) })
	}
}
