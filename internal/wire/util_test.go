package wire_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/wire"
	"github.com/okbrainhq/okproxy/internal/wire/wiretest"
)

const (
	headers = wire.TypeHeaders
	upgrade = wire.TypeUpgrade
	data    = wire.TypeData
	fin     = wire.TypeFin
	failure = wire.TypeError
)

func frame(typ byte, seq uint32, payload string) wire.Frame { return on(1, typ, seq, payload) }

func on(stream uint32, typ byte, seq uint32, payload string) wire.Frame {
	return wire.Frame{Stream: stream, Type: typ, Seq: seq, Payload: []byte(payload)}
}

// scripted is a connection that delivers its input and swallows output.
type scripted struct {
	net.Conn
	r io.Reader
}

func (c *scripted) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *scripted) Write(p []byte) (int, error)      { return len(p), nil }
func (c *scripted) Close() error                     { return nil }
func (c *scripted) SetReadDeadline(time.Time) error  { return nil }
func (c *scripted) SetWriteDeadline(time.Time) error { return nil }

// solo returns a session whose peer is played by the test on raw lanes.
func solo(t testing.TB, role wire.Role, l wire.Limits, lanes int) (*wire.Session, []*wiretest.Conn) {
	t.Helper()
	s := newSession(t, role, l)
	var raw []*wiretest.Conn
	for i := range lanes {
		raw = append(raw, addRaw(t, s, fmt.Sprint("lane", i)))
	}
	return s, raw
}

func addRaw(t testing.TB, s *wire.Session, name string) *wiretest.Conn {
	t.Helper()
	near, far := wiretest.Pair(t)
	if err := s.AddLane(wire.NewLane(name, near)); err != nil {
		t.Fatal(err)
	}
	return far
}

// newSession returns a session that is failed, and checked for leftovers, when
// the test ends.
func newSession(t testing.TB, role wire.Role, l wire.Limits) *wire.Session {
	s := wire.NewSession(role, l, nil)
	t.Cleanup(func() {
		s.Fail("test over")
		s.Wait()
		if n, bytes, waiting := s.Held(); n+bytes+waiting != 0 {
			t.Errorf("left behind: %d streams, %d bytes, %d waiting", n, bytes, waiting)
		}
	})
	return s
}

// link joins a server and a client session with n lanes.
func link(t testing.TB, n int, server, client wire.Limits) (*wire.Session, *wire.Session, []*wiretest.Conn, []*wiretest.Conn) {
	t.Helper()
	s, c := newSession(t, wire.RoleServer, server), newSession(t, wire.RoleClient, client)
	var sl, cl []*wiretest.Conn
	for i := range n {
		a, b := wiretest.Pair(t)
		join(t, s, c, fmt.Sprint("lane", i), a, b)
		sl, cl = append(sl, a), append(cl, b)
	}
	return s, c, sl, cl
}

func join(t testing.TB, s, c *wire.Session, name string, a, b net.Conn) {
	t.Helper()
	if err := errors.Join(s.AddLane(wire.NewLane(name, a)), c.AddLane(wire.NewLane(name, b))); err != nil {
		t.Fatal(err)
	}
}

func limited(t testing.TB) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func open(t testing.TB, s *wire.Session, single bool) *wire.Stream {
	t.Helper()
	st, err := s.Open(single)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func accept(t testing.TB, c *wire.Session) *wire.Stream {
	t.Helper()
	st, err := c.Accept(limited(t))
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func send(t testing.TB, st *wire.Stream, typ byte, payload string) {
	t.Helper()
	if err := st.Send(limited(t), typ, []byte(payload)); err != nil {
		t.Fatalf("send type %d: %v", typ, err)
	}
}

func recv(t testing.TB, st *wire.Stream, typ byte) wire.Frame {
	t.Helper()
	f, err := st.Recv(limited(t))
	if err != nil {
		t.Fatalf("waiting for type %d: %v", typ, err)
	}
	if f.Type != typ {
		t.Fatalf("got %s, want type %d", describe(f), typ)
	}
	return f
}

func next(t testing.TB, lane *wiretest.Conn) wire.Frame {
	t.Helper()
	f, err := lane.Next(10 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// quiet checks that nothing arrives on a raw lane.
func quiet(t testing.TB, lane *wiretest.Conn) {
	t.Helper()
	if f, err := lane.Next(30 * time.Millisecond); err == nil {
		t.Fatalf("unexpected frame %s", describe(f))
	}
}

func wantFailed(t testing.TB, s *wire.Session, reason string) {
	t.Helper()
	select {
	case <-s.Failed():
	case <-time.After(10 * time.Second):
		t.Fatalf("session did not fail with %q", reason)
	}
	if err := s.Err(); err != (wire.ErrSessionFailed{Reason: reason}) {
		t.Fatalf("session failed with %v, want %q", err, reason)
	}
}

func wantAlive(t testing.TB, s *wire.Session) {
	t.Helper()
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
}

func wantAborted(t testing.TB, st *wire.Stream, msg string) {
	t.Helper()
	for {
		_, err := st.Recv(limited(t))
		if err == nil {
			continue
		}
		var aborted wire.ErrStreamAborted
		if !errors.As(err, &aborted) || aborted.Msg != msg {
			t.Fatalf("stream ended with %v, want abort %q", err, msg)
		}
		return
	}
}

func eventually(t testing.TB, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out: %s", what)
		}
	}
}

// echo answers every stream of c with what it receives, until c fails.
func echo(c *wire.Session) {
	ctx := context.Background()
	for {
		st, err := c.Accept(ctx)
		if err != nil {
			return
		}
		go func() {
			defer st.Close()
			for {
				f, err := st.Recv(ctx)
				if err != nil || st.Send(ctx, f.Type, f.Payload) != nil || f.Type == fin {
					return
				}
			}
		}()
	}
}

// exchange sends body on a new stream and returns what came back.
func exchange(ctx context.Context, s *wire.Session, single bool, body []byte, piece int) ([]byte, error) {
	st, err := s.Open(single)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	sent := make(chan error, 1)
	go func() {
		sent <- func() error {
			if err := st.Send(ctx, headers, []byte("{}")); err != nil {
				return err
			}
			for rest := body; len(rest) > 0; {
				n := min(piece, len(rest))
				if err := st.Send(ctx, data, rest[:n]); err != nil {
					return err
				}
				rest = rest[n:]
			}
			return st.Send(ctx, fin, nil)
		}()
	}()
	var got bytes.Buffer
	for {
		f, err := st.Recv(ctx)
		if err != nil {
			st.Abort("receive failed")
			return nil, errors.Join(err, <-sent)
		}
		got.Write(f.Payload)
		if f.Type == headers {
			got.Reset()
		}
		if f.Type == fin {
			return got.Bytes(), <-sent
		}
	}
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

// noLeaks fails the test if there are more goroutines at its end than now.
func noLeaks(t testing.TB) {
	before := runtime.NumGoroutine()
	t.Cleanup(func() {
		for end := time.Now().Add(10 * time.Second); runtime.NumGoroutine() > before; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				buf := make([]byte, 1<<20)
				t.Fatalf("%d goroutines, %d at the start:\n%s", runtime.NumGoroutine(), before, buf[:runtime.Stack(buf, true)])
			}
		}
	})
}
