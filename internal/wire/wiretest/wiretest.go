// Package wiretest provides a lane that misbehaves on request, for testing
// servers and clients built on package wire.
//
// A Conn wraps any net.Conn, for example a *tls.Conn on which INIT is complete.
// There are two ways to use it. As a raw lane, the test plays the peer and
// decides on every frame:
//
//	lane := wiretest.Wrap(conn)
//	lane.Send(data2, headers1, data2)     // out of order, with a copy
//	f, err := lane.Next(time.Second)
//
// Or it goes under a real session with wire.NewLane(name, lane) and disturbs
// what that session writes:
//
//	lane.SetRule(wiretest.Shuffle(8, 1))
//	lane.SetDelay(50 * time.Millisecond)
//	lane.StallWrites(true)
package wiretest

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/wire"
)

// Rule maps each written frame to the frames that are really sent: none to drop
// it, two to duplicate it. It may keep frames and return them later.
type Rule func(wire.Frame) []wire.Frame

// Conn is a net.Conn that carries frames and can drop, duplicate, reorder,
// delay and stall them. Its methods can be called at any time.
type Conn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once

	writeMu sync.Mutex // keeps frames whole; held during writes
	partial []byte     // start of a frame whose rest was not written yet
	late    chan lateWrite

	mu                    sync.Mutex
	rule                  Rule
	framed                bool // SetRule was called; Write finds frame boundaries
	delay                 time.Duration
	readGate, writeGate   chan struct{} // non-nil while stalled, closed to resume
	readUntil, writeUntil time.Time     // deadlines
}

type lateWrite struct {
	due time.Time
	b   []byte
}

// Wrap returns c with no faults switched on.
func Wrap(c net.Conn) *Conn {
	return &Conn{Conn: c, closed: make(chan struct{})}
}

// Pair returns the two ends of a TCP connection over loopback. They are closed
// when the test ends.
func Pair(tb testing.TB) (*Conn, *Conn) {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	defer ln.Close()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		tb.Fatal(err)
	}
	b, err := ln.Accept()
	if err != nil {
		tb.Fatal(err)
	}
	return wrapPair(tb, a, b)
}

// Pipe is like Pair, but in memory and without any buffer. It works inside a
// testing/synctest bubble.
func Pipe(tb testing.TB) (*Conn, *Conn) {
	a, b := net.Pipe()
	return wrapPair(tb, a, b)
}

func wrapPair(tb testing.TB, a, b net.Conn) (*Conn, *Conn) {
	x, y := Wrap(a), Wrap(b)
	tb.Cleanup(func() { x.Close(); y.Close() })
	return x, y
}

// Send writes exactly these frames, in this order and in one piece. Rules,
// delays and stalls do not apply.
func (c *Conn) Send(frames ...wire.Frame) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err := c.Conn.Write(encode(frames))
	return err
}

// Next reads one frame, whatever it is. After a timeout in the middle of a
// frame the lane is unusable.
func (c *Conn) Next(timeout time.Duration) (wire.Frame, error) {
	c.SetReadDeadline(time.Now().Add(timeout))
	defer c.SetReadDeadline(time.Time{})
	return wire.ReadFrame(c)
}

// SetRule changes what happens to frames passed to Write. Nil passes them on.
// The first call must come before a session writes to the lane, because Write
// has to see where frames begin; later calls can come at any time.
//
// Without a rule, Write takes any bytes. So a Conn can also go below TLS, for
// delays and stalls only.
func (c *Conn) SetRule(r Rule) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rule, c.framed = r, true
}

// SetDelay makes everything written from now on arrive d later. It adds
// latency and keeps the order; it does not limit throughput much.
func (c *Conn) SetDelay(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.delay = d
}

// StallWrites makes Write block until the stall ends, the write deadline passes
// or the lane is closed.
func (c *Conn) StallWrites(on bool) { c.stall(&c.writeGate, on) }

// StallReads does the same for Read, so that the peer's writes back up. A Read
// that is already waiting may still return data once.
func (c *Conn) StallReads(on bool) { c.stall(&c.readGate, on) }

func (c *Conn) stall(gate *chan struct{}, on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case on && *gate == nil:
		*gate = make(chan struct{})
	case !on && *gate != nil:
		close(*gate)
		*gate = nil
	}
}

// pass waits while the gate is stalled.
func (c *Conn) pass(gate *chan struct{}, until *time.Time) error {
	c.mu.Lock()
	g, deadline := *gate, *until
	c.mu.Unlock()
	if g == nil {
		return nil
	}
	var expired <-chan time.Time
	if !deadline.IsZero() {
		t := time.NewTimer(time.Until(deadline))
		defer t.Stop()
		expired = t.C
	}
	select {
	case <-g:
		return nil
	case <-c.closed:
		return net.ErrClosed
	case <-expired:
		return os.ErrDeadlineExceeded
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	if err := c.pass(&c.readGate, &c.readUntil); err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

// Write takes data in pieces of any size and applies the rule, delay and stall.
func (c *Conn) Write(p []byte) (int, error) {
	if err := c.pass(&c.writeGate, &c.writeUntil); err != nil {
		return 0, err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	rule, framed, delay := c.rule, c.framed, c.delay
	c.mu.Unlock()

	out := bytes.Clone(p)
	if framed {
		var err error
		if out, err = c.apply(rule, p); err != nil {
			return 0, err
		}
	}
	if delay > 0 && c.late == nil {
		c.late = make(chan lateWrite, 1024)
		go c.writeLate()
	}
	if c.late != nil { // from now on always, or later frames would overtake
		select {
		case c.late <- lateWrite{time.Now().Add(delay), out}:
			return len(p), nil
		case <-c.closed:
			return 0, net.ErrClosed
		}
	}
	if len(out) > 0 {
		if _, err := c.Conn.Write(out); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (c *Conn) apply(rule Rule, p []byte) ([]byte, error) {
	c.partial = append(c.partial, p...)
	r := bytes.NewReader(c.partial)
	var out []byte
	for {
		left := r.Len()
		f, err := wire.ReadFrame(r)
		if errors.Is(err, wire.ErrFrameTooLarge) {
			return nil, err
		}
		if err != nil { // the rest of the frame is still to come
			c.partial = append([]byte(nil), c.partial[len(c.partial)-left:]...)
			return out, nil
		}
		frames := []wire.Frame{f}
		if rule != nil {
			frames = rule(f)
		}
		out = append(out, encode(frames)...)
	}
}

func (c *Conn) writeLate() {
	for {
		select {
		case w := <-c.late:
			select {
			case <-time.After(time.Until(w.due)):
			case <-c.closed:
				return
			}
			if _, err := c.Conn.Write(w.b); err != nil {
				c.Close()
				return
			}
		case <-c.closed:
			return
		}
	}
}

func (c *Conn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

func (c *Conn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readUntil = t
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(t)
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeUntil = t
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func encode(frames []wire.Frame) []byte {
	var b []byte
	for _, f := range frames {
		b = append(b, wire.EncodeFrame(f)...)
	}
	return b
}

// Drop returns a rule that loses the frames for which match is true.
func Drop(match func(wire.Frame) bool) Rule {
	return func(f wire.Frame) []wire.Frame {
		if match(f) {
			return nil
		}
		return []wire.Frame{f}
	}
}

// Duplicate returns a rule that sends every stream frame twice.
func Duplicate() Rule {
	return func(f wire.Frame) []wire.Frame {
		if f.Stream == 0 {
			return []wire.Frame{f}
		}
		return []wire.Frame{f, f}
	}
}

// Shuffle returns a rule that collects n stream frames and sends them in random
// order. The same seed gives the same order. Frames are never kept past a FIN,
// ERROR or WINDOW, which may be the last frame for a while. Control frames and
// opening frames pass at once, because a client must see the opening frame
// first.
func Shuffle(n int, seed uint64) Rule {
	rnd := rand.New(rand.NewPCG(seed, 0))
	var kept []wire.Frame
	return func(f wire.Frame) []wire.Frame {
		if f.Stream == 0 || f.Type == wire.TypeHeaders || f.Type == wire.TypeUpgrade {
			return []wire.Frame{f}
		}
		kept = append(kept, f)
		last := f.Type == wire.TypeFin || f.Type == wire.TypeError || f.Type == wire.TypeWindow
		if len(kept) < n && !last {
			return nil
		}
		out := kept
		kept = nil
		rnd.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
		return out
	}
}
