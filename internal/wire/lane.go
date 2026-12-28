package wire

import (
	"bufio"
	"net"
	"time"
)

const (
	// batchSize is how much the writer takes from its queue at once.
	batchSize = 64 << 10
	// writeChunk is the unit a write deadline applies to, sized for one typical
	// DATA frame. A slow lane is fine as long as each chunk gets through.
	writeChunk = 64<<10 + HeaderSize
	// maxPongs bounds the answers owed to a peer that sends PINGs and does not
	// read. Any one of them proves that the lane is alive.
	maxPongs = 16
)

var (
	pingFrame = EncodeFrame(Frame{Type: TypePing})
	pongFrame = EncodeFrame(Frame{Type: TypePong})
)

// Lane is one authenticated connection on which INIT is complete. The session
// owns the connection and its reader and writer goroutines from AddLane on.
type Lane struct {
	// Preface is written before any other byte. A server puts its INIT answer
	// here, so that the lane is registered first and nothing overtakes the
	// answer. Set it before AddLane.
	Preface []byte

	name string
	conn net.Conn
	wake chan struct{} // for the writer

	// Guarded by the session mutex.
	s           *Session
	since       time.Time
	lastPong    time.Time
	rtt         time.Duration
	pings       []time.Time   // PINGs without an answer, by time sent
	owedPings   int           // not yet taken by the writer
	owedPongs   int           // likewise
	windows     queue[[]byte] // WINDOW frames, sent ahead of data
	data        queue[[]byte] // encoded frames, shared between lanes
	queued      int           // bytes in all queues and in the current write
	pinned      int           // single-flow streams on this lane
	unsolicited int           // frames for streams that never existed
}

// LaneInfo is a snapshot of a lane.
type LaneInfo struct {
	Name     string
	Since    time.Time
	Queued   int           // bytes not yet written
	LastPong time.Time     // Since until the first PONG
	RTT      time.Duration // from the last PING and PONG, 0 before
}

// NewLane prepares a lane. Nothing is read or written before AddLane.
func NewLane(name string, conn net.Conn) *Lane {
	return &Lane{name: name, conn: conn, wake: make(chan struct{}, 1)}
}

// Ping queues a PING ahead of all data. It does not block. Call it only after
// AddLane; the answer shows in LaneInfo.
func (l *Lane) Ping() {
	l.s.mu.Lock()
	defer l.s.unlock()
	if l.s.err == nil && l.owedPings == 0 {
		l.owedPings++
		l.s.queued(l, HeaderSize)
	}
}

func (l *Lane) pong() {
	if l.owedPongs < maxPongs {
		l.owedPongs++
		l.s.queued(l, HeaderSize)
	}
}

func (l *Lane) ponged() {
	l.lastPong = time.Now()
	if len(l.pings) > 0 {
		l.rtt = l.lastPong.Sub(l.pings[0])
		l.pings = l.pings[1:]
	}
}

func (l *Lane) readLoop() {
	s := l.s
	defer s.wg.Done()
	r := bufio.NewReaderSize(l.conn, 32<<10)
	for {
		if t := s.limits.ReadTimeout; t > 0 {
			l.conn.SetReadDeadline(time.Now().Add(t))
		}
		f, err := ReadFrame(r)
		if err != nil {
			l.lost(err)
			return
		}
		s.mu.Lock()
		s.receive(l, f)
		over := s.err != nil
		s.unlock()
		if over {
			return
		}
	}
}

func (l *Lane) writeLoop() {
	defer l.s.wg.Done()
	w := bufio.NewWriterSize(chunkWriter{l.conn, l.s.limits.WriteTimeout}, 32<<10)
	w.Write(l.Preface) // an error sticks to w and shows in Flush
	var batch [][]byte
	for {
		written := 0
		for i, frame := range batch {
			w.Write(frame)
			written += len(frame)
			batch[i] = nil
		}
		if err := w.Flush(); err != nil {
			l.lost(err)
			return
		}
		if batch = l.next(batch[:0], written); batch == nil {
			return
		}
	}
}

// next accounts for what was written and waits for more. It returns nil when
// the session has failed.
func (l *Lane) next(batch [][]byte, written int) [][]byte {
	s := l.s
	for {
		s.mu.Lock()
		if s.err == nil {
			l.queued -= written
			written = 0
			s.pump()
			batch = l.take(batch)
		}
		s.unlock()
		if len(batch) > 0 {
			return batch
		}
		select {
		case <-l.wake:
		case <-s.failed:
			return nil
		}
	}
}

// take moves the next frames into batch, control frames first.
func (l *Lane) take(batch [][]byte) [][]byte {
	for ; l.owedPongs > 0; l.owedPongs-- {
		batch = append(batch, pongFrame)
	}
	for ; l.owedPings > 0; l.owedPings-- {
		batch = append(batch, pingFrame)
		l.pings = append(l.pings, time.Now())
	}
	for l.windows.len() > 0 {
		batch = append(batch, l.windows.pop())
	}
	for size := 0; size < batchSize && l.data.len() > 0; {
		frame := l.data.pop()
		size += len(frame)
		batch = append(batch, frame)
	}
	return batch
}

// lost ends the session, because this lane may have held the only copy of a
// frame.
func (l *Lane) lost(err error) {
	s := l.s
	s.mu.Lock()
	defer s.unlock()
	if s.err == nil {
		s.after = append(s.after, func() { s.log.Warn("tunnel lane lost", "lane", l.name, "err", err) })
		s.fail("transport-lane-lost")
	}
}

// closeConn closes the connection below TLS. Closing a tls.Conn first tries to
// send an alert and can hang for seconds on a lane that is stuck, which is
// often why it is being closed.
func (l *Lane) closeConn() {
	if t, ok := l.conn.(interface{ NetConn() net.Conn }); ok {
		t.NetConn().Close()
		return
	}
	l.conn.Close()
}

// chunkWriter gives every chunk its own deadline.
type chunkWriter struct {
	conn    net.Conn
	timeout time.Duration
}

func (w chunkWriter) Write(p []byte) (int, error) {
	done := 0
	for done < len(p) {
		w.conn.SetWriteDeadline(time.Now().Add(w.timeout))
		n, err := w.conn.Write(p[done:min(len(p), done+writeChunk)])
		done += n
		if err != nil {
			return done, err
		}
	}
	return done, nil
}
