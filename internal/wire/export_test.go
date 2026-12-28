package wire

import "net"

// Access to internals for the tests, which live in package wire_test because
// wiretest imports this package.

const (
	MaxSeq         = maxSeq
	SoftMark       = softMark
	MaxUnsolicited = maxUnsolicited
)

func (s *Session) Limits() Limits { return s.limits }

// Wait returns when all lane goroutines have ended.
func (s *Session) Wait() { s.wg.Wait() }

// Held returns what the session keeps for its streams.
func (s *Session) Held() (streams, bytes, waiting int) {
	s.mu.Lock()
	defer s.unlock()
	return len(s.streams), s.bytes, len(s.waiting)
}

// SkipIDs makes the server continue after stream id.
func (s *Session) SkipIDs(id uint32) {
	s.mu.Lock()
	defer s.unlock()
	s.lastID = id
}

// SkipSeq makes the stream continue after sequence number seq.
func (st *Stream) SkipSeq(seq uint32) {
	st.s.mu.Lock()
	defer st.s.unlock()
	st.seq = seq
}

// Timers returns how many timers the stream has running.
func (st *Stream) Timers() (n int) {
	st.s.mu.Lock()
	defer st.s.unlock()
	if st.err != nil {
		return 0
	}
	if st.gapTimer != nil {
		n++
	}
	if st.stallTimer != nil {
		n++
	}
	return n
}

func (l *Lane) Conn() net.Conn { return l.conn }
