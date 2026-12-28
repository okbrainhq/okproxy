// Package wire is the multiplexing transport of okproxy: frame protocol v2.
//
// A Session is one pair of peers, bound together by the INIT nonces. It runs
// over one or more lanes (authenticated connections) and carries streams, one
// per public request. The server allocates streams with Open; the client gets
// them from Accept.
//
// Two rules shape everything here. The lane reader never waits for a consumer,
// so keep-alives and other streams always flow; only a producer waits, inside
// Stream.Send. And the session fails closed: there is no acknowledgement or
// replay, so losing any lane, or a frame that cannot be explained, ends the
// whole session. A consumer that is too slow ends only its own stream.
//
// All state is guarded by one mutex per session. No I/O, logging or blocking
// channel operation happens while it is held; see Session.unlock.
//
// # Credit
//
// Two Go peers can agree on a credit window in INIT. The receiver then reports,
// in WINDOW frames, the total it has consumed on a stream, and the sender stops
// one window ahead of that. Totals can be repeated on several lanes and arrive
// in any order; the largest one counts. A DATA frame counts as its payload
// length, but at least 1/256 of the window. Node peers never offer credit.
package wire

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"
)

// Role is the side of the tunnel a session plays.
type Role int

const (
	RoleServer Role = iota // allocates stream IDs
	RoleClient             // never does
)

// Limits bounds a session. Zero fields take the defaults of the Node peers.
type Limits struct {
	MaxStreams        int // active streams; 100
	MaxSessionStreams int // stream IDs over the life of the session; 65,536
	MaxOrderedFrames  int // frames waiting per stream, reordered and unread each; 512
	MaxOrderedGap     int // distance of a frame from the next expected one; 4096
	MaxStreamBytes    int // received and not yet consumed, per stream; 4 MiB
	MaxSessionBytes   int // the same for all streams together; 16 MiB
	MaxLaneBytes      int // unsent bytes per lane; 4 MiB

	GapTimeout   time.Duration // life of a missing frame; 1 s
	StallTimeout time.Duration // consumer without progress, unused with credit; 10 s
	WriteTimeout time.Duration // lane write without progress; client 8 s, server 25 s
	ReadTimeout  time.Duration // lane without a frame; client 35 s, server none

	// Credit is the window both peers agreed on in INIT, 0 for none. An invalid
	// value counts as none.
	Credit int
}

func (l Limits) withDefaults(role Role) Limits {
	ints := []struct {
		v   *int
		def int
	}{
		{&l.MaxStreams, 100},
		{&l.MaxSessionStreams, 65536},
		{&l.MaxOrderedFrames, 512},
		{&l.MaxOrderedGap, 4096},
		{&l.MaxStreamBytes, 4 << 20},
		{&l.MaxSessionBytes, 16 << 20},
		{&l.MaxLaneBytes, 4 << 20},
	}
	for _, f := range ints {
		if *f.v <= 0 {
			*f.v = f.def
		}
	}
	write, read := 25*time.Second, time.Duration(0)
	if role == RoleClient {
		write, read = 8*time.Second, 35*time.Second
	}
	durations := []struct {
		v   *time.Duration
		def time.Duration
	}{
		{&l.GapTimeout, time.Second},
		{&l.StallTimeout, 10 * time.Second},
		{&l.WriteTimeout, write},
		{&l.ReadTimeout, read},
	}
	for _, f := range durations {
		if *f.v <= 0 {
			*f.v = f.def
		}
	}
	if !ValidCredit(l.Credit) {
		l.Credit = 0
	}
	return l
}

const (
	// softMark is where a lane counts as back-pressured and producers wait.
	softMark = 256 << 10
	// maxUnsolicited is how many frames for unknown streams one lane may send.
	maxUnsolicited = 256
)

var (
	ErrStreamLimit  = errors.New("wire: too many active streams")
	ErrIDsExhausted = errors.New("wire: stream IDs exhausted")
	ErrStreamClosed = errors.New("wire: stream closed")
	ErrLaneExists   = errors.New("wire: lane name already in use")
	ErrLaneLimit    = errors.New("wire: too many lanes")
)

// ErrSessionFailed is returned by every operation on a failed session.
type ErrSessionFailed struct{ Reason string }

func (e ErrSessionFailed) Error() string { return "wire: session failed: " + e.Reason }

// ErrStreamAborted is returned by operations on a stream that was cancelled, by
// the peer's ERROR or on this side by Abort or a flow limit.
type ErrStreamAborted struct{ Msg string }

func (e ErrStreamAborted) Error() string { return "wire: stream aborted: " + e.Msg }

// Session multiplexes streams over its lanes. See the package comment.
type Session struct {
	role   Role
	limits Limits
	log    *slog.Logger
	failed chan struct{}
	wg     sync.WaitGroup // lane goroutines

	acceptWake chan struct{}

	mu       sync.Mutex
	after    []func() // work for unlock
	err      error
	lanes    []*Lane // only grows; a lost lane fails the session
	cursor   int     // round robin for single-flow streams
	streams  map[uint32]*Stream
	lastID   uint32              // server: last allocated ID
	seen     map[uint32]struct{} // client: every ID ever opened, so none is opened twice
	accepted []*Stream           // client: opened by the peer, not yet returned by Accept
	waiting  []*Stream           // streams with a pending frame, oldest first
	bytes    int                 // received and not consumed, all streams
}

// NewSession returns a session without lanes. A nil log discards messages.
func NewSession(role Role, l Limits, log *slog.Logger) *Session {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Session{
		role:       role,
		limits:     l.withDefaults(role),
		log:        log,
		failed:     make(chan struct{}),
		acceptWake: make(chan struct{}, 1),
		streams:    map[uint32]*Stream{},
		seen:       map[uint32]struct{}{},
	}
}

// unlock releases the mutex and then does the work that must not happen under
// it: closing connections and logging.
func (s *Session) unlock() {
	after := s.after
	s.after = nil
	s.mu.Unlock()
	for _, f := range after {
		f()
	}
}

// AddLane starts using l. If it returns an error, the lane was not started and
// its connection still belongs to the caller.
func (s *Session) AddLane(l *Lane) error {
	s.mu.Lock()
	defer s.unlock()
	if s.err != nil {
		return s.err
	}
	if len(s.lanes) >= MaxLanes {
		return ErrLaneLimit
	}
	// Two live lanes with one name would mean replacing the older one, which may
	// hold the only copy of a frame.
	if l.s != nil || slices.ContainsFunc(s.lanes, func(o *Lane) bool { return o.name == l.name }) {
		return ErrLaneExists
	}
	l.s = s
	l.since = time.Now()
	l.lastPong = l.since
	s.lanes = append(s.lanes, l)
	s.wg.Add(2)
	go l.readLoop()
	go l.writeLoop() // starts by looking for streams that wait for room
	return nil
}

// Failed is closed when the session has failed. Err then gives the reason.
func (s *Session) Failed() <-chan struct{} { return s.failed }

// Err returns nil, or an ErrSessionFailed.
func (s *Session) Err() error {
	s.mu.Lock()
	defer s.unlock()
	return s.err
}

// Fail ends the session: every stream returns an error, every lane is closed
// and nothing more is written. Only the first reason counts.
func (s *Session) Fail(reason string) {
	s.mu.Lock()
	defer s.unlock()
	s.fail(reason)
}

func (s *Session) fail(reason string) {
	if s.err != nil {
		return
	}
	s.err = ErrSessionFailed{reason}
	for _, st := range s.streams {
		s.release(st, s.err)
	}
	lanes := s.lanes
	s.lanes, s.waiting = nil, nil
	close(s.failed)
	s.after = append(s.after, func() {
		for _, l := range lanes {
			l.closeConn()
		}
		s.log.Info("tunnel session failed", "reason", reason, "lanes", len(lanes))
	})
}

// Lanes describes the live lanes, in the order they were added. It is empty
// once the session has failed.
func (s *Session) Lanes() []LaneInfo {
	s.mu.Lock()
	defer s.unlock()
	infos := make([]LaneInfo, len(s.lanes))
	for i, l := range s.lanes {
		infos[i] = LaneInfo{Name: l.name, Since: l.since, Queued: l.queued, LastPong: l.lastPong, RTT: l.rtt}
	}
	return infos
}

// Open allocates a stream on the server. It can receive before the opening
// frame is sent. A single-flow stream uses one lane instead of all.
//
// ErrStreamLimit leaves the session alone. ErrIDsExhausted fails it, because
// only a new session can number streams again.
func (s *Session) Open(singleFlow bool) (*Stream, error) {
	if s.role != RoleServer {
		return nil, errors.New("wire: only the server opens streams")
	}
	s.mu.Lock()
	defer s.unlock()
	if s.err != nil {
		return nil, s.err
	}
	if len(s.streams) >= s.limits.MaxStreams {
		return nil, ErrStreamLimit
	}
	if int(s.lastID) >= s.limits.MaxSessionStreams || s.lastID >= MaxStreamID {
		s.fail("stream-allocation-limit")
		return nil, ErrIDsExhausted
	}
	s.lastID++
	st := s.newStream(s.lastID)
	st.single = singleFlow
	return st, nil
}

// Accept returns the next stream opened by the server. Its first Recv returns
// the opening frame. One goroutine may call Accept at a time.
func (s *Session) Accept(ctx context.Context) (*Stream, error) {
	if s.role != RoleClient {
		return nil, errors.New("wire: only the client accepts streams")
	}
	for {
		s.mu.Lock()
		if s.err != nil {
			defer s.unlock()
			return nil, s.err
		}
		if len(s.accepted) > 0 {
			defer s.unlock()
			st := s.accepted[0]
			s.accepted = slices.Delete(s.accepted, 0, 1)
			return st, nil
		}
		s.unlock()
		select {
		case <-s.acceptWake:
		case <-s.failed:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (s *Session) newStream(id uint32) *Stream {
	st := &Stream{
		s:        s,
		id:       id,
		sending:  make(chan struct{}, 1),
		sendWake: make(chan struct{}, 1),
		recvWake: make(chan struct{}, 1),
		done:     make(chan struct{}),
		ended:    make(chan struct{}),
		expected: 1,
		pin:      -1,
	}
	s.streams[id] = st
	return st
}

// The methods below need the mutex.

// receive handles one frame from a lane. It never blocks.
func (s *Session) receive(l *Lane, f Frame) {
	if s.err != nil {
		return
	}
	if f.Stream == 0 {
		s.control(l, f)
		return
	}
	if f.Type == TypeResetSeq {
		s.fail("RESET_SEQ-forbidden-in-v2")
		return
	}
	if f.Stream > MaxStreamID {
		s.unsolicited(l)
		return
	}
	st := s.streams[f.Stream]
	if st == nil {
		if s.known(f.Stream) {
			return // late frame, or a copy from another lane, of a finished stream
		}
		if s.role == RoleServer {
			s.unsolicited(l)
			return
		}
		if !isOpening(f.Type) || f.Seq != 1 {
			s.fail("unallocated-frame-before-headers")
			return
		}
		if st = s.acceptStream(f.Stream); st == nil {
			return
		}
	}
	st.peerSeen = true
	switch f.Type {
	case TypeHeaders, TypeUpgrade, TypeData, TypeFin:
		s.order(st, f)
	case TypeError:
		if f.Seq != 0 {
			s.fail("invalid-cancellation")
			return
		}
		s.release(st, ErrStreamAborted{string(f.Payload)})
	case TypeWindow:
		s.window(st, f)
	default:
		s.fail("invalid-frame-type")
	}
}

func (s *Session) control(l *Lane, f Frame) {
	if f.Seq == 0 && len(f.Payload) == 0 {
		switch f.Type {
		case TypePing:
			l.pong()
			return
		case TypePong:
			l.ponged()
			return
		}
	}
	s.fail("unexpected-control-or-RESET_SEQ")
}

func (s *Session) unsolicited(l *Lane) {
	if l.unsolicited++; l.unsolicited > maxUnsolicited {
		s.fail("unsolicited-stream-ids")
	}
}

// known reports whether id was used in this session, finished or not.
func (s *Session) known(id uint32) bool {
	if s.role == RoleServer {
		return id <= s.lastID
	}
	_, ok := s.seen[id]
	return ok
}

func (s *Session) acceptStream(id uint32) *Stream {
	if len(s.seen) >= s.limits.MaxSessionStreams {
		s.fail("stream-allocation-limit")
		return nil
	}
	s.seen[id] = struct{}{}
	st := s.newStream(id)
	// The server frees a slot when it sends ERROR and may use it at once on
	// another lane, which can overtake the ERROR. Refusing one stream is enough.
	if len(s.streams) > s.limits.MaxStreams {
		s.abort(st, "stream-limit")
		return nil
	}
	s.accepted = append(s.accepted, st)
	signal(s.acceptWake)
	return st
}

// order passes frames on in sequence, holds early ones and drops copies.
func (s *Session) order(st *Stream, f Frame) {
	switch {
	case f.Seq < 1 || f.Seq > maxSeq:
		s.fail("ordering-sequence-boundary")
		return
	case f.Seq < st.expected:
		return
	case f.Seq > st.expected:
		s.hold(st, f)
		return
	}
	for {
		st.expected++
		s.deliver(st, f)
		next, ok := st.held[st.expected] // nil after deliver ended the stream
		if !ok {
			break
		}
		delete(st.held, st.expected)
		s.unreserve(st, next)
		f = next
	}
	if len(st.held) > 0 {
		st.gapSince = time.Now() // a different frame is missing now
	}
}

func (s *Session) hold(st *Stream, f Frame) {
	if _, ok := st.held[f.Seq]; ok {
		return
	}
	if int64(f.Seq)-int64(st.expected) > int64(s.limits.MaxOrderedGap) || len(st.held) >= s.limits.MaxOrderedFrames {
		s.fail("ordering-overflow")
		return
	}
	if !s.reserve(st, f) {
		return
	}
	if len(st.held) == 0 {
		st.held = map[uint32]Frame{}
		st.gapSince = time.Now()
	}
	st.held[f.Seq] = f
	if st.gapTimer == nil {
		st.gapTimer = time.AfterFunc(s.limits.GapTimeout, st.checkGap)
	}
}

// deliver puts the next frame in sequence into the inbox.
func (s *Session) deliver(st *Stream, f Frame) {
	if st.recvEnded || isOpening(f.Type) == (st.openType != 0) {
		s.fail("invalid-stream-order")
		return
	}
	if st.inbox.len() >= s.limits.MaxOrderedFrames {
		s.overflow(st)
		return
	}
	if !s.reserve(st, f) {
		return
	}
	switch {
	case isOpening(f.Type):
		st.openType = f.Type
	case f.Type == TypeFin:
		st.recvEnded = true
		close(st.ended)
	}
	if st.inbox.len() == 0 {
		st.progress = time.Now()
	}
	st.inbox.push(f)
	if s.limits.Credit == 0 && st.stallTimer == nil {
		st.stallTimer = time.AfterFunc(s.limits.StallTimeout, st.checkStall)
	}
	signal(st.recvWake)
}

func frameCost(f Frame) int { return HeaderSize + len(f.Payload) }

// reserve charges f to the receive budgets. When there is no room it aborts the
// stream at fault and reports whether st survived. For the session budget that
// is the stream holding the most: the one a frame happens to arrive for may be
// perfectly healthy.
func (s *Session) reserve(st *Stream, f Frame) bool {
	n := frameCost(f)
	if st.bytes+n > s.limits.MaxStreamBytes {
		s.overflow(st)
		return false
	}
	for s.bytes+n > s.limits.MaxSessionBytes {
		worst, most := st, st.bytes+n
		for _, o := range s.streams {
			if o.bytes > most {
				worst, most = o, o.bytes
			}
		}
		s.overflow(worst)
		if st.err != nil {
			return false
		}
	}
	st.bytes += n
	s.bytes += n
	return true
}

func (s *Session) unreserve(st *Stream, f Frame) {
	st.bytes -= frameCost(f)
	s.bytes -= frameCost(f)
}

func (s *Session) overflow(st *Stream) { s.abortSlow(st, "flow-buffer-limit") }

func (s *Session) abortSlow(st *Stream, reason string) {
	held := st.bytes
	s.after = append(s.after, func() {
		s.log.Warn("tunnel stream aborted", "stream", st.id, "reason", reason, "bytes", held)
	})
	s.abort(st, reason)
}

// window handles the peer's consumption report.
func (s *Session) window(st *Stream, f Frame) {
	if s.limits.Credit == 0 {
		s.fail("invalid-frame-type")
		return
	}
	if f.Seq != 0 || len(f.Payload) != 8 {
		s.fail("invalid-window")
		return
	}
	total := binary.BigEndian.Uint64(f.Payload)
	if total > st.sent {
		s.fail("invalid-window")
		return
	}
	if total > st.credited {
		st.credited = total
		s.pump()
	}
}

// abort cancels st on both sides. It never waits for room on a lane.
func (s *Session) abort(st *Stream, msg string) {
	if st.err != nil {
		return
	}
	// A client that never saw the opening frame would fail the session on an
	// ERROR for it.
	if s.role == RoleClient || st.seq > 0 {
		msg := []byte(msg)
		frame := EncodeFrame(Frame{Stream: st.id, Type: TypeError, Payload: msg[:min(len(msg), MaxPayload)]})
		for _, l := range s.targets(st) {
			if !s.enqueue(l, frame) {
				return
			}
		}
	}
	s.release(st, ErrStreamAborted{msg})
}

// release forgets st, frees what it holds and wakes its goroutines. Frames that
// still arrive for it are ignored.
func (s *Session) release(st *Stream, err error) {
	if st.err != nil {
		return
	}
	st.err = err
	delete(s.streams, st.id)
	s.bytes -= st.bytes
	st.bytes = 0
	st.inbox, st.held = queue[Frame]{}, nil
	for _, t := range []*time.Timer{st.gapTimer, st.stallTimer} {
		if t != nil {
			t.Stop()
		}
	}
	st.unpin()
	is := func(o *Stream) bool { return o == st }
	s.accepted = slices.DeleteFunc(s.accepted, is)
	s.waiting = slices.DeleteFunc(s.waiting, is)
	signal(st.recvWake)
	signal(st.sendWake)
	close(st.done)
}

// targets returns the lanes for the next frame of st: one for a single-flow
// stream, otherwise all of them.
func (s *Session) targets(st *Stream) []*Lane {
	lanes := s.lanes
	if s.role == RoleServer && st.seq > 0 && !st.peerSeen {
		// A lane that joined after the opening frame could deliver a later frame
		// first, and the client would fail the session. Once the client has
		// answered, it knows the stream.
		lanes = lanes[:st.openLanes]
	}
	if !st.single || len(lanes) == 0 {
		return lanes
	}
	if st.pin < 0 {
		st.pin = s.pick(lanes)
		s.lanes[st.pin].pinned++
	}
	return s.lanes[st.pin : st.pin+1]
}

// pick chooses a lane for a single-flow stream: not back-pressured if possible,
// then the fewest such streams, then round robin.
func (s *Session) pick(lanes []*Lane) int {
	best, bestScore := 0, -1
	for i := range lanes {
		n := (s.cursor + i) % len(lanes)
		score := lanes[n].pinned
		if lanes[n].queued >= softMark {
			score += 1_000_000
		}
		if bestScore < 0 || score < bestScore {
			best, bestScore = n, score
		}
	}
	s.cursor = (best + 1) % len(lanes)
	return best
}

// ready reports whether st may send a frame of this type now.
//
// A stream on all lanes follows the fastest: room on any lane is enough. But the
// others get every frame too, and one that falls MaxLaneBytes behind fails the
// session. That happens within a few MiB of bulk data even on equal lanes, so
// the producer waits for a lane that is halfway there.
func (s *Session) ready(st *Stream, typ byte) bool {
	if typ == TypeData && s.limits.Credit > 0 && st.sent >= st.credited+uint64(s.limits.Credit) {
		return false
	}
	lanes := s.targets(st)
	room := len(lanes) == 0 // transmit reports that
	for _, l := range lanes {
		if l.queued > s.limits.MaxLaneBytes/2 {
			return false
		}
		room = room || l.queued < softMark
	}
	return room
}

// pump sends pending frames that have become possible, oldest first. It runs
// whenever a lane drains, credit arrives or a lane joins.
func (s *Session) pump() {
	if len(s.waiting) == 0 {
		return
	}
	// transmit can fail the session, which clears s.waiting; work on our own copy.
	waiting := s.waiting
	s.waiting = nil
	keep := waiting[:0]
	for _, st := range waiting {
		if st.err != nil {
			continue
		}
		if !s.ready(st, st.pending[4]) {
			keep = append(keep, st)
			continue
		}
		frame := st.pending
		st.pending = nil
		s.transmit(st, frame)
		signal(st.sendWake)
	}
	clear(waiting[len(keep):])
	if s.err == nil {
		s.waiting = keep
	}
}

// transmit numbers an encoded frame and queues it on its lanes.
func (s *Session) transmit(st *Stream, frame []byte) {
	if st.seq >= maxSeq {
		s.fail("sequence-exhausted")
		return
	}
	if st.seq == 0 {
		st.openLanes = len(s.lanes)
	}
	lanes := s.targets(st)
	if len(lanes) == 0 {
		s.fail("no-writable-lane")
		return
	}
	st.seq++
	binary.BigEndian.PutUint32(frame[5:], st.seq)
	for _, l := range lanes {
		if !s.enqueue(l, frame) {
			return
		}
	}
	switch frame[4] {
	case TypeData:
		st.sent += creditCost(s.limits.Credit, len(frame)-HeaderSize)
	case TypeFin:
		st.sendEnded = true
		// The client's FIN ends the stream. Its slot must be free before the
		// server sees the FIN, because the server may reuse it at once.
		if s.role == RoleClient {
			s.release(st, ErrStreamClosed)
		}
	}
}

// enqueue appends a frame to a lane. It reports false if that failed the
// session.
func (s *Session) enqueue(l *Lane, frame []byte) bool {
	l.data.push(frame)
	return s.queued(l, len(frame))
}

func (s *Session) queued(l *Lane, n int) bool {
	l.queued += n
	if l.queued > s.limits.MaxLaneBytes {
		s.fail("lane-buffer-limit")
		return false
	}
	signal(l.wake)
	return true
}

// signal wakes the one goroutine that waits on ch, now or when it next looks.
func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
