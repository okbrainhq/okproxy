package wire

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"time"
)

// Stream is one request or WebSocket. It belongs to exactly one Session and
// ends with it, so a late handler can never write into a newer session.
//
// One goroutine may send while another receives. Every stream must end with
// Close or Abort; both are safe to call more than once.
type Stream struct {
	s  *Session
	id uint32

	sending  chan struct{} // held during Send
	sendWake chan struct{}
	recvWake chan struct{}
	done     chan struct{} // closed once, by release
	ended    chan struct{} // closed once, when the peer's FIN is in the inbox

	// Guarded by the session mutex.
	err      error // set once the stream is released
	peerSeen bool  // the peer has sent something on this stream

	expected   uint32 // next sequence number to deliver
	held       map[uint32]Frame
	gapSince   time.Time // when the frame now missing was first missed
	gapTimer   *time.Timer
	inbox      queue[Frame]
	progress   time.Time // last Recv, or when the inbox stopped being empty
	stallTimer *time.Timer
	bytes      int    // charged for held and inbox
	openType   byte   // type of the peer's opening frame, 0 before it
	recvEnded  bool   // FIN is in the inbox or was read
	finRead    bool   // FIN was returned by Recv
	consumed   uint64 // credit: DATA returned by Recv
	reported   uint64 // credit: last total sent to the peer

	seq         uint32 // last number used
	sendEnded   bool
	errorStatus bool   // client: the response has status 400 to 599
	sent        uint64 // credit: DATA sent
	credited    uint64 // credit: highest total reported by the peer
	pending     []byte // encoded frame of a blocked Send
	openLanes   int    // number of lanes when the opening frame was sent
	single      bool
	pin         int // lane index of a single-flow stream, -1 before the first frame
}

// ID returns the stream ID.
func (st *Stream) ID() uint32 { return st.id }

// Done is closed when the stream is released: by an ERROR from the peer, by
// Close or Abort, by the client's FIN or because the session failed. It is for
// a side that has read the peer's FIN and waits for something else, such as a
// slow target, because Recv has nothing more to report then.
func (st *Stream) Done() <-chan struct{} { return st.done }

// PeerEnded is closed when the peer's FIN has arrived, even if frames before it
// are still unread. On a WebSocket it tells the client that the browser is gone:
// the server has released the stream and grants no more credit.
func (st *Stream) PeerEnded() <-chan struct{} { return st.ended }

// Send queues a HEADERS, UPGRADE, DATA or FIN frame and copies the payload. It
// waits while the lanes are congested or the peer has not granted credit. If it
// returns ctx's error, that frame was not sent.
//
// DATA above 1 MiB is split. If that fails halfway, part of it was sent.
//
// Frames must come in order: one HEADERS or UPGRADE, DATA, one FIN. A client
// must not send FIN before the request's FIN has arrived, unless its response
// has an error status. Breaking a rule aborts the stream. The client's FIN also
// releases the stream: what the server still sends on it is dropped.
func (st *Stream) Send(ctx context.Context, typ byte, payload []byte) error {
	switch typ {
	case TypeHeaders, TypeUpgrade, TypeData, TypeFin:
	default:
		return fmt.Errorf("wire: Send cannot send frame type %d", typ)
	}
	if typ != TypeData && len(payload) > MaxPayload {
		return ErrFrameTooLarge
	}
	select {
	case st.sending <- struct{}{}:
		defer func() { <-st.sending }()
	case <-ctx.Done():
		return ctx.Err()
	}
	for {
		part := payload[:min(len(payload), MaxPayload)]
		if err := st.send(ctx, typ, part); err != nil {
			return err
		}
		if payload = payload[len(part):]; len(payload) == 0 {
			return nil
		}
	}
}

func (st *Stream) send(ctx context.Context, typ byte, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s := st.s
	frame := EncodeFrame(Frame{Stream: st.id, Type: typ, Payload: payload})
	errorStatus := s.role == RoleClient && typ == TypeHeaders && hasErrorStatus(payload)

	s.mu.Lock()
	if st.err == nil {
		st.checkOrder(typ)
	}
	if st.err != nil {
		defer s.unlock()
		return st.err
	}
	st.errorStatus = st.errorStatus || errorStatus
	if s.ready(st, typ) {
		defer s.unlock()
		s.transmit(st, frame)
		return s.err
	}
	st.pending = frame
	s.waiting = append(s.waiting, st)
	s.unlock()

	for {
		select {
		case <-st.sendWake:
		case <-ctx.Done():
		}
		s.mu.Lock()
		if st.pending == nil { // sent, unless that very frame failed the session
			defer s.unlock()
			return s.err
		}
		err := st.err
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			st.pending = nil
			s.waiting = slices.DeleteFunc(s.waiting, func(o *Stream) bool { return o == st })
			s.unlock()
			return err
		}
		s.unlock()
	}
}

// checkOrder aborts the stream if a frame of this type may not come next.
func (st *Stream) checkOrder(typ byte) {
	if st.sendEnded || isOpening(typ) != (st.seq == 0) {
		st.s.abort(st, "invalid-outbound-order")
		return
	}
	// A finished response would hide that the request was never complete.
	if st.s.role == RoleClient && typ == TypeFin && st.openType == TypeHeaders && !st.recvEnded && !st.errorStatus {
		st.s.abort(st, "response-before-request-complete")
	}
}

func hasErrorStatus(headers []byte) bool {
	var h struct {
		Status int `json:"status"`
	}
	return json.Unmarshal(headers, &h) == nil && h.Status >= 400 && h.Status <= 599
}

// Recv returns the next frame in order: HEADERS or UPGRADE, DATA, FIN, and then
// io.EOF. After an ERROR from the peer or a local abort it returns
// ErrStreamAborted, and frames that were waiting are gone. One goroutine may
// call Recv at a time.
func (st *Stream) Recv(ctx context.Context) (Frame, error) {
	for {
		st.s.mu.Lock()
		f, ok, err := st.take()
		st.s.unlock()
		if ok || err != nil {
			return f, err
		}
		select {
		case <-st.recvWake:
		case <-ctx.Done():
			return Frame{}, ctx.Err()
		}
	}
}

func (st *Stream) take() (f Frame, ok bool, err error) {
	switch {
	case st.err != nil:
		return Frame{}, false, st.err
	case st.finRead:
		return Frame{}, false, io.EOF
	case st.inbox.len() == 0:
		return Frame{}, false, nil
	}
	s := st.s
	f = st.inbox.pop()
	s.unreserve(st, f)
	st.progress = time.Now()
	switch f.Type {
	case TypeFin:
		st.finRead = true
	case TypeData:
		if s.limits.Credit > 0 {
			st.consumed += creditCost(s.limits.Credit, len(f.Payload))
			st.report()
		}
	}
	return f, true, nil
}

// report tells the peer what was consumed, once per quarter window.
func (st *Stream) report() {
	s := st.s
	if st.recvEnded || st.consumed-st.reported < uint64(s.limits.Credit/4) {
		return
	}
	st.reported = st.consumed
	frame := EncodeFrame(Frame{Stream: st.id, Type: TypeWindow, Payload: binary.BigEndian.AppendUint64(nil, st.consumed)})
	for _, l := range s.targets(st) {
		l.windows.push(frame)
		if !s.queued(l, len(frame)) {
			return
		}
	}
}

// Abort cancels the stream: it sends one ERROR with msg, drops everything that
// was received and releases the stream. It never blocks. It does nothing after
// the stream has ended.
func (st *Stream) Abort(msg string) {
	st.s.mu.Lock()
	defer st.s.unlock()
	st.s.abort(st, msg)
}

// Close releases the stream without telling the peer. It is for a stream that
// is over on both sides, and harmless after Abort.
func (st *Stream) Close() {
	st.s.mu.Lock()
	defer st.s.unlock()
	st.s.release(st, ErrStreamClosed)
}

// SetSingleFlow makes this side use one lane for the stream, or all of them.
// The client calls it after reading the opening payload.
func (st *Stream) SetSingleFlow(on bool) {
	st.s.mu.Lock()
	defer st.s.unlock()
	if st.err != nil || st.single == on {
		return
	}
	st.single = on
	st.unpin()
	st.s.pump()
}

func (st *Stream) unpin() {
	if st.pin >= 0 && st.pin < len(st.s.lanes) {
		st.s.lanes[st.pin].pinned--
	}
	st.pin = -1
}

// checkGap runs on a timer while frames are held back.
func (st *Stream) checkGap() {
	s := st.s
	s.mu.Lock()
	defer s.unlock()
	st.gapTimer = nil
	if st.err != nil || len(st.held) == 0 {
		return
	}
	if left := s.limits.GapTimeout - time.Since(st.gapSince); left > 0 {
		st.gapTimer = time.AfterFunc(left, st.checkGap)
		return
	}
	s.fail("ordering-gap-timeout")
}

// checkStall runs on a timer while the inbox is not empty.
func (st *Stream) checkStall() {
	s := st.s
	s.mu.Lock()
	defer s.unlock()
	st.stallTimer = nil
	if st.err != nil || st.inbox.len() == 0 {
		return
	}
	if left := s.limits.StallTimeout - time.Since(st.progress); left > 0 {
		st.stallTimer = time.AfterFunc(left, st.checkStall)
		return
	}
	s.abortSlow(st, "flow-control-timeout")
}
