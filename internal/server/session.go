package server

import (
	"errors"
	"sync"
	"time"

	"github.com/okbrainhq/okproxy/internal/wire"
)

var errBusy = errors.New("too many active streams")

// session is one running client process. It ends when any of its lanes is lost.
type session struct {
	cred        *credential
	clientNonce string
	serverNonce string
	requested   []string // domains in INIT; empty means all
	credit      int
	since       time.Time
	wire        *wire.Session

	// Guarded by hub.mu.
	domains []string
	lanes   []*wire.Lane

	maxStreams   int
	recycleAfter int

	mu         sync.Mutex
	opened     int // streams so far
	active     int
	webSockets int
}

// full reports whether the session has no room for one more stream.
func (s *session) full(webSocket bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active >= s.maxStreams || webSocket && s.webSockets >= maxWebSockets
}

// open starts a stream. Call release when it is over; it may be called twice.
func (s *session) open(singleFlow, webSocket bool) (st *wire.Stream, release func(), err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active >= s.maxStreams || webSocket && s.webSockets >= maxWebSockets {
		return nil, nil, errBusy
	}
	if st, err = s.wire.Open(singleFlow); err != nil {
		return nil, nil, err
	}
	s.opened++
	s.active++
	if webSocket {
		s.webSockets++
	}
	return st, sync.OnceFunc(func() {
		st.Close()
		s.mu.Lock()
		defer s.mu.Unlock()
		s.active--
		if webSocket {
			s.webSockets--
		}
		// Stream IDs are never used twice, so every session ends one day, with
		// all its requests. When that comes near, end it while it is idle: the
		// client is back in half a second. A session that is never idle still
		// runs into the hard limit.
		if s.active == 0 && s.opened >= s.recycleAfter {
			s.wire.Fail("stream-ids-nearly-used-up")
		}
	}), nil
}

func (s *session) activeStreams() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}
