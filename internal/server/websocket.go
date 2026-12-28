package server

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/okbrainhq/okproxy/internal/wire"
)

const (
	maxWebSocketFrame = 16 << 20 // the most that is held back until a frame is complete
	webSocketLinger   = time.Second
	socketError       = "WebSocket socket error"
	bufferOverflow    = "WebSocket buffer overflow"
)

// goingAway is an unmasked close frame with code 1001.
var goingAway = []byte{0x88, 2, 0x03, 0xe9}

func headerHas(r *http.Request, name, value string) bool {
	return slices.ContainsFunc(r.Header[name], func(line string) bool {
		return slices.ContainsFunc(splitList(line), func(part string) bool { return strings.EqualFold(part, value) })
	})
}

// isUpgrade reports whether the browser wants to leave HTTP, for any protocol.
func isUpgrade(r *http.Request) bool {
	return r.Header.Get("Upgrade") != "" && headerHas(r, "Connection", "upgrade")
}

// serveWebSocket relays one WebSocket. Until the target has agreed, errors are
// ordinary HTTP answers. After that the connection belongs to the relay.
func (x *exchange) serveWebSocket() {
	if x.session.full(true) {
		x.respond(http.StatusServiceUnavailable, "Service Unavailable")
		return
	}
	if !headerHas(x.r, "Upgrade", "websocket") {
		x.respond(http.StatusBadRequest, "Bad Request")
		return
	}
	single := singleFlow(x.r)
	idle := x.rt.idleTimeout
	release, ok := x.open(single, true, idle, failure{http.StatusGatewayTimeout, "Gateway timeout", "WebSocket upgrade timeout"})
	if !ok {
		return
	}
	defer x.finish(release, x.rt.streamTimeout)

	p := x.opening(single)
	p.Protocol = "websocket"
	offered := x.r.Header
	if x.rt.stripOffers {
		offered = nil
		delete(p.Headers, "sec-websocket-protocol")
		delete(p.Headers, "sec-websocket-extensions")
	}
	payload, err := json.Marshal(p)
	if err == nil {
		err = x.st.Send(x.r.Context(), wire.TypeUpgrade, payload)
	}
	if err != nil {
		x.st.Abort("WebSocket upgrade failed")
		x.streamFailed(err)
		return
	}
	reply, err := x.st.Recv(x.r.Context())
	if err != nil {
		if x.r.Context().Err() != nil {
			sendFin(x.st) // as if it had closed an open WebSocket
		}
		x.streamFailed(err)
		return
	}
	accept, err := acceptWebSocket(reply, offered)
	if err != nil {
		text := "WebSocket upgrade failed: " + err.Error()
		var answer otherStatus
		if errors.As(err, &answer) {
			x.abort(int(answer), text+"\r\n", "WebSocket upgrade failed")
		} else {
			x.abort(http.StatusBadGateway, text+"\r\n", text)
		}
		x.streamFailed(err)
		return
	}

	x.rt.relays.RLock()
	defer x.rt.relays.RUnlock()
	conn, buffered, err := x.rc.Hijack()
	if err != nil {
		x.abort(http.StatusBadGateway, textGateway, "WebSocket upgrade failed")
		x.streamFailed(err)
		return
	}
	x.timer.Stop()
	relay(conn, buffered.Reader, x.st, accept, idle, x.rt.stopping, release)
}

// otherStatus is the status of a target that did not switch protocols.
type otherStatus int

func (s otherStatus) Error() string { return strconv.Itoa(int(s)) }

// acceptWebSocket checks the client's answer to an UPGRADE and returns the 101
// response for the browser.
func acceptWebSocket(f wire.Frame, offered http.Header) (response []byte, err error) {
	status, headers, ok := parseAnswer(f.Payload, http.StatusBadGateway)
	if !ok || f.Type != wire.TypeUpgrade || status != http.StatusSwitchingProtocols && status < 200 {
		return nil, errors.New("invalid upgrade response")
	}
	if status != http.StatusSwitchingProtocols {
		return nil, otherStatus(status)
	}
	// Both ends must agree on what they use, and the tunnel cannot renegotiate.
	protocol := lookup(headers, "sec-websocket-protocol")
	if protocol != "" && !slices.Contains(splitList(strings.Join(offered["Sec-Websocket-Protocol"], ",")), protocol) {
		return nil, fmt.Errorf("subprotocol-not-offered:%s", protocol)
	}
	extensions := splitList(lookup(headers, "sec-websocket-extensions"))
	var names []string
	for _, e := range splitList(strings.Join(offered["Sec-Websocket-Extensions"], ",")) {
		names = append(names, extensionName(e))
	}
	for _, e := range extensions {
		if !slices.Contains(names, extensionName(e)) {
			return nil, fmt.Errorf("extension-not-offered:%s", e)
		}
	}
	response = []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n")
	for _, line := range [][2]string{
		{"Sec-WebSocket-Accept", lookup(headers, "sec-websocket-accept")},
		{"Sec-WebSocket-Protocol", protocol},
		{"Sec-WebSocket-Extensions", strings.Join(extensions, ", ")},
	} {
		value, ok := headerValue(line[1])
		if !ok {
			return nil, errors.New("invalid upgrade response")
		}
		if value != "" {
			response = fmt.Appendf(response, "%s: %s\r\n", line[0], value)
		}
	}
	return append(response, "\r\n"...), nil
}

func extensionName(e string) string {
	name, _, _ := strings.Cut(e, ";")
	return strings.ToLower(strings.TrimSpace(name))
}

// sendFin ends a stream because the browser is gone.
func sendFin(st *wire.Stream) {
	ctx, cancel := context.WithTimeout(context.Background(), webSocketLinger)
	defer cancel()
	if st.Send(ctx, wire.TypeFin, nil) != nil {
		st.Abort(clientGone) // it did not fit; ERROR always does
	}
	st.Close()
}

// webSocket is a connection that has left HTTP.
type webSocket struct {
	conn net.Conn
	st   *wire.Stream
	idle time.Duration

	mu     sync.Mutex // held for one write, so frames never mix
	closed bool       // a close frame was written; nothing may follow it
}

// relay copies whole WebSocket frames in both directions until one side ends.
// It closes conn.
func relay(conn net.Conn, head *bufio.Reader, st *wire.Stream, accept []byte, idle time.Duration, stopping context.Context, release func()) {
	defer conn.Close()
	ws := &webSocket{conn: conn, st: st, idle: idle}
	if ws.write(accept, false) != nil {
		st.Abort(socketError)
		return
	}
	timer := time.AfterFunc(idle, ws.goAway)
	defer timer.Stop()
	defer context.AfterFunc(stopping, ws.goAway)()

	// The browser may have sent frames right behind its request. They are in
	// the buffer of net/http.
	early, _ := head.Peek(head.Buffered())
	browserDone := make(chan struct{})
	go func() {
		defer close(browserDone)
		ws.fromBrowser(io.MultiReader(strings.NewReader(string(early)), conn), timer)
	}()
	ws.toBrowser(timer)
	release()

	// Let the browser read everything: closing while its last bytes are unread
	// would reset the connection. fromBrowser reads them.
	if c, ok := conn.(interface{ CloseWrite() error }); ok {
		conn.SetWriteDeadline(time.Now().Add(webSocketLinger))
		c.CloseWrite()
	}
	conn.SetReadDeadline(time.Now().Add(webSocketLinger))
	<-browserDone
}

// toBrowser returns when the stream has ended or a close frame was written.
func (ws *webSocket) toBrowser(timer *time.Timer) {
	var frames frameBuffer
	for {
		f, err := ws.st.Recv(context.Background())
		if err != nil || f.Type != wire.TypeData { // FIN, ERROR or a lost session
			ws.st.Close()
			return
		}
		timer.Reset(ws.idle)
		frames.add(f.Payload)
		for {
			frame, err := frames.next()
			if err != nil {
				ws.st.Abort(bufferOverflow)
				return
			}
			if frame == nil {
				break
			}
			if err := ws.write(frame, isClose(frame)); err != nil {
				ws.st.Abort(socketError)
				return
			}
			if isClose(frame) {
				ws.st.Close() // the client sends FIN by itself
				return
			}
		}
	}
}

// fromBrowser reads until the browser closes the connection, even when there is
// nobody left to send to.
func (ws *webSocket) fromBrowser(r io.Reader, timer *time.Timer) {
	var frames frameBuffer
	buf := make([]byte, chunkSize)
	closed := false // the browser's close frame was sent; it has nothing more to say
	for {
		n, err := r.Read(buf)
		if n > 0 && !closed {
			timer.Reset(ws.idle)
			frames.add(buf[:n])
		}
		for !closed {
			frame, err := frames.next()
			if err != nil {
				ws.st.Abort(bufferOverflow)
				closed = true
			}
			if frame == nil {
				break
			}
			closed = ws.st.Send(context.Background(), wire.TypeData, frame) != nil || isClose(frame)
		}
		switch {
		case errors.Is(err, io.EOF):
			sendFin(ws.st)
			return
		case err != nil: // no effect if this side has closed the connection
			ws.st.Abort(socketError)
			return
		}
	}
}

// goAway closes the WebSocket from this side.
func (ws *webSocket) goAway() {
	// A write that is stuck must not keep the close frame waiting for long.
	ws.conn.SetWriteDeadline(time.Now().Add(webSocketLinger))
	ws.write(goingAway, true)
	sendFin(ws.st)
}

func (ws *webSocket) write(p []byte, last bool) error {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if ws.closed {
		return net.ErrClosed
	}
	ws.closed = last
	timeout := ws.idle
	if last {
		timeout = webSocketLinger
	}
	ws.conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := ws.conn.Write(p)
	return err
}

// frameBuffer cuts a byte stream into whole WebSocket frames. It looks at
// nothing but their boundaries.
type frameBuffer struct {
	buf []byte
	off int // bytes of buf that were returned by next
}

func (b *frameBuffer) add(p []byte) {
	b.buf = append(b.buf[:copy(b.buf, b.buf[b.off:])], p...)
	b.off = 0
}

// next returns the next frame, or nil if it is not complete. The frame is valid
// until the next add.
func (b *frameBuffer) next() ([]byte, error) {
	rest := b.buf[b.off:]
	n := frameLen(rest)
	if n > maxWebSocketFrame {
		return nil, errors.New("frame too large")
	}
	if n == 0 || n > len(rest) {
		return nil, nil
	}
	b.off += n
	return rest[:n:n], nil
}

// frameLen returns the length of the frame that b starts with, including its
// header, or 0 if b is too short to tell.
func frameLen(b []byte) int {
	if len(b) < 2 {
		return 0
	}
	n, header := int(b[1]&0x7f), 2
	switch n {
	case 126:
		if len(b) < 4 {
			return 0
		}
		n, header = int(binary.BigEndian.Uint16(b[2:])), 4
	case 127:
		if len(b) < 10 {
			return 0
		}
		long := binary.BigEndian.Uint64(b[2:])
		n, header = int(min(long, maxWebSocketFrame+1)), 10
	}
	if b[1]&0x80 != 0 {
		header += 4 // mask
	}
	return header + n
}

func isClose(frame []byte) bool { return frame[0]&0x0f == 8 }
