package client

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/okbrainhq/okproxy/internal/wire"
)

const (
	maxWebSocketBuffer = 16 << 20
	closeGrace         = 5 * time.Second // for the target to answer a close frame
	opClose            = 8
)

var errWebSocketFrame = errors.New("WebSocket frame above 16 MiB")

// webSocket connects a public WebSocket to the target.
func (r *request) webSocket(ctx context.Context) {
	if r.in.Protocol != "websocket" {
		r.st.Abort("Unsupported protocol")
		return
	}
	r.out.Header = http.Header{}
	for name, values := range r.requestHeaders(webSocketDrop) {
		// Go writes Sec-Websocket-. Some small servers insist on the usual form.
		r.out.Header[strings.Replace(name, "Sec-Websocket-", "Sec-WebSocket-", 1)] = values
	}
	var limit deadline
	defer limit.stop()
	limit.start(r.timeout, func() { r.cancel(errTargetTimeout) })

	// Frames can come before the target has answered.
	var early frameBuffer
	resp, err := r.upgrade(ctx, &early)
	limit.stop()
	if err == nil {
		defer resp.Body.Close()
	}
	var target io.ReadWriteCloser
	switch {
	case context.Cause(ctx) == errTargetTimeout:
		r.warn("target did not answer in time", nil)
		r.st.Abort("Upgrade timeout")
		return
	case ctx.Err() != nil:
		return
	case err != nil:
		r.fail("Upgrade failed", err)
		return
	case resp.StatusCode != http.StatusSwitchingProtocols:
		// The browser gets this status at once instead of a timeout.
		if r.answer(ctx, wire.TypeUpgrade, resp.StatusCode, responseHeaders(resp.Header, httpDrop)) {
			r.st.Send(ctx, wire.TypeFin, nil)
		}
		return
	}
	target, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		r.fail("Upgrade failed", errors.New("the answer is not a WebSocket upgrade"))
		return
	}
	defer context.AfterFunc(ctx, func() { target.Close() })() // unblocks both directions

	headers := responseHeaders(resp.Header, nil)
	if !r.answer(ctx, wire.TypeUpgrade, resp.StatusCode, headers) {
		return
	}
	go r.limitEnd(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.toTarget(ctx, target, &early)
	}()
	r.fromTarget(ctx, target)
	target.Close()
	<-done // the stream is over, so this does not wait for anybody
}

// upgrade sends the request and collects early frames until the answer is here.
func (r *request) upgrade(ctx context.Context, early *frameBuffer) (*http.Response, error) {
	waiting, answered := context.WithCancel(ctx)
	var (
		resp *http.Response
		err  error
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer answered()
		resp, err = r.send()
	}()
	for {
		f, err := r.st.Recv(waiting)
		if err != nil {
			break // answered, or the stream is over
		}
		if f.Type == wire.TypeFin {
			r.st.Abort("WebSocket closed before the upgrade") // cancels RoundTrip
			break
		}
		r.traffic.in.Add(uint64(len(f.Payload)))
		if early.add(f.Payload); len(early.buf) > maxWebSocketBuffer {
			r.st.Abort("WebSocket buffer overflow")
			break
		}
	}
	<-done
	return resp, err
}

// limitEnd aborts the stream if it is still there some time after the browser has
// left. toTarget does not see the end while the target does not read, and closing
// the target does not end a Send that waits for credit.
func (r *request) limitEnd(ctx context.Context) {
	select {
	case <-r.st.PeerEnded():
	case <-ctx.Done():
		return
	}
	select {
	case <-time.After(closeGrace + time.Second): // later than toTarget
		r.st.Abort("WebSocket closed")
	case <-ctx.Done():
	}
}

// fromTarget relays whole frames to the browser and ends the stream.
func (r *request) fromTarget(ctx context.Context, target io.Reader) {
	buf := buffers.Get().(*[copyBuffer]byte)
	defer buffers.Put(buf)
	var frames frameBuffer
	for {
		n, readErr := target.Read(buf[:])
		frames.add(buf[:n])
		for {
			frame, err := frames.next()
			if err != nil {
				r.warn("target sent too much", err)
				r.st.Abort("WebSocket buffer overflow")
				return
			}
			if frame == nil {
				break
			}
			if !r.data(ctx, frame) { // cuts frames above 1 MiB
				return
			}
			if opcode(frame) == opClose {
				readErr = io.EOF
				break
			}
		}
		if readErr != nil {
			r.st.Send(ctx, wire.TypeFin, nil)
			return
		}
	}
}

// toTarget relays whole frames to the target, first those that came early.
func (r *request) toTarget(ctx context.Context, target io.WriteCloser, frames *frameBuffer) {
	closing := false
	for {
		for !closing {
			frame, err := frames.next()
			if err != nil {
				r.warn("browser sent too much", err)
				r.st.Abort("WebSocket buffer overflow")
				return
			}
			if frame == nil {
				break
			}
			if _, err := target.Write(frame); err != nil {
				target.Close() // fromTarget ends the stream
				return
			}
			if opcode(frame) == opClose {
				closing = true
				defer time.AfterFunc(closeGrace, func() { target.Close() }).Stop()
			}
		}
		f, err := r.st.Recv(ctx)
		if err != nil {
			return
		}
		if f.Type == wire.TypeFin {
			if closing { // the target has its own time to say goodbye
				<-ctx.Done()
			} else {
				target.Close()
			}
			return
		}
		r.traffic.in.Add(uint64(len(f.Payload)))
		if !closing {
			frames.add(f.Payload)
		}
	}
}

// frameBuffer cuts a WebSocket byte stream at frame boundaries. It does not
// look into the frames.
type frameBuffer struct{ buf []byte }

func (b *frameBuffer) add(p []byte) {
	if len(b.buf) == 0 {
		b.buf = nil // do not keep the memory of a large frame
	}
	b.buf = append(b.buf, p...)
}

// next returns the next whole frame, or nil if more bytes are needed. The frame
// is valid until the next add.
func (b *frameBuffer) next() ([]byte, error) {
	if len(b.buf) < 2 {
		return nil, nil
	}
	head, size := 2, uint64(b.buf[1]&0x7f)
	switch size {
	case 126:
		if head = 4; len(b.buf) < head {
			return nil, nil
		}
		size = uint64(binary.BigEndian.Uint16(b.buf[2:]))
	case 127:
		if head = 10; len(b.buf) < head {
			return nil, nil
		}
		size = binary.BigEndian.Uint64(b.buf[2:])
	}
	if b.buf[1]&0x80 != 0 {
		head += 4 // the mask
	}
	if size > uint64(maxWebSocketBuffer-head) {
		return nil, errWebSocketFrame
	}
	total := head + int(size)
	if len(b.buf) < total {
		return nil, nil
	}
	frame := b.buf[:total]
	b.buf = b.buf[total:]
	return frame, nil
}

func opcode(frame []byte) byte { return frame[0] & 0x0f }
