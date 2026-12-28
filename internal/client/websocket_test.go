package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/client/clienttest"
	"github.com/okbrainhq/okproxy/internal/wire"
)

const accept101 = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"

// wsFrame builds one frame. form 0 picks the shortest length encoding.
func wsFrame(op byte, payload []byte, masked bool, form int) []byte {
	b := []byte{0x80 | op, 0}
	switch n := len(payload); {
	case form == 0 && n < 126:
		b[1] = byte(n)
	case form <= 16 && n < 1<<16:
		b[1] = 126
		b = binary.BigEndian.AppendUint16(b, uint16(n))
	default:
		b[1] = 127
		b = binary.BigEndian.AppendUint64(b, uint64(n))
	}
	if masked {
		b[1] |= 0x80
		b = append(b, 1, 2, 3, 4)
	}
	return append(b, payload...)
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func TestFrameBuffer(t *testing.T) {
	var frames [][]byte
	for _, n := range []int{0, 1, 125, 126, 65535, 65536, 200_000} {
		for _, masked := range []bool{false, true} {
			frames = append(frames, wsFrame(2, random(n), masked, 0))
		}
	}
	frames = append(frames, wsFrame(1, random(5), true, 16), wsFrame(1, random(5), false, 64)) // longer than necessary, still valid here
	stream := bytes.Join(frames, nil)
	for _, piece := range []int{1, 7, 1000, len(stream)} {
		if piece == 1 && testing.Short() {
			continue
		}
		var b frameBuffer
		i := 0
		for p := range slices.Chunk(stream, piece) {
			b.add(p)
			for {
				f, err := b.next()
				if err != nil {
					t.Fatal(err)
				}
				if f == nil {
					break
				}
				if !bytes.Equal(f, frames[i]) {
					t.Fatalf("pieces of %d: frame %d differs", piece, i)
				}
				i++
			}
		}
		if i != len(frames) || len(b.buf) != 0 {
			t.Fatalf("pieces of %d: %d of %d frames", piece, i, len(frames))
		}
	}
	header := func(size uint64) []byte { return binary.BigEndian.AppendUint64([]byte{0x82, 127}, size) }
	for size, ok := range map[uint64]bool{16<<20 - 10: true, 16<<20 - 9: false, 1 << 32: false, 1 << 63: false, 1<<64 - 1: false} {
		b := frameBuffer{buf: header(size)}
		if f, err := b.next(); f != nil || (err == nil) != ok {
			t.Errorf("size %d: %v", size, err)
		}
	}
}

var wsRequest = request1{Method: "GET", Path: "/ws?a=%2F", Protocol: "websocket", PublicHost: "a.example.com", PublicProto: "https", RemoteAddress: "203.0.113.5",
	Headers: map[string]any{
		"host": "a.example.com", "connection": "keep-alive, Upgrade", "upgrade": "websocket", "origin": "https://a.example.com", "user-agent": "browser",
		"sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==", "sec-websocket-version": "13", "sec-websocket-protocol": "chat, superchat",
		"sec-websocket-extensions": "permessage-deflate; client_max_window_bits", "cookie": "a=1",
		"keep-alive": "5", "te": "x", "content-length": "0", "x-forwarded-for": "6.6.6.6", "forwarded": "x", "proxy-authorization": "x",
	}}

// payloads reads n bytes of DATA.
func payloads(t *testing.T, st *wire.Stream, n int) (all []byte, sizes []int) {
	t.Helper()
	for len(all) < n {
		f, err := st.Recv(limited(t))
		if err != nil || f.Type != wire.TypeData {
			t.Fatalf("after %d of %d bytes: type %d, %v", len(all), n, f.Type, err)
		}
		all, sizes = append(all, f.Payload...), append(sizes, len(f.Payload))
	}
	return all, sizes
}

func sendData(t *testing.T, st *wire.Stream, p []byte) {
	t.Helper()
	if err := st.Send(limited(t), wire.TypeData, p); err != nil {
		t.Fatal(err)
	}
}

func wantFin(t *testing.T, st *wire.Stream) {
	t.Helper()
	if f, err := st.Recv(limited(t)); err != nil || f.Type != wire.TypeFin {
		t.Fatalf("got %d %q, %v; want FIN", f.Type, f.Payload, err)
	}
}

func upgraded(t *testing.T, st *wire.Stream) *clienttest.Response {
	t.Helper()
	resp, err := clienttest.Head(limited(t), st)
	if err != nil || resp.Status != 101 {
		t.Fatal(resp, err)
	}
	return resp
}

func TestWebSocketHeaders(t *testing.T) {
	seen := make(chan []string, 1)
	target := rawTarget(t, func(c net.Conn, r *bufio.Reader) {
		seen <- head(r)
		io.WriteString(c, accept101+"Sec-WebSocket-Protocol: chat\r\nSec-WebSocket-Extensions: permessage-deflate\r\nSet-Cookie: x=1\r\nSet-Cookie: y=2\r\n\r\n")
		r.ReadByte()
	})
	for _, preserve := range []bool{false, true} {
		r := tunnelTo(t, target, func(c *Config) { c.PreserveHost = preserve })
		st := r.Open(wsRequest)
		resp := upgraded(t, st)
		got := <-seen
		slices.Sort(got[1:])
		host := target
		if preserve {
			host = "a.example.com"
		}
		want := []string{"GET /ws?a=%2F HTTP/1.1", "Connection: keep-alive, Upgrade", "Cookie: a=1", "Host: " + host, "Origin: https://a.example.com",
			"Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Protocol: chat, superchat",
			"Sec-WebSocket-Version: 13", "Upgrade: websocket", "User-Agent: browser", "X-Forwarded-For: 203.0.113.5", "X-Forwarded-Host: a.example.com", "X-Forwarded-Proto: https"}
		if !slices.Equal(got, want) {
			t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		answer := map[string][]string{"upgrade": {"websocket"}, "connection": {"Upgrade"}, "sec-websocket-accept": {"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="},
			"sec-websocket-protocol": {"chat"}, "sec-websocket-extensions": {"permessage-deflate"}, "set-cookie": {"x=1", "y=2"}}
		if fmt.Sprint(resp.Headers) != fmt.Sprint(answer) {
			t.Fatal(resp.Headers)
		}
		st.Abort("WebSocket socket error")
	}
}

// wsEcho answers the upgrade with greeting right behind it and returns frames
// as they come, with the mask still on. After a close frame it hangs up.
func wsEcho(greeting string) func(net.Conn, *bufio.Reader) {
	return func(c net.Conn, r *bufio.Reader) {
		head(r)
		io.WriteString(c, accept101+"\r\n"+greeting)
		var b frameBuffer
		buf := make([]byte, 32<<10)
		for {
			n, err := r.Read(buf)
			b.add(buf[:n])
			for {
				f, _ := b.next()
				if f == nil {
					break
				}
				c.Write(f)
				if opcode(f) == opClose {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
}

func TestWebSocketRelay(t *testing.T) {
	hello := string(wsFrame(1, []byte("hello"), false, 0))
	r := tunnelTo(t, rawTarget(t, wsEcho(hello)), nil)
	st := r.Open(wsRequest)
	upgraded(t, st)
	if got, _ := payloads(t, st, len(hello)); string(got) != hello { // sent right behind the 101
		t.Fatalf("%q", got)
	}

	// Frames arrive whole, however the pieces were cut.
	a, b := wsFrame(1, []byte("first"), true, 0), wsFrame(2, random(300), true, 0)
	stream := slices.Concat(a, b)
	sendData(t, st, stream[:3])
	sendData(t, st, stream[3:len(a)+10])
	sendData(t, st, stream[len(a)+10:])
	if got, sizes := payloads(t, st, len(stream)); !bytes.Equal(got, stream) || !slices.Equal(sizes, []int{len(a), len(b)}) {
		t.Fatal(sizes)
	}

	// A frame above 1 MiB is cut into pieces of 1 MiB.
	large := wsFrame(2, random(5<<19), true, 0)
	go st.Send(limited(t), wire.TypeData, large)
	if got, sizes := payloads(t, st, len(large)); !bytes.Equal(got, large) || !slices.Equal(sizes, []int{1 << 20, 1 << 20, len(large) - 2<<20}) {
		t.Fatal(sizes)
	}

	// The browser closes: the target gets the frame and answers it.
	bye := wsFrame(8, []byte{3, 232}, true, 0)
	sendData(t, st, slices.Concat(bye, a)) // nothing is relayed behind it
	if got, _ := payloads(t, st, len(bye)); !bytes.Equal(got, bye) {
		t.Fatalf("%x", got)
	}
	wantFin(t, st)
	eventually(t, "stream ends", func() bool { return r.c.Status().ActiveStreams == 0 })
}

func TestWebSocketLargest(t *testing.T) {
	r := tunnelTo(t, rawTarget(t, wsEcho("")), nil)
	st := r.Open(wsRequest)
	upgraded(t, st)
	most := wsFrame(2, random(16<<20-14), true, 64) // 16 MiB with its header
	go st.Send(limited(t), wire.TypeData, most)
	if got, _ := payloads(t, st, len(most)); !bytes.Equal(got, most) {
		t.Fatal("the frame changed")
	}
	sendData(t, st, binary.BigEndian.AppendUint64([]byte{0x82, 0xff}, 16<<20))
	aborted(t, st, "WebSocket buffer overflow")

	r = tunnelTo(t, rawTarget(t, func(c net.Conn, br *bufio.Reader) {
		head(br)
		io.WriteString(c, accept101+"\r\n")
		br.ReadByte()
		c.Write([]byte{0x82, 127, 0, 0, 0, 1, 0, 0, 0, 0})
		io.Copy(io.Discard, br)
	}), nil)
	st = r.Open(wsRequest)
	upgraded(t, st)
	sendData(t, st, wsFrame(1, nil, true, 0))
	aborted(t, st, "WebSocket buffer overflow")
}

func TestWebSocketEnds(t *testing.T) {
	t.Parallel()
	closed := make(chan error, 1)
	after := func(send []byte) func(net.Conn, *bufio.Reader) {
		return func(c net.Conn, r *bufio.Reader) {
			head(r)
			c.Write(slices.Concat([]byte(accept101+"\r\n"), send))
			if send != nil && opcode(send) == 2 {
				return // hangs up without a close frame
			}
			_, err := io.Copy(io.Discard, r)
			closed <- err
		}
	}
	bye, text := wsFrame(8, []byte{3, 233}, false, 0), wsFrame(2, []byte("x"), false, 0)

	t.Run("target closes", func(t *testing.T) {
		st := tunnelTo(t, rawTarget(t, after(append(slices.Clone(bye), text...))), nil).Open(wsRequest)
		upgraded(t, st)
		if got, _ := payloads(t, st, len(bye)); !bytes.Equal(got, bye) {
			t.Fatalf("%x", got)
		}
		wantFin(t, st) // and nothing that came behind the close frame
		<-closed
	})
	t.Run("target hangs up", func(t *testing.T) {
		st := tunnelTo(t, rawTarget(t, after(text)), nil).Open(wsRequest)
		upgraded(t, st)
		payloads(t, st, len(text))
		wantFin(t, st)
	})
	t.Run("server ends without a close frame", func(t *testing.T) {
		st := tunnelTo(t, rawTarget(t, after(nil)), nil).Open(wsRequest)
		upgraded(t, st)
		fin(t, st)
		<-closed
		wantFin(t, st)
	})
	t.Run("server cancels", func(t *testing.T) {
		r := tunnelTo(t, rawTarget(t, after(nil)), nil)
		st := r.Open(wsRequest)
		upgraded(t, st)
		st.Abort("WebSocket socket error")
		<-closed
		eventually(t, "stream ends", func() bool { return r.c.Status().ActiveStreams == 0 })
	})
	t.Run("session fails", func(t *testing.T) {
		r := tunnelTo(t, rawTarget(t, after(nil)), nil)
		upgraded(t, r.Open(wsRequest))
		r.Drop()
		<-closed
	})
	t.Run("target ignores the close frame", func(t *testing.T) {
		st := tunnelTo(t, rawTarget(t, after(nil)), nil).Open(wsRequest)
		upgraded(t, st)
		at := time.Now()
		sendData(t, st, bye)
		fin(t, st) // must not cut the target's time short
		<-closed
		wantFin(t, st)
		if d := time.Since(at); d < closeGrace-100*time.Millisecond || d > closeGrace+3*time.Second {
			t.Fatal(d)
		}
	})
}

func TestWebSocketRefused(t *testing.T) {
	status := func(line string) func(net.Conn, *bufio.Reader) {
		return func(c net.Conn, r *bufio.Reader) { head(r); io.WriteString(c, line) }
	}
	// The browser learns the status of the target at once.
	st := tunnelTo(t, rawTarget(t, status("HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\n\r\nnope")), nil).Open(wsRequest)
	resp, err := clienttest.Head(limited(t), st)
	if err != nil || resp.Status != 401 {
		t.Fatal(resp, err)
	}
	wantFin(t, st)

	ln := must(net.Listen("tcp4", "127.0.0.1:0"))
	ln.Close()
	aborted(t, tunnelTo(t, ln.Addr().String(), nil).Open(wsRequest), "Upgrade failed: ECONNREFUSED")
	aborted(t, tunnelTo(t, rawTarget(t, status("")), nil).Open(wsRequest), "Upgrade failed: ECONNRESET")
	aborted(t, tunnelTo(t, rawTarget(t, status("HTTP/1.1 101 Switching Protocols\r\n\r\n")), nil).Open(wsRequest), "Upgrade failed")
	other := wsRequest
	other.Protocol = "h2c"
	aborted(t, tunnelTo(t, "127.0.0.1:1", nil).Open(other), "Unsupported protocol")
}

// Frames that come before the target has answered are kept.
func TestWebSocketEarlyFrames(t *testing.T) {
	answer := make(chan bool, 1)
	defer close(answer) // the later targets never answer
	r := tunnelTo(t, rawTarget(t, func(c net.Conn, br *bufio.Reader) {
		head(br)
		if <-answer {
			io.WriteString(c, accept101+"\r\n")
			io.Copy(c, br)
		}
	}), func(c *Config) { c.TargetTimeout = -1 })
	st := r.Open(wsRequest)
	early := wsFrame(2, random(6<<20), true, 0)
	sendData(t, st, early)
	answer <- true
	upgraded(t, st)
	if got, _ := payloads(t, st, len(early)); !bytes.Equal(got, early) {
		t.Fatal("early frames changed")
	}
	st.Abort("done")

	st = r.Open(wsRequest)
	go st.Send(limited(t), wire.TypeData, make([]byte, 16<<20+1))
	aborted(t, st, "WebSocket buffer overflow")

	st = r.Open(wsRequest) // the browser leaves before the upgrade
	fin(t, st)
	aborted(t, st, "WebSocket closed before the upgrade")
}

func TestWebSocketTimeout(t *testing.T) {
	r := tunnelTo(t, rawTarget(t, func(c net.Conn, br *bufio.Reader) {
		if strings.Contains(head(br)[0], "/fast") {
			io.WriteString(c, accept101+"\r\n")
			time.Sleep(300 * time.Millisecond) // longer than the timeout, which is over by now
			c.Write(wsFrame(1, []byte("still here"), false, 0))
		}
		io.Copy(io.Discard, br)
	}), func(c *Config) { c.TargetTimeout = 150 * time.Millisecond })
	at := time.Now()
	aborted(t, r.Open(wsRequest), "Upgrade timeout")
	if d := time.Since(at); d < 140*time.Millisecond || d > 2*time.Second {
		t.Fatal(d)
	}
	fast := wsRequest
	fast.Path = "/fast"
	st := r.Open(fast)
	upgraded(t, st)
	payloads(t, st, 12)
	st.Abort("done")
}

// Slow in one direction does not stop the other one or other streams.
func TestWebSocketSlowTarget(t *testing.T) {
	release := make(chan struct{})
	r := tunnelTo(t, rawTarget(t, func(c net.Conn, br *bufio.Reader) {
		if strings.Contains(head(br)[0], "/fast") {
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		io.WriteString(c, accept101+"\r\n")
		for range 50 {
			c.Write(wsFrame(1, []byte("tick"), false, 0))
		}
		<-release
		io.CopyN(io.Discard, br, 20<<20)
	}), nil)
	st := r.Open(wsRequest)
	upgraded(t, st)
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		piece := wsFrame(2, make([]byte, 64<<10), true, 0)
		for n := 0; n < 20<<20; n += len(piece) {
			if st.Send(limited(t), wire.TypeData, piece) != nil {
				return
			}
		}
	}()
	payloads(t, st, 50*6)
	r.do(request1{Path: "/fast"}, nil)
	select {
	case <-sent:
		t.Fatal("a target that reads nothing took 20 MiB")
	default:
	}
	close(release)
	<-sent
	wantFin(t, st)
	if s := r.c.Status(); s.Reconnects != 0 {
		t.Fatalf("%+v", s)
	}
}

// The browser is gone, but the target does not notice, because it is stuck in a
// write or does not read. The server grants no more credit then.
func TestWebSocketEndsWhileStuck(t *testing.T) {
	t.Parallel()
	piece := wsFrame(2, make([]byte, 64<<10), false, 0)
	for name, f := range map[string]func(net.Conn){
		"target only writes": func(c net.Conn) {
			for {
				if _, err := c.Write(piece); err != nil {
					return
				}
			}
		},
		"target does nothing": func(net.Conn) {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			over := make(chan struct{})
			r := tunnelTo(t, rawTarget(t, func(c net.Conn, br *bufio.Reader) {
				head(br)
				io.WriteString(c, accept101+"\r\n")
				f(c)
				<-over
			}), nil)
			defer close(over)
			st := r.Open(wsRequest)
			upgraded(t, st)
			for { // until nothing moves in either direction
				ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
				err := st.Send(ctx, wire.TypeData, piece)
				cancel()
				if err != nil {
					break
				}
			}
			fin(t, st)
			st.Close()
			eventually(t, "stream ends", func() bool { return r.c.Status().ActiveStreams == 0 })
		})
	}
}
