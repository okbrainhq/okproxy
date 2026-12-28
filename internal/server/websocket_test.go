package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/wire"
	"github.com/okbrainhq/okproxy/internal/wire/wiretest"
)

// wsFrame builds a WebSocket frame. The mask is all zeros, so the payload can be
// compared as it is.
func wsFrame(opcode byte, masked bool, payload string) string {
	b := []byte{0x80 | opcode, 0}
	switch n := len(payload); {
	case n < 126:
		b[1] = byte(n)
	case n < 1<<16:
		b[1] = 126
		b = binary.BigEndian.AppendUint16(b, uint16(n))
	default:
		b[1] = 127
		b = binary.BigEndian.AppendUint64(b, uint64(n))
	}
	if masked {
		b[1] |= 0x80
		b = append(b, 0, 0, 0, 0)
	}
	return string(b) + payload
}

const (
	text        = 1
	closing     = 8
	sampleKey   = "dGhlIHNhbXBsZSBub25jZQ=="
	sampleReply = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
)

// accept agrees to an upgrade.
func (c *call) accept(headers ...string) {
	h := map[string]any{"upgrade": "websocket", "connection": "Upgrade", "Sec-WebSocket-Accept": sampleReply}
	for i := 0; i < len(headers); i += 2 {
		h[headers[i]] = headers[i+1]
	}
	c.headers(101, h)
}

// open upgrades a connection and returns both ends.
func (s *site) openWebSocket(c *tunnelClient) (*rawBrowser, *call) {
	s.t.Helper()
	b := s.raw()
	b.send(upgradeRequest(domain, "/ws"))
	x := c.next()
	x.accept()
	if res, body := b.response(); res.StatusCode != 101 {
		s.t.Fatal(res.Status, body)
	}
	return b, x
}

// receive reads n bytes from the DATA frames of the browser and returns the
// size of each.
func (c *call) receive(n int) (data string, sizes []int, err error) {
	var b strings.Builder
	for b.Len() < n {
		f, err := c.Recv(context.Background())
		if err != nil {
			return b.String(), sizes, err
		}
		if f.Type != wire.TypeData {
			return b.String(), sizes, errors.New("not DATA")
		}
		b.Write(f.Payload)
		sizes = append(sizes, len(f.Payload))
	}
	return b.String(), sizes, nil
}

// overWebSocketModes runs a test behind a proxy and on the edge. WebSockets use
// HTTP/1.1 in both.
func overWebSocketModes(t *testing.T, change func(*Server), test func(*testing.T, *site, *tunnelClient)) {
	for _, edge := range []bool{false, true} {
		name := "behind-proxy"
		if edge {
			name = "edge"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSite(t)
			if edge {
				s.withEdge(domain)
			}
			id := s.Client("a", domain)
			if change != nil {
				s.start(change)
			} else {
				s.start()
			}
			test(t, s, s.connect(id, nil))
		})
	}
}

func TestWebSocketUpgrade(t *testing.T) {
	t.Parallel()
	overWebSocketModes(t, nil, func(t *testing.T, s *site, c *tunnelClient) {
		b := s.raw()
		early := wsFrame(text, true, "early")
		// The first frames may arrive together with the request.
		b.send("GET /ws?a=%2F HTTP/1.1\r\nHost: " + domain + "\r\nUpgrade: WebSocket\r\nConnection: keep-alive, UPGRADE, X-Hop\r\nX-Hop: 1\r\n" +
			"Sec-WebSocket-Key: " + sampleKey + "\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: a, b\r\nSec-WebSocket-Protocol: c\r\n" +
			"Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits, x-other\r\nOrigin: https://" + domain + "\r\n\r\n" + early + early[:3])
		x := c.next()
		if x.typ != wire.TypeUpgrade {
			t.Errorf("type %d", x.typ)
		}
		headers := x.raw["headers"].(map[string]any)
		for name, want := range map[string]string{
			"host": domain, "upgrade": "WebSocket", "connection": "Upgrade", "sec-websocket-key": sampleKey, "origin": "https://" + domain,
			"sec-websocket-protocol": "a, b, c", "sec-websocket-extensions": "permessage-deflate; client_max_window_bits, x-other",
		} {
			if headers[name] != want {
				t.Errorf("header %s = %q, want %q", name, headers[name], want)
			}
		}
		if headers["x-hop"] != nil {
			t.Error("a header that Connection lists was passed on")
		}
		x.raw["headers"] = nil
		proto := "http"
		if s.edgeCA != nil {
			proto = "https"
		}
		if want := (map[string]any{
			"protocol": "websocket", "method": "GET", "path": "/ws?a=%2F", "headers": nil, "clientSerial": x.open.ClientSerial, "publicHost": domain,
			"publicProto": proto, "remoteAddress": "127.0.0.1", "tunnelMode": "multipath", "tunnel": map[string]any{"singleFlow": false},
		}); !reflect.DeepEqual(x.raw, want) {
			t.Errorf("payload %v, want %v", x.raw, want)
		}

		x.accept("sec-websocket-protocol", "b", "Sec-WebSocket-Extensions", "permessage-deflate; server_no_context_takeover", "set-cookie", "a=1", "x-powered-by", "x")
		res, _ := b.response()
		if want := (http.Header{
			"Upgrade": {"websocket"}, "Connection": {"Upgrade"}, "Sec-Websocket-Accept": {sampleReply},
			"Sec-Websocket-Protocol": {"b"}, "Sec-Websocket-Extensions": {"permessage-deflate; server_no_context_takeover"},
		}); res.StatusCode != 101 || res.Status != "101 Switching Protocols" || !reflect.DeepEqual(res.Header, want) {
			t.Errorf("%s %v, want %v", res.Status, res.Header, want)
		}
		if got, _, err := x.receive(len(early)); got != early || err != nil {
			t.Errorf("early frame %q, %v", got, err)
		}
		b.send(early[3:])
		if got, sizes, err := x.receive(len(early)); got != early || len(sizes) != 1 || err != nil {
			t.Errorf("second frame %q, %v, %v", got, sizes, err)
		}
	})
}

func TestWebSocketFrames(t *testing.T) {
	t.Parallel()
	overWebSocketModes(t, nil, func(t *testing.T, s *site, c *tunnelClient) {
		b, x := s.openWebSocket(c)
		big := strings.Repeat("0123456789abcdef", 3<<16) // 3 MiB
		for _, size := range []int{0, 1, 125, 126, 65535, 65536, 1<<20 - 14, 1 << 20, 3 << 20} {
			// Browser to target, in pieces that do not respect the frames.
			frames := wsFrame(text, true, big[:size]) + wsFrame(2, true, "x")
			go func() {
				b.send(frames[:1])
				time.Sleep(time.Millisecond)
				b.send(frames[1:7])
				time.Sleep(time.Millisecond)
				b.send(frames[7:])
			}()
			got, sizes, err := x.receive(len(frames))
			if got != frames || err != nil {
				t.Fatalf("frame of %d bytes: got %d, %v", size, len(got), err)
			}
			var want []int // one DATA per WebSocket frame, unless it is too large for that
			for n := len(frames) - 7; n > 0; n -= wire.MaxPayload {
				want = append(want, min(n, wire.MaxPayload))
			}
			want = append(want, 7)
			if !slices.Equal(sizes, want) {
				t.Errorf("frame of %d bytes arrived as %v, want %v", size, sizes, want)
			}

			// Target to browser.
			frames = wsFrame(text, false, big[:size]) + wsFrame(2, false, "x")
			go func() {
				x.data(frames[:1])
				x.data(frames[1:4])
				x.data(frames[4:])
			}()
			buf := make([]byte, len(frames))
			if _, err := io.ReadFull(b.br, buf); err != nil || string(buf) != frames {
				t.Fatalf("frame of %d bytes to the browser: %v", size, err)
			}
		}
	})
}

// The idle timer, a stop of the server and the target can all want to close.
func TestNothingFollowsACloseFrame(t *testing.T) {
	a, b := wiretest.Pair(t)
	ws := &webSocket{conn: a, idle: time.Second}
	if err := ws.write(goingAway, true); err != nil {
		t.Fatal(err)
	}
	if ws.write([]byte("x"), false) == nil || ws.write(goingAway, true) == nil {
		t.Error("a second write succeeded")
	}
	a.Close()
	if got, err := io.ReadAll(b); string(got) != string(goingAway) || err != nil {
		t.Errorf("%q, %v", got, err)
	}
}

func TestFrameLen(t *testing.T) {
	for _, tt := range []struct {
		b    []byte
		want int
	}{
		{nil, 0}, {[]byte{0x81}, 0}, {[]byte{0x81, 0}, 2}, {[]byte{0x81, 0x80}, 6}, {[]byte{0x81, 125}, 127}, {[]byte{0x81, 126, 1}, 0},
		{[]byte{0x81, 126, 1, 0}, 260}, {[]byte{0x81, 0xfe, 1, 0}, 264}, {[]byte{0x81, 127, 0, 0, 0, 0, 0, 1, 0}, 0},
		{[]byte{0x81, 127, 0, 0, 0, 0, 0, 1, 0, 0}, 65546}, {[]byte{0x81, 0xff, 0, 0, 0, 0, 0, 1, 0, 0}, 65550},
		// Lengths that no one can mean must not overflow either.
		{[]byte{0x81, 127, 0, 0, 0, 1, 0, 0, 0, 0}, maxWebSocketFrame + 11}, {append([]byte{0x81, 0xff}, bytes.Repeat([]byte{0xff}, 8)...), maxWebSocketFrame + 15},
	} {
		if got := frameLen(tt.b); got != tt.want {
			t.Errorf("frameLen(%x) = %d, want %d", tt.b, got, tt.want)
		}
	}
}

func TestWebSocketClose(t *testing.T) {
	t.Parallel()
	bye := "\x03\xe8bye" // code 1000
	overWebSocketModes(t, nil, func(t *testing.T, s *site, c *tunnelClient) {
		// The target closes. The browser gets everything and then a clean end.
		b, x := s.openWebSocket(c)
		last := wsFrame(text, false, "last") + wsFrame(closing, false, bye)
		x.data(last + wsFrame(text, false, "too late"))
		x.end()
		b.send(wsFrame(closing, true, bye)) // it answers, although nobody listens
		if got, err := io.ReadAll(b.br); string(got) != last || err != nil {
			t.Errorf("the browser got %q, %v", got, err)
		}

		// The browser closes. What the target still says arrives.
		b, x = s.openWebSocket(c)
		frame := wsFrame(closing, true, bye)
		b.send(frame + wsFrame(text, true, "too late"))
		if got, sizes, err := x.receive(len(frame)); got != frame || len(sizes) != 1 || err != nil {
			t.Errorf("the target got %q, %v", got, err)
		}
		x.data(last)
		x.end()
		if got, err := io.ReadAll(b.br); string(got) != last || err != nil {
			t.Errorf("the browser got %q, %v", got, err)
		}

		// Either side ends without a close frame.
		b, x = s.openWebSocket(c)
		x.data(wsFrame(text, false, "last"))
		x.end()
		if got, err := io.ReadAll(b.br); string(got) != wsFrame(text, false, "last") || err != nil {
			t.Errorf("after FIN the browser got %q, %v", got, err)
		}
		b, x = s.openWebSocket(c)
		b.send(wsFrame(text, true, "last"))
		b.Close()
		if got, err := x.body(); string(got) != wsFrame(text, true, "last") || err != nil {
			t.Errorf("after the end the target got %q, %v", got, err)
		}
		if ends := c.taps[0].ends(x.ID()); !slices.Equal(ends, []string{"FIN"}) {
			t.Errorf("terminal frames %q", ends)
		}
		x.end()
		s.eventually("no active streams", func() bool { return s.status().Sessions[0].ActiveStreams == 0 })
		if c.session.Err() != nil {
			t.Error(c.session.Err())
		}
	})
}

func TestWebSocketFailures(t *testing.T) {
	t.Parallel()
	overWebSocketModes(t, nil, func(t *testing.T, s *site, c *tunnelClient) {
		closed := func(what string, b *rawBrowser) {
			t.Helper()
			if got, err := io.ReadAll(b.br); len(got) != 0 || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("%s: the browser got %d bytes, %v", what, len(got), err)
			}
		}
		b, x := s.openWebSocket(c)
		x.Abort("Target error")
		closed("ERROR", b)

		// Frames that are too large, announced or real.
		b, x = s.openWebSocket(c)
		b.send("\x81\xff\x00\x00\x00\x01\x00\x00\x00\x00")
		if got := x.aborted(); got != "WebSocket buffer overflow" {
			t.Errorf("reason %q", got)
		}
		closed("overflow from the browser", b)
		b, x = s.openWebSocket(c)
		x.data("\x81\x7f\x00\x00\x00\x00\x01\x00\x00\x01")
		if got := x.aborted(); got != "WebSocket buffer overflow" {
			t.Errorf("reason %q", got)
		}
		closed("overflow from the target", b)

		// The connection of the browser breaks.
		b, x = s.openWebSocket(c)
		tcp := b.Conn
		if c, ok := tcp.(interface{ NetConn() net.Conn }); ok {
			tcp = c.NetConn()
		}
		tcp.(*net.TCPConn).SetLinger(0)
		tcp.Close()
		if got := x.aborted(); got != "WebSocket socket error" {
			t.Errorf("reason %q", got)
		}

		if c.session.Err() != nil {
			t.Fatal(c.session.Err())
		}
		b, _ = s.openWebSocket(c)
		c.lanes[0].Close()
		closed("lost session", b)
	})
}

func TestWebSocketRefusals(t *testing.T) {
	t.Parallel()
	overWebSocketModes(t, nil, func(t *testing.T, s *site, c *tunnelClient) {
		// want checks an HTTP answer and that the connection ends.
		want := func(what string, b *rawBrowser, status int, body string) {
			t.Helper()
			res, got := b.response()
			if res.StatusCode != status || got != body || !res.Close {
				t.Errorf("%s: %d %q, close %v, want %d %q", what, res.StatusCode, got, res.Close, status, body)
			}
			if rest, err := io.ReadAll(b.br); len(rest) != 0 || err != nil {
				t.Errorf("%s: %q, %v after the answer", what, rest, err)
			}
		}
		for _, status := range []int{200, 301, 403, 426, 502} {
			b := s.raw()
			b.send(upgradeRequest(domain, "/ws"))
			x := c.next()
			x.headers(status, map[string]any{"x-target": "1"})
			want("target says no", b, status, "WebSocket upgrade failed: "+strconv.Itoa(status)+"\r\n")
			if got := x.aborted(); got != "WebSocket upgrade failed" {
				t.Errorf("reason %q", got)
			}
		}
		for _, payload := range []string{"{", `{"status":1000}`, `{"status":101,"headers":{"sec-websocket-accept":"a\r\nb: c"}}`} {
			b := s.raw()
			b.send(upgradeRequest(domain, "/ws"))
			x := c.next()
			x.Send(context.Background(), wire.TypeUpgrade, []byte(payload))
			want(payload, b, 502, "WebSocket upgrade failed: invalid upgrade response\r\n")
			if got := x.aborted(); !strings.HasPrefix(got, "WebSocket upgrade failed") {
				t.Errorf("reason %q", got)
			}
		}
		b := s.raw()
		b.send(upgradeRequest(domain, "/ws"))
		c.next().Abort("Upgrade failed: ECONNREFUSED")
		want("ERROR", b, 502, "Bad Gateway")

		b = s.raw()
		b.send("GET / HTTP/1.1\r\nHost: " + domain + "\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n")
		want("not WebSocket", b, 400, "Bad Request")
		if s.edgeCA != nil {
			return // the edge accepts no other domain
		}
		for host, answer := range map[string]struct {
			status int
			body   string
		}{"none.example.test": {404, "Unknown tunnel domain"}, "bad": {400, "Bad Request"}} {
			b = s.raw()
			b.send(upgradeRequest(host, "/ws"))
			want(host, b, answer.status, answer.body)
		}
		s.Client("b", other)
		s.waitFor(nil)
		b = s.raw()
		b.send(upgradeRequest(other, "/ws"))
		want("offline", b, 502, offline(other))
	})
}

func TestWebSocketNegotiation(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name                           string
		offered                        []string // header lines
		protocol, extensions           any      // the target's choice
		reason                         string   // "" if accepted
		wantProtocol, wantExtensions   string
		strip                          bool
		upstreamProtocol, upstreamExts any
	}{
		{name: "nothing"},
		{name: "protocol", offered: []string{"Sec-WebSocket-Protocol: chat, v2"}, protocol: "v2", wantProtocol: "v2", upstreamProtocol: "chat, v2"},
		{name: "protocol refused by the target", offered: []string{"Sec-WebSocket-Protocol: chat"}, upstreamProtocol: "chat"},
		{name: "protocol not offered", protocol: "chat", reason: "subprotocol-not-offered:chat"},
		{name: "other protocol", offered: []string{"Sec-WebSocket-Protocol: chat"}, protocol: "Chat", reason: "subprotocol-not-offered:Chat", upstreamProtocol: "chat"},
		{name: "two protocols", offered: []string{"Sec-WebSocket-Protocol: a, b"}, protocol: "a, b", reason: "subprotocol-not-offered:a, b", upstreamProtocol: "a, b"},
		{name: "extension", offered: []string{"Sec-WebSocket-Extensions: permessage-deflate; x=1"}, extensions: "Permessage-Deflate; y", wantExtensions: "Permessage-Deflate; y", upstreamExts: "permessage-deflate; x=1"},
		{name: "extension list", offered: []string{"Sec-WebSocket-Extensions: a", "Sec-WebSocket-Extensions: b"}, extensions: []any{"a", "b;c"}, wantExtensions: "a, b;c", upstreamExts: "a, b"},
		{name: "extension not offered", offered: []string{"Sec-WebSocket-Extensions: a"}, extensions: "a, permessage-deflate; x", reason: "extension-not-offered:permessage-deflate; x", upstreamExts: "a"},
		{name: "stripped", strip: true, offered: []string{"Sec-WebSocket-Protocol: a", "Sec-WebSocket-Extensions: b"}},
		{name: "stripped, but chosen", strip: true, offered: []string{"Sec-WebSocket-Protocol: a"}, protocol: "a", reason: "subprotocol-not-offered:a"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := newSite(t)
			s.config.StripWebSocketNegotiation = tt.strip
			id := s.Client("a", domain)
			s.start()
			c := s.connect(id, nil)
			b := s.raw()
			b.send(upgradeRequest(domain, "/ws", tt.offered...))
			x := c.next()
			headers := x.raw["headers"].(map[string]any)
			if headers["sec-websocket-protocol"] != tt.upstreamProtocol || headers["sec-websocket-extensions"] != tt.upstreamExts {
				t.Errorf("the target was offered %v and %v", headers["sec-websocket-protocol"], headers["sec-websocket-extensions"])
			}
			answer := map[string]any{"sec-websocket-accept": "x"}
			if tt.protocol != nil {
				answer["sec-websocket-protocol"] = tt.protocol
			}
			if tt.extensions != nil {
				answer["sec-websocket-extensions"] = tt.extensions
			}
			x.headers(101, answer)
			res, body := b.response()
			if tt.reason != "" {
				if res.StatusCode != 502 || body != "WebSocket upgrade failed: "+tt.reason+"\r\n" {
					t.Errorf("%d %q", res.StatusCode, body)
				}
				if got := x.aborted(); got != "WebSocket upgrade failed: "+tt.reason {
					t.Errorf("reason %q", got)
				}
				if ends := c.taps[0].ends(x.ID()); len(ends) != 1 {
					t.Errorf("terminal frames %q", ends)
				}
				return
			}
			if res.StatusCode != 101 || res.Header.Get("Sec-Websocket-Protocol") != tt.wantProtocol || res.Header.Get("Sec-Websocket-Extensions") != tt.wantExtensions {
				t.Errorf("%d %v", res.StatusCode, res.Header)
			}
		})
	}
}

func TestWebSocketLimits(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.config.MaxStreams = maxWebSockets + 2
	id := s.Client("a", domain)
	s.start()
	c := s.connect(id, nil)
	for range maxWebSockets {
		s.openWebSocket(c)
	}
	refused := func(what string) {
		t.Helper()
		b := s.raw()
		b.send(upgradeRequest(domain, "/ws"))
		if res, body := b.response(); res.StatusCode != 503 || body != "Service Unavailable" || !res.Close {
			t.Errorf("%s: %d %q", what, res.StatusCode, body)
		}
	}
	refused("WebSocket 51")
	// Ordinary requests still have room, until the stream limit.
	browser := s.browser(false)
	for range 2 {
		async(browser, "GET", s.url("/"), nil)
		c.next()
	}
	if res, _, err := fetch(browser, "GET", s.url("/"), nil); err != nil || res.StatusCode != 503 {
		t.Errorf("%v %v", res, err)
	}
	refused("no stream left")
}

func TestWebSocketIdle(t *testing.T) {
	t.Parallel()
	const idle = 3 * time.Second
	overWebSocketModes(t, func(s *Server) { s.router.idleTimeout = idle }, func(t *testing.T, s *site, c *tunnelClient) {
		b, x := s.openWebSocket(c)
		frame := wsFrame(text, true, "x")
		for range 4 { // traffic in either direction counts
			time.Sleep(idle / 4)
			b.send(frame)
			if _, _, err := x.receive(len(frame)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(idle / 4)
			x.data(wsFrame(text, false, "y"))
			if _, err := b.br.Discard(3); err != nil {
				t.Fatal(err)
			}
		}
		start := time.Now()
		if got, err := io.ReadAll(b.br); string(got) != string(goingAway) || err != nil {
			t.Errorf("the browser got %q, %v", got, err)
		}
		if d := time.Since(start); d < idle/2 || d > idle+soon {
			t.Errorf("after %v", d)
		}
		// The end is ERROR if FIN could not be sent within webSocketLinger, which
		// happens when the machine is overloaded.
		if got, err := x.body(); len(got) != 0 || err != nil && !strings.Contains(err.Error(), clientGone) {
			t.Errorf("the target got %q, %v", got, err)
		}

		// The target never answers.
		b = s.raw()
		b.send(upgradeRequest(domain, "/ws"))
		if got := c.next().aborted(); got != "WebSocket upgrade timeout" {
			t.Errorf("reason %q", got)
		}
		if res, body := b.response(); res.StatusCode != 504 || body != "Gateway timeout" {
			t.Errorf("%d %q", res.StatusCode, body)
		}
	})
}

// The browser leaves before the target has answered.
func TestWebSocketAbandoned(t *testing.T) {
	t.Parallel()
	overWebSocketModes(t, nil, func(t *testing.T, s *site, c *tunnelClient) {
		b := s.raw()
		b.send(upgradeRequest(domain, "/ws"))
		x := c.next()
		b.Close()
		if got, err := x.body(); len(got) != 0 || err != nil {
			t.Errorf("%q, %v", got, err)
		}
		x.end()
		s.eventually("no active streams", func() bool { return s.status().Sessions[0].ActiveStreams == 0 })
	})
}

// A browser that does not read fills no memory: the target has to wait. When
// nothing moves for too long, the WebSocket ends, and only it.
func TestStuckBrowsers(t *testing.T) {
	t.Parallel()
	const timeout = 3 * time.Second
	block := strings.Repeat("x", 1<<20)
	pour := func(x *call, chunk string) chan error {
		done := make(chan error, 1)
		go func() {
			for {
				if err := x.data(chunk); err != nil {
					done <- err
					return
				}
			}
		}()
		return done
	}
	overBoth(t, func(s *site) { s.config.StreamTimeout = timeout }, func(t *testing.T, s *site, browser *http.Client) {
		id := s.Client("a", domain)
		s.start(func(s *Server) { s.router.idleTimeout = timeout })
		c := s.connect(id, nil, func(o *connectOptions) { o.credit = wire.DefaultCredit })

		answer := make(chan *http.Response, 1)
		go func() {
			res, err := browser.Get(s.url("/"))
			if err != nil {
				t.Error(err)
			}
			answer <- res
		}()
		x := c.next()
		x.body()
		x.headers(200, nil)
		res := <-answer
		done := pour(x, block)
		if got := x.aborted(); got != "Stream timeout" {
			t.Errorf("reason %q", got)
		}
		if err := <-done; err == nil {
			t.Error("no error")
		}
		s.eventually("the request is over", func() bool { return s.session(id).ActiveStreams == 0 })
		if _, err := io.Copy(io.Discard, res.Body); err == nil {
			t.Error("the response ended as if it were complete")
		}

		_, x = s.openWebSocket(c)
		done = pour(x, wsFrame(2, false, block))
		go func() { // the end is ERROR or FIN, whatever comes first
			x.body()
			x.Close()
		}()
		<-done
		s.eventually("the WebSocket is over", func() bool { return s.session(id).ActiveStreams == 0 })
		if c.session.Err() != nil {
			t.Error(c.session.Err())
		}
	})
}

func TestWebSocketCloseWhileBrowserSends(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain)
	s.start()
	c := s.connect(id, nil, func(o *connectOptions) { o.credit = wire.DefaultCredit })
	// The browser is still sending when the target closes. Closing at once would
	// reset the connection, and the browser could lose the close frame.
	b, x := s.openWebSocket(c)
	go x.body()
	stop := make(chan struct{})
	go func() {
		frame := wsFrame(2, true, strings.Repeat("x", 1000))
		for {
			select {
			case <-stop:
				return
			default:
				if _, err := io.WriteString(b, frame); err != nil {
					return
				}
			}
		}
	}()
	time.Sleep(50 * time.Millisecond)
	last := wsFrame(closing, false, "\x03\xe8")
	x.data(last)
	x.end()
	time.Sleep(200 * time.Millisecond)
	got, err := io.ReadAll(b.br)
	close(stop)
	if string(got) != last || errors.Is(err, syscall.ECONNRESET) {
		t.Errorf("%q, %v", got, err)
	}
}
