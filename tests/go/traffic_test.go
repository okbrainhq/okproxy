package e2e

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	opText  = 1
	opClose = 8
	opPing  = 9
)

// target is the web application behind the tunnel.
type target struct{}

// seen is what the target got.
type seen struct {
	Method, URI, Host string
	Headers           http.Header
}

func (target) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	size, _ := strconv.ParseInt(r.URL.Query().Get("size"), 10, 64)
	switch path := r.URL.Path; path {
	case "/headers":
		w.Header()["Set-Cookie"] = []string{"a=1; Path=/", "b=2"}
		w.Header().Set("Connection", "keep-alive, X-Hop")
		w.Header().Set("X-Hop", "1")
		json.NewEncoder(w).Encode(seen{r.Method, r.RequestURI, r.Host, r.Header})
	case "/hash":
		h := sha256.New()
		n, _ := io.Copy(h, r.Body)
		fmt.Fprintf(w, "%d %x", n, h.Sum(nil))
	case "/blob", "/film.mp4":
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		io.Copy(w, blob(size))
	case "/zero": // costs nothing, to measure the tunnel
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		for zeros := make([]byte, 1<<20); size > 0; size -= int64(len(zeros)) {
			if _, err := w.Write(zeros[:min(size, int64(len(zeros)))]); err != nil {
				return
			}
		}
	case "/echo":
		rc.EnableFullDuplex()
		rc.Flush()
		io.Copy(w, r.Body)
	case "/events":
		// The next event goes out after the browser has seen the last one, so a
		// tunnel that holds them back gets stuck.
		w.Header().Set("Content-Type", "text/event-stream")
		next := make(chan struct{}, 1)
		streams.Store(r.URL.RawQuery, next)
		defer streams.Delete(r.URL.RawQuery)
		for i := 0; ; i++ {
			fmt.Fprintf(w, "data: %d\n\n", i)
			if rc.Flush() != nil {
				return
			}
			select {
			case <-next:
			case <-r.Context().Done():
				return
			}
		}
	case "/next":
		if next, ok := streams.Load(r.URL.RawQuery); ok {
			next.(chan struct{}) <- struct{}{}
		}
	case "/ws":
		serveWebSocket(w, r)
	case "/204":
		w.WriteHeader(http.StatusNoContent)
	case "/hello":
		io.WriteString(w, "hello")
	default:
		http.Error(w, "not here", http.StatusNotFound)
	}
}

var streams sync.Map // open /events, by query

// blob is size bytes that do not compress and are the same every time.
func blob(size int64) io.Reader {
	return io.LimitReader(mathrand.NewChaCha8([32]byte{1}), size)
}

func digest(r io.Reader) string {
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return fmt.Sprintf("%d bytes, then %v", n, err)
	}
	return fmt.Sprintf("%d %x", n, h.Sum(nil))
}

func serveWebSocket(w http.ResponseWriter, r *http.Request) {
	conn, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n"+
		"Sec-WebSocket-Protocol: chat\r\n\r\n", base64.StdEncoding.EncodeToString(sum[:]))
	s := &socket{conn, buffered.Reader, false}
	s.send(opText, []byte("welcome "+r.Header.Get("Origin")))
	for {
		op, data, err := s.receive()
		if err != nil || s.send(op, data) != nil || op == opClose {
			return
		}
	}
}

// socket is one end of a WebSocket.
type socket struct {
	net.Conn
	r      *bufio.Reader
	masked bool // what it sends
}

func (s *socket) send(op byte, data []byte) error {
	frame := []byte{0x80 | op}
	mask := byte(0)
	if s.masked {
		mask = 0x80
	}
	switch n := len(data); {
	case n < 126:
		frame = append(frame, mask|byte(n))
	case n < 1<<16:
		frame = binary.BigEndian.AppendUint16(append(frame, mask|126), uint16(n))
	default:
		frame = binary.BigEndian.AppendUint64(append(frame, mask|127), uint64(n))
	}
	if s.masked {
		var key [4]byte
		rand.Read(key[:])
		frame = append(frame, key[:]...)
		for i, b := range data {
			frame = append(frame, b^key[i&3])
		}
	} else {
		frame = append(frame, data...)
	}
	_, err := s.Write(frame)
	return err
}

func (s *socket) receive() (op byte, data []byte, err error) {
	var head [8]byte
	if _, err = io.ReadFull(s.r, head[:2]); err != nil {
		return 0, nil, err
	}
	op = head[0] & 15
	masked, n := head[1]&0x80 != 0, uint64(head[1]&127)
	switch n {
	case 126:
		_, err = io.ReadFull(s.r, head[:2])
		n = uint64(binary.BigEndian.Uint16(head[:]))
	case 127:
		_, err = io.ReadFull(s.r, head[:8])
		n = binary.BigEndian.Uint64(head[:])
	}
	var key [4]byte
	if masked && err == nil {
		_, err = io.ReadFull(s.r, key[:])
	}
	if err != nil {
		return 0, nil, err
	}
	data = make([]byte, n)
	_, err = io.ReadFull(s.r, data)
	for i := range data {
		data[i] ^= key[i&3]
	}
	return op, data, err
}

// browser visits one domain.
type browser struct {
	*world
	host   string
	proto  string // http or https
	client *http.Client
	dial   func() (net.Conn, error)
	quiet  bool // behind a Node client, which cannot do everything

	forwardedFor string // what the target gets as X-Forwarded-For
}

var plain = &http.Client{Timeout: 5 * time.Minute}

// browser asks the server like the proxy in front of it does.
func (w *world) browser(host string) *browser {
	dial := func() (net.Conn, error) { return net.Dial("tcp", w.public) }
	transport := &http.Transport{
		DialContext:         func(context.Context, string, string) (net.Conn, error) { return dial() },
		MaxIdleConnsPerHost: 32,
		DisableCompression:  true,
	}
	w.Cleanup(transport.CloseIdleConnections)
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &browser{world: w, host: host, proto: "http", forwardedFor: "127.0.0.1", dial: dial, client: &http.Client{Transport: transport, Timeout: 5 * time.Minute, CheckRedirect: noRedirect}}
}

func request(method, url string, body io.Reader, headers ...string) *http.Request {
	r, err := http.NewRequest(method, url, body)
	if err != nil {
		panic(err)
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	return r
}

func (b *browser) do(method, path string, body io.Reader, headers ...string) (*http.Response, string, error) {
	res, err := b.client.Do(request(method, b.proto+"://"+b.host+path, body, headers...))
	if err != nil {
		return nil, "", err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	return res, string(data), err
}

// want expects a complete answer.
func (b *browser) want(path string, status int, text string) {
	b.Helper()
	if res, body, err := b.do("GET", path, nil); err != nil || res.StatusCode != status || !strings.Contains(body, text) {
		b.Fatalf("GET %s%s: %v %q %v, want %d %q", b.host, path, res, body, err, status, text)
	}
}

// becomes waits for an answer, after a change that takes a moment.
func (b *browser) becomes(status int, text string) {
	b.Helper()
	b.eventually(fmt.Sprintf("%s answers %d %s", b.host, status, text), func() bool {
		res, body, err := b.do("GET", "/hello", nil)
		return err == nil && res.StatusCode == status && strings.Contains(body, text)
	})
}

// exercise uses the tunnel in every way that matters. The size is for bodies.
func (b *browser) exercise(size int64) {
	b.Helper()
	b.headers()
	b.bodies(size)
	b.events()
	b.webSocket()
}

func (b *browser) headers() {
	b.Helper()
	const uri = "/headers?a=%2F&b=c%20d&&"
	res, body, err := b.do("GET", uri, nil, "Cookie", "x=1", "Origin", "https://"+b.host, "X-Forwarded-Host", "forged",
		"User-Agent", "test", "Accept", "*/*", "X-Hop", "1", "X-Bytes", "caf\xe9")
	var got seen
	if err != nil || json.Unmarshal([]byte(body), &got) != nil {
		b.Fatalf("headers: %v %q %v", res, body, err)
	}
	want := seen{"GET", uri, b.targetAddr, http.Header{
		"Accept": {"*/*"}, "Cookie": {"x=1"}, "User-Agent": {"test"}, "X-Bytes": {"caf\xe9"}, "X-Hop": {"1"},
		"X-Forwarded-For": {b.forwardedFor}, "X-Forwarded-Host": {b.host}, "X-Forwarded-Proto": {b.proto},
	}}
	got.Headers.Del("Connection") // the Node client sends one of its own
	// JSON replaces the byte that is not UTF-8, on both sides of the comparison.
	want.Headers["X-Bytes"] = []string{"caf\ufffd"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		b.Errorf("the target got\n%v, want\n%v", got, want)
	}
	if len(res.Header["Set-Cookie"]) != 2 || res.Header.Get("Content-Type") == "" {
		b.Errorf("the browser got %v", res.Header)
	}
	if res, body, err := b.do("GET", "/none", nil); err != nil || res.StatusCode != 404 || body != "not here\n" {
		b.Errorf("404: %v %q %v", res, body, err)
	}
	if res, body, err := b.do("GET", "/204", nil); err != nil || res.StatusCode != 204 || body != "" {
		b.Errorf("204: %v %q %v", res, body, err)
	}
	if res, body, err := b.do("HEAD", "/hello", nil); err != nil || res.StatusCode != 200 || body != "" {
		b.Errorf("HEAD: %v %q %v", res, body, err)
	}
	methods := []string{"POST", "PUT", "PATCH", "DELETE"}
	if b.quiet {
		methods = methods[:3] // see TestNodeClientDoesNotSmuggle
	}
	for _, method := range methods {
		if _, body, err := b.do(method, "/hash", strings.NewReader("form=1"), "Content-Type", "application/x-www-form-urlencoded"); err != nil ||
			body != digest(strings.NewReader("form=1")) {
			b.Errorf("%s: %q %v", method, body, err)
		}
	}
}

func (b *browser) bodies(size int64) {
	b.Helper()
	want := digest(blob(size))
	// The first kind goes over all lanes, the second over one.
	for _, kind := range []string{"application/json", "application/octet-stream"} {
		if _, body, err := b.do("POST", "/hash", blob(size), "Content-Type", kind); err != nil || body != want {
			b.Errorf("upload as %s: %q %v, want %q", kind, body, err, want)
		}
	}
	for _, path := range []string{"/blob", "/film.mp4"} {
		res, err := b.client.Get(fmt.Sprintf("%s://%s%s?size=%d", b.proto, b.host, path, size))
		if err != nil {
			b.Fatal(err)
		}
		if got := digest(res.Body); got != want {
			b.Errorf("download of %s: %s, want %s", path, got, want)
		}
		res.Body.Close()
	}
	if b.quiet { // without flow control
		return
	}
	res, err := b.client.Do(request("POST", b.proto+"://"+b.host+"/echo", blob(size)))
	if err != nil {
		b.Fatal(err)
	}
	defer res.Body.Close()
	if got := digest(res.Body); got != want {
		b.Errorf("both directions at once: %s, want %s", got, want)
	}
}

var eventID struct {
	sync.Mutex
	n int
}

// watch opens a stream of events. next returns the number of each.
func (b *browser) watch() (next func() (int, error), leave func()) {
	b.Helper()
	eventID.Lock()
	eventID.n++
	id := strconv.Itoa(eventID.n)
	eventID.Unlock()
	res, err := b.client.Get(b.proto + "://" + b.host + "/events?" + id)
	if err != nil || res.Header.Get("Content-Type") != "text/event-stream" {
		b.Fatalf("events: %v %v", res, err)
	}
	lines, first := bufio.NewReader(res.Body), true
	return func() (n int, err error) {
		if !first { // ask the target directly
			res, err := plain.Get("http://" + b.targetAddr + "/next?" + id)
			if err != nil {
				return 0, err
			}
			res.Body.Close()
		}
		first = false
		line, err := lines.ReadString('\n')
		if err == nil {
			_, err = fmt.Sscanf(line, "data: %d\n", &n)
			lines.ReadString('\n')
		}
		return n, err
	}, func() { res.Body.Close() }
}

func (b *browser) events() {
	b.Helper()
	next, leave := b.watch()
	defer leave()
	for i := range 20 {
		if n, err := next(); err != nil || n != i {
			b.Fatalf("event %d: %d, %v", i, n, err)
		}
	}
}

// open starts a WebSocket and reads the greeting of the target.
func (b *browser) open() *socket {
	b.Helper()
	conn, err := b.dial()
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(5 * time.Minute))
	fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nOrigin: https://%s\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: other, chat\r\n\r\n", b.host, b.host)
	r := bufio.NewReader(conn)
	res, err := http.ReadResponse(r, nil)
	if err != nil || res.StatusCode != 101 || res.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" ||
		res.Header.Get("Sec-WebSocket-Protocol") != "chat" {
		b.Fatalf("upgrade: %v %v", res, err)
	}
	s := &socket{conn, r, true}
	if op, data, err := s.receive(); op != opText || string(data) != "welcome https://"+b.host || err != nil {
		b.Fatalf("greeting: %d %q %v", op, data, err)
	}
	return s
}

func (b *browser) webSocket() {
	b.Helper()
	s := b.open()
	for i, size := range []int64{0, 5, 1000, 70_000, 3 << 20} {
		op := byte(opText)
		if i%2 == 1 && size < 126 {
			op = opPing
		}
		data, _ := io.ReadAll(blob(size))
		go s.send(op, data)
		if got, echo, err := s.receive(); got != op || string(echo) != string(data) || err != nil {
			b.Fatalf("echo of %d bytes: %d, %d bytes, %v", size, got, len(echo), err)
		}
	}
	s.send(opClose, []byte("\x03\xe8bye"))
	if op, data, err := s.receive(); op != opClose || string(data) != "\x03\xe8bye" || err != nil {
		b.Fatalf("close: %d %q %v", op, data, err)
	}
	if n, err := s.r.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		b.Errorf("after the close: %d, %v", n, err)
	}
}

// crowd does everything at the same time.
func (b *browser) crowd(size int64) {
	b.Helper()
	b.Run("crowd", func(t *testing.T) {
		w := *b.world
		w.T = t
		b := *b
		b.world = &w
		for range 2 {
			t.Run("events", func(t *testing.T) { t.Parallel(); b.on(t).events() })
			t.Run("socket", func(t *testing.T) { t.Parallel(); b.on(t).webSocket() })
			t.Run("bodies", func(t *testing.T) { t.Parallel(); b.on(t).bodies(size) })
		}
		for range 8 {
			t.Run("small", func(t *testing.T) {
				t.Parallel()
				b := b.on(t)
				for range 50 {
					b.want("/hello", 200, "hello")
				}
			})
		}
	})
}

// on returns b for a subtest.
func (b browser) on(t *testing.T) *browser {
	w := *b.world
	w.T = t
	b.world = &w
	return &b
}
