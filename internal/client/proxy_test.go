package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/client/clienttest"
	"github.com/okbrainhq/okproxy/internal/wire"
	"github.com/okbrainhq/okproxy/internal/wire/wiretest"
)

type request1 = clienttest.Request

// tunnel starts a client with an HTTP target.
func tunnel(t *testing.T, edit func(*Config), h http.HandlerFunc) *rig {
	t.Helper()
	target := httptest.NewServer(h)
	t.Cleanup(target.Close)
	return tunnelTo(t, target.Listener.Addr().String(), edit)
}

func tunnelTo(t *testing.T, target string, edit func(*Config)) *rig {
	t.Helper()
	r := newRig(t, clienttest.New(t), func(c *Config) {
		c.Target = target
		if edit != nil {
			edit(c)
		}
	})
	r.start().Session()
	return r
}

// rawTarget serves each connection with f and hands out what it received.
func rawTarget(t *testing.T, f func(net.Conn, *bufio.Reader)) string {
	t.Helper()
	ln := must(net.Listen("tcp4", "127.0.0.1:0"))
	var wg sync.WaitGroup
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(20 * time.Second))
				f(conn, bufio.NewReader(conn))
			})
		}
	}()
	return ln.Addr().String()
}

// head reads the request line and the headers as they are on the wire.
func head(r *bufio.Reader) (lines []string) {
	for {
		line, err := r.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if err != nil || line == "" {
			return lines
		}
		lines = append(lines, line)
	}
}

func limited(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func (r *rig) do(req request1, body io.Reader) *clienttest.Response {
	r.t.Helper()
	resp, err := r.Do(limited(r.t), req, body)
	if err != nil {
		r.t.Fatalf("%s %s: %v\n%s", req.Method, req.Path, err, r.log)
	}
	return resp
}

// aborted expects the stream to end with an ERROR.
func aborted(t *testing.T, st *wire.Stream, message string) {
	t.Helper()
	for {
		_, err := st.Recv(limited(t))
		if err == nil {
			continue
		}
		if a, ok := errors.AsType[wire.ErrStreamAborted](err); !ok || a.Msg != message {
			t.Fatalf("got %v, want ERROR %q", err, message)
		}
		return
	}
}

func fin(t *testing.T, st *wire.Stream) {
	t.Helper()
	if err := st.Send(limited(t), wire.TypeFin, nil); err != nil {
		t.Fatal(err)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("timed out: " + what)
}

func TestRequestHeaders(t *testing.T) {
	seen := make(chan []string, 1)
	target := rawTarget(t, func(c net.Conn, r *bufio.Reader) {
		seen <- head(r)
		io.WriteString(c, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
	})
	in := map[string]any{
		"host": "a.example.com", "accept": "*/*", "cookie": "a=1; b=2", "x-custom": "caf\u00c3\u00a9", "x-far": "\u4e2d",
		"origin": "https://a.example.com", "referer": "https://a.example.com/x", "expect": "100-continue",
		"connection": "keep-alive, x-custom", "keep-alive": "5", "proxy-authenticate": "x", "proxy-authorization": "x", "te": "trailers",
		"trailer": "x", "transfer-encoding": "chunked", "upgrade": "h2c", "content-length": "12",
		"x-forwarded-for": "6.6.6.6", "x-forwarded-host": "evil", "x-forwarded-proto": "evil", "x-forwarded-port": "1", "x-forwarded-path": "/", "forwarded": "for=6.6.6.6",
		"accept-language": []string{"en", "de"},
	}
	req := request1{Method: "GET", Path: "/", Headers: in, PublicHost: "a.example.com", PublicProto: "https", RemoteAddress: "203.0.113.5", ClientSerial: "7"}
	for _, preserve := range []bool{false, true} {
		r := tunnelTo(t, target, func(c *Config) { c.PreserveHost = preserve })
		r.do(req, nil)
		got := <-seen
		slices.Sort(got[1:])
		want := []string{"GET / HTTP/1.1", "Accept-Language: de", "Accept-Language: en", "Accept: */*", "Cookie: a=1; b=2", "Host: " + target,
			"X-Custom: caf\xc3\xa9", "X-Forwarded-For: 203.0.113.5", "X-Forwarded-Host: a.example.com", "X-Forwarded-Proto: https"}
		if preserve {
			want[5] = "Host: a.example.com"
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		// What the server does not know is not invented.
		r.do(request1{Path: "/"}, nil)
		if got := <-seen; !slices.Equal(got, []string{"GET / HTTP/1.1", "Host: " + target}) {
			t.Fatalf("%q", got)
		}
	}
}

func TestPathIsExact(t *testing.T) {
	paths := []string{"/", "/a%2Fb", "//x", "//x/y?a=b%20c", "//x?", "/?a=b%20c", "/?", "/a|b?c={d}", "/a%zz", "/%E4%B8%AD?q=%2f", "/a+b;c=d,e",
		"/#x", "http://other.example.com/x?y", "/a//b/../c/./d", "/\"<>^`\\", "/[1]", "/raw\u00c3\u00a9"}
	for _, path := range paths {
		u, err := targetURL("localhost:1", path)
		if plain, _ := toBytes(path); err != nil || u.RequestURI() != plain {
			t.Errorf("%q becomes %q, %v", path, u.RequestURI(), err)
		}
	}
	// The one exception keeps its meaning.
	if u, err := targetURL("localhost:1", "//a|b%2F?c|d"); err != nil || u.RequestURI() != "//a%7Cb%2F?c|d" {
		t.Error(u.RequestURI(), err)
	}
	for _, path := range []string{"/a b", "/a\r\nX: y", "/\x00", "/\x7f", "/\u4e2d"} {
		if u, err := targetURL("localhost:1", path); err == nil {
			t.Errorf("%q becomes %q", path, u.RequestURI())
		}
	}

	seen := make(chan string, 1)
	r := tunnelTo(t, rawTarget(t, func(c net.Conn, br *bufio.Reader) {
		seen <- head(br)[0]
		io.WriteString(c, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
	}), nil)
	for _, path := range paths {
		r.do(request1{Method: "PROPFIND", Path: path}, nil)
		plain, _ := toBytes(path)
		if got := <-seen; got != "PROPFIND "+plain+" HTTP/1.1" {
			t.Errorf("%q arrives as %q", path, got)
		}
	}
	r.do(request1{Method: "OPTIONS", Path: "*"}, nil)
	if got := <-seen; got != "OPTIONS * HTTP/1.1" {
		t.Error(got)
	}
	for _, bad := range []request1{{Path: "/a b"}, {Path: "/", Method: "CONNECT"}} {
		st := r.Open(bad)
		fin(t, st)
		aborted(t, st, "Invalid request")
	}
}

func TestInvalidOpening(t *testing.T) {
	r := tunnelTo(t, "127.0.0.1:1", nil)
	for typ, want := range map[byte]string{wire.TypeHeaders: "Invalid request", wire.TypeUpgrade: "Invalid upgrade request"} {
		for _, payload := range []string{"", "{", "[]", `{"method":5}`, `{"method":"GET","headers":[]}`, `{"headers":{}}`} {
			st := must(r.Session().Open(false))
			if err := st.Send(t.Context(), typ, []byte(payload)); err != nil {
				t.Fatal(err)
			}
			aborted(t, st, want)
		}
	}
}

func TestResponse(t *testing.T) {
	r := tunnelTo(t, rawTarget(t, func(c net.Conn, br *bufio.Reader) {
		head(br)
		io.WriteString(c, "HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 418 Teapot\r\nContent-Length: 2\r\nContent-Type: text/x\r\nSet-Cookie: a=1; Path=/\r\n"+
			"Set-Cookie: b=2\r\nX-Name: caf\xc3\xa9\r\nX-One: 1\r\nConnection: keep-alive, x-HOP\r\nConnection: X-Hop2\r\nX-Hop: 1\r\nX-Hop2: 1\r\nKeep-Alive: 5\r\nUpgrade: h2\r\nX-Forwarded-For: 1\r\nForwarded: x\r\n"+
			"Content-Encoding: gzip\r\nLocation: http://127.0.0.1/\r\n\r\nhi")
	}), nil)
	resp := r.do(request1{Path: "/"}, nil)
	want := map[string][]string{"content-type": {"text/x"}, "set-cookie": {"a=1; Path=/", "b=2"}, "x-name": {"caf\u00c3\u00a9"}, "x-one": {"1"},
		"content-encoding": {"gzip"}, "location": {"http://127.0.0.1/"}}
	if resp.Status != 418 || string(resp.Body) != "hi" || fmt.Sprint(resp.Headers) != fmt.Sprint(want) {
		t.Fatalf("%d %q %v", resp.Status, resp.Body, resp.Headers)
	}
}

// These answers have no body, whatever their headers say.
func TestAnswerWithoutBody(t *testing.T) {
	r := tunnel(t, nil, func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("ETag", `"1"`)
		switch q.URL.Path {
		case "/204":
			w.WriteHeader(204)
		case "/304":
			w.WriteHeader(304)
		default:
			w.Header().Set("Content-Length", "1000")
		}
	})
	for path, want := range map[string]int{"/": 200, "/204": 204, "/304": 304} {
		resp := r.do(request1{Method: "HEAD", Path: path}, nil)
		if resp.Status != want || len(resp.Body) != 0 || resp.Headers["etag"] == nil || resp.Headers["content-length"] != nil {
			t.Errorf("%s: %+v", path, resp)
		}
	}
}

// The request to the target starts with the first DATA or the FIN.
func TestRequestStart(t *testing.T) {
	type start struct {
		head []string
		body string
	}
	seen := make(chan start, 1)
	r := tunnel(t, nil, func(w http.ResponseWriter, q *http.Request) {
		body, _ := io.ReadAll(q.Body)
		seen <- start{[]string{q.Method, q.Header.Get("Content-Length"), strings.Join(q.TransferEncoding, ","), q.UserAgent(), q.Header.Get("Accept-Encoding")}, string(body)}
	})
	st := r.Open(request1{Method: "POST", Path: "/"})
	select {
	case <-seen:
		t.Fatal("the request went out with the headers")
	case <-time.After(100 * time.Millisecond):
	}
	fin(t, st)
	if _, err := clienttest.Read(limited(t), st); err != nil {
		t.Fatal(err)
	}
	if got := <-seen; !slices.Equal(got.head, []string{"POST", "0", "", "", ""}) {
		t.Fatalf("%q", got)
	}
	for _, method := range []string{"POST", "PUT", "DELETE", "GET"} {
		r.do(request1{Method: method, Path: "/"}, strings.NewReader("abc"))
		if got := <-seen; !slices.Equal(got.head, []string{method, "", "chunked", "", ""}) || got.body != "abc" {
			t.Fatalf("%q", got)
		}
	}
	r.do(request1{Method: "GET", Path: "/"}, nil)
	if got := <-seen; !slices.Equal(got.head, []string{"GET", "", "", "", ""}) {
		t.Fatalf("%q", got)
	}
}

// No redirects, no proxy from the environment, no automatic gunzip, no cookies.
func TestTransportAddsNothing(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	var hits atomic.Int32
	r := tunnel(t, nil, func(w http.ResponseWriter, q *http.Request) {
		hits.Add(1)
		w.Header().Set("Location", "/again")
		w.Header().Set("Set-Cookie", "a=1")
		w.WriteHeader(302)
	})
	for range 2 {
		if resp := r.do(request1{Path: "/"}, nil); resp.Status != 302 {
			t.Fatal(resp)
		}
	}
	if hits.Load() != 2 {
		t.Fatal(hits.Load())
	}
	p := newProxy(&Config{TargetTimeout: -1, TargetKeepAlive: time.Hour}, 1000, &traffic{}, nil)
	if tr := p.transport; tr.MaxConnsPerHost != 1000 || tr.MaxIdleConnsPerHost != 256 || tr.MaxIdleConns != 256 || tr.IdleConnTimeout != time.Hour ||
		!tr.DisableCompression || tr.Proxy != nil || tr.Protocols.HTTP2() || tr.Protocols.UnencryptedHTTP2() {
		t.Fatalf("%+v", tr)
	}
	if tr := newProxy(&Config{TargetKeepAlive: -1}, 8, nil, nil).transport; tr.IdleConnTimeout != 0 || tr.MaxIdleConnsPerHost != 8 {
		t.Fatalf("%+v", tr)
	}
}

// Connections to the target are kept, and never more than there are streams.
func TestTargetConnections(t *testing.T) {
	var open, most, total atomic.Int32
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { time.Sleep(time.Millisecond) }))
	target.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			total.Add(1)
			n := open.Add(1)
			for old := most.Load(); n > old && !most.CompareAndSwap(old, n); old = most.Load() {
			}
		case http.StateClosed:
			open.Add(-1)
		}
	}
	target.Start()
	defer target.Close()
	r := newRig(t, clienttest.New(t), func(c *Config) { c.Target = target.Listener.Addr().String() })
	r.Set(clienttest.MaxStreams(4))
	r.start().Session()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 25 {
				if resp, err := r.Do(limited(t), request1{Path: "/"}, nil); err != nil || resp.Status != 200 {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if most.Load() > 4 || total.Load() > 8 {
		t.Fatalf("%d at once, %d in total", most.Load(), total.Load())
	}
}

// net/http would repeat these requests: they are harmless by their method or
// carry a key. But the target may have worked on them, and its answer is lost.
func TestRequestIsSentOnce(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]int{}
	r := tunnelTo(t, rawTarget(t, func(c net.Conn, br *bufio.Reader) {
		for {
			lines := head(br)
			if len(lines) == 0 {
				return
			}
			mu.Lock()
			seen[lines[0]]++
			mu.Unlock()
			if !strings.HasPrefix(lines[0], "GET /first") {
				return // without an answer
			}
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		}
	}), nil)
	key := map[string]any{"idempotency-key": "1"}
	for i, req := range []request1{
		{Method: "GET", Path: "/x"}, {Method: "HEAD", Path: "/x"}, {Method: "OPTIONS", Path: "/x"}, {Method: "TRACE", Path: "/x"},
		{Method: "POST", Path: "/x", Headers: key}, {Method: "DELETE", Path: "/x"},
		{Method: "GET", Path: "/ws", Protocol: "websocket", Headers: map[string]any{"connection": "Upgrade", "upgrade": "websocket"}},
	} {
		for range 3 { // several kept connections, each of which could get a copy
			var firsts sync.WaitGroup
			for range 3 {
				firsts.Go(func() { r.do(request1{Path: fmt.Sprintf("/first%d", i)}, nil) })
			}
			firsts.Wait()
			mu.Lock()
			clear(seen)
			mu.Unlock()
			st := r.Open(req)
			what := "Target error: ECONNRESET"
			if req.Protocol == "" {
				fin(t, st)
			} else {
				what = "Upgrade failed: ECONNRESET"
			}
			aborted(t, st, what)
			mu.Lock()
			if n := seen[req.Method+" "+req.Path+" HTTP/1.1"]; n != 1 || len(seen) != 1 {
				t.Errorf("%s %s: the target got %v", req.Method, req.Path, seen)
			}
			mu.Unlock()
		}
	}
}

// If the target has closed the kept connection, nothing was sent, and the
// request uses a new one.
func TestKeptConnectionIsGone(t *testing.T) {
	var kept atomic.Pointer[net.Conn]
	r := tunnelTo(t, rawTarget(t, func(c net.Conn, br *bufio.Reader) {
		kept.Store(&c)
		for len(head(br)) > 0 {
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		}
	}), nil)
	for i := range 20 {
		if resp := r.do(request1{Path: "/"}, nil); resp.Status != 200 {
			t.Fatal(i, resp.Status)
		}
		(*kept.Load()).Close()
		time.Sleep(20 * time.Millisecond) // for the FIN to arrive
	}
}

func TestTargetTimeout(t *testing.T) {
	var gone atomic.Int32
	r := tunnel(t, func(c *Config) { c.TargetTimeout = 300 * time.Millisecond }, func(w http.ResponseWriter, q *http.Request) {
		io.Copy(io.Discard, q.Body)
		if q.URL.Path == "/slow-body" {
			w.(http.Flusher).Flush()
			time.Sleep(500 * time.Millisecond)
			io.WriteString(w, "late")
			return
		}
		<-q.Context().Done()
		gone.Add(1)
	})
	// It counts from the end of the request, however long that takes.
	st := r.Open(request1{Method: "POST", Path: "/hang"})
	for range 3 {
		if err := st.Send(t.Context(), wire.TypeData, []byte("x")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	at := time.Now()
	fin(t, st)
	resp, err := clienttest.Read(limited(t), st)
	if err != nil || resp.Status != 504 || string(resp.Body) != "Target response timeout" || resp.Headers["content-type"][0] != "text/plain" {
		t.Fatal(resp, err)
	}
	if d := time.Since(at); d < 290*time.Millisecond || d > 10*time.Second {
		t.Fatal(d)
	}
	eventually(t, "the target request ends", func() bool { return gone.Load() == 1 })
	// It stops at the headers of the answer.
	if resp := r.do(request1{Path: "/slow-body"}, nil); resp.Status != 200 || string(resp.Body) != "late" {
		t.Fatal(resp)
	}
}

func TestTargetTimeoutOff(t *testing.T) {
	r := tunnel(t, func(c *Config) { c.TargetTimeout = -1 }, func(w http.ResponseWriter, q *http.Request) { time.Sleep(300 * time.Millisecond) })
	if resp := r.do(request1{Path: "/"}, nil); resp.Status != 200 {
		t.Fatal(resp)
	}
}

func TestTargetRefused(t *testing.T) {
	ln := must(net.Listen("tcp4", "127.0.0.1:0"))
	ln.Close()
	r := tunnelTo(t, ln.Addr().String(), nil)
	at := time.Now()
	for _, body := range []io.Reader{nil, strings.NewReader("abc"), io.LimitReader(rand.Reader, 5<<20)} {
		resp := r.do(request1{Method: "POST", Path: "/?token=secret"}, body)
		if resp.Status != 502 || string(resp.Body) != "Target service not available" || resp.Headers["content-type"][0] != "text/plain" {
			t.Fatal(resp)
		}
	}
	if d := time.Since(at); d > 15*time.Second {
		t.Fatal(d)
	}
	if strings.Contains(r.log.String(), "secret") {
		t.Fatal("a query is in the log")
	}
	if st := r.c.Status(); st.State != StateConnected || st.Reconnects != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestTargetErrors(t *testing.T) {
	reset := func(c net.Conn) { c.(*net.TCPConn).SetLinger(0) }
	r := tunnelTo(t, rawTarget(t, func(c net.Conn, br *bufio.Reader) {
		line := head(br)[0]
		switch {
		case strings.Contains(line, "/hangup"):
		case strings.Contains(line, "/reset"):
			reset(c)
		case strings.Contains(line, "/short-chunks"):
			io.WriteString(c, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
		case strings.Contains(line, "/short"):
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello")
		case strings.Contains(line, "/cut"):
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello")
			time.Sleep(50 * time.Millisecond)
			reset(c)
		case strings.Contains(line, "/upgrade"):
			io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n")
			br.ReadByte()
		case strings.Contains(line, "/garbage"):
			io.WriteString(c, "hello\r\n\r\n")
		case strings.Contains(line, "/huge"):
			io.WriteString(c, "HTTP/1.1 200 OK\r\n"+strings.Repeat("X-A: "+strings.Repeat("a", 1000)+"\r\n", 600)+"\r\n")
		}
	}), nil)
	for path, want := range map[string]string{
		"/hangup": "Target error: ECONNRESET", "/reset": "Target error: ECONNRESET", "/short": "Target response closed",
		"/short-chunks": "Target response closed", "/cut": "Target error: ECONNRESET", "/upgrade": "Target error", "/garbage": "Target error", "/huge": "Target error",
	} {
		st := r.Open(request1{Path: path})
		fin(t, st)
		aborted(t, st, want)
	}
	r2 := tunnelTo(t, "no-such-host.invalid:80", nil)
	st := r2.Open(request1{Path: "/"})
	fin(t, st)
	aborted(t, st, "Target error: ENOTFOUND")
}

// An ERROR of the server cancels the target request, and nothing goes back.
func TestCancelledByServer(t *testing.T) {
	entered, gone := make(chan bool, 1), make(chan bool, 1)
	r := tunnel(t, nil, func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/ok" {
			return
		}
		if q.URL.Path == "/streaming" {
			w.(http.Flusher).Flush()
		}
		entered <- true
		if _, err := io.Copy(io.Discard, q.Body); (err == nil) == (q.URL.Path == "/uploading") {
			t.Errorf("%s: the target sees the end of the body as %v", q.URL.Path, err)
		}
		<-q.Context().Done()
		gone <- true
	})
	for _, path := range []string{"/waiting", "/streaming", "/uploading"} {
		st := r.Open(request1{Method: "POST", Path: path})
		if path == "/uploading" {
			if err := st.Send(t.Context(), wire.TypeData, []byte("x")); err != nil {
				t.Fatal(err)
			}
		} else {
			fin(t, st)
		}
		<-entered
		st.Abort("Public client closed connection")
		select {
		case <-gone:
		case <-time.After(5 * time.Second):
			t.Fatal(path + ": the target request goes on")
		}
	}
	eventually(t, "streams end", func() bool { return r.c.Status().ActiveStreams == 0 })
	if resp := r.do(request1{Path: "/ok"}, nil); resp.Status != 200 {
		t.Fatal(resp)
	}
}

func TestLargeBodies(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]func(*Config){"one lane": nil, "four lanes": func(c *Config) { c.ParallelSockets = 4 }} {
		for _, mode := range []string{"multipath", "single-flow"} {
			t.Run(name+" "+mode, func(t *testing.T) {
				r := tunnel(t, edit, func(w http.ResponseWriter, q *http.Request) {
					http.NewResponseController(w).EnableFullDuplex()
					io.Copy(w, q.Body)
				})
				if edit != nil {
					r.Lanes(4)
				}
				h, size := sha256.New(), int64(40<<20)
				resp := r.do(request1{Method: "POST", Path: "/", TunnelMode: mode}, io.TeeReader(io.LimitReader(rand.Reader, size), h))
				if got := sha256.Sum256(resp.Body); int64(len(resp.Body)) != size || !bytes.Equal(got[:], h.Sum(nil)) {
					t.Fatalf("%d bytes, or other ones", len(resp.Body))
				}
				if s := r.c.Status(); s.BytesIn != uint64(size) || s.BytesOut != uint64(size) || s.Reconnects != 0 {
					t.Fatalf("%+v", s)
				}
			})
		}
	}
}

// A stream that the server marks as single-flow is answered on one lane.
func TestSingleFlow(t *testing.T) {
	r := newRig(t, clienttest.New(t), func(c *Config) { c.ParallelSockets = 3 })
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { w.Write(make([]byte, 1<<20)) }))
	defer target.Close()
	r.c.cfg.Target = target.Listener.Addr().String()
	var mu sync.Mutex
	got := map[net.Conn]int{}
	r.Set(clienttest.Wrap(func(c net.Conn) net.Conn {
		return &counted{Conn: c, add: func(n int) { mu.Lock(); got[c] += n; mu.Unlock() }}
	}))
	r.start().Lanes(3)
	for _, mode := range []string{"single-flow", "multipath"} {
		mu.Lock()
		clear(got)
		mu.Unlock()
		if resp := r.do(request1{Path: "/", TunnelMode: mode}, nil); len(resp.Body) != 1<<20 {
			t.Fatal(len(resp.Body))
		}
		busy := func() (n int) {
			mu.Lock()
			defer mu.Unlock()
			for _, bytes := range got {
				if bytes >= 1<<20 {
					n++
				}
			}
			return n
		}
		if mode == "multipath" {
			eventually(t, "all lanes carry it", func() bool { return busy() == 3 })
		} else if n := busy(); n != 1 {
			t.Fatalf("%d lanes carried a single-flow answer", n)
		}
	}
	for _, payload := range []string{`{"tunnelMode":"single-flow"}`, `{"singleFlow":true}`, `{"tunnel":{"singleFlow":true}}`} {
		var o opening
		if err := unmarshal(payload, &o); err != nil || !o.singleFlow() {
			t.Error(payload, err)
		}
	}
}

type counted struct {
	net.Conn
	add func(int)
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.add(n)
	return n, err
}

// The answer may come before the request is complete.
func TestEarlyResponse(t *testing.T) {
	r := tunnelTo(t, rawTarget(t, func(c net.Conn, br *bufio.Reader) {
		status := "200 OK"
		if strings.Contains(head(br)[0], "/too-large") {
			status = "413 Too Large"
		}
		io.WriteString(c, "HTTP/1.1 "+status+"\r\nContent-Length: 5\r\nConnection: close\r\n\r\nearly")
		time.Sleep(50 * time.Millisecond) // closes with the rest of the upload unread
	}), nil)
	for path, want := range map[string]int{"/ok": 200, "/too-large": 413} {
		st := r.Open(request1{Method: "POST", Path: path})
		if err := st.Send(t.Context(), wire.TypeData, make([]byte, 100)); err != nil {
			t.Fatal(err)
		}
		resp, err := clienttest.Head(limited(t), st)
		if err != nil || resp.Status != want {
			t.Fatal(path, resp, err)
		}
		if f, err := st.Recv(limited(t)); err != nil || string(f.Payload) != "early" {
			t.Fatal(f, err)
		}
		if want == 200 {
			// A complete answer to an incomplete request would be a lie, so its
			// end waits. The rest of the upload is taken and dropped.
			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			if f, err := st.Recv(ctx); err != context.DeadlineExceeded {
				t.Fatal(f, err)
			}
			cancel()
			if err := clienttest.Upload(limited(t), st, io.LimitReader(rand.Reader, 8<<20)); err != nil {
				t.Fatal(err)
			}
		}
		if f, err := st.Recv(limited(t)); err != nil || f.Type != wire.TypeFin {
			t.Fatal(f, err)
		}
		st.Close()
	}
	if s := r.c.Status(); s.Reconnects != 0 {
		t.Fatalf("%+v", s)
	}
}

func TestServerSentEvents(t *testing.T) {
	next := make(chan string)
	r := tunnel(t, func(c *Config) { c.TargetTimeout = 200 * time.Millisecond }, func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
		for text := range next {
			io.WriteString(w, text)
			w.(http.Flusher).Flush()
		}
	})
	st := r.Open(request1{Path: "/events"})
	fin(t, st)
	if resp, err := clienttest.Head(limited(t), st); err != nil || resp.Headers["content-type"][0] != "text/event-stream" {
		t.Fatal(resp, err) // the headers come before any event
	}
	for i := range 5 {
		text := fmt.Sprintf("data: %d\n\n", i)
		next <- text
		if f, err := st.Recv(limited(t)); err != nil || string(f.Payload) != text {
			t.Fatal(f, err)
		}
		time.Sleep(60 * time.Millisecond) // longer in total than the target timeout
	}
	close(next)
	if f, err := st.Recv(limited(t)); err != nil || f.Type != wire.TypeFin {
		t.Fatal(f, err)
	}
}

// A target that reads slowly holds up its own stream only.
func TestSlowTarget(t *testing.T) {
	for _, credit := range []bool{true, false} {
		release := make(chan struct{})
		slow := tunnelWith(t, clienttest.Credit(credit), func(w http.ResponseWriter, q *http.Request) {
			if q.URL.Path == "/slow" {
				<-release
			}
			n, _ := io.Copy(io.Discard, q.Body)
			fmt.Fprint(w, n)
		})
		st := slow.Open(request1{Method: "POST", Path: "/slow"})
		size := int64(3 << 20) // without credit, more than 4 MiB would abort the stream
		if credit {
			size = 30 << 20
		}
		sent := make(chan error, 1)
		go func() { sent <- clienttest.Upload(context.Background(), st, io.LimitReader(rand.Reader, size)) }()
		time.Sleep(100 * time.Millisecond)
		for range 20 {
			if resp := slow.do(request1{Method: "POST", Path: "/fast"}, strings.NewReader("abc")); string(resp.Body) != "3" {
				t.Fatal(resp)
			}
		}
		if s := slow.c.Status(); credit && s.BytesIn > 8<<20 {
			t.Fatalf("took %d bytes that nobody reads", s.BytesIn)
		}
		close(release)
		if resp, err := clienttest.Read(limited(t), st); err != nil || string(resp.Body) != fmt.Sprint(size) {
			t.Fatal(resp, err)
		}
		if err := <-sent; err != nil {
			t.Fatal(err)
		}
	}
}

func tunnelWith(t *testing.T, o clienttest.Option, h http.HandlerFunc) *rig {
	t.Helper()
	target := httptest.NewServer(h)
	t.Cleanup(target.Close)
	r := newRig(t, clienttest.New(t), func(c *Config) { c.Target = target.Listener.Addr().String() })
	r.Set(o)
	r.start().Session()
	return r
}

// A server that reads slowly stops the target, but not other streams.
func TestSlowReader(t *testing.T) {
	var written atomic.Int64
	size := int64(64 << 20)
	r := tunnel(t, nil, func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/fast" {
			return
		}
		for piece := make([]byte, 64<<10); written.Load() < size; written.Add(int64(len(piece))) {
			if _, err := w.Write(piece); err != nil {
				return
			}
		}
	})
	st := r.Open(request1{Path: "/big"})
	fin(t, st)
	if _, err := clienttest.Head(limited(t), st); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	for range 20 {
		r.do(request1{Path: "/fast"}, nil)
	}
	if n := written.Load(); n > 24<<20 { // the window plus socket buffers
		t.Fatalf("the target could write %d bytes", n)
	}
	var got int64
	for {
		f, err := st.Recv(limited(t))
		if err != nil {
			t.Fatal(err)
		}
		if f.Type == wire.TypeFin {
			break
		}
		got += int64(len(f.Payload))
	}
	if got != size || r.c.Status().Reconnects != 0 {
		t.Fatal(got)
	}
}

// A lane with little bandwidth and high latency carries everything in the end.
func TestSlowLane(t *testing.T) {
	r := newRig(t, clienttest.New(t), func(c *Config) { c.ParallelSockets = 2 })
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		http.NewResponseController(w).EnableFullDuplex()
		io.Copy(w, q.Body)
	}))
	defer target.Close()
	r.c.cfg.Target = target.Listener.Addr().String()
	n := 0
	r.Set(clienttest.Wrap(func(c net.Conn) net.Conn {
		w := wiretest.Wrap(c)
		if n++; n == 1 {
			w.SetDelay(150 * time.Millisecond)
			return &slowReads{w}
		}
		return w
	}))
	r.start().Lanes(2)
	body := make([]byte, 6<<20)
	rand.Read(body)
	resp := r.do(request1{Method: "POST", Path: "/"}, bytes.NewReader(body))
	if !bytes.Equal(resp.Body, body) || r.c.Status().Reconnects != 0 {
		t.Fatal(len(resp.Body), r.c.Status())
	}
}

type slowReads struct{ net.Conn }

func (c *slowReads) Read(p []byte) (int, error) {
	time.Sleep(time.Millisecond)
	return c.Conn.Read(p[:min(len(p), 8<<10)])
}

// When the session is reset, the requests of the old one end at the target and
// nothing of them reaches the new one.
func TestSessionReset(t *testing.T) {
	var running, finished atomic.Int32
	r := tunnel(t, func(c *Config) { c.ParallelSockets = 2 }, func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/new" {
			io.WriteString(w, "new")
			return
		}
		if q.URL.Path == "/old/streaming" {
			http.NewResponseController(w).EnableFullDuplex() // or Flush waits for the upload
			io.WriteString(w, "old")
			w.(http.Flusher).Flush()
		}
		running.Add(1)
		io.Copy(io.Discard, q.Body)
		<-q.Context().Done()
		finished.Add(1)
		io.WriteString(w, "old")
	})
	r.Lanes(2)
	r.wait("both lanes", func(s Status) bool { return s.Lanes[1].State == LaneConnected })
	r.do(request1{Path: "/new"}, nil) // one kept connection belongs to every session here
	unchanged(t, func() {
		for round := range 5 {
			old := r.Lanes(2)
			running.Store(0)
			finished.Store(0)
			for i := range 10 {
				st := r.Open(request1{Method: "POST", Path: []string{"/old/streaming", "/old/waiting"}[i%2]})
				if i%3 == 0 {
					st.Send(t.Context(), wire.TypeData, []byte("x"))
				} else {
					fin(t, st)
				}
			}
			eventually(t, "requests run", func() bool { return running.Load() == 10 })
			r.Drop()
			sess := r.Lanes(2)
			eventually(t, "requests were cancelled", func() bool { return finished.Load() == 10 })
			if sess == old {
				t.Fatal("same session")
			}
			// Stream IDs start again at 1. A stray frame of the old streams 1 to
			// 10 would be out of order here and fail the session.
			for range 20 {
				if resp := r.do(request1{Path: "/new"}, nil); string(resp.Body) != "new" {
					t.Fatalf("%q", resp.Body)
				}
			}
			if s := r.c.Status(); s.Reconnects != round+1 || sess.Err() != nil {
				t.Fatalf("%+v, %v", s, sess.Err())
			}
		}
		// Two quick requests can leave two kept connections. Start again with a
		// session that has one, like before.
		r.Drop()
		r.Lanes(2)
		r.do(request1{Path: "/new"}, nil)
	})
}

func TestNoGoroutineLeaks(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/hang":
			<-q.Context().Done()
		case "/ws":
			c, _, _ := http.NewResponseController(w).Hijack()
			defer c.Close()
			io.WriteString(c, accept101+"\r\n")
			io.Copy(io.Discard, c)
		}
	}))
	defer target.Close()
	s := clienttest.New(t)
	unchanged(t, func() {
		r := newRig(t, s, func(c *Config) { c.Target, c.ParallelSockets = target.Listener.Addr().String(), 4 })
		r.start().Lanes(4)
		for range 10 {
			r.do(request1{Method: "POST", Path: "/"}, strings.NewReader("x"))
			fin(t, r.Open(request1{Path: "/hang"}))
			r.Open(request1{Method: "POST", Path: "/never-finished"})
			upgraded(t, r.Open(request1{Path: "/ws", Protocol: "websocket", Headers: map[string]any{"connection": "Upgrade", "upgrade": "websocket"}}))
		}
		eventually(t, "requests run", func() bool { return r.c.Status().ActiveStreams == 30 })
		r.end()
		if st := r.c.Status(); st.ActiveStreams != 0 {
			t.Fatalf("%+v", st)
		}
		target.CloseClientConnections()
	})
}
