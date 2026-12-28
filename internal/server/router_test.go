package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/wire"
)

func TestOpeningPayload(t *testing.T) {
	t.Parallel()
	overBoth(t, nil, func(t *testing.T, s *site, browser *http.Client) {
		id := s.Client("a", domain)
		s.start()
		c := s.connect(id, nil)
		const path = "/a%2Fb//x?a=b%20c&d=%zz"
		r, _ := http.NewRequest("POST", s.url("/"), strings.NewReader("body"))
		r.URL.Opaque = path // is sent as it is
		r.Header = http.Header{
			"X-Multi": {"1", "2"}, "Cookie": {"a=1", "b=2"}, "Referer": {"https://one.example.test/", "https://two.example.test/"},
			"Origin": {"https://one.example.test"}, "X-Bytes": {"caf\xc3\xa9"}, "User-Agent": {"test"},
		}
		go browser.Do(r)
		x := c.next()
		if x.typ != wire.TypeHeaders {
			t.Errorf("type %d", x.typ)
		}
		headers := x.raw["headers"].(map[string]any)
		x.raw["headers"] = nil
		proto := "http"
		if s.edgeCA != nil {
			proto = "https"
		}
		want := map[string]any{
			"method": "POST", "path": path, "headers": nil, "clientSerial": id.Serial, "publicHost": domain, "publicProto": proto,
			"remoteAddress": "127.0.0.1", "tunnelMode": "multipath", "tunnel": map[string]any{"singleFlow": false},
		}
		if !reflect.DeepEqual(x.raw, want) {
			t.Errorf("payload\n%v, want\n%v", x.raw, want)
		}
		for name, value := range map[string]any{
			"host": domain, "x-multi": "1, 2", "cookie": "a=1; b=2", "referer": "https://one.example.test/", "origin": "https://one.example.test",
			"x-bytes": "caf\u00c3\u00a9", "user-agent": "test", "content-length": "4",
		} {
			if headers[name] != value {
				t.Errorf("header %s = %q, want %q", name, headers[name], value)
			}
		}
		for name := range headers {
			if name != strings.ToLower(name) {
				t.Errorf("header %s is not in lower case", name)
			}
		}
		x.reply(200, "")
	})
}

// RFC 9110, 7.6.1: Connection lists headers that end here.
func TestConnectionHeaders(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain)
	s.start()
	c := s.connect(id, nil)
	for lines, want := range map[string][]string{
		"Connection: keep-alive":                        {"host", "x-a", "x-b"},
		"Connection: X-A, close":                        {"host", "x-b"},
		"Connection: x-a\r\nConnection: ,X-B ,, x-none": {"host"},
		"Connection: upgrade\r\nHTTP2-Settings: x":      {"host", "http2-settings", "x-a", "x-b"},
		"Connection: Host, X-A":                         {"host", "x-b"},
	} {
		b := s.raw()
		b.send("GET / HTTP/1.1\r\nHost: " + domain + "\r\nX-A: 1\r\nX-B: 2\r\n" + lines + "\r\n\r\n")
		x := c.next()
		got := slices.Sorted(maps.Keys(x.raw["headers"].(map[string]any)))
		if !slices.Equal(got, want) {
			t.Errorf("%q: %v, want %v", lines, got, want)
		}
		x.reply(200, "")
		b.response()
	}
}

func TestRequestTargets(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain)
	s.start()
	s.connect(id, func(c *call) { c.body(); c.reply(200, c.open.Method+" "+c.open.Path) })
	for _, line := range []string{"GET /", "GET //x", "GET /%2F?a=b%20c", "OPTIONS *", "GET /?", "GET /a/../b", "GET http://" + domain + "/abs?x", "FOO /x", "PATCH /x#y"} {
		b := s.raw()
		b.send(line + " HTTP/1.1\r\nHost: " + domain + "\r\n\r\n")
		if res, body := b.response(); res.StatusCode != 200 || body != line {
			t.Errorf("%s: %d %q", line, res.StatusCode, body)
		}
	}
	b := s.raw()
	b.send("CONNECT " + domain + ":443 HTTP/1.1\r\nHost: " + domain + "\r\n\r\n")
	if res, _ := b.response(); res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("CONNECT: %s", res.Status)
	}
}

func TestRouting(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain)
	s.Client("b", other)
	s.start()
	s.connect(id, hi)
	for _, tt := range []struct {
		host   string
		status int
		body   string
	}{
		{domain, 200, "hi"}, {" " + strings.ToUpper(domain) + ".:8080 ", 200, "hi"}, {domain + ":", 400, "Bad Request"},
		{other, 502, offline(other)}, {"none.example.test", 404, "Unknown tunnel domain"},
		{"x." + domain, 404, "Unknown tunnel domain"},
		{"localhost", 400, "Bad Request"}, {"", 400, "Bad Request"}, {"*.example.test", 400, "Bad Request"}, {"127.0.0.1:80", 404, "Unknown tunnel domain"},
		{"[::1]:80", 400, "Bad Request"}, {"a_b.example.test", 400, "Bad Request"}, {strings.Repeat("a", 64) + ".example.test", 400, "Bad Request"},
	} {
		b := s.raw()
		b.send("GET / HTTP/1.1\r\nHost: " + tt.host + "\r\n\r\n")
		res, body := b.response()
		// net/http refuses some of them with its own text.
		if res.StatusCode != tt.status || body != tt.body && !strings.HasPrefix(body, "400 Bad Request") {
			t.Errorf("Host %q: %d %q, want %d %q", tt.host, res.StatusCode, body, tt.status, tt.body)
		}
		if tt.status != 200 && len(res.Header["Content-Type"])+len(res.Header["Location"]) > 0 && !strings.HasPrefix(body, "400") {
			t.Errorf("Host %q: headers %v", tt.host, res.Header)
		}
	}
}

func TestResponses(t *testing.T) {
	t.Parallel()
	overBoth(t, nil, func(t *testing.T, s *site, browser *http.Client) {
		id := s.Client("a", domain)
		s.start()
		type answer struct {
			payload string
			body    string
		}
		var next answer
		s.connect(id, func(c *call) {
			c.body()
			a := next // the browser may have its answer, and the next one be set, before this ends
			c.Send(context.Background(), wire.TypeHeaders, []byte(a.payload))
			if a.body != "" {
				c.data(a.body)
			}
			c.end()
		})
		get := func(method string, a answer) (*http.Response, string) {
			t.Helper()
			next = a
			res, body, err := fetch(browser, method, s.url("/"), nil)
			if err != nil {
				t.Fatalf("%s: %v", a.payload, err)
			}
			return res, body
		}
		added := map[string]bool{"Date": true}
		if s.edgeCA != nil { // checked in package edge
			for _, name := range []string{"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Strict-Transport-Security"} {
				added[name] = true
			}
		}
		names := func(h http.Header) []string {
			h = maps.Clone(h)
			maps.DeleteFunc(h, func(name string, _ []string) bool { return added[name] })
			return sortedKeys(h)
		}

		// Everything the target says arrives, and nothing else: no guessed type,
		// no CORS, no caching, no compression.
		res, body := get("GET", answer{`{"status":200,"headers":{"set-cookie":["a=1; Path=/","b=2"],"x-one":"1","Content-Encoding":"gzip",
			"x-latin":"caf\u00e9","connection":"x-one","keep-alive":"1","proxy-authenticate":"1","proxy-authorization":"1","te":"1",
			"trailer":"1","transfer-encoding":"chunked","Upgrade":"h2c","bad name":"1","x-bad":"a\r\nb: c","x-wide":"\u20ac","x-number":5,"x-list":["1",2]}}`, "<html>"})
		if got := names(res.Header); !slices.Equal(got, []string{"Content-Encoding", "Set-Cookie", "X-Latin", "X-List", "X-One"}) {
			t.Errorf("headers %v", res.Header)
		}
		if got := res.Header["Set-Cookie"]; !slices.Equal(got, []string{"a=1; Path=/", "b=2"}) {
			t.Errorf("Set-Cookie %q", got)
		}
		if res.Header.Get("X-Latin") != "caf\xe9" || body != "<html>" {
			t.Errorf("%q, %q", res.Header.Get("X-Latin"), body)
		}
		if res, _ := get("GET", answer{`{"headers":{"content-type":"text/x"}}`, "x"}); res.StatusCode != 200 || res.Header.Get("Content-Type") != "text/x" {
			t.Errorf("default status: %v", res)
		}
		for _, a := range []answer{{`{"status":204}`, ""}, {`{"status":204}`, "not allowed"}, {`{"status":304,"headers":{"etag":"x"}}`, "not allowed"}, {`{"status":500}`, ""}, {`{"status":999}`, ""}} {
			if res, body := get("GET", a); !strings.Contains(a.payload, fmt.Sprint(res.StatusCode)) || body != "" {
				t.Errorf("%+v: %d %q", a, res.StatusCode, body)
			}
		}
		if res, body := get("HEAD", answer{`{"headers":{"content-length":"5"}}`, "xxxxx"}); res.StatusCode != 200 || body != "" || res.ContentLength != 5 {
			t.Errorf("HEAD: %+v %q", res, body)
		}
		// These would make net/http panic or send nonsense.
		for _, payload := range []string{`{"status":99}`, `{"status":1000}`, `{"status":-1}`, `{"status":101}`, `{"status":100}`, `{"status":"200"}`, `{`, ``} {
			if res, body := get("GET", answer{payload, "x"}); res.StatusCode != 502 || body != "Invalid response" {
				t.Errorf("%s: %d %q", payload, res.StatusCode, body)
			}
		}
	})
}

// Clients that never sent response headers get an implicit 200.
func TestResponseWithoutHeaders(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain)
	s.start()
	s.connect(id, func(c *call) { // the only opening frame that is not HEADERS
		c.body()
		c.Send(context.Background(), wire.TypeUpgrade, []byte("{}"))
		if c.open.Path == "/data" {
			c.data("x")
		}
		c.end()
	})
	s.want(domain, "/data", 200, "x")
	s.want(domain, "/", 200, "")
}

func TestBadResponseIsReportedToTheClient(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain)
	s.start()
	reason := make(chan string, 1)
	s.connect(id, func(c *call) {
		c.headers(1000, nil)
		reason <- c.aborted()
	})
	s.want(domain, "/", 502, "Invalid response")
	if got := <-reason; got != "Invalid response headers" {
		t.Errorf("reason %q", got)
	}
}

// Headers and every chunk reach the browser at once, as SSE needs it.
func TestStreaming(t *testing.T) {
	t.Parallel()
	overBoth(t, nil, func(t *testing.T, s *site, browser *http.Client) {
		id := s.Client("a", domain)
		s.start()
		c := s.connect(id, nil)
		answer := make(chan *http.Response, 1)
		go func() {
			res, err := browser.Get(s.url("/events"))
			if err != nil {
				t.Error(err)
			}
			answer <- res
		}()
		x := c.next()
		x.body()
		x.headers(200, map[string]any{"content-type": "text/event-stream"})
		res := <-answer // before any data
		defer res.Body.Close()
		buf := make([]byte, 100)
		for i := range 5 {
			event := fmt.Sprintf("data: %d\n\n", i)
			x.data(event)
			if n, err := res.Body.Read(buf); err != nil || string(buf[:n]) != event {
				t.Fatalf("event %d: %q, %v", i, buf[:n], err)
			}
		}
		x.end()
		if n, err := res.Body.Read(buf); n != 0 || err != io.EOF {
			t.Errorf("end: %d, %v", n, err)
		}
	})
}

func TestBodies(t *testing.T) {
	t.Parallel()
	overBoth(t, nil, func(t *testing.T, s *site, browser *http.Client) {
		id := s.Client("a", domain)
		s.start()
		s.connect(id, func(c *call) { // answers while the request still arrives
			c.headers(200, nil)
			for {
				f, err := c.Recv(context.Background())
				if err != nil || f.Type == wire.TypeFin {
					break
				}
				c.data(string(f.Payload))
			}
			c.end()
		}, func(o *connectOptions) { o.lanes = 3; o.credit = wire.DefaultCredit })
		big := bytes.Repeat([]byte("0123456789abcdef"), 1<<20)
		for _, size := range []int{0, 1, 4096, 1 << 20, 1<<20 + 1, len(big)} {
			for _, chunked := range []bool{false, true} {
				var body io.Reader = bytes.NewReader(big[:size])
				if chunked {
					body = struct{ io.Reader }{body}
				}
				res, got, err := fetch(browser, "POST", s.url("/"), body)
				if err != nil || res.StatusCode != 200 || got != string(big[:size]) {
					t.Fatalf("%d bytes, chunked %v: %d bytes back, %v", size, chunked, len(got), err)
				}
			}
		}
	})
}

func TestBodyLimit(t *testing.T) {
	t.Parallel()
	overBoth(t, func(s *site) { s.config.MaxBodySize = 1000 }, func(t *testing.T, s *site, browser *http.Client) {
		id := s.Client("a", domain)
		s.start()
		c := s.connect(id, nil)
		for i, body := range []io.Reader{strings.NewReader(strings.Repeat("x", 1001)), struct{ io.Reader }{strings.NewReader(strings.Repeat("x", 100000))}} {
			answer := async(browser, "POST", s.url("/"), body)
			if got := c.aborted(uint32(i + 1)); got != "Request body too large" {
				t.Errorf("reason %q", got)
			}
			if r := <-answer; r.err != nil || r.StatusCode != 413 || r.body != "Request body too large" {
				t.Errorf("%+v", r)
			}
		}
		answer := async(browser, "POST", s.url("/"), strings.NewReader(strings.Repeat("x", 1000)))
		x := c.next()
		for x.ID() != 3 { // the others may or may not have come this far
			x = c.next()
		}
		echo(x)
		if r := <-answer; r.err != nil || r.StatusCode != 200 || len(r.body) != 1000 {
			t.Errorf("exactly the limit: %+v", r)
		}
	})
}

// The target may answer before it has read the body. Then the browser gets the
// whole answer, and the rest of the body is not taken for a new request.
func TestEarlyResponse(t *testing.T) {
	t.Parallel()
	const smuggled = "GET /smuggled HTTP/1.1\r\nHost: " + domain + "\r\n\r\n"
	setup := func(t *testing.T, change func(*site)) (*site, *tunnelClient) {
		s := newSite(t)
		if change != nil {
			change(s)
		}
		id := s.Client("a", domain)
		s.start()
		return s, s.connect(id, func(c *call) {
			if c.open.Path == "/smuggled" {
				t.Error("a request body was taken for a request")
			}
			c.reply(401, "no")
		})
	}
	t.Run("rest arrives", func(t *testing.T) {
		t.Parallel()
		s, _ := setup(t, nil)
		b := s.raw()
		b.send("POST / HTTP/1.1\r\nHost: " + domain + "\r\nContent-Length: 1000000\r\n\r\nstart")
		if res, body := b.response(); res.StatusCode != 401 || body != "no" || !res.Close {
			t.Errorf("%v %q", res, body)
		}
		io.WriteString(b, strings.Repeat(smuggled, 100))
		if n, _ := io.Copy(io.Discard, b.br); n != 0 {
			t.Errorf("%d more bytes", n)
		}
	})
	t.Run("rest never arrives", func(t *testing.T) {
		t.Parallel()
		s, c := setup(t, nil)
		b := s.raw()
		b.send("POST / HTTP/1.1\r\nHost: " + domain + "\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nstart\r\n")
		if res, body := b.response(); res.StatusCode != 401 || body != "no" || !res.Close {
			t.Errorf("%v %q", res, body)
		}
		if _, err := b.br.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("the connection stays open: %v", err)
		}
		if c.session.Err() != nil {
			t.Error(c.session.Err())
		}
	})
	t.Run("HTTP/2", func(t *testing.T) {
		t.Parallel()
		s, _ := setup(t, func(s *site) { s.withEdge(domain) })
		browser := s.browser(true)
		pr, pw := io.Pipe()
		defer pw.Close()
		go io.WriteString(pw, "start")
		res, body, err := fetch(browser, "POST", s.url("/"), pr)
		if err != nil || res.StatusCode != 401 || body != "no" || res.ProtoMajor != 2 {
			t.Fatal(res, body, err)
		}
		if res, _, err := fetch(browser, "GET", s.url("/"), nil); err != nil || res.StatusCode != 401 {
			t.Error("the connection is not usable:", err)
		}
	})
}

// The Node client would pass such a body on without a length, and the target
// would take it for the next request.
func TestBodiesThatNodeCannotSend(t *testing.T) {
	t.Parallel()
	overBoth(t, nil, func(t *testing.T, s *site, browser *http.Client) {
		ca := s.withLegacy()
		cert, _ := ca.client(nil, domain)
		s.start()
		s.mustLegacy(ca, cert, echo)
		for _, method := range []string{"GET", "OPTIONS", "DELETE", "POST", "PUT"} {
			if res, _, err := fetch(browser, method, s.url("/"), nil); err != nil || res.StatusCode != 200 {
				t.Errorf("%s: %v %v", method, res, err)
			}
			want := 400
			if method[0] == 'P' {
				want = 200
			}
			for _, body := range []io.Reader{strings.NewReader("body"), struct{ io.Reader }{strings.NewReader("body")}} { // with and without a length
				if res, _, err := fetch(browser, method, s.url("/"), body); err != nil || res.StatusCode != want {
					t.Errorf("%s with a body: %v %v, want %d", method, res, err, want)
				}
			}
		}
	})
}

func TestExpectContinue(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain)
	s.start()
	s.connect(id, echo)
	b := s.raw()
	b.send("POST / HTTP/1.1\r\nHost: " + domain + "\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n")
	if line, _ := b.br.ReadString('\n'); !strings.Contains(line, "100 Continue") {
		t.Fatalf("%q", line)
	}
	b.br.ReadString('\n')
	b.send("body")
	if res, body := b.response(); res.StatusCode != 200 || body != "body" || res.Close {
		t.Errorf("%v %q", res, body)
	}
	b.send("POST / HTTP/1.1\r\nHost: " + domain + "\r\nContent-Length: 5\r\n\r\nagain") // same connection
	if _, body := b.response(); body != "again" {
		t.Errorf("%q", body)
	}
}

func TestFailures(t *testing.T) {
	t.Parallel()
	overBoth(t, nil, func(t *testing.T, s *site, browser *http.Client) {
		id := s.Client("a", domain)
		s.start()
		c := s.connect(id, nil)

		// Before the response: an ordinary error.
		answer := async(browser, "GET", s.url("/"), nil)
		c.next().Abort("Target error: ECONNRESET")
		if r := <-answer; r.err != nil || r.StatusCode != 502 || r.body != "Bad Gateway" || len(r.Header["Content-Type"]) != 0 {
			t.Errorf("client error: %+v", r)
		}
		// After it: never a clean end, and never an error text in the body.
		req, _ := http.NewRequest("GET", s.url("/"), nil)
		gotRes := make(chan *http.Response, 1)
		go func() {
			res, err := browser.Do(req)
			if err != nil {
				t.Errorf("truncated headers: %v", err)
			}
			gotRes <- res
		}()
		x := c.next()
		x.headers(200, nil)
		x.data("part")
		if res := <-gotRes; res != nil {
			buf := make([]byte, 4)
			if _, err := io.ReadFull(res.Body, buf); err != nil || string(buf) != "part" {
				t.Errorf("truncated prefix: %q %v", buf, err)
			}
			x.Abort("Target response closed")
			rest, err := io.ReadAll(res.Body)
			res.Body.Close()
			if err == nil || len(rest) != 0 {
				t.Errorf("truncated tail: %q %v", rest, err)
			}
		}
		if c.session.Err() != nil {
			t.Fatal("one failed request ended the session")
		}
		// A lost lane ends all requests quickly.
		first := async(browser, "GET", s.url("/1"), nil)
		req2, _ := http.NewRequest("GET", s.url("/2"), nil)
		gotRes2 := make(chan *http.Response, 1)
		go func() {
			res, err := browser.Do(req2)
			if err != nil {
				t.Errorf("lost during response headers: %v", err)
			}
			gotRes2 <- res
		}()
		for range 2 {
			if x := c.next(); x.open.Path == "/2" {
				x.headers(200, nil)
				x.data("part")
			}
		}
		var res2 *http.Response
		if res2 = <-gotRes2; res2 != nil {
			buf := make([]byte, 4)
			if _, err := io.ReadFull(res2.Body, buf); err != nil || string(buf) != "part" {
				t.Errorf("lost during response prefix: %q %v", buf, err)
			}
		}
		start := time.Now()
		c.lanes[0].Close()
		if r := <-first; r.err != nil || r.StatusCode != 502 || r.body != "Bad Gateway" {
			t.Errorf("lost before the response: %+v", r)
		}
		if res2 != nil {
			rest, err := io.ReadAll(res2.Body)
			res2.Body.Close()
			if err == nil || len(rest) != 0 {
				t.Errorf("lost during the response tail: %q %v", rest, err)
			}
		}
		if d := time.Since(start); d > soon {
			t.Errorf("took %v", d)
		}
		s.connect(id, hi)
		if res, body, err := fetch(browser, "GET", s.url("/"), nil); err != nil || res.StatusCode != 200 || body != "hi" {
			t.Errorf("after a reconnect: %v %q %v", res, body, err)
		}
	})
}

func TestBrowserLeaves(t *testing.T) {
	t.Parallel()
	overBoth(t, nil, func(t *testing.T, s *site, browser *http.Client) {
		id := s.Client("a", domain)
		s.start()
		c := s.connect(id, nil)
		leave := func(method string, body io.Reader, during func(*call)) string {
			t.Helper()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r, _ := http.NewRequestWithContext(ctx, method, s.url("/"), body)
			go func() {
				if res, err := browser.Do(r); err == nil {
					io.Copy(io.Discard, res.Body)
				}
			}()
			x := c.next()
			during(x)
			cancel()
			return x.aborted()
		}
		if got := leave("GET", nil, func(x *call) { x.body() }); got != clientGone {
			t.Errorf("waiting: %q", got)
		}
		if got := leave("GET", nil, func(x *call) { x.body(); x.headers(200, nil); x.data("x") }); got != clientGone {
			t.Errorf("during the response: %q", got)
		}
		pr, pw := io.Pipe()
		go io.WriteString(pw, "start")
		if got := leave("POST", pr, func(x *call) { x.Recv(context.Background()) }); got != clientGone && got != "Public request error" {
			t.Errorf("during the upload: %q", got)
		}
		s.eventually("no active streams", func() bool { return s.session(id).ActiveStreams == 0 })
	})
}

func TestStreamTimeout(t *testing.T) {
	t.Parallel()
	const timeout, pause = 3 * time.Second, 500 * time.Millisecond
	overBoth(t, func(s *site) { s.config.StreamTimeout = timeout }, func(t *testing.T, s *site, browser *http.Client) {
		id := s.Client("a", domain)
		s.start()
		c := s.connect(id, nil)

		start := time.Now()
		answer := async(browser, "GET", s.url("/"), nil)
		if got := c.next().aborted(); got != "Stream timeout" {
			t.Errorf("reason %q", got)
		}
		if r := <-answer; r.err != nil || r.StatusCode != 504 || r.body != "Gateway timeout" {
			t.Errorf("%+v", r)
		}
		if d := time.Since(start); d < timeout || d > timeout+soon {
			t.Errorf("after %v", d)
		}

		// Every chunk in either direction starts the time again.
		pr, pw := io.Pipe()
		answer = async(browser, "POST", s.url("/"), pr)
		x := c.next()
		for range 7 {
			time.Sleep(pause)
			io.WriteString(pw, "x")
		}
		pw.Close()
		x.body()
		x.headers(200, nil)
		for range 7 {
			time.Sleep(pause)
			x.data("y")
		}
		<-x.Done() // too long
		x.data("z")
		if r := <-answer; r.err == nil || r.StatusCode != 200 || r.body != "yyyyyyy" {
			t.Errorf("%+v", r)
		}
		if c.session.Err() != nil {
			t.Error(c.session.Err())
		}
	})
}

func TestStreamLimit(t *testing.T) {
	t.Parallel()
	overBoth(t, func(s *site) { s.config.MaxStreams = 3 }, func(t *testing.T, s *site, browser *http.Client) {
		id := s.Client("a", domain)
		s.start()
		c := s.connect(id, nil)
		if c.ack.MaxConcurrentStreams != 3 {
			t.Errorf("announced %d", c.ack.MaxConcurrentStreams)
		}
		var answers []<-chan result
		var calls []*call
		for range 3 {
			answers = append(answers, async(browser, "GET", s.url("/"), nil))
			calls = append(calls, c.next())
		}
		if n := s.session(id).ActiveStreams; n != 3 {
			t.Errorf("%d active streams", n)
		}
		res, body, err := fetch(browser, "GET", s.url("/"), nil)
		if err != nil || res.StatusCode != 503 || body != "Max concurrent streams exceeded" {
			t.Errorf("%v %q %v", res, body, err)
		}
		for i, x := range calls {
			x.body()
			x.reply(200, "done")
			if r := <-answers[i]; r.err != nil || r.body != "done" {
				t.Errorf("%+v", r)
			}
		}
		answer := async(browser, "GET", s.url("/"), nil)
		hi(c.next())
		if r := <-answer; r.err != nil || r.StatusCode != 200 {
			t.Errorf("afterwards: %+v", r)
		}
	})
}

func TestManyRequests(t *testing.T) {
	t.Parallel()
	overBoth(t, nil, func(t *testing.T, s *site, browser *http.Client) {
		id := s.Client("a", domain)
		s.start()
		s.connect(id, func(c *call) { c.body(); c.reply(200, c.open.Path) }, func(o *connectOptions) { o.lanes = 4 })
		// Over HTTP/2 the others use the connection of the first one. Over HTTP/1.1
		// each needs its own, and many handshakes at once take long with -race.
		res, _, err := fetch(browser, "GET", s.url("/"), nil)
		if err != nil {
			t.Fatal(err)
		}
		n := 90
		if s.edgeCA != nil && res.ProtoMajor == 1 {
			n = 30
		}
		var answers []<-chan result
		for i := range n {
			answers = append(answers, async(browser, "GET", s.url(fmt.Sprintf("/%d", i)), nil))
		}
		for i, a := range answers {
			if r := <-a; r.err != nil || r.StatusCode != 200 || r.body != fmt.Sprintf("/%d", i) {
				t.Errorf("request %d: %+v", i, r)
			}
		}
	})
}

// A browser that does not read must not disturb anybody else. In Node its
// response fills the buffers of the session and ends it.
func TestSlowReader(t *testing.T) {
	t.Parallel()
	const size = 24 << 20 // more than all buffers on the way
	test := func(t *testing.T, s *site, legacy bool) {
		block := strings.Repeat("x", 1<<20)
		handle := func(c *call) {
			if c.open.Path == "/quick" {
				hi(c)
				return
			}
			c.body()
			c.headers(200, nil)
			for range size / len(block) {
				if c.data(block) != nil {
					return
				}
			}
			c.end()
		}
		var c *tunnelClient
		if legacy {
			ca := s.withLegacy()
			cert, _ := ca.client(nil, domain)
			s.start()
			c = s.mustLegacy(ca, cert, handle)
		} else {
			id := s.Client("a", domain)
			s.start()
			c = s.connect(id, handle, func(o *connectOptions) { o.credit = wire.DefaultCredit })
		}
		slow := s.raw()
		slow.send("GET /large HTTP/1.1\r\nHost: " + domain + "\r\n\r\n")
		if _, err := slow.br.ReadString('\n'); err != nil {
			t.Fatal(err)
		}
		browser, slowest := s.browser(false), time.Duration(0)
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			start := time.Now()
			res, body, err := fetch(browser, "GET", s.url("/quick"), nil)
			if err != nil || res.StatusCode != 200 || body != "hi" {
				t.Fatalf("another request: %v %q %v", res, body, err)
			}
			slowest = max(slowest, time.Since(start))
		}
		t.Logf("other requests took up to %v", slowest)
		if slowest > 8*time.Second { // a stalled session would take 10
			t.Error("the slow reader holds up other requests")
		}
		if c.session.Err() != nil {
			t.Fatal(c.session.Err())
		}
		if legacy {
			return // without credit, the slow response itself is given up
		}
		// With credit it only waits. Now read it all.
		slow.br.UnreadByte()
		n, err := io.Copy(io.Discard, io.LimitReader(slow.br, size))
		if err != nil || n != size {
			t.Errorf("read %d bytes, %v", n, err)
		}
	}
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy=%v", legacy), func(t *testing.T) {
			t.Parallel()
			test(t, newSite(t), legacy)
		})
		t.Run(fmt.Sprintf("edge legacy=%v", legacy), func(t *testing.T) {
			t.Parallel()
			s := newSite(t)
			s.withEdge(domain)
			test(t, s, legacy)
		})
	}
}

func TestSingleFlow(t *testing.T) {
	for _, tt := range []struct {
		request string
		want    bool
	}{
		{"GET /", false}, {"GET /a.mp4", true}, {"GET /A.MP3?x=1", true}, {"GET /a.mp4/x", false}, {"GET /x?f=a.mp4", false}, {"GET /a.webp", false},
		{"GET / Accept: video/webm,*/*", true}, {"GET / Accept: audio/*", true}, {"GET / Accept: text/html, */*", false},
		{"GET / Sec-Fetch-Dest: video", true}, {"GET / Sec-Fetch-Dest: audio", true}, {"GET / Sec-Fetch-Dest: document", false},
		{"GET / Range: bytes=0-", true}, {"GET / Content-Type: video/mp4", false}, {"HEAD / Upload-Offset: 1", false}, {"OPTIONS / Tus-Resumable: 1", false},
		{"POST /", false}, {"POST / Content-Type: application/json", false}, {"POST / Content-Type: multipart/form-data; boundary=x", true},
		{"PUT / Content-Type: application/octet-stream", true}, {"PUT / Content-Type: audio/mp3", true}, {"PATCH / Upload-Offset: 0", true},
		{"POST / Upload-Length: 9", true}, {"PUT / Content-Range: bytes 0-1/2", true}, {"DELETE / Tus-Resumable: 1.0.0", true},
	} {
		method, rest, _ := strings.Cut(tt.request, " ")
		path, header, _ := strings.Cut(rest, " ")
		r := httptest.NewRequest(method, path, nil)
		if name, value, ok := strings.Cut(header, ": "); ok {
			r.Header.Set(name, value)
		}
		if got := singleFlow(r); got != tt.want {
			t.Errorf("%s: %v", tt.request, got)
		}
	}
}

func TestSingleFlowIsAnnounced(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain)
	s.start()
	c := s.connect(id, nil, func(o *connectOptions) { o.lanes = 2 })
	async(s.browser(false), "GET", s.url("/film.mp4"), nil)
	x := c.next()
	if x.raw["tunnelMode"] != "single-flow" || !reflect.DeepEqual(x.raw["tunnel"], map[string]any{"singleFlow": true}) {
		t.Errorf("%v", x.raw)
	}
	x.reply(200, "")
}

// What a browser claims about itself is not believed; what the proxy on this
// machine says is.
func TestForwardedHeaders(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	server := &Server{config: s.config, router: &Router{hub: newHub(s.Registry, nil, &s.config, discard), log: discard}}
	seen := func(peer string, forwardIP bool, headers ...string) PublicInfo {
		server.config.ForwardClientIP = forwardIP
		r := httptest.NewRequest("GET", "http://"+domain+"/", nil)
		r.RemoteAddr = peer
		for i := 0; i < len(headers); i += 2 {
			r.Header.Add(headers[i], headers[i+1])
		}
		return server.publicInfo(r)
	}
	const proto, forwarded = "X-Forwarded-Proto", "X-Forwarded-For"
	for i, tt := range []struct{ got, want PublicInfo }{
		{seen("127.0.0.1:1", false), PublicInfo{"127.0.0.1", "http"}},
		{seen("127.0.0.1:1", false, proto, "https", forwarded, "192.0.2.7"), PublicInfo{"127.0.0.1", "https"}},
		{seen("127.0.0.1:1", true, proto, "HTTPS", forwarded, "192.0.2.7"), PublicInfo{"192.0.2.7", "https"}},
		{seen("[::1]:1", true, proto, "ftp", forwarded, "10.0.0.1, 2001:db8::1"), PublicInfo{"2001:db8::1", "http"}},
		{seen("127.0.0.1:1", true, proto, "https, http", forwarded, "192.0.2.7", forwarded, "192.0.2.8"), PublicInfo{"192.0.2.8", "http"}},
		{seen("127.0.0.1:1", true, forwarded, "192.0.2.7, unknown"), PublicInfo{"127.0.0.1", "http"}},
		{seen("127.0.0.1:1", true, forwarded, ""), PublicInfo{"127.0.0.1", "http"}},
		{seen("192.0.2.9:1", true, proto, "https", forwarded, "192.0.2.7"), PublicInfo{"192.0.2.9", "http"}},
	} {
		if tt.got != tt.want {
			t.Errorf("%d: %+v, want %+v", i, tt.got, tt.want)
		}
	}
}

func TestEdgeIgnoresForwardedHeaders(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.withEdge(domain)
	id := s.Client("a", domain)
	s.config.ForwardClientIP = true
	s.start()
	c := s.connect(id, nil)
	async(s.browser(true), "GET", s.url(askPath+"?domain="+domain), nil, "X-Forwarded-Proto", "http", "X-Forwarded-For", "192.0.2.7")
	x := c.next() // the ask endpoint does not exist here
	if x.open.PublicProto != "https" || x.open.RemoteAddress != "127.0.0.1" {
		t.Errorf("%+v", x.open)
	}
	x.reply(200, "")
}

func TestAsk(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ca := s.withLegacy()
	id := s.Client("a", domain)
	revoked := s.Client("b", other)
	s.Revoke(revoked)
	ca.client(nil, "old.example.test")
	_, serial := ca.client(nil, "gone.example.test")
	ca.write("ca/crl.txt", serial+"\n")
	s.start()
	s.connect(id, func(c *call) { c.body(); c.reply(200, "target") })
	ask := func(query string) int {
		code, _ := s.get("127.0.0.1", askPath+query)
		return code
	}
	for query, want := range map[string]int{
		"?domain=" + domain: 200, "?domain=APP.Example.Test.": 200, "?domain=old.example.test": 200, "?domain=" + other: 404,
		"?domain=gone.example.test": 404, "?domain=none.example.test": 404, "?domain=": 404, "": 404, "?domain=*": 404, "?domain=%zz": 400,
	} {
		if got := ask(query); got != want {
			t.Errorf("ask %q: %d, want %d", query, got, want)
		}
	}
	// Through the proxy the path belongs to the target.
	res, body, err := fetch(s.browser(false), "GET", s.url(askPath+"?domain="+other), nil, "X-Forwarded-For", "192.0.2.7")
	if err != nil || res.StatusCode != 200 || body != "target" {
		t.Errorf("%v %q %v", res, body, err)
	}
}

// Idle connections of the proxy stay open, and the header timeout does not cut
// long transfers.
func TestProxyConnections(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.config.HTTPKeepAlive = 0
	s.config.HTTPHeaders = 2 * time.Second
	id := s.Client("a", domain)
	s.start()
	s.connect(id, echo)
	b := s.raw()
	for range 2 {
		b.send("POST / HTTP/1.1\r\nHost: " + domain + "\r\nContent-Length: 4\r\n\r\nab")
		time.Sleep(s.config.HTTPHeaders + 300*time.Millisecond)
		b.send("cd")
		if res, body := b.response(); res.StatusCode != 200 || body != "abcd" || res.Close {
			t.Fatalf("%v %q", res, body)
		}
	}
	slow := s.raw()
	slow.send("GET / HTTP/1.1\r\n")
	if _, err := io.ReadAll(slow.br); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("an unfinished header may wait for ever")
	}
	if conn, err := net.Dial("tcp", s.public); err != nil {
		t.Error(err)
	} else {
		conn.Close()
	}
}

func TestInternalErrors(t *testing.T) {
	t.Parallel()
	rt := &Router{log: discard} // without a hub, every request panics
	w := httptest.NewRecorder()
	rt.ServeHTTP(w, httptest.NewRequest("GET", "http://"+domain+"/", nil))
	if w.Code != 503 || w.Body.String() != "Service Unavailable" {
		t.Errorf("%d %q", w.Code, w.Body)
	}
}
