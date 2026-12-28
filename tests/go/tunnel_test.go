package e2e

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const large = 48 << 20 // well above every window and buffer

func TestTraffic(t *testing.T) {
	t.Parallel()
	for name, connect := range map[string]func(*world){
		"client":     func(w *world) { w.connect("laptop") },
		"four lanes": func(w *world) { w.connect("laptop", "--parallel-sockets", "4") },
		"app":        func(w *world) { w.app("laptop", fmt.Sprintf(`{"target":%q,"parallelSockets":2}`, w.targetAddr)) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.issue("laptop", domain)
			w.serve()
			connect(w)
			b := w.browser(domain)
			b.exercise(large)
			b.crowd(4 << 20)
			if n := strings.Count(w.server.log.String(), "client connected"); n != 1 {
				t.Errorf("%d sessions, want one that survives everything", n)
			}
			w.browser(other).want("/hello", 404, "Unknown tunnel domain")
			w.server.stop()
		})
	}
}

func TestPreserveHostAndForwardedAddress(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.issue("laptop", domain)
	w.serve("--forward-client-ip")
	w.connect("laptop", "--preserve-host")
	_, body, err := w.browser(domain).do("GET", "/headers", nil, "X-Forwarded-For", "10.0.0.1, 192.0.2.7", "X-Forwarded-Proto", "https")
	for _, want := range []string{`"Host":"` + domain + `"`, `"X-Forwarded-For":["192.0.2.7"]`, `"X-Forwarded-Proto":["https"]`} {
		if !strings.Contains(body, want) {
			t.Errorf("no %s in %s, %v", want, body, err)
		}
	}
}

// A browser that stops reading must not hold up the others, and gets the rest
// when it reads on.
func TestSlowReader(t *testing.T) {
	t.Parallel()
	for _, lanes := range []string{"1", "3"} {
		t.Run(lanes, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.issue("laptop", domain)
			w.serve()
			w.connect("laptop", "--parallel-sockets", lanes)
			b := w.browser(domain)
			var slow []io.ReadCloser
			for _, path := range []string{"/blob", "/film.mp4", "/blob"} {
				res, err := b.client.Get(fmt.Sprintf("http://%s%s?size=%d", domain, path, large))
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				slow = append(slow, res.Body)
			}
			time.Sleep(time.Second) // until everything on the way is full
			var worst time.Duration
			for range 200 {
				start := time.Now()
				b.want("/hello", 200, "hello")
				worst = max(worst, time.Since(start))
			}
			b.events()
			b.webSocket()
			t.Logf("slowest of 200 requests: %v", worst)
			if worst > 5*time.Second {
				t.Error("the slow readers hold up the others")
			}
			want := digest(blob(large))
			var all sync.WaitGroup
			for _, body := range slow {
				all.Go(func() {
					if got := digest(body); got != want {
						t.Errorf("slow download: %s, want %s", got, want)
					}
				})
			}
			all.Wait()
		})
	}
}

// rawTarget is a target that shows every byte of a request.
func rawTarget(t *testing.T, answer func(head string) string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				r := bufio.NewReader(conn)
				for {
					head := ""
					for !strings.HasSuffix(head, "\r\n\r\n") {
						line, err := r.ReadString('\n')
						if err != nil {
							return
						}
						head += line
					}
					reply := answer(head)
					if reply == "" {
						return
					}
					io.WriteString(conn, reply)
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func (w *world) raw(text string) string {
	w.Helper()
	conn, err := net.Dial("tcp", w.public)
	w.must(err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(patience))
	io.WriteString(conn, text)
	answer, err := io.ReadAll(conn)
	w.must(err)
	return string(answer)
}

// The target gets the request target byte for byte. The one exception is in
// docs/client.md: a path that starts with two slashes and has characters that
// do not belong into a URL.
func TestRequestTargetIsExact(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.issue("laptop", domain)
	var mu sync.Mutex
	var got []string
	w.targetAddr = rawTarget(t, func(head string) string {
		mu.Lock()
		defer mu.Unlock()
		line, _, _ := strings.Cut(head, "\r\n")
		got = append(got, line)
		return "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	})
	w.serve()
	w.connect("laptop")
	for path, want := range map[string]string{
		"/": "", "/a/../b/./c//d///": "", "/%2F%2e%2E/%41?x=%zz&%&=+#f": "", "/a?": "", "/?a?b??": "", "//double//x?y=//z": "", "///": "",
		`/"<>\^` + "`{|}": "", "/caf\xc3\xa9/\xff?\xfe": "", "/a;b=c,d:e@f!$&'()*+": "", "*": "", "http://" + domain + "/absolute?x": "",
		"/" + strings.Repeat("long/", 4000): "", "/a%20b%09c%00": "",
		"//x|y?a|b": "//x%7Cy?a|b",
	} {
		method := "GET "
		if path == "*" {
			method = "OPTIONS "
		}
		if want == "" {
			want = path
		}
		mu.Lock()
		got = nil
		mu.Unlock()
		answer := w.raw(method + path + " HTTP/1.1\r\nHost: " + domain + "\r\nConnection: close\r\n\r\n")
		mu.Lock()
		if !strings.HasPrefix(answer, "HTTP/1.1 200") || !slices.Equal(got, []string{method + want + " HTTP/1.1"}) {
			t.Errorf("%.80q: the target got %.80q, the browser %.80q", path, got, answer)
		}
		mu.Unlock()
	}
	// These end at the server: its HTTP library does not accept them.
	for _, path := range []string{"/100%", "/%zz", "/a\x01b", "relative"} {
		if answer := w.raw("GET " + path + " HTTP/1.1\r\nHost: " + domain + "\r\nConnection: close\r\n\r\n"); !strings.HasPrefix(answer, "HTTP/1.1 400") {
			t.Errorf("%q: %.80q", path, answer)
		}
	}
}

// Whatever happens to a request, the target gets it at most once.
func TestRequestIsSentOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.issue("laptop", domain)
	var mu sync.Mutex
	count := map[string]int{}
	w.targetAddr = rawTarget(t, func(head string) string {
		mu.Lock()
		defer mu.Unlock()
		line, _, _ := strings.Cut(head, " HTTP/1.1\r\n")
		count[line]++
		if strings.HasSuffix(line, "/hello") {
			return "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
		}
		return "" // it may have done the work, but the answer is lost
	})
	w.serve()
	w.connect("laptop", "--parallel-sockets", "3")
	b := w.browser(domain)
	for i := range 40 {
		// Leave connections for the next request.
		var warm sync.WaitGroup
		for range 4 {
			warm.Go(func() { b.do("GET", "/hello", nil) })
		}
		warm.Wait()
		method := []string{"GET", "HEAD", "OPTIONS", "DELETE", "POST"}[i%5]
		path := fmt.Sprintf("/lost%d", i)
		res, _, err := b.do(method, path, nil, "Idempotency-Key", "1")
		if err != nil || res.StatusCode != 502 {
			t.Errorf("%s: %v %v", method, res, err)
		}
		mu.Lock()
		if n := count[method+" "+path]; n != 1 {
			t.Errorf("%s %s reached the target %d times", method, path, n)
		}
		mu.Unlock()
	}
	b.want("/hello", 200, "hello")
}
