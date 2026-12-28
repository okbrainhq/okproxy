package client

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/okbrainhq/okproxy/internal/wire"
)

const (
	copyBuffer    = 64 << 10 // also the usual size of a DATA frame
	maxIdleTarget = 256
	maxHeaderSize = 512 << 10 // of the target's answer; it has to fit into one frame
)

// proxy answers streams from the local target. There is one per session.
type proxy struct {
	target       string // host:port
	preserveHost bool
	timeout      time.Duration // negative: none
	transport    *http.Transport
	traffic      *traffic
	log          *slog.Logger
}

func newProxy(c *Config, maxStreams int, t *traffic, log *slog.Logger) *proxy {
	http1 := new(http.Protocols)
	http1.SetHTTP1(true)
	idle := min(maxStreams, maxIdleTarget)
	return &proxy{
		target: c.Target, preserveHost: c.PreserveHost, timeout: c.TargetTimeout, traffic: t, log: log,
		// Used through request.send, and not through http.Client, which follows
		// redirects.
		transport: &http.Transport{
			Proxy:                  nil, // never through $HTTP_PROXY
			DialContext:            dialTarget,
			DisableCompression:     true,
			Protocols:              http1,
			MaxConnsPerHost:        maxStreams,
			MaxIdleConns:           idle,
			MaxIdleConnsPerHost:    idle,
			IdleConnTimeout:        max(c.TargetKeepAlive, 0), // 0: no limit
			MaxResponseHeaderBytes: maxHeaderSize,
			WriteBufferSize:        copyBuffer,
		},
	}
}

func (p *proxy) close() { p.transport.CloseIdleConnections() }

// opening is the payload of HEADERS and UPGRADE.
type opening struct {
	Method        string                 `json:"method"`
	Path          string                 `json:"path"` // the request target, byte for byte
	Headers       map[string]headerValue `json:"headers"`
	PublicHost    string                 `json:"publicHost"`
	PublicProto   string                 `json:"publicProto"`
	RemoteAddress string                 `json:"remoteAddress"`
	Protocol      string                 `json:"protocol"`

	// Three ways to say that one lane should carry the stream.
	TunnelMode string `json:"tunnelMode"`
	SingleFlow bool   `json:"singleFlow"`
	Tunnel     struct {
		SingleFlow bool `json:"singleFlow"`
	} `json:"tunnel"`
}

func (o *opening) singleFlow() bool {
	return o.TunnelMode == "single-flow" || o.SingleFlow || o.Tunnel.SingleFlow
}

// Causes for the end of a request's context.
var (
	errStreamOver    = errors.New("the stream is over")
	errTargetTimeout = errors.New("target response timeout")
)

// serve handles one stream until it has ended on both sides.
func (p *proxy) serve(st *wire.Stream) {
	defer st.Close()
	// The context ends with the stream, whatever ends it: the public client
	// went away, the session failed or the answer is complete. That cancels the
	// work at the target.
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(errStreamOver)
	go func() {
		select {
		case <-st.Done():
			cancel(errStreamOver)
		case <-ctx.Done():
		}
	}()

	f, err := st.Recv(ctx)
	if err != nil {
		return
	}
	invalid := "Invalid request"
	if f.Type == wire.TypeUpgrade {
		invalid = "Invalid upgrade request"
	}
	var o opening
	if err := json.Unmarshal(f.Payload, &o); err != nil {
		st.Abort(invalid)
		return
	}
	u, err := targetURL(p.target, o.Path)
	if err != nil || o.Method == "" || o.Method == http.MethodConnect {
		st.Abort(invalid)
		return
	}
	st.SetSingleFlow(o.singleFlow())
	req := &http.Request{Method: o.Method, URL: u, Host: p.target, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1}
	if p.preserveHost && o.PublicHost != "" {
		req.Host = o.PublicHost
	}
	r := &request{p, st, &o, req.WithContext(ctx), cancel}
	if f.Type == wire.TypeUpgrade {
		r.webSocket(ctx)
	} else {
		r.http(ctx)
	}
}

// request is one stream on its way to the target.
type request struct {
	*proxy
	st     *wire.Stream
	in     *opening
	out    *http.Request
	cancel context.CancelCauseFunc
}

// targetURL returns a URL for which Go sends exactly path as the request target.
func targetURL(host, path string) (*url.URL, error) {
	path, ok := toBytes(path)
	if !ok || strings.ContainsFunc(path, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return nil, errors.New("invalid path")
	}
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "//") {
		return &url.URL{Scheme: "http", Host: host, Opaque: path}, nil
	}
	// Go puts the scheme in front of an opaque part with two slashes. A raw path
	// is sent as it is too, but only without characters that do not belong into
	// a path, such as "|". So these get escaped, in this one case.
	raw, query, hasQuery := strings.Cut(path, "?")
	for i := len(raw) - 1; i >= 0; i-- {
		if c := raw[i]; c >= 0x80 || strings.IndexByte("\"#<>\\^`{|}", c) >= 0 {
			raw = fmt.Sprintf("%s%%%02X%s", raw[:i], c, raw[i+1:])
		}
	}
	plain, err := url.PathUnescape(raw)
	return &url.URL{Scheme: "http", Host: host, Path: plain, RawPath: raw, RawQuery: query, ForceQuery: hasQuery}, err
}

// http answers an ordinary request.
func (r *request) http(ctx context.Context) {
	r.out.Header = r.requestHeaders(httpDrop)
	r.out.Header.Del("Origin")
	r.out.Header.Del("Referer")

	// The request goes out with the first piece of its body, or without a body
	// when it ends at once.
	f, err := r.st.Recv(ctx)
	if err != nil {
		return
	}
	var limit deadline // from the end of the request to the headers of the answer
	defer limit.stop()
	complete := make(chan struct{})
	finish := func() {
		close(complete)
		limit.start(r.timeout, func() { r.cancel(errTargetTimeout) })
	}
	if f.Type == wire.TypeFin {
		finish()
	} else {
		body, feed := io.Pipe()
		r.out.Body, r.out.ContentLength = body, -1 // chunked
		var upload sync.WaitGroup
		upload.Go(func() { r.upload(ctx, f.Payload, feed, finish) })
		defer func() {
			body.Close()
			r.st.Close()
			upload.Wait()
		}()
	}

	resp, err := r.send()
	limit.stop()
	if err == nil {
		defer resp.Body.Close()
	}
	switch {
	case context.Cause(ctx) == errTargetTimeout:
		r.warn("target did not answer in time", nil)
		r.plain(http.StatusGatewayTimeout, "Target response timeout")
	case ctx.Err() != nil: // nobody waits for an answer
	case errors.Is(err, syscall.ECONNREFUSED):
		r.warn("target does not accept connections", err)
		r.plain(http.StatusBadGateway, "Target service not available")
	case err != nil:
		r.fail("Target error", err)
	case resp.StatusCode == http.StatusSwitchingProtocols:
		r.fail("Target error", errors.New("101 without an upgrade request"))
	default:
		r.respond(ctx, resp, complete)
	}
}

// targetConn counts what was written to it, for request.send.
type targetConn struct {
	net.Conn
	written atomic.Int64
}

func (c *targetConn) Write(p []byte) (int, error) {
	c.written.Add(int64(len(p))) // before, because a failed write may have arrived too
	return c.Conn.Write(p)
}

func dialTarget(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &targetConn{Conn: conn}, nil
}

var errSentBefore = fmt.Errorf("the target closed a kept connection without an answer: %w", syscall.ECONNRESET)

// send sends the request to the target, at most once.
//
// By itself, net/http repeats some requests, such as GET, if the target closes a
// kept connection before it answers. But nobody knows whether the target has
// acted on the first copy. So a second connection is refused, unless not a
// single byte went to the first.
func (r *request) send() (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(r.out.Context()) // which ends with the stream
	var first *targetConn
	var before int64
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		conn := info.Conn.(*targetConn)
		if first != nil && first.written.Load() != before {
			cancel(errSentBefore) // no third attempt
			conn.Close()          // and nothing can be written in this one
			return
		}
		first, before = conn, conn.written.Load()
	}}
	resp, err := r.transport.RoundTrip(r.out.WithContext(httptrace.WithClientTrace(ctx, trace)))
	if err != nil && context.Cause(ctx) == errSentBefore {
		err = errSentBefore
	}
	return resp, err
}

// upload feeds the request body to the target. It is the only reader of the
// stream. When the target has stopped listening it drops the rest, because a
// successful answer may only end after the request has ended.
func (r *request) upload(ctx context.Context, piece []byte, body *io.PipeWriter, finish func()) {
	for {
		r.traffic.in.Add(uint64(len(piece)))
		if len(piece) > 0 {
			body.Write(piece) // blocks while the target is slow
		}
		f, err := r.st.Recv(ctx)
		if err != nil {
			body.CloseWithError(err) // the target must not take this for the end
			return
		}
		if f.Type == wire.TypeFin {
			body.Close()
			finish()
			return
		}
		piece = f.Payload
	}
}

func (r *request) respond(ctx context.Context, resp *http.Response, complete <-chan struct{}) {
	if !r.answer(ctx, wire.TypeHeaders, resp.StatusCode, responseHeaders(resp.Header, httpDrop)) {
		return
	}
	buf := buffers.Get().(*[copyBuffer]byte)
	defer buffers.Put(buf)
	for {
		n, err := resp.Body.Read(buf[:])
		if n > 0 && !r.data(ctx, buf[:n]) {
			return
		}
		switch {
		case err == nil:
			continue
		case err == io.EOF:
		case ctx.Err() != nil:
			return
		case errors.Is(err, io.ErrUnexpectedEOF):
			r.warn("target closed the connection in the middle of its answer", nil)
			r.st.Abort("Target response closed")
			return
		default:
			r.fail("Target error", err)
			return
		}
		break
	}
	if resp.StatusCode < 400 { // an error may come before the end of the request
		select {
		case <-complete:
		case <-ctx.Done():
			return
		}
	}
	r.st.Send(ctx, wire.TypeFin, nil)
}

var buffers = sync.Pool{New: func() any { return new([copyBuffer]byte) }}

// data sends a piece of the answer. It waits while the tunnel is congested, and
// with it the target.
func (r *request) data(ctx context.Context, p []byte) bool {
	if r.st.Send(ctx, wire.TypeData, p) != nil {
		return false
	}
	r.traffic.out.Add(uint64(len(p)))
	return true
}

// answer opens the response.
func (r *request) answer(ctx context.Context, typ byte, status int, headers map[string]headerValue) bool {
	payload, err := json.Marshal(struct {
		Status  int                    `json:"status"`
		Headers map[string]headerValue `json:"headers"`
	}{status, headers})
	if err == nil {
		err = r.st.Send(ctx, typ, payload)
	}
	if errors.Is(err, wire.ErrFrameTooLarge) {
		r.fail("Target error", err)
	}
	return err == nil
}

// plain sends an answer of our own. The request's context may be over, but
// Send also ends with the stream.
func (r *request) plain(status int, text string) {
	ctx := context.Background()
	if r.answer(ctx, wire.TypeHeaders, status, map[string]headerValue{"content-type": {"text/plain"}}) && r.data(ctx, []byte(text)) {
		r.st.Send(ctx, wire.TypeFin, nil)
	}
}

// fail cancels the stream. The server is told the kind of error only.
func (r *request) fail(what string, err error) {
	r.warn("request failed", err)
	if code := errorCode(err); code != "" {
		what += ": " + code
	}
	r.st.Abort(what)
}

func (r *request) warn(text string, err error) {
	path, _, _ := strings.Cut(r.in.Path, "?") // queries can hold secrets
	args := []any{"method", r.in.Method, "path", path}
	if err != nil {
		args = append(args, "error", err)
	}
	r.log.Warn(text, args...)
}

// errorCode names an error like Node does; that is what the server logs.
func errorCode(err error) string {
	if dns, ok := errors.AsType[*net.DNSError](err); ok && dns.IsNotFound {
		return "ENOTFOUND"
	}
	switch errno, _ := errors.AsType[syscall.Errno](err); errno {
	case syscall.ECONNREFUSED:
		return "ECONNREFUSED"
	case syscall.ECONNRESET:
		return "ECONNRESET"
	case syscall.EPIPE:
		return "EPIPE"
	case syscall.EHOSTUNREACH:
		return "EHOSTUNREACH"
	case syscall.ENETUNREACH:
		return "ENETUNREACH"
	}
	switch {
	case isTimeout(err):
		return "ETIMEDOUT"
	case isClosed(err):
		return "ECONNRESET"
	}
	return ""
}

// deadline is a timer that one goroutine starts and another one stops, in
// either order.
type deadline struct {
	mu      sync.Mutex
	timer   *time.Timer
	stopped bool
}

func (d *deadline) start(after time.Duration, f func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if after > 0 && !d.stopped {
		d.timer = time.AfterFunc(after, f)
	}
}

func (d *deadline) stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopped = true
	if d.timer != nil {
		d.timer.Stop()
	}
}
