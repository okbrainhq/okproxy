package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/okbrainhq/okproxy/internal/pki"
	"github.com/okbrainhq/okproxy/internal/wire"
)

// PublicInfo says how a request arrived. The router trusts it, so it must not
// come from headers that a browser can set.
type PublicInfo struct {
	RemoteIP string // of the browser, or of the proxy in front
	Proto    string // http or https
}

type publicInfoKey struct{}

// With returns r with info in its context, for Router.
func (info PublicInfo) With(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), publicInfoKey{}, info))
}

func publicInfo(r *http.Request) PublicInfo {
	if info, ok := r.Context().Value(publicInfoKey{}).(PublicInfo); ok {
		return info
	}
	info := PublicInfo{RemoteIP: addrOf(r.RemoteAddr).String(), Proto: "http"}
	if r.TLS != nil {
		info.Proto = "https"
	}
	return info
}

// Router answers public requests through the client that serves their domain.
type Router struct {
	hub           *hub
	log           *slog.Logger
	maxBodySize   int64
	streamTimeout time.Duration
	idleTimeout   time.Duration   // WebSockets
	stripOffers   bool            // see Config.StripWebSocketNegotiation
	stopping      context.Context // ends when WebSockets should close
	relays        sync.RWMutex    // read-locked by every open WebSocket: net/http does not wait for them
}

const (
	chunkSize   = 64 << 10
	textGateway = "Bad Gateway"
	textTooBig  = "Request body too large"
	clientGone  = "Public client closed connection"
)

func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	x := &exchange{rt: rt, w: w, r: r, rc: http.NewResponseController(w)}
	defer func() {
		if v := recover(); v == http.ErrAbortHandler {
			panic(v)
		} else if v != nil {
			rt.log.Error("internal error", "err", v, "stack", string(debug.Stack()))
			x.fail(http.StatusServiceUnavailable, "Service Unavailable")
		}
	}()
	upgrade := r.ProtoMajor == 1 && isUpgrade(r)
	if upgrade {
		w.Header().Set("Connection", "close") // for errors; a 101 is written by hand
	}
	if r.Method == http.MethodConnect {
		x.respond(http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	domain, err := hostDomain(r.Host)
	if err != nil {
		x.respond(http.StatusBadRequest, "Bad Request")
		return
	}
	s, status, text := rt.hub.route(domain)
	if s == nil {
		x.respond(status, text)
		return
	}
	x.session, x.domain = s, domain
	if !s.cred.dual() && unframed[r.Method] && r.ContentLength != 0 { // -1 if the length is not known
		w.Header().Set("Connection", "close") // the body stays unread
		x.respond(http.StatusBadRequest, "Bad Request")
		return
	}
	if upgrade {
		x.serveWebSocket()
	} else {
		x.serveHTTP()
	}
}

// unframed are the methods whose body the Node client passes on without a
// length. The target would take that body for the next request, so anybody could
// slip a request past the checks in front of it, and get the answers mixed up.
var unframed = map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true, "DELETE": true, "TRACE": true}

// hostDomain returns the domain in a Host header.
func hostDomain(host string) (string, error) {
	host = strings.TrimSpace(host)
	if i := strings.LastIndexByte(host, ':'); i >= 0 && host[i+1:] != "" && strings.Trim(host[i+1:], "0123456789") == "" {
		host = host[:i]
	}
	return pki.NormalizeDomain(host)
}

// exchange is one public request and its stream.
type exchange struct {
	rt      *Router
	w       http.ResponseWriter
	r       *http.Request
	rc      *http.ResponseController
	session *session
	domain  string
	st      *wire.Stream
	started bool // the response header was sent

	uploaded chan struct{} // closed when upload has returned; nil without a body
	bodyRead atomic.Bool   // the whole request body was read

	timer   *time.Timer
	mu      sync.Mutex
	cause   *failure // why this side gave up, if it did
	writing bool     // see output
}

type failure struct {
	status int
	text   string
	reason string // told to the client
}

// openingPayload starts a stream.
type openingPayload struct {
	Protocol      string            `json:"protocol,omitempty"`
	Method        string            `json:"method"`
	Path          string            `json:"path"`
	Headers       map[string]string `json:"headers"`
	ClientSerial  string            `json:"clientSerial"`
	PublicHost    string            `json:"publicHost"`
	PublicProto   string            `json:"publicProto"`
	RemoteAddress string            `json:"remoteAddress"`
	TunnelMode    string            `json:"tunnelMode"`
	Tunnel        struct {
		SingleFlow bool `json:"singleFlow"`
	} `json:"tunnel"`
}

func (x *exchange) opening(single bool) openingPayload {
	info := publicInfo(x.r)
	p := openingPayload{
		Method: x.r.Method, Path: latin1(x.r.RequestURI), Headers: wireHeaders(x.r),
		ClientSerial: x.session.cred.serial, PublicHost: x.domain, PublicProto: info.Proto, RemoteAddress: info.RemoteIP,
		TunnelMode: "multipath",
	}
	if single {
		p.TunnelMode = "single-flow"
	}
	p.Tunnel.SingleFlow = single
	return p
}

// open starts the stream and its timer, or answers the browser.
func (x *exchange) open(single, webSocket bool, timeout time.Duration, timedOut failure) (release func(), ok bool) {
	st, release, err := x.session.open(single, webSocket)
	switch {
	case errors.Is(err, errBusy), errors.Is(err, wire.ErrStreamLimit):
		x.respond(http.StatusServiceUnavailable, "Max concurrent streams exceeded")
		return nil, false
	case errors.Is(err, wire.ErrIDsExhausted):
		x.respond(http.StatusServiceUnavailable, "No available stream IDs")
		return nil, false
	case err != nil: // the client has just disconnected
		x.respond(http.StatusBadGateway, notConnected(x.domain))
		return nil, false
	}
	x.st = st
	x.timer = time.AfterFunc(timeout, func() {
		x.abort(timedOut.status, timedOut.text, timedOut.reason)
		x.mu.Lock()
		defer x.mu.Unlock()
		if x.writing {
			x.rc.SetWriteDeadline(time.Unix(1, 0)) // the browser does not read
		}
	})
	return release, true
}

// abort cancels the stream and records what the browser should be told. Only
// the first reason counts.
func (x *exchange) abort(status int, text, reason string) {
	x.mu.Lock()
	if x.cause == nil {
		x.cause = &failure{status, text, reason}
	}
	x.mu.Unlock()
	x.st.Abort(reason)
}

// output runs write, which may block on the browser. The timer interrupts it.
// It must not do so at other times: a past deadline makes the connection
// useless, also for an error message.
func (x *exchange) output(write func() error) error {
	x.mu.Lock()
	x.writing = x.cause == nil
	ok := x.writing
	x.mu.Unlock()
	if !ok {
		return wire.ErrStreamClosed
	}
	defer func() {
		x.mu.Lock()
		x.writing = false
		x.mu.Unlock()
	}()
	return write()
}

func (x *exchange) serveHTTP() {
	single := singleFlow(x.r)
	timeout := x.rt.streamTimeout
	release, ok := x.open(single, false, timeout, failure{http.StatusGatewayTimeout, "Gateway timeout", "Stream timeout"})
	if !ok {
		return
	}
	defer x.finish(release, timeout)
	payload, err := json.Marshal(x.opening(single))
	if err == nil {
		err = x.st.Send(x.r.Context(), wire.TypeHeaders, payload)
	}
	if err != nil {
		x.st.Abort("Failed to forward request headers")
		x.streamFailed(err)
		return
	}

	if x.r.Body == nil || x.r.Body == http.NoBody {
		x.bodyRead.Store(true)
		x.st.Send(x.r.Context(), wire.TypeFin, nil) // a failure shows in Recv
	} else {
		// Without this, net/http reads or drops the request body when the
		// response starts. HTTP/2 always works this way.
		x.rc.EnableFullDuplex()
		x.uploaded = make(chan struct{})
		go x.upload()
	}

	for {
		f, err := x.st.Recv(x.r.Context())
		if err != nil {
			x.streamFailed(err)
			return
		}
		x.timer.Reset(timeout)
		switch f.Type {
		case wire.TypeHeaders:
			if !x.startResponse(f.Payload) {
				x.abort(http.StatusBadGateway, "Invalid response", "Invalid response headers")
				x.streamFailed(nil)
				return
			}
		case wire.TypeData:
			if err := x.write(f.Payload); err != nil {
				x.abort(0, "", clientGone)
				x.streamFailed(err)
				return
			}
		case wire.TypeFin:
			if !x.started {
				x.start(http.StatusOK)
			}
			return
		}
	}
}

// finish ends everything that uses the connection of the browser. net/http
// takes it back when the handler returns.
func (x *exchange) finish(release func(), timeout time.Duration) {
	release()
	if x.uploaded != nil {
		if !x.bodyRead.Load() {
			// The past deadline ends a read of the body. It also spoils the
			// connection, which start has marked for closing.
			x.rc.SetReadDeadline(time.Unix(1, 0))
		}
		<-x.uploaded
	}
	x.timer.Stop()
	x.rc.SetWriteDeadline(time.Now().Add(timeout)) // for what net/http still has to flush
}

// upload sends the request body to the client.
func (x *exchange) upload() {
	defer close(x.uploaded)
	buf := make([]byte, chunkSize)
	var total int64
	for {
		n, err := x.r.Body.Read(buf)
		if n > 0 {
			x.timer.Reset(x.rt.streamTimeout)
			if total += int64(n); total > x.rt.maxBodySize {
				x.abort(http.StatusRequestEntityTooLarge, textTooBig, textTooBig)
				return
			}
			if x.st.Send(x.r.Context(), wire.TypeData, buf[:n]) != nil {
				return // Recv returns an error too
			}
		}
		if err == io.EOF {
			x.timer.Reset(x.rt.streamTimeout)
			x.bodyRead.Store(true)
			x.st.Send(x.r.Context(), wire.TypeFin, nil)
			return
		}
		if err != nil {
			x.abort(http.StatusBadGateway, textGateway, "Public request error")
			return
		}
	}
}

// startResponse handles the client's HEADERS. It reports false if they make no
// sense.
func (x *exchange) startResponse(payload []byte) bool {
	status, headers, ok := parseAnswer(payload, http.StatusOK)
	if !ok || status < 200 {
		return false
	}
	copyResponseHeaders(x.w.Header(), headers)
	x.start(status)
	x.output(x.rc.Flush) // now, not with the first data; a dead browser shows in the next write
	return true
}

// parseAnswer decodes the client's HEADERS or UPGRADE. A missing status is def.
func parseAnswer(payload []byte, def int) (status int, headers map[string]any, ok bool) {
	var answer struct {
		Status  int            `json:"status"`
		Headers map[string]any `json:"headers"`
	}
	if json.Unmarshal(payload, &answer) != nil {
		return 0, nil, false
	}
	if answer.Status == 0 {
		answer.Status = def
	}
	return answer.Status, answer.Headers, answer.Status >= 100 && answer.Status <= 999 // WriteHeader panics on others
}

// start sends the response header.
func (x *exchange) start(status int) {
	h := x.w.Header()
	if h["Content-Type"] == nil {
		h["Content-Type"] = nil // net/http must not guess one
	}
	if x.uploaded != nil && !x.bodyRead.Load() && x.r.ProtoMajor == 1 {
		// Nobody may read the rest of the body, so it could be taken for the
		// next request. See also finish.
		h.Set("Connection", "close")
	}
	x.started = true
	x.w.WriteHeader(status)
}

func (x *exchange) write(p []byte) error {
	if !x.started {
		x.start(http.StatusOK)
	}
	return x.output(func() error {
		for len(p) > 0 {
			n, err := x.w.Write(p[:min(len(p), chunkSize)])
			if errors.Is(err, http.ErrBodyNotAllowed) { // 204 and 304
				return nil
			}
			if err != nil {
				return err
			}
			p = p[n:]
			x.timer.Reset(x.rt.streamTimeout)
		}
		return x.rc.Flush()
	})
}

// streamFailed answers the browser after the stream ended too early. The cause
// on this side counts first, then err.
func (x *exchange) streamFailed(err error) {
	if x.r.Context().Err() != nil {
		x.abort(http.StatusBadGateway, textGateway, clientGone)
	}
	x.mu.Lock()
	f := failure{status: http.StatusBadGateway, text: textGateway}
	if x.cause != nil {
		f = *x.cause
	}
	x.mu.Unlock()
	level := slog.LevelWarn
	if f.reason == clientGone {
		level = slog.LevelDebug // browsers do that all the time
	}
	path, _, _ := strings.Cut(x.r.RequestURI, "?") // the query may hold secrets
	x.rt.log.Log(context.Background(), level, "request failed", "method", x.r.Method, "domain", x.domain, "path", path,
		"stream", x.st.ID(), "reason", f.reason, "err", err)
	x.fail(f.status, f.text)
}

// fail sends an error, unless a response is already under way. Then the
// connection is cut, so that nobody takes the part for the whole.
func (x *exchange) fail(status int, text string) {
	if x.started {
		panic(http.ErrAbortHandler)
	}
	x.respond(status, text)
}

func (x *exchange) respond(status int, text string) {
	x.rc.SetWriteDeadline(time.Now().Add(x.rt.streamTimeout))
	x.start(status)
	io.WriteString(x.w, text)
}
