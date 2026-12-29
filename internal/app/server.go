package app

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	tokenHeader  = "X-OkProxy-Token"
	tokenMark    = "__OKPROXY_TOKEN__" // in index.html
	settingsMax  = 64 << 10
	identityMax  = 128 << 10
	maxStreams   = 16
	eventPause   = 150 * time.Millisecond // joins changes that come together
	eventBeat    = 15 * time.Second
	eventTimeout = 10 * time.Second
)

// server is the loopback page. Three things protect it from web sites the user
// visits: it answers only to its own Host name (DNS rebinding), it refuses
// requests that a browser marks as coming from elsewhere, and every change
// needs a token that only our own page gets.
type server struct {
	app            *App
	port           int
	address, token string
	streams        atomic.Int32
}

func newServer(a *App, port int) *server {
	token := make([]byte, 32)
	rand.Read(token)
	return &server{app: a, port: port, address: "127.0.0.1:" + strconv.Itoa(port), token: hex.EncodeToString(token)}
}

func (s *server) url() string { return "http://" + s.address + "/" }

// assets is the complete list of files that are served.
var assets = map[string]string{
	"index.html":                 "text/html; charset=utf-8",
	"app.css":                    "text/css; charset=utf-8",
	"app.js":                     "text/javascript; charset=utf-8",
	"view.js":                    "text/javascript; charset=utf-8",
	"icon.svg":                   "image/svg+xml",
	"vendor/okcore/ok-theme.css": "text/css; charset=utf-8",
	"vendor/okcore/ok.js":        "text/javascript; charset=utf-8",
	"vendor/okcore/live.js":      "text/javascript; charset=utf-8",
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	if err := s.authorize(r); err != nil {
		fail(w, http.StatusForbidden, err)
		return
	}
	switch path := r.URL.Path; path {
	case "/api/state":
		if method(w, r, "GET") {
			send(w, http.StatusOK, s.app.state())
		}
	case "/api/events":
		if method(w, r, "GET") {
			s.events(w, r)
		}
	case "/api/settings":
		if data, ok := body(w, r, settingsMax); ok {
			s.reply(w, s.app.updateSettings(data))
		}
	case "/api/identity":
		if data, ok := body(w, r, identityMax); ok {
			id, err := s.app.importIdentity(data)
			if err != nil {
				s.reply(w, err)
				return
			}
			send(w, http.StatusOK, id)
		}
	case "/api/identities":
		if data, ok := body(w, r, settingsMax); ok {
			var req struct {
				Path string `json:"path"`
			}
			if json.Unmarshal(data, &req, json.RejectUnknownMembers(true)) != nil {
				s.reply(w, &userError{message: "The request is not in the expected form.", field: "path"})
				return
			}
			s.reply(w, s.app.addIdentity(req.Path))
		}
	case "/api/identities/found":
		if method(w, r, "GET") {
			send(w, http.StatusOK, map[string]any{"found": s.app.discoverIdentities()})
		}
	case "/api/identities/use":
		if data, ok := body(w, r, settingsMax); ok {
			var req struct {
				ID     string `json:"id"`
				Target string `json:"target"`
			}
			if json.Unmarshal(data, &req, json.RejectUnknownMembers(true)) != nil {
				s.reply(w, &userError{message: "The request is not in the expected form.", field: "identity"})
				return
			}
			s.reply(w, s.app.useIdentity(req.ID, req.Target))
		}
	case "/api/identities/remove":
		if data, ok := body(w, r, settingsMax); ok {
			var req struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(data, &req, json.RejectUnknownMembers(true)) != nil {
				s.reply(w, &userError{message: "The request is not in the expected form.", field: "identity"})
				return
			}
			s.reply(w, s.app.removeIdentity(req.ID))
		}
	case "/api/identities/cleanup":
		if _, ok := body(w, r, settingsMax); ok {
			s.reply(w, s.app.cleanupPendingDeletes())
		}
	case "/api/start":
		if _, ok := body(w, r, settingsMax); ok {
			s.reply(w, s.app.start())
		}
	case "/api/stop":
		if _, ok := body(w, r, settingsMax); ok {
			s.reply(w, s.app.stop())
		}
	default:
		s.asset(w, r, strings.TrimPrefix(path, "/"))
	}
}

func (s *server) authorize(r *http.Request) error {
	localhost := "localhost:" + strconv.Itoa(s.port)
	host := strings.ToLower(r.Host)
	if r.URL.IsAbs() || (host != s.address && host != localhost) {
		return errors.New("wrong Host header")
	}
	safe := r.Method == "GET" || r.Method == "HEAD"
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && strings.ToLower(origins[0]) != "http://"+host) || (!safe && len(origins) == 0) {
		return errors.New("cross-origin requests are not allowed")
	}
	// Following a link to the page is fine; it cannot be framed or read.
	sites := r.Header.Values("Sec-Fetch-Site")
	navigation := safe && r.URL.Path == "/" && r.Header.Get("Sec-Fetch-Mode") == "navigate"
	if len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none" && !navigation) {
		return errors.New("cross-site requests are not allowed")
	}
	if !safe {
		tokens := r.Header.Values(tokenHeader)
		if len(tokens) != 1 || subtle.ConstantTimeCompare([]byte(tokens[0]), []byte(s.token)) != 1 {
			return errors.New("missing or old token: reload the page")
		}
	}
	return nil
}

func method(w http.ResponseWriter, r *http.Request, want string) bool {
	if r.Method == want {
		return true
	}
	w.Header().Set("Allow", want)
	fail(w, http.StatusMethodNotAllowed, errors.New("wrong method"))
	return false
}

// body reads a JSON request. Callers decide what the JSON must look like.
func body(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	if !method(w, r, "POST") {
		return nil, false
	}
	if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || t != "application/json" {
		fail(w, http.StatusUnsupportedMediaType, errors.New("the body must be JSON"))
		return nil, false
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
		fail(w, http.StatusRequestEntityTooLarge, errors.New("the file or request is too large"))
		return nil, false
	}
	if err != nil {
		fail(w, http.StatusBadRequest, errors.New("the request was cut off"))
		return nil, false
	}
	return data, true
}

func (s *server) asset(w http.ResponseWriter, r *http.Request, name string) {
	if name == "" {
		name = "index.html"
	}
	contentType, ok := assets[name]
	if !ok || (r.Method != "GET" && r.Method != "HEAD") {
		fail(w, http.StatusNotFound, errors.New("not found"))
		return
	}
	data, err := fs.ReadFile(s.app.opts.Assets, name)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if name == "index.html" {
		data = bytes.ReplaceAll(data, []byte(tokenMark), []byte(s.token))
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	if r.Method == "GET" {
		w.Write(data)
	}
}

// events streams the state and new log lines. A "log" event with first=true
// starts from the beginning of what is kept, so the page can replace its list
// after a reconnect.
func (s *server) events(w http.ResponseWriter, r *http.Request) {
	if s.streams.Add(1) > maxStreams {
		s.streams.Add(-1)
		fail(w, http.StatusServiceUnavailable, errors.New("too many open pages"))
		return
	}
	defer s.streams.Add(-1)
	changed, cancel := s.app.hub.subscribe()
	defer cancel()
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Time{}) // the server's read timeout would end the stream
	write := func(text []byte) bool {
		rc.SetWriteDeadline(time.Now().Add(eventTimeout))
		_, err := w.Write(text)
		return err == nil && rc.Flush() == nil
	}
	event := func(name string, v any) bool {
		data, err := json.Marshal(v)
		return err == nil && write(fmt.Appendf(nil, "event: %s\ndata: %s\n\n", name, data))
	}
	type logEvent struct {
		First bool      `json:"first"`
		Lines []logLine `json:"lines"`
	}
	beat := time.NewTicker(eventBeat)
	defer beat.Stop()
	var lastState []byte
	var lastLine uint64
	for first := true; ; first = false {
		state, err := json.Marshal(s.app.state())
		if err != nil {
			return
		}
		if !bytes.Equal(state, lastState) {
			if !write(fmt.Appendf(nil, "event: state\ndata: %s\n\n", state)) {
				return
			}
			lastState = state
		}
		if lines := s.app.logs.after(lastLine); first || len(lines) > 0 {
			if !event("log", logEvent{first, lines}) {
				return
			}
			if len(lines) > 0 {
				lastLine = lines[len(lines)-1].N
			}
		}
		select {
		case <-r.Context().Done():
			return
		case <-beat.C:
			if !write([]byte(": still here\n\n")) {
				return
			}
		case <-changed:
			select {
			case <-r.Context().Done():
				return
			case <-time.After(eventPause):
			}
		}
	}
}

// reply answers a change with the new state or with what went wrong.
func (s *server) reply(w http.ResponseWriter, err error) {
	var user *userError
	switch {
	case err == nil:
		send(w, http.StatusOK, s.app.state())
	case errors.As(err, &user):
		code := user.status
		if code == 0 {
			code = http.StatusBadRequest
		}
		send(w, code, errorReply{user.message, user.field})
	default:
		s.app.log.Error("request failed", "error", err)
		send(w, http.StatusInternalServerError, errorReply{Error: err.Error()})
	}
}

type errorReply struct {
	Error string `json:"error"`
	Field string `json:"field,omitempty"`
}

func fail(w http.ResponseWriter, status int, err error) {
	send(w, status, errorReply{Error: err.Error()})
}

func send(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		status, data = http.StatusInternalServerError, []byte(`{"error":"cannot encode the answer"}`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	w.Write(data)
}
