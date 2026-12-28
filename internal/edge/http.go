package edge

import (
	"bufio"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/okbrainhq/okproxy/internal/acme"
)

const challengePath = "/.well-known/acme-challenge/"

// hostDomain returns the canonical domain of a Host header or :authority.
func hostDomain(host string) (string, error) {
	if i := strings.LastIndexByte(host, ':'); i >= 0 && strings.Trim(host[i+1:], "0123456789") == "" {
		host = host[:i]
	}
	domain, err := acme.CanonicalDomain(host)
	if err == nil && !acme.Certifiable(domain) {
		return "", errNotEligible
	}
	return domain, err
}

// servePlain is all of port 80: pending challenges and the redirect to HTTPS.
func (s *server) servePlain(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	domain, err := hostDomain(r.Host)
	if err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	if token, ok := strings.CutPrefix(r.URL.Path, challengePath); ok {
		if answer := s.manager.challenge(domain, token); answer != "" {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write([]byte(answer))
			return
		}
	}
	if !s.manager.serves(domain) {
		http.Error(w, "Unknown domain", http.StatusNotFound)
		return
	}
	uri := r.RequestURI
	if !strings.HasPrefix(uri, "/") { // "GET http://host/path"
		uri = r.URL.RequestURI()
	}
	if !strings.HasPrefix(uri, "/") { // "OPTIONS *"
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	// Not http.Redirect: it adds a body, and Caddy sends none.
	w.Header().Set("Location", "https://"+domain+uri)
	w.WriteHeader(http.StatusMovedPermanently)
}

// serveSecure checks who the request is for and passes it to the handler.
func (s *server) serveSecure(rw http.ResponseWriter, r *http.Request) {
	w := &responseWriter{ResponseWriter: rw}
	domain, err := hostDomain(r.Host)
	// HTTP/2 can carry a Host header next to :authority. Only one may count.
	for _, host := range r.Header["Host"] {
		if other, otherErr := hostDomain(host); err == nil && (otherErr != nil || other != domain) {
			err = errNotEligible
		}
	}
	if err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	sni, err := acme.CanonicalDomain(r.TLS.ServerName)
	// The second check ends connections that outlive their domain.
	if err != nil || sni != domain || !s.manager.serves(domain) {
		w.Header().Set("Connection", "close")
		http.Error(w, "Misdirected Request", http.StatusMisdirectedRequest)
		return
	}
	// There is no trusted proxy in front, so these can only be forged.
	for _, name := range []string{"Host", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host",
		"X-Forwarded-Proto", "X-Forwarded-Port", "X-Forwarded-Path"} {
		r.Header.Del(name)
	}
	s.config.Handler.ServeHTTP(w, r)
	w.addHeaders()
}

// The headers of the Caddyfile that this package replaces.
var responseHeaders = map[string]string{
	"X-Content-Type-Options":    "nosniff",
	"X-Frame-Options":           "DENY",
	"Referrer-Policy":           "strict-origin-when-cross-origin",
	"Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
}

// responseWriter adds responseHeaders just before the header is sent, so the
// handler cannot drop them.
type responseWriter struct {
	http.ResponseWriter
	done bool
}

// addHeaders puts our value before the target's own, as Caddy does. Replacing
// it would weaken a target that sets a stricter Referrer-Policy.
func (w *responseWriter) addHeaders() {
	if w.done {
		return
	}
	w.done = true
	h := w.Header()
	for name, value := range responseHeaders {
		if !slices.Contains(h[name], value) {
			h[name] = append([]string{value}, h[name]...)
		}
	}
}

func (w *responseWriter) WriteHeader(status int) {
	if status >= 200 || status == http.StatusSwitchingProtocols {
		w.addHeaders()
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *responseWriter) Write(p []byte) (int, error) {
	w.addHeaders()
	return w.ResponseWriter.Write(p)
}

func (w *responseWriter) Flush() { w.FlushError() }

// FlushError is what http.ResponseController looks for.
func (w *responseWriter) FlushError() error {
	w.addHeaders()
	return http.NewResponseController(w.ResponseWriter).Flush()
}

// Hijack works for HTTP/1.1 and returns http.ErrNotSupported for HTTP/2.
func (w *responseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

// Unwrap gives http.ResponseController the deadlines and full duplex.
func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
