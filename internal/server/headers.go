package server

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// singletons are request headers of which Node keeps only the first line.
var singletons = map[string]bool{
	"age": true, "authorization": true, "content-length": true, "content-type": true, "etag": true, "expires": true,
	"from": true, "host": true, "if-modified-since": true, "if-unmodified-since": true, "last-modified": true,
	"location": true, "max-forwards": true, "proxy-authorization": true, "referer": true, "retry-after": true,
	"server": true, "user-agent": true,
}

// wireHeaders returns the headers of r in the form that Node clients expect:
// lower-case names, one string per name, and the bytes of a value as Latin-1
// characters, because JSON cannot hold arbitrary bytes.
func wireHeaders(r *http.Request) map[string]string {
	h := map[string]string{}
	for name, values := range r.Header {
		name = strings.ToLower(name)
		switch {
		case name == "expect": // net/http has answered it
		case len(values) == 0:
		case singletons[name]:
			h[name] = latin1(values[0])
		case name == "cookie":
			h[name] = latin1(strings.Join(values, "; "))
		default:
			h[name] = latin1(strings.Join(values, ", "))
		}
	}
	// What Connection lists was meant for this server only (RFC 9110, 7.6.1).
	upgrade := h["upgrade"]
	for _, name := range splitList(h["connection"]) {
		delete(h, strings.ToLower(name))
	}
	delete(h, "connection")
	if isUpgrade(r) {
		h["connection"], h["upgrade"] = "Upgrade", upgrade
	}
	h["host"] = latin1(r.Host)
	return h
}

// latin1 turns every byte into the character with that number.
func latin1(s string) string {
	if !slices.ContainsFunc([]byte(s), func(c byte) bool { return c >= 0x80 }) {
		return s
	}
	runes := make([]rune, len(s))
	for i := range len(s) {
		runes[i] = rune(s[i])
	}
	return string(runes)
}

// headerValue reverses latin1. It reports false for a value that must not be
// written into a header.
func headerValue(s string) (string, bool) {
	b := make([]byte, 0, len(s))
	for _, c := range s {
		if c > 0xff || c < 0x20 && c != '\t' || c == 0x7f {
			return "", false
		}
		b = append(b, byte(c))
	}
	return string(b), true
}

var token = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

var hopByHop = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-authenticate": true, "proxy-authorization": true,
	"te": true, "trailer": true, "transfer-encoding": true, "upgrade": true,
}

// copyResponseHeaders adds the headers of a client's answer to h. A value is a
// string or a list of strings. A header that is not valid is left out.
func copyResponseHeaders(h http.Header, from map[string]any) {
	for name, value := range from {
		if hopByHop[strings.ToLower(name)] || !token.MatchString(name) {
			continue
		}
		for _, v := range stringList(value) {
			if v, ok := headerValue(v); ok {
				h.Add(name, v)
			}
		}
	}
}

func stringList(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var list []string
		for _, e := range v {
			if s, ok := e.(string); ok {
				list = append(list, s)
			}
		}
		return list
	}
	return nil
}

// lookup finds a header in a client's answer, in any case.
func lookup(headers map[string]any, name string) string {
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			return strings.TrimSpace(strings.Join(stringList(v), ", "))
		}
	}
	return ""
}

// splitList splits a comma-separated header value.
func splitList(s string) []string {
	var list []string
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			list = append(list, part)
		}
	}
	return list
}

var (
	mediaPath   = regexp.MustCompile(`(?i)\.(?:aac|aif|aiff|flac|m4a|m4b|mp3|oga|ogg|opus|wav|weba|m4v|mkv|mov|mp4|webm)$`)
	mediaAccept = regexp.MustCompile(`(?i)\b(?:audio|video)/`)
	bulkContent = regexp.MustCompile(`(?i)^(?:multipart/form-data|audio/|video/|application/octet-stream\b)`)
)

// singleFlow reports whether a request looks like a large transfer. Such a
// stream uses one lane instead of a copy on every lane.
func singleFlow(r *http.Request) bool {
	path, _, _ := strings.Cut(r.RequestURI, "?")
	h := r.Header
	dest := h.Get("Sec-Fetch-Dest")
	if mediaPath.MatchString(path) || slices.ContainsFunc(h["Accept"], mediaAccept.MatchString) ||
		strings.EqualFold(dest, "audio") || strings.EqualFold(dest, "video") || h.Get("Range") != "" {
		return true
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return bulkContent.MatchString(h.Get("Content-Type")) || h.Get("Content-Range") != "" ||
		h.Get("Upload-Length") != "" || h.Get("Upload-Offset") != "" || h.Get("Tus-Resumable") != ""
}
