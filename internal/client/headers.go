package client

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/http"
	"strings"
)

// Headers that belong to one connection, and headers that only this client may
// set. In both directions.
var (
	httpDrop = set("connection keep-alive proxy-authenticate proxy-authorization te trailer transfer-encoding upgrade content-length" +
		" x-forwarded-for x-forwarded-host x-forwarded-proto x-forwarded-port x-forwarded-path forwarded")
	// A WebSocket request keeps connection, upgrade and origin.
	webSocketDrop = set("keep-alive proxy-authenticate proxy-authorization te trailer transfer-encoding content-length" +
		" x-forwarded-for x-forwarded-host x-forwarded-proto x-forwarded-port x-forwarded-path forwarded")
)

func set(names string) map[string]bool {
	m := map[string]bool{}
	for _, name := range strings.Fields(names) {
		m[name] = true
	}
	return m
}

// headerValue is a string on the wire, or a list if the header is repeated.
type headerValue []string

func (v headerValue) MarshalJSONTo(e *jsontext.Encoder) error {
	if len(v) == 1 {
		return e.WriteToken(jsontext.String(v[0]))
	}
	return json.MarshalEncode(e, []string(v))
}

func (v *headerValue) UnmarshalJSONFrom(d *jsontext.Decoder) error {
	if d.PeekKind() == '[' {
		return json.UnmarshalDecode(d, (*[]string)(v))
	}
	var s string
	err := json.UnmarshalDecode(d, &s)
	*v = headerValue{s}
	return err
}

// requestHeaders returns the headers for the target.
func (r *request) requestHeaders(drop map[string]bool) http.Header {
	h := http.Header{}
	for name, values := range r.in.Headers {
		if lower := strings.ToLower(name); drop[lower] || lower == "host" || lower == "expect" {
			continue // the server has answered Expect already; Host is a field of the request
		}
		for _, v := range values {
			if v, ok := toBytes(v); ok {
				h.Add(name, v)
			}
		}
	}
	for name, value := range map[string]string{
		"X-Forwarded-For": r.in.RemoteAddress, "X-Forwarded-Host": r.in.PublicHost, "X-Forwarded-Proto": r.in.PublicProto,
	} {
		if value != "" {
			h.Set(name, value)
		}
	}
	if _, ok := h["User-Agent"]; !ok {
		h["User-Agent"] = []string{""} // or Go would add its own
	}
	return h
}

// responseHeaders returns the target's headers in the form of the wire. Names
// are in lower case, as Node sends them. Without drop it returns all of them.
func responseHeaders(h http.Header, drop map[string]bool) map[string]headerValue {
	// What Connection lists was meant for this client only (RFC 9110, 7.6.1).
	// net/http hides the list if it also contains "close".
	listed := map[string]bool{}
	if drop != nil {
		for name := range strings.SplitSeq(strings.Join(h["Connection"], ","), ",") {
			listed[strings.ToLower(strings.TrimSpace(name))] = true
		}
	}
	out := map[string]headerValue{}
	for name, values := range h {
		name = strings.ToLower(name)
		if drop[name] || listed[name] {
			continue
		}
		for _, v := range values {
			out[name] = append(out[name], fromBytes(v))
		}
	}
	return out
}

// Header values and paths are bytes, but the frames carry them in JSON. As in
// Node, each byte is one character there, U+0000 to U+00FF.

func toBytes(s string) (string, bool) {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		if r > 0xff {
			return "", false
		}
		out = append(out, byte(r))
	}
	return string(out), true
}

func fromBytes(s string) string {
	out := make([]rune, len(s))
	for i := range len(s) {
		out[i] = rune(s[i])
	}
	return string(out)
}
