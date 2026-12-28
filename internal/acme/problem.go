package acme

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const problemPrefix = "urn:ietf:params:acme:error:"

// Problem is an error reported by the CA (RFC 7807 and RFC 8555, 6.7).
type Problem struct {
	Type        string    `json:"type"`
	Detail      string    `json:"detail"`
	Status      int       `json:"status"`
	Subproblems []Problem `json:"subproblems"`

	// RetryAfter is how long the CA asked us to wait, or zero.
	RetryAfter time.Duration `json:"-"`
}

func (p *Problem) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "acme: the CA answered %d %q", p.Status, clip(p.kind()))
	if p.Detail != "" {
		fmt.Fprintf(&b, ": %q", clip(p.Detail))
	}
	for i, sub := range p.Subproblems {
		if i == 3 {
			break
		}
		fmt.Fprintf(&b, "; %q: %q", clip(sub.kind()), clip(sub.Detail))
	}
	return b.String()
}

// kind is the type without the common ACME prefix, for example "rateLimited".
func (p *Problem) kind() string { return strings.TrimPrefix(p.Type, problemPrefix) }

// is reports whether p has the given ACME error type, without its prefix.
func (p *Problem) is(kind string) bool { return p != nil && p.Type == problemPrefix+kind }

// transient reports whether the same request may work a moment later.
func (p *Problem) transient() bool { return p.Status >= 500 || p.Status == http.StatusTooManyRequests }

// Remote text ends up in logs and state files.
func clip(s string) string {
	if len(s) > 300 {
		return s[:300]
	}
	return s
}

func parseProblem(res *response, now time.Time) *Problem {
	p := &Problem{}
	if json.Unmarshal(res.body, p) != nil {
		p = &Problem{}
	}
	if p.Type == "" {
		p.Type = "about:blank"
	}
	p.Status = res.status // the document's own copy is only advisory
	p.RetryAfter = retryAfter(res.header, now)
	return p
}

// retryAfter reads a Retry-After header in either form. Absent, malformed and
// past values are zero.
func retryAfter(h http.Header, now time.Time) time.Duration {
	value := strings.TrimSpace(h.Get("Retry-After"))
	if value == "" {
		return 0
	}
	const longest = 366 * 24 * time.Hour // keeps the multiplication in range
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		return time.Duration(min(max(seconds, 0), int64(longest/time.Second))) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		return min(max(at.Sub(now), 0), longest)
	}
	return 0
}
