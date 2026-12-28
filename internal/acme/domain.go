package acme

import (
	"strings"

	"github.com/okbrainhq/okproxy/internal/pki"
)

// CanonicalDomain returns the one spelling of a domain that okproxy uses
// everywhere. It is pki.NormalizeDomain, so the edge cannot disagree with the
// registry and the router. The result is safe as a file name.
func CanonicalDomain(name string) (string, error) { return pki.NormalizeDomain(name) }

// Certifiable reports whether a CA can certify a canonical domain. No top-level
// domain is all digits, so such a name is an IPv4 address or a mistake.
func Certifiable(domain string) bool {
	last := domain[strings.LastIndexByte(domain, '.')+1:]
	return strings.Trim(last, "0123456789") != ""
}
