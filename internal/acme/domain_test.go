package acme

import (
	"strings"
	"testing"

	"github.com/okbrainhq/okproxy/internal/pki"
)

// The registry, the router and the edge must mean the same name, so both
// functions have to give the same answer, also for strange input.
func TestCanonicalDomainAgreesWithPKI(t *testing.T) {
	t.Parallel()
	label := strings.Repeat("a", 63)
	longest := strings.Join([]string{label, label, label, strings.Repeat("b", 61)}, ".") // 253 characters
	for _, name := range []string{
		// accepted, some after a change
		"example.com", "Example.COM", "example.com.", "a.b", "a-1.b", "1.example", "xn--bcher-kva.example", label + ".b", longest, longest + ".",
		" example.com", "example.com ", "example.com\n", "\texample.com. ",
		// addresses and numbers
		"127.0.0.1", "127.0.0.1.", "1.2", "example.123", "::1", "[::1]", "2001:db8::1",
		// refused
		"", " ", ".", "..", "localhost", "com.", "a..b", ".a.b", "a.b..", "a.b. .", "*.example.com", "-a.b", "a-.b", "a.-b", "a_b.example",
		"a b.example", "a.b:443", "a.b/c", "../a.b", "a.b\x00", "a\n.b", "a" + label + ".b", "b" + longest,
		"bücher.example", "example\u3002com", "example.com\u00a0", "\ufeffexample.com", "\xff.example",
		"\u212Aelvin.example", // the Kelvin sign, which becomes "k" in lower case
		"\u0130.example",      // a capital I with a dot, which becomes two characters
	} {
		got, err := CanonicalDomain(name)
		want, wantErr := pki.NormalizeDomain(name)
		if got != want || (err == nil) != (wantErr == nil) {
			t.Errorf("%q: CanonicalDomain = %q, %v; NormalizeDomain = %q, %v", name, got, err, want, wantErr)
		}
	}
}
