package acme

import (
	"fmt"
	"strings"
)

// CanonicalDomain lower-cases name, strips one trailing dot and accepts only a
// plain ASCII host name with at least two labels. Wildcards, ports, IP
// addresses and Unicode names are errors. The result is safe as a file name.
func CanonicalDomain(name string) (string, error) {
	domain := strings.TrimSuffix(strings.ToLower(name), ".")
	labels := strings.Split(domain, ".")
	if len(domain) > 253 || len(labels) < 2 {
		return "", fmt.Errorf("acme: invalid domain name %.300q", name)
	}
	for _, label := range labels {
		if !validLabel(label) {
			return "", fmt.Errorf("acme: invalid domain name %.300q", name)
		}
	}
	// No top-level domain is all digits; this is an IPv4 address.
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return "", fmt.Errorf("acme: %.300q is not a domain name", name)
	}
	return domain, nil
}

func validLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		c := label[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}
