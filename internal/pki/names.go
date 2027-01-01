package pki

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// MaxDomains is also the most names a client may list in INIT. It keeps the
// classic certificate, and so the proof message, below 16 KiB.
const MaxDomains = 32

var (
	domainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// 64 is the X.509 limit for a common name. The characters are safe in
	// file names, logs and terminals.
	namePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	serialPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// NormalizeDomain returns the one spelling of a DNS name that is used in
// certificates, the registry, routing, INIT, SNI and the ask endpoint. It does
// not accept a port.
func NormalizeDomain(s string) (string, error) {
	// Check before lower-casing: the Kelvin sign, for example, becomes "k".
	for i := range len(s) {
		if s[i] >= 0x80 {
			return "", fmt.Errorf("domain %q: write international names in their xn-- form", s)
		}
	}
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	labels := strings.Split(d, ".")
	if len(d) > 253 || len(labels) < 2 {
		return "", fmt.Errorf("invalid domain %q", s)
	}
	for _, l := range labels {
		if !domainLabel.MatchString(l) {
			return "", fmt.Errorf("invalid domain %q", s)
		}
	}
	return d, nil
}

// normalizeDomains normalizes and sorts, so that equal sets are equal slices.
func normalizeDomains(in []string) ([]string, error) {
	var out []string
	for _, s := range in {
		d, err := NormalizeDomain(s)
		if err != nil {
			return nil, err
		}
		if net.ParseIP(d) != nil {
			return nil, fmt.Errorf("%s is an IP address, not a domain", d)
		}
		out = append(out, d)
	}
	slices.Sort(out)
	return out, checkDomains(out)
}

// checkDomains accepts only what normalizeDomains returns.
func checkDomains(domains []string) error {
	if len(domains) == 0 || len(domains) > MaxDomains {
		return fmt.Errorf("a client needs 1 to %d domains, got %d", MaxDomains, len(domains))
	}
	for i, d := range domains {
		if n, err := NormalizeDomain(d); err != nil || n != d || net.ParseIP(d) != nil {
			return fmt.Errorf("domain %q is not in normal form", d)
		}
		if i > 0 && domains[i-1] == d {
			return fmt.Errorf("duplicate domain %q", d)
		}
		if i > 0 && domains[i-1] > d {
			return errors.New("domains are not sorted")
		}
	}
	return nil
}

// checkAliases accepts names in the form of checkDomains that are not among
// the domains of the same client.
func checkAliases(aliases, domains []string) error {
	if len(aliases) == 0 {
		return nil
	}
	if len(aliases) > MaxAliases {
		return fmt.Errorf("a client can have %d alias, got %d", MaxAliases, len(aliases))
	}
	if err := checkDomains(aliases); err != nil {
		return fmt.Errorf("alias: %w", err)
	}
	for _, a := range aliases {
		if slices.Contains(domains, a) {
			return fmt.Errorf("alias %q is also a domain of the same client", a)
		}
	}
	return nil
}

// NormalizeHost returns the one spelling of a tunnel server's host. It accepts
// a DNS name or an IP address without brackets.
func NormalizeHost(s string) (string, error) {
	if ip, err := netip.ParseAddr(s); err == nil {
		if ip.Zone() != "" {
			return "", fmt.Errorf("address %q has a zone", s)
		}
		return ip.Unmap().String(), nil
	}
	return NormalizeDomain(s)
}

// SplitServer splits a tunnel server address such as "t.example.com:9443" or
// "[2001:db8::1]:9443" and normalizes the host. The host is what
// dualauth.Config.ServerName needs.
func SplitServer(addr string) (host, port string, err error) {
	host, port, err = net.SplitHostPort(addr)
	if err != nil {
		return "", "", fmt.Errorf("server address %q: want host:port", addr)
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
		return "", "", fmt.Errorf("server address %q: bad port", addr)
	}
	if host, err = NormalizeHost(host); err != nil {
		return "", "", fmt.Errorf("server address %q: %w", addr, err)
	}
	return host, port, nil
}

func checkName(name string) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("invalid name %q: use 1 to 64 letters, digits, dots, dashes or underscores", name)
	}
	return nil
}
