package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// line returns the one line of ca list for a valid identity with this name.
func listLine(t *testing.T, list, name, status string) string {
	t.Helper()
	var found []string
	for _, l := range strings.Split(list, "\n") {
		if f := strings.Fields(l); len(f) >= 6 && f[2] == name && f[3] == status {
			found = append(found, l)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d %s lines for %s in\n%s", len(found), status, name, list)
	}
	return found[0]
}

func testCAAlias(c *caTool) {
	t := c.t
	file := func(name string) string { return filepath.Join(c.dir, name) }
	ca := func(args ...string) []string { return append([]string{"ca", args[0], "--dir", "ca"}, args[1:]...) }
	alias := func(args ...string) []string {
		return append([]string{"ca", "alias", args[0], "--dir", "ca"}, args[1:]...)
	}
	list := func() string { return c.ok(ca("list")...) }
	generation := func() (n int) {
		t.Helper()
		if _, err := fmt.Sscanf(list(), "generation %d", &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	issue := func(name, domain string, more ...string) []string {
		return append(ca("issue-client", "--name", name, "--domain", domain, "--server", "t.example.com:9443"), more...)
	}

	c.okKey(ca("init")...)
	c.okKey(ca("issue-server", "--host", "t.example.com")...)
	c.okKey(issue("mac", "a.example.com")...)
	c.okKey(issue("nas", "b.example.com")...)
	plain := c.ok(ca("export")...)
	if strings.Contains(plain, "alias") {
		t.Fatalf("a registry without aliases must look as it always did:\n%s", plain)
	}
	identity := read(t, file("mac.okproxy"))
	before := generation()

	// Adding needs neither the passphrase nor a new file for the client.
	out := c.ok(alias("add", "mac", " Shop.Example.NET. ")...)
	contains(t, out, "Added the alias shop.example.net to client mac ", "The client needs no new file.",
		fmt.Sprintf("registry generation %d is installed", before+1))
	if read(t, file("mac.okproxy")) != identity {
		t.Fatal("the identity file changed")
	}
	if inspect := c.ok("ca", "inspect", "mac.okproxy"); strings.Contains(inspect, "shop.example.net") {
		t.Fatalf("the identity knows the alias:\n%s", inspect)
	}
	contains(t, listLine(t, list(), "mac", "valid"), "a.example.com,alias:shop.example.net")
	if l := listLine(t, list(), "nas", "valid"); strings.Contains(l, "alias") {
		t.Fatal(l)
	}
	exported := c.ok(ca("export")...)
	contains(t, exported, `"aliases"`, `"shop.example.net"`)
	write(t, file("exported.json"), exported)
	contains(t, c.ok("ca", "inspect", "exported.json"), "a.example.com,alias:shop.example.net")

	// One owner, one alias, exact names only.
	serverSerial := strings.Fields(listLine(t, list(), "server", "valid"))[0]
	for want, args := range map[string][]string{
		"shop.example.net is already a domain or an alias of client mac": alias("add", "nas", "SHOP.example.net"),
		"b.example.com is already a domain or an alias of client nas":    alias("add", "mac", "b.example.com"),
		"a.example.com is already a domain or an alias of client mac":    alias("add", "mac", "a.example.com"),
		"client mac already has the alias shop.example.net":              alias("add", "mac", "more.example.net"),
		"invalid domain":                 alias("add", "nas", "*.example.net"),
		"is an IP address":               alias("add", "nas", "192.0.2.1"),
		"no serial or unrevoked name":    alias("add", "nobody", "x.example.net"),
		"is not a valid client":          alias("add", serverSerial, "x.example.net"),
		"want 2 argument":                alias("add", "nas"),
		"want 1 argument":                alias("remove"),
		"no client has the alias":        alias("remove", "x.example.net"),
		"not an alias":                   alias("remove", "a.example.com"),
		"want okproxy ca alias add":      {"ca", "alias", "--dir", "ca"},
		"want okproxy ca alias add NAME": {"ca", "alias", "move", "--dir", "ca"},
	} {
		c.fails(want, "", args...)
	}
	// Nobody gets the name as a domain while it is an alias, with --replace or without.
	c.fails("shop.example.net is an alias of client mac", testPassphrase, issue("web", "shop.example.net")...)
	c.fails("shop.example.net is an alias of client mac", testPassphrase, issue("web", "shop.example.net", "--replace")...)
	if left, _ := filepath.Glob(file("web.okproxy")); len(left) != 0 {
		t.Fatal("a refused command left", left)
	}
	if got := generation(); got != before+1 {
		t.Fatalf("refused commands changed the registry: generation %d", got)
	}

	// Removing needs the name only, and leaves the client as it is.
	out = c.ok(alias("remove", "Shop.example.net")...)
	contains(t, out, "Removed the alias shop.example.net from client mac ", fmt.Sprintf("registry generation %d is installed", before+2))
	if l := listLine(t, list(), "mac", "valid"); strings.Contains(l, "alias") {
		t.Fatal(l)
	}
	if exported := c.ok(ca("export")...); strings.Contains(exported, "alias") {
		t.Fatalf("the alias is still in the registry:\n%s", exported)
	}
	c.fails("no client has the alias", "", alias("remove", "shop.example.net")...)

	// By serial, and gone with a revoked client.
	nas := strings.Fields(listLine(t, list(), "nas", "valid"))[0]
	c.ok(alias("add", strings.ToUpper(nas), "shop.example.net")...)
	contains(t, listLine(t, list(), "nas", "valid"), "b.example.com,alias:shop.example.net")
	contains(t, c.ok(ca("revoke", "nas")...), "The alias shop.example.net has no owner any more.")
	if l := listLine(t, list(), "nas", "revoked"); strings.Contains(l, "alias") {
		t.Fatal(l)
	}
	c.fails("no serial or unrevoked name", "", alias("add", "nas", "x.example.net")...)
	c.fails("is not a valid client", "", alias("add", nas, "x.example.net")...)

	// A new identity for the same name keeps the alias. Another client that
	// takes the domain does not get it.
	c.ok(alias("add", "mac", "shop.example.net")...)
	out = c.okKey(issue("mac", "a.example.com", "--replace", "--out", "mac2.okproxy")...)
	contains(t, out, "Revoked the previous identity mac", "the alias shop.example.net now belongs to the new identity")
	contains(t, listLine(t, list(), "mac", "valid"), "a.example.com,alias:shop.example.net")
	if l := listLine(t, list(), "mac", "revoked"); strings.Contains(l, "alias") {
		t.Fatal(l)
	}
	out = c.okKey(issue("laptop", "a.example.com", "--replace")...)
	contains(t, out, "Revoked the previous identity mac", "the alias shop.example.net has no owner any more")
	if l := list(); strings.Contains(l, "alias") {
		t.Fatalf("somebody has the alias:\n%s", l)
	}
	c.noSecrets("mac.okproxy", "mac2.okproxy", "nas.okproxy", "laptop.okproxy", "server.okproxy")
}
