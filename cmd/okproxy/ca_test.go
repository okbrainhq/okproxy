package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/pki"
)

const testPassphrase = "correct horse battery staple"

// TestProgram builds the real program once and tests it from the outside. It
// is built without the race detector, which makes the key derivation very slow.
func TestProgram(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "okproxy")
	if out, err := exec.Command("go", "build", "-race=false", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for name, test := range map[string]func(*caTool){
		"ca end to end": testCAEndToEnd, "ca unencrypted": testCAUnencrypted, "ca without home": testCAWithoutHome, "ca server keys": testCAServerKeys, "ca refuses": testCARefuses, "ca alias": testCAAlias, "list shows expiry": testListShowsExpiry, "command table": testCommandTable, "server": testServer,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			test(&caTool{t: t, bin: bin, dir: t.TempDir()})
		})
	}
}

// caTool runs the program in one directory and collects everything it prints.
type caTool struct {
	t      *testing.T
	bin    string
	dir    string
	output bytes.Buffer
}

func (c *caTool) run(passphrase string, args ...string) (string, int) {
	c.t.Helper()
	return c.runEnv(passphrase, append(os.Environ(), "HOME="+c.dir), args...)
}

func (c *caTool) runWithoutHome(passphrase string, args ...string) (string, int) {
	c.t.Helper()
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "HOME=") {
			env = append(env, kv)
		}
	}
	return c.runEnv(passphrase, env, args...)
}

func (c *caTool) runEnv(passphrase string, env []string, args ...string) (string, int) {
	c.t.Helper()
	cmd := exec.Command(c.bin, args...)
	cmd.Dir = c.dir
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // no terminal to ask on
	if passphrase != "" {
		r, w, err := os.Pipe()
		if err != nil {
			c.t.Fatal(err)
		}
		defer r.Close()
		fmt.Fprintln(w, passphrase)
		w.Close()
		cmd.ExtraFiles = []*os.File{r} // descriptor 3
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if _, exited := err.(*exec.ExitError); err != nil && !exited {
		c.t.Fatal(err)
	}
	c.output.Write(out.Bytes())
	return out.String(), cmd.ProcessState.ExitCode()
}

func (c *caTool) ok(args ...string) string {
	c.t.Helper()
	out, code := c.run("", args...)
	if code != 0 {
		c.t.Fatalf("%v: exit %d\n%s", args, code, out)
	}
	return out
}

func (c *caTool) okKey(args ...string) string {
	c.t.Helper()
	out, code := c.run(testPassphrase, append(args, "--passphrase-fd", "3")...)
	if code != 0 {
		c.t.Fatalf("%v: exit %d\n%s", args, code, out)
	}
	return out
}

func (c *caTool) fails(want, passphrase string, args ...string) {
	c.t.Helper()
	if passphrase != "" {
		args = append(args, "--passphrase-fd", "3")
	}
	out, code := c.run(passphrase, args...)
	if code != 1 || !strings.Contains(out, want) {
		c.t.Fatalf("%v: exit %d, want 1 and %q\n%s", args, code, want, out)
	}
}

func contains(t *testing.T, out string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(out, p) {
			t.Fatalf("output lacks %q:\n%s", p, out)
		}
	}
}

func testCAEndToEnd(c *caTool) {
	t := c.t
	file := func(name string) string { return filepath.Join(c.dir, name) }
	load := func(name string) *pki.Identity {
		t.Helper()
		id, err := pki.LoadIdentity(file(name))
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	installed := func() *pki.Registry {
		t.Helper()
		c.ok("ca", "export", "--install", "installed.json")
		r, err := pki.LoadRegistry(file("installed.json"))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	c.fails("no such file", "", "ca", "list")
	contains(t, c.okKey("ca", "init"), "Created a CA", "ML-DSA-87 CA", "P-384 CA")
	c.fails("already exists", testPassphrase, "ca", "init")
	if m := mode(t, file(".okproxy-ca")); m != 0o700 {
		t.Fatal("CA directory mode", m)
	}
	if m := mode(t, file(".okproxy-ca/ca.sealed")); m != 0o600 {
		t.Fatal("ca.sealed mode", m)
	}

	// Without a server there are no keys that the client could pin.
	c.fails("no valid server identity was issued for t.example.com", "", "ca", "issue-client", "--name", "mac",
		"--domain", "a.example.com", "--server", "t.example.com:9443")
	c.okKey("ca", "issue-server", "--host", "T.example.com")
	contains(t, c.okKey("ca", "issue-client", "--name", "mac", "--domain", "B.example.com", "--domain", "a.example.com",
		"--server", "t.example.com:9443"), "Wrote mac.okproxy", "a.example.com, b.example.com", "generation 3")
	server, mac := load("server.okproxy"), load("mac.okproxy")
	if server.Server != "" || mac.Server != "t.example.com:9443" || mode(t, file("mac.okproxy")) != 0o600 {
		t.Fatal("identities", server.Server, mac.Server)
	}
	contains(t, c.ok("ca", "list"), "generation 3", server.Serial, mac.Serial, "a.example.com,b.example.com", "valid")

	first := installed()
	if e, ok := first.Owner("a.example.com"); !ok || e.Serial != mac.Serial || e.PQKeyHash != pki.KeyHash(mac.Pair.PQ.Leaf) {
		t.Fatal("owner", e, ok)
	}
	if out := c.ok("ca", "export"); out != read(t, file("installed.json")) {
		t.Fatal("printed and installed registry differ")
	}
	first2 := read(t, file("installed.json"))

	// Domains and names have one owner.
	issueNAS := []string{"ca", "issue-client", "--name", "nas", "--domain", "a.example.com", "--server", "t.example.com:9443"}
	c.fails("use --replace", testPassphrase, issueNAS...)
	c.fails("use --replace", testPassphrase, "ca", "issue-client", "--name", "mac", "--domain", "new.example.com", "--server", "t.example.com:9443", "--out", "mac2.okproxy")
	if _, err := os.Stat(file("nas.okproxy")); err == nil {
		t.Fatal("a refused request left an identity file")
	}
	contains(t, c.okKey(append(issueNAS, "--replace")...), "Revoked the previous identity mac", "b.example.com has no owner")
	nas := load("nas.okproxy")
	second := installed()
	if e, _ := second.Lookup(mac.Serial); !e.Revoked {
		t.Fatal("mac is not revoked")
	}
	if e, ok := second.Owner("a.example.com"); !ok || e.Serial != nas.Serial || second.Generation != first.Generation+1 {
		t.Fatal("replacing took more than one step:", e, second.Generation)
	}

	contains(t, c.ok("ca", "revoke", "nas"), "Revoked client nas")
	c.fails("already revoked", "", "ca", "revoke", nas.Serial)
	c.fails("no serial or unrevoked name", "", "ca", "revoke", "nas")
	third := installed()
	if e, _ := third.Lookup(nas.Serial); !e.Revoked || len(third.Domains()) != 0 || third.Generation != second.Generation+1 {
		t.Fatal("after revoke", e, third.Domains(), third.Generation)
	}

	// export must not overwrite a newer registry, for example from a backup.
	write(t, file(".okproxy-ca/registry.json"), first2)
	c.fails("newer generation", "", "ca", "export", "--install", "installed.json")
	write(t, file(".okproxy-ca/registry.json"), read(t, file("installed.json")))

	// Two servers have the same name, so revoke wants the serial.
	c.okKey("ca", "issue-server", "--host", "2001:DB8::1", "--out", "v6.okproxy")
	c.fails("not unique", "", "ca", "revoke", "server")
	contains(t, c.ok("ca", "revoke", load("v6.okproxy").Serial), "New client files will not accept its keys")

	contains(t, c.ok("ca", "inspect", "mac.okproxy"), "client", "mac", mac.Serial, "t.example.com:9443", "ML-DSA-87 CA",
		pki.Fingerprint(mac.Trust.PQRoot), pki.Fingerprint(mac.Trust.ClassicRoot), "accepts keys",
		fmt.Sprintf("%x", pki.KeyHash(server.Pair.PQ.Leaf)), fmt.Sprintf("%x", pki.KeyHash(server.Pair.Classic.Leaf)))
	contains(t, c.ok("ca", "inspect", "server.okproxy"), "server", server.Serial, "t.example.com")
	contains(t, c.ok("ca", "inspect", "installed.json"), "generation", nas.Serial, "revoked")
	contains(t, c.ok("ca", "inspect", ".okproxy-ca/ca.sealed"), "encrypted")
	os.Chmod(file("mac.okproxy"), 0o644)
	contains(t, c.ok("ca", "inspect", "mac.okproxy"), "warning", "0644")

	c.noSecrets("server.okproxy", "mac.okproxy", "nas.okproxy", "v6.okproxy")
}

// noSecrets checks that no command so far has printed a private key.
func (c *caTool) noSecrets(files ...string) {
	c.t.Helper()
	t := c.t
	for _, name := range files {
		path := filepath.Join(c.dir, name)
		id, err := pki.ParseIdentity([]byte(read(t, path)))
		if err != nil {
			t.Fatal(err)
		}
		scalar, err := id.Pair.Classic.PrivateKey.(*ecdsa.PrivateKey).Bytes()
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range [][]byte{id.Pair.PQ.PrivateKey.(*mldsa.PrivateKey).Bytes(), scalar} {
			// Base64 depends on the position within a longer text, so look
			// for the middle of the secret at all three offsets.
			forms := []string{string(secret), fmt.Sprintf("%x", secret), fmt.Sprintf("%X", secret)}
			for i := range 3 {
				forms = append(forms, base64.RawStdEncoding.EncodeToString(secret[i:i+24]))
			}
			for i, form := range forms {
				if strings.Contains(c.output.String(), form) {
					t.Fatalf("a private key of %s was printed (form %d)", name, i)
				}
			}
			if !slices.ContainsFunc(forms[3:], func(f string) bool { return strings.Contains(read(t, path), f) }) {
				t.Fatal("control failed: the search does not even find the key in", name)
			}
		}
	}
	if s := c.output.String(); strings.Contains(s, "PRIVATE KEY") || strings.Contains(s, testPassphrase) || strings.Contains(s, `"key"`) {
		t.Fatal("secret in the output")
	}
}

func testCAServerKeys(c *caTool) {
	t := c.t
	const host = "t.example.com"
	load := func(name string) *pki.Identity {
		t.Helper()
		id, err := pki.LoadIdentity(filepath.Join(c.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	pin := func(id *pki.Identity) pki.ServerPin {
		t.Helper()
		e, err := id.Entry()
		if err != nil {
			t.Fatal(err)
		}
		return e.Pin()
	}
	client := func(name, out string, want ...*pki.Identity) *pki.Identity {
		t.Helper()
		c.okKey("ca", "issue-client", "--name", name, "--domain", name+".example.com", "--server", host+":9443", "--replace", "--out", out)
		id := load(out)
		var pins []pki.ServerPin
		for _, s := range want {
			pins = append(pins, pin(s))
		}
		if !slices.Equal(id.ServerPins, pins) {
			t.Fatalf("%s pins %x, want %x", out, id.ServerPins, pins)
		}
		return id
	}
	lacks := func(out, part string) {
		t.Helper()
		if strings.Contains(out, part) {
			t.Fatalf("unexpected %q:\n%s", part, out)
		}
	}
	server := func(args ...string) []string {
		return append([]string{"ca", "issue-server", "--host", host}, args...)
	}

	c.okKey("ca", "init")
	c.okKey(server()...)
	first := load("server.okproxy")
	mac := client("mac", "mac.okproxy", first)

	// Everything that would change the keys by accident is refused, before the
	// passphrase is needed.
	c.fails("use --renew to keep its keys", "", server("--out", "x.okproxy")...)
	c.fails("use one", "", server("--renew", "--replace")...)
	c.fails("only for --replace", "", server("--keep-old")...)
	c.fails("no such file", "", server("--renew", "--current", "missing.okproxy")...)
	c.fails("not a server identity for", "", server("--renew", "--current", "mac.okproxy")...)
	c.fails("not a server identity for u.example.com", "", "ca", "issue-server", "--host", "u.example.com", "--renew")

	// Renewal keeps the keys.
	out := c.okKey(server("--renew")...)
	contains(t, out, "Wrote server-renewed.okproxy", "clients need no new file")
	lacks(out, "These clients")
	renewed := load("server-renewed.okproxy")
	if pin(renewed) != pin(first) || renewed.Serial == first.Serial {
		t.Fatal("not a renewal")
	}
	lacks(c.ok("ca", "list"), "needs new file")
	client("nas", "nas.okproxy", renewed)
	c.fails("revoke "+renewed.Serial+" instead", "", "ca", "revoke", first.Serial)

	// Planned change: both keys count until the old identity is revoked.
	out = c.okKey(server("--replace", "--keep-old", "--out", "next.okproxy")...)
	contains(t, out, "These clients need a new file", mac.Serial, "nas", "The old identity stays valid")
	next := load("next.okproxy")
	if pin(next).PQ == pin(first).PQ || pin(next).Classic == pin(first).Classic {
		t.Fatal("the keys did not change")
	}
	c.fails("already has two valid server identities", "", server("--replace", "--keep-old", "--out", "x.okproxy")...)
	mac = client("mac", "mac2.okproxy", first, next)
	list := c.ok("ca", "list")
	if n := strings.Count(list, "needs new file"); n != 1 {
		t.Fatalf("%d clients need a new file, want only nas:\n%s", n, list)
	}
	out = c.ok("ca", "revoke", renewed.Serial)
	contains(t, out, "still accept the revoked keys", mac.Serial, "nas")
	for _, current := range []string{"server.okproxy", "server-renewed.okproxy"} {
		c.fails("unknown or revoked", "", server("--renew", "--current", current, "--out", "x.okproxy")...)
	}
	client("mac", "mac3.okproxy", next)

	// Stolen server file: one step revokes the old keys and makes new ones.
	out = c.okKey(server("--replace", "--out", "clean.okproxy")...)
	contains(t, out, "Revoked the previous server identity "+next.Serial, "They cannot connect", "mac", "nas")
	client("mac", "mac4.okproxy", load("clean.okproxy"))
	registry, err := pki.LoadRegistry(filepath.Join(c.dir, ".okproxy-ca/registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := registry.Lookup(next.Serial); !e.Revoked || registry.ValidServers(host) != 1 {
		t.Fatal("the stolen identity is still valid")
	}
	c.ok("ca", "inspect", "mac2.okproxy")
	if left, _ := filepath.Glob(filepath.Join(c.dir, "x.okproxy")); len(left) != 0 {
		t.Fatal("a refused command left", left)
	}
	c.noSecrets("server.okproxy", "server-renewed.okproxy", "next.okproxy", "clean.okproxy", "mac.okproxy", "mac2.okproxy")
}

func testCARefuses(c *caTool) {
	t := c.t
	file := func(name string) string { return filepath.Join(c.dir, name) }
	issue := []string{"ca", "issue-server", "--host", "t.example.com", "--dir", "ca"}

	c.fails("at least 16", "too short", "ca", "init", "--dir", "ca")
	if _, err := os.Stat(file("ca/ca.sealed")); err == nil {
		t.Fatal("a refused init left a CA")
	}
	c.fails("no terminal", "", "ca", "init", "--passphrase", "--dir", "ca")
	c.okKey("ca", "init", "--dir", "ca")
	c.fails("wrong passphrase", testPassphrase+"x", issue...)
	c.fails("no terminal", "", issue...)
	c.fails("--host is required", testPassphrase, "ca", "issue-server", "--dir", "ca")
	c.fails("are required", testPassphrase, "ca", "issue-client", "--dir", "ca", "--name", "a")
	c.okKey("ca", "issue-server", "--host", "u.example.com", "--dir", "ca", "--out", "u")
	c.fails("invalid domain", testPassphrase, "ca", "issue-client", "--dir", "ca", "--name", "a", "--domain", "*.example.com", "--server", "u.example.com:1")
	c.fails("no valid server identity", testPassphrase, "ca", "issue-client", "--dir", "ca", "--name", "a", "--domain", "a.example.com", "--server", "t.example.com:1")
	c.fails("want host:port", testPassphrase, "ca", "issue-client", "--dir", "ca", "--name", "a", "--domain", "a.example.com", "--server", "u.example.com")
	c.fails("want 1 argument", "", "ca", "revoke", "--dir", "ca")
	c.fails("want 0 argument", "", "ca", "list", "--dir", "ca", "extra")
	c.fails("unknown or missing", "", "ca", "destroy")
	contains(t, c.ok("ca", "--help"), "usage: okproxy ca")

	write(t, file("server.okproxy"), "precious")
	c.fails("already exists", testPassphrase, issue...)
	if read(t, file("server.okproxy")) != "precious" {
		t.Fatal("overwrote an existing file")
	}
	os.Remove(file("server.okproxy"))

	// A second command must not start from a registry that is about to change.
	d, err := os.Open(file("ca"))
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	c.fails("another okproxy ca command", "", "ca", "revoke", "--dir", "ca", "x")
	d.Close()

	os.Chmod(file("ca"), 0o755)
	c.fails("mode 0700", testPassphrase, issue...)
	os.Chmod(file("ca"), 0o700)
	os.Chmod(file("ca/ca.sealed"), 0o640)
	c.fails("too open", testPassphrase, issue...)
	os.Chmod(file("ca/ca.sealed"), 0o600)
	sealed := read(t, file("ca/ca.sealed"))
	write(t, file("ca/ca.sealed"), sealed+"\n")
	c.fails("it was changed", testPassphrase, issue...)
	write(t, file("ca/ca.sealed"), sealed)
	write(t, file("ca/registry.json"), "{}")
	c.fails("not a registry file", testPassphrase, issue...)
	c.fails("not a registry file", "", "ca", "export", "--dir", "ca")

	if left, _ := filepath.Glob(file("*.okproxy")); len(left) != 0 {
		t.Fatal("refused commands left", left)
	}
}

func testCAUnencrypted(c *caTool) {
	t := c.t
	file := func(name string) string { return filepath.Join(c.dir, name) }
	load := func(name string) *pki.Identity {
		t.Helper()
		id, err := pki.LoadIdentity(file(name))
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	// Neither CA file exists (missing dir and existing empty 0700 dir).
	c.fails("run okproxy ca init first", "", "ca", "issue-server", "--dir", "missing-ca", "--host", "t.example.com")
	c.fails("run okproxy ca init first", "", "ca", "issue-client", "--dir", "missing-ca", "--name", "mac", "--domain", "a.example.com", "--server", "t.example.com:9443")
	if err := os.MkdirAll(file("empty-ca"), 0o700); err != nil {
		t.Fatal(err)
	}
	c.fails("run okproxy ca init first", "", "ca", "issue-server", "--dir", "empty-ca", "--host", "t.example.com")
	c.fails("run okproxy ca init first", "", "ca", "issue-client", "--dir", "empty-ca", "--name", "mac", "--domain", "a.example.com", "--server", "t.example.com:9443")

	// Default init creates an unencrypted ca.key with no terminal and no passphrase.
	initOut := c.ok("ca", "init")
	contains(t, initOut, "Created a CA", "ML-DSA-87 CA", "P-384 CA", "ca.key is not encrypted", "Never copy it to the server", "Delete it once everything is set up", "offline copy")
	if m := mode(t, file(".okproxy-ca")); m != 0o700 {
		t.Fatal("CA directory mode", m)
	}
	if m := mode(t, file(".okproxy-ca/ca.key")); m != 0o600 {
		t.Fatal("ca.key mode", m)
	}
	if _, err := os.Stat(file(".okproxy-ca/ca.sealed")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected ca.sealed: %v", err)
	}

	// init refuses when ca.key already exists (with or without --passphrase).
	c.fails("already exists", "", "ca", "init")
	c.fails("already exists", "", "ca", "init", "--passphrase")
	c.fails("already exists", testPassphrase, "ca", "init")

	// issue-server and issue-client work without a passphrase and without a terminal,
	// and never read --passphrase-fd even if given a closed descriptor.
	contains(t, c.ok("ca", "issue-server", "--host", "t.example.com"), "Wrote server.okproxy")
	contains(t, c.ok("ca", "issue-client", "--name", "mac", "--domain", "a.example.com", "--server", "t.example.com:9443", "--passphrase-fd", "99"), "Wrote mac.okproxy")
	server, mac := load("server.okproxy"), load("mac.okproxy")
	if server.Server != "" || mac.Server != "t.example.com:9443" || mode(t, file("server.okproxy")) != 0o600 || mode(t, file("mac.okproxy")) != 0o600 {
		t.Fatal("unexpected issued identities")
	}

	// ca inspect recognizes ca.key, warns on open permissions, and prints no key material.
	inspectOut := c.ok("ca", "inspect", ".okproxy-ca/ca.key")
	contains(t, inspectOut, "unencrypted", "private keys", "ML-DSA-87 CA", "P-384 CA")
	os.Chmod(file(".okproxy-ca/ca.key"), 0o644)
	contains(t, c.ok("ca", "inspect", ".okproxy-ca/ca.key"), "warning", "0644")
	os.Chmod(file(".okproxy-ca/ca.key"), 0o600)

	// File mode checks apply to ca.key and the CA directory.
	os.Chmod(file(".okproxy-ca"), 0o755)
	c.fails("mode 0700", "", "ca", "issue-server", "--host", "u.example.com", "--out", "u.okproxy")
	os.Chmod(file(".okproxy-ca"), 0o700)
	os.Chmod(file(".okproxy-ca/ca.key"), 0o640)
	c.fails("too open", "", "ca", "issue-server", "--host", "u.example.com", "--out", "u.okproxy")
	os.Chmod(file(".okproxy-ca/ca.key"), 0o600)

	// Tampered and oversized ca.key files are rejected.
	caKey := read(t, file(".okproxy-ca/ca.key"))
	caObj, err := pki.OpenUnencryptedCA([]byte(caKey))
	if err != nil {
		t.Fatal(err)
	}
	write(t, file(".okproxy-ca/ca.key"), caKey+"\n")
	c.fails("it was changed", "", "ca", "issue-server", "--host", "u.example.com", "--out", "u.okproxy")
	badBlock := pem.EncodeToMemory(&pem.Block{
		Type:    "OKPROXY CA KEYS",
		Headers: map[string]string{"Version": "1"},
		Bytes:   []byte(`{"okproxyCA":1,"extra":true}`),
	})
	write(t, file(".okproxy-ca/ca.key"), string(badBlock))
	c.fails("unknown CA file contents", "", "ca", "issue-server", "--host", "u.example.com", "--out", "u.okproxy")
	c.fails("unknown CA file contents", "", "ca", "inspect", ".okproxy-ca/ca.key")
	oversized := pem.EncodeToMemory(&pem.Block{
		Type:    "OKPROXY CA KEYS",
		Headers: map[string]string{"Version": "1"},
		Bytes:   bytes.Repeat([]byte(" "), 64<<10),
	})
	write(t, file(".okproxy-ca/ca.key"), string(oversized))
	c.fails("not an okproxy CA file", "", "ca", "issue-server", "--host", "u.example.com", "--out", "u.okproxy")
	write(t, file(".okproxy-ca/ca.key"), caKey)

	// Both ca.key and ca.sealed present is refused.
	sealedBytes, err := pki.SealCA(caObj, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	write(t, file(".okproxy-ca/ca.sealed"), string(sealedBytes))
	c.fails("both ca.key and ca.sealed", "", "ca", "issue-server", "--host", "u.example.com", "--out", "u.okproxy")
	c.fails("both ca.key and ca.sealed", "", "ca", "issue-client", "--name", "nas", "--domain", "b.example.com", "--server", "t.example.com:9443")
	os.Remove(file(".okproxy-ca/ca.sealed"))

	// Opt-in --passphrase and existing sealed CA.
	c.fails("no terminal", "", "ca", "init", "--dir", "optin", "--passphrase")
	c.fails("at least 16", "too short", "ca", "init", "--dir", "optin", "--passphrase")
	optinOut := c.okKey("ca", "init", "--dir", "optin", "--passphrase")
	contains(t, optinOut, "Created a CA", "ca.sealed")
	if m := mode(t, file("optin/ca.sealed")); m != 0o600 {
		t.Fatal("optin ca.sealed mode", m)
	}
	if _, err := os.Stat(file("optin/ca.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected optin ca.key: %v", err)
	}
	c.fails("already exists", "", "ca", "init", "--dir", "optin")
	c.fails("no terminal", "", "ca", "issue-server", "--dir", "optin", "--host", "s.example.com", "--out", "s.okproxy")
	// Empty passphrase on an encrypted CA stays an error.
	c.fails("empty passphrase", "\n", "ca", "issue-server", "--dir", "optin", "--host", "s.example.com", "--out", "s.okproxy")
	c.okKey("ca", "issue-server", "--dir", "optin", "--host", "s.example.com", "--out", "s.okproxy")
	c.okKey("ca", "issue-client", "--dir", "optin", "--name", "c1", "--domain", "c1.example.com", "--server", "s.example.com:9443", "--out", "c1.okproxy")

	// Verify no private keys from identities or ca.key were ever printed.
	c.noSecrets("server.okproxy", "mac.okproxy", "s.okproxy", "c1.okproxy")
	caScalar, err := caObj.Classic.PrivateKey.(*ecdsa.PrivateKey).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range [][]byte{caObj.PQ.PrivateKey.(*mldsa.PrivateKey).Bytes(), caScalar} {
		forms := []string{string(secret), fmt.Sprintf("%x", secret), fmt.Sprintf("%X", secret)}
		for i := range 3 {
			forms = append(forms, base64.RawStdEncoding.EncodeToString(secret[i:i+24]))
		}
		for i, form := range forms {
			if strings.Contains(c.output.String(), form) {
				t.Fatalf("a CA private key was printed (form %d)", i)
			}
		}
	}

	// Deleting ca.key while keeping registry.json: list, revoke, and export keep working;
	// issue-* reports the CA keys are gone (without suggesting ca init);
	// ca init refuses to overwrite the populated registry.json.
	os.Remove(file(".okproxy-ca/ca.key"))
	contains(t, c.ok("ca", "list"), server.Serial, mac.Serial)
	contains(t, c.ok("ca", "revoke", "mac"), "Revoked client mac")
	contains(t, c.ok("ca", "export"), mac.Serial, `"revoked"`)
	c.ok("ca", "export", "--install", "after-delete.json")
	regBefore := read(t, file(".okproxy-ca/registry.json"))

	for _, args := range [][]string{
		{"ca", "issue-server", "--host", "u.example.com", "--out", "u.okproxy"},
		{"ca", "issue-client", "--name", "nas", "--domain", "b.example.com", "--server", "t.example.com:9443"},
	} {
		out, code := c.run("", args...)
		if code != 1 || !strings.Contains(out, "not in") || !strings.Contains(out, "cannot issue identities") {
			t.Fatalf("%v: exit %d\n%s", args, code, out)
		}
		if strings.Contains(out, "ca init") {
			t.Fatalf("%v: must not suggest ca init when registry.json exists:\n%s", args, out)
		}
	}
	c.fails("refusing to overwrite the revocation list", "", "ca", "init")
	if read(t, file(".okproxy-ca/registry.json")) != regBefore {
		t.Fatal("refused ca init modified registry.json")
	}

	// An empty registry.json left by an interrupted init may still be replaced.
	if err := os.MkdirAll(file("interrupted"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := pki.WriteRegistry(file("interrupted/registry.json"), pki.NewRegistry()); err != nil {
		t.Fatal(err)
	}
	contains(t, c.ok("ca", "init", "--dir", "interrupted"), "Created a CA")
	if m := mode(t, file("interrupted/ca.key")); m != 0o600 {
		t.Fatal("interrupted ca.key mode", m)
	}
}

func testCAWithoutHome(c *caTool) {
	t := c.t
	file := func(name string) string { return filepath.Join(c.dir, name) }
	okNoHome := func(passphrase string, args ...string) string {
		t.Helper()
		if passphrase != "" {
			args = append(args, "--passphrase-fd", "3")
		}
		out, code := c.runWithoutHome(passphrase, args...)
		if code != 0 {
			t.Fatalf("%v without HOME: exit %d\n%s", args, code, out)
		}
		return out
	}
	failsNoHome := func(want string, args ...string) {
		t.Helper()
		out, code := c.runWithoutHome("", args...)
		if code != 1 || !strings.Contains(out, want) {
			t.Fatalf("%v without HOME: exit %d, want 1 and %q\n%s", args, code, want, out)
		}
	}

	// Commands that need the default CA directory still fail safely when HOME is unset.
	for _, args := range [][]string{
		{"ca", "init"},
		{"ca", "list"},
		{"ca", "export"},
		{"ca", "issue-server", "--host", "t.example.com"},
		{"ca", "issue-client", "--name", "mac", "--domain", "a.example.com", "--server", "t.example.com:9443"},
		{"ca", "revoke", "mac"},
	} {
		failsNoHome("$HOME is not defined", args...)
	}

	// Explicit --dir works without HOME for CA-directory commands.
	contains(t, okNoHome("", "ca", "init", "--dir", "ca"), "Created a CA")
	contains(t, okNoHome("", "ca", "issue-server", "--dir", "ca", "--host", "t.example.com", "--out", "server.okproxy"), "Wrote server.okproxy")
	contains(t, okNoHome("", "ca", "issue-client", "--dir", "ca", "--name", "mac", "--domain", "a.example.com", "--server", "t.example.com:9443", "--out", "mac.okproxy"), "Wrote mac.okproxy")
	contains(t, okNoHome("", "ca", "list", "--dir", "ca"), "generation 3", "mac")
	contains(t, okNoHome("", "ca", "export", "--dir", "ca", "--install", "registry.json"), "Installed registry generation 3")
	contains(t, okNoHome("", "ca", "revoke", "--dir", "ca", "mac"), "Revoked client mac")
	contains(t, okNoHome(testPassphrase, "ca", "init", "--dir", "sealed-ca", "--passphrase"), "Created a CA")

	// ca inspect explicit files needs neither HOME nor any CA directory.
	contains(t, okNoHome("", "ca", "inspect", "server.okproxy"), "role", "server", "t.example.com")
	contains(t, okNoHome("", "ca", "inspect", "mac.okproxy"), "role", "client", "a.example.com")
	contains(t, okNoHome("", "ca", "inspect", "registry.json"), "generation 3", "mac")
	contains(t, okNoHome("", "ca", "inspect", "ca/ca.key"), "Unencrypted CA keys")
	contains(t, okNoHome("", "ca", "inspect", "sealed-ca/ca.sealed"), "Sealed CA keys")

	// Invalid/damaged files and bad arguments are still rejected without HOME.
	failsNoHome("no such file", "ca", "inspect", "missing.okproxy")
	write(t, file("bad-identity.okproxy"), "not valid json\n")
	failsNoHome("not an okproxy identity file", "ca", "inspect", "bad-identity.okproxy")
	write(t, file("bad-registry.json"), `{"okproxyRegistry":1,"generation":0,"entries":[]}`)
	failsNoHome("generation must be positive", "ca", "inspect", "bad-registry.json")
	failsNoHome("want 1 argument", "ca", "inspect")
	failsNoHome("want 1 argument", "ca", "inspect", "server.okproxy", "registry.json")
	failsNoHome("flag provided but not defined: -dir", "ca", "inspect", "--dir", "ca", "server.okproxy")

	// Confirm no default ~/.okproxy-ca was created anywhere in the working dir.
	if _, err := os.Stat(file(".okproxy-ca")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected default CA directory: %v", err)
	}
}

func testListShowsExpiry(c *caTool) {
	t := c.t
	now := time.Now()
	r := pki.NewRegistry()
	ca, err := pki.NewCA("test", now.AddDate(-2, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	add := func(id *pki.Identity, err error) pki.Entry {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		e, err := id.Entry()
		if err != nil {
			t.Fatal(err)
		}
		if r, _, err = r.Add(e, false, now); err != nil {
			t.Fatal(err)
		}
		return e
	}
	// The server is expired: clients are not issued for it until it is renewed.
	pins := []pki.ServerPin{add(ca.IssueServer("t.example.com", now.AddDate(-1, -1, 0))).Pin()}
	for name, issued := range map[string]time.Time{"gone": now.AddDate(-1, -1, 0), "soon": now.AddDate(0, -11, -10)} {
		add(ca.IssueClient(name, "t.example.com:1", []string{name + ".example.com"}, pins, issued))
	}
	c.okKey("ca", "init", "--dir", "ca")
	if err := pki.WriteRegistry(filepath.Join(c.dir, "ca", "registry.json"), r); err != nil {
		t.Fatal(err)
	}
	c.fails("has expired: run okproxy ca issue-server --renew first", "", "ca", "issue-client", "--dir", "ca", "--name", "a",
		"--domain", "a.example.com", "--server", "t.example.com:1")
	if err := pki.WriteRegistry(filepath.Join(c.dir, "r.json"), r); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(c.ok("ca", "inspect", "r.json"), "\n") {
		if strings.Contains(line, "gone") && !strings.Contains(line, "expired") || strings.Contains(line, "soon.") && !strings.Contains(line, "renew soon") {
			t.Error(line)
		}
	}
}

func testCommandTable(c *caTool) {
	t := c.t
	contains(t, c.ok("version"), "okproxy dev")
	for _, args := range [][]string{nil, {"nope"}} {
		out, code := c.run("", args...)
		if code != 2 {
			t.Fatal(args, "exit", code)
		}
		contains(t, out, "usage: okproxy <command>", "  ca\n", "  version\n")
	}
}

func TestExitCode(t *testing.T) {
	if exitCode(codeError(3)) != 3 || exitCode(os.ErrNotExist) != 1 {
		t.Fatal("exit codes")
	}
	// The exit status of a helper program is not ours.
	if exitCode(fmt.Errorf("stty: %w", codeError(7))) != 1 {
		t.Fatal("wrapped exit code used")
	}
}

func TestCAIssueRegistryWriteErrors(t *testing.T) {
	dir := t.TempDir()
	caDir := filepath.Join(dir, "ca")
	if err := os.MkdirAll(caDir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca, err := pki.NewCA("test", now)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := pki.SealCA(ca, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.WriteSecret(filepath.Join(caDir, sealedName), sealed); err != nil {
		t.Fatal(err)
	}
	srv, err := ca.IssueServer("t.example.com", now)
	if err != nil {
		t.Fatal(err)
	}
	srvEntry, err := srv.Entry()
	if err != nil {
		t.Fatal(err)
	}
	oldClient, err := ca.IssueClient("mac", "t.example.com:9443", []string{"a.example.com"}, []pki.ServerPin{srvEntry.Pin()}, now)
	if err != nil {
		t.Fatal(err)
	}
	oldEntry, err := oldClient.Entry()
	if err != nil {
		t.Fatal(err)
	}
	reg := pki.NewRegistry()
	reg, _, err = reg.Add(srvEntry, false, now)
	if err != nil {
		t.Fatal(err)
	}
	reg, _, err = reg.Add(oldEntry, false, now)
	if err != nil {
		t.Fatal(err)
	}
	regPath := filepath.Join(caDir, registryName)
	if err := pki.WriteRegistry(regPath, reg); err != nil {
		t.Fatal(err)
	}

	passFD := func(t *testing.T) string {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(w, testPassphrase)
		w.Close()
		fd, err := syscall.Dup(int(r.Fd()))
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%d", fd)
	}

	origWriteRegistry, origWriteIdentity := writeRegistry, writeIdentity
	t.Cleanup(func() {
		writeRegistry = origWriteRegistry
		writeIdentity = origWriteIdentity
	})

	// 1. Pre-rename registry failure: non-commit is certain, so output is removed.
	outPre := filepath.Join(dir, "pre-fail.okproxy")
	writeRegistry = func(string, *pki.Registry) error {
		return errors.New("disk full before rename")
	}
	err = caIssueClient([]string{
		"--dir", caDir, "--passphrase-fd", passFD(t),
		"--name", "mac", "--domain", "a.example.com", "--server", "t.example.com:9443",
		"--replace", "--out", outPre,
	})
	if err == nil || !strings.Contains(err.Error(), "disk full before rename") {
		t.Fatalf("pre-rename error = %v", err)
	}
	if _, statErr := os.Stat(outPre); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected %s to be unlinked on pre-rename error, stat err = %v", outPre, statErr)
	}
	afterPre, err := pki.LoadRegistry(regPath)
	if err != nil || afterPre.Generation != reg.Generation {
		t.Fatalf("registry changed on pre-rename failure: %v (err %v)", afterPre, err)
	}

	// 2. Post-rename directory sync failure: new registry may already be visible
	// with the old serial revoked, so the newly issued identity must be retained.
	outSync := filepath.Join(dir, "sync-fail.okproxy")
	writeRegistry = func(path string, r *pki.Registry) error {
		if err := origWriteRegistry(path, r); err != nil {
			return err
		}
		return fmt.Errorf("%s: %w: %w", path, pki.ErrDirSync, syscall.EIO)
	}
	err = caIssueClient([]string{
		"--dir", caDir, "--passphrase-fd", passFD(t),
		"--name", "mac", "--domain", "a.example.com", "--server", "t.example.com:9443",
		"--replace", "--out", outSync,
	})
	if err == nil {
		t.Fatal("expected error on post-rename directory sync failure")
	}
	kept, loadErr := pki.LoadIdentity(outSync)
	if loadErr != nil {
		t.Fatalf("expected %s to be retained and readable, err = %v", outSync, loadErr)
	}
	wantGen := fmt.Sprintf("generation %d", reg.Generation+1)
	contains(t, err.Error(), outSync, kept.Serial, wantGen, oldClient.Serial)
	afterSync, err := pki.LoadRegistry(regPath)
	if err != nil || afterSync.Generation != reg.Generation+1 {
		t.Fatalf("expected renamed generation %d on disk, got %v (err %v)", reg.Generation+1, afterSync, err)
	}
	if e, ok := afterSync.Lookup(oldClient.Serial); !ok || !e.Revoked {
		t.Fatalf("expected old serial %s to be revoked in renamed registry", oldClient.Serial)
	}

	// 3. Identity file directory sync failure: retain the file and report that
	// the registry was not updated.
	outIDSync := filepath.Join(dir, "id-sync-fail.okproxy")
	writeRegistry = origWriteRegistry
	writeIdentity = func(path string, id *pki.Identity) error {
		if err := origWriteIdentity(path, id); err != nil {
			return err
		}
		return fmt.Errorf("%s: %w: %w", path, pki.ErrDirSync, syscall.EIO)
	}
	err = caIssueClient([]string{
		"--dir", caDir, "--passphrase-fd", passFD(t),
		"--name", "other", "--domain", "b.example.com", "--server", "t.example.com:9443",
		"--out", outIDSync,
	})
	if err == nil {
		t.Fatal("expected error on identity dir sync failure")
	}
	keptID, loadErr := pki.LoadIdentity(outIDSync)
	if loadErr != nil {
		t.Fatalf("expected %s to be retained, err = %v", outIDSync, loadErr)
	}
	contains(t, err.Error(), outIDSync, keptID.Serial, fmt.Sprintf("still generation %d", afterSync.Generation))
	afterIDSync, err := pki.LoadRegistry(regPath)
	if err != nil || afterIDSync.Generation != afterSync.Generation {
		t.Fatalf("registry should not have advanced on identity write error: %v (err %v)", afterIDSync, err)
	}
}

type codeError int

func (e codeError) Error() string { return "error" }
func (e codeError) ExitCode() int { return int(e) }

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}
