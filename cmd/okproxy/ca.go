package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/okbrainhq/okproxy/internal/pki"
)

const caUsage = `usage: okproxy ca <command> [flags]

  init          [--name NAME]
  issue-server  --host HOST [--out FILE]
  issue-client  --name NAME --domain DOMAIN [--domain ...] --server HOST:PORT [--replace] [--out FILE]
  revoke        NAME|SERIAL
  list
  export        [--install PATH]     print registry.json, or install it atomically
  inspect       FILE                 show the public data of an okproxy file

All commands except inspect take --dir DIR (default ~/.okproxy-ca). init and
issue-* ask for the CA passphrase, or read one line from --passphrase-fd N.
`

const (
	sealedName   = "ca.sealed"
	registryName = "registry.json"
	renewWarning = 30 * 24 * time.Hour
)

func init() { commands["ca"] = runCA }

func runCA(args []string) error {
	sub := map[string]func([]string) error{
		"init": caInit, "issue-server": caIssueServer, "issue-client": caIssueClient,
		"revoke": caRevoke, "list": caList, "export": caExport, "inspect": caInspect,
	}
	if len(args) > 0 && slices.Contains([]string{"-h", "-help", "--help", "help"}, args[0]) {
		fmt.Print(caUsage)
		return nil
	}
	if len(args) == 0 || sub[args[0]] == nil {
		fmt.Fprint(os.Stderr, caUsage)
		return errors.New("unknown or missing command")
	}
	err := sub[args[0]](args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

// caFlags holds the flags that several commands share.
type caFlags struct {
	*flag.FlagSet
	dir          string
	passphraseFD int
}

func newCAFlags(name string, needsKey bool) *caFlags {
	f := &caFlags{FlagSet: flag.NewFlagSet("okproxy ca "+name, flag.ContinueOnError)}
	f.StringVar(&f.dir, "dir", "", "CA `directory` (default ~/.okproxy-ca)")
	if needsKey {
		f.IntVar(&f.passphraseFD, "passphrase-fd", -1, "read the passphrase from this file descriptor")
	}
	return f
}

// parse requires exactly the given number of arguments after the flags.
func (f *caFlags) parse(args []string, positional int) error {
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != positional {
		return fmt.Errorf("want %d argument(s) after the flags, got %d", positional, f.NArg())
	}
	if f.dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		f.dir = filepath.Join(home, ".okproxy-ca")
	}
	return nil
}

func (f *caFlags) path(name string) string { return filepath.Join(f.dir, name) }

// lock keeps two commands from changing the registry at once: the slower one
// would silently undo the other's revocation.
func (f *caFlags) lock() (unlock func(), err error) {
	d, err := os.Open(f.dir)
	if err != nil {
		return nil, err
	}
	st, err := d.Stat()
	if err == nil && (!st.IsDir() || st.Mode().Perm()&0o077 != 0) {
		err = fmt.Errorf("%s: must be a directory with mode 0700", f.dir)
	}
	if err == nil && syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		err = fmt.Errorf("%s: another okproxy ca command is running", f.dir)
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return func() { d.Close() }, nil
}

func caInit(args []string) error {
	f := newCAFlags("init", true)
	name := f.String("name", "okproxy", "`name` in the CA certificates")
	if err := f.parse(args, 0); err != nil {
		return err
	}
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		return err
	}
	unlock, err := f.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if err := mustNotExist(f.path(sealedName)); err != nil {
		return err
	}
	ca, err := pki.NewCA(*name, time.Now())
	if err != nil {
		return err
	}
	pass, err := readPassphrase(f.passphraseFD, true)
	if err != nil {
		return err
	}
	sealed, err := pki.SealCA(ca, pass)
	if err != nil {
		return err
	}
	// The sealed keys come last: until they exist, init can simply run again.
	if err := pki.WriteRegistry(f.path(registryName), pki.NewRegistry()); err != nil {
		return err
	}
	if err := pki.WriteSecret(f.path(sealedName), sealed); err != nil {
		return err
	}
	fmt.Printf("Created a CA in %s\n", f.dir)
	printTrust(ca.Trust())
	fmt.Printf("\nKeep an offline copy of %s and registry.json. There is no recovery\nwithout the file and its passphrase.\n", sealedName)
	return nil
}

func caIssueServer(args []string) error {
	f := newCAFlags("issue-server", true)
	host := f.String("host", "", "DNS `name` or IP address that clients connect to")
	out := f.String("out", "server.okproxy", "identity `file` to create")
	if err := f.parse(args, 0); err != nil {
		return err
	}
	if *host == "" {
		return errors.New("--host is required")
	}
	return issue(f, *out, false, func(ca *pki.CA) (*pki.Identity, error) {
		return ca.IssueServer(*host, time.Now())
	})
}

func caIssueClient(args []string) error {
	f := newCAFlags("issue-client", true)
	name := f.String("name", "", "`name` of the client")
	server := f.String("server", "", "`host:port` of the tunnel server")
	replace := f.Bool("replace", false, "revoke the client that has this name or one of these domains now")
	out := f.String("out", "", "identity `file` to create (default NAME.okproxy)")
	var domains []string
	f.Func("domain", "public `domain` the client may serve; repeat for more", func(s string) error {
		domains = append(domains, s)
		return nil
	})
	if err := f.parse(args, 0); err != nil {
		return err
	}
	if *name == "" || *server == "" || len(domains) == 0 {
		return errors.New("--name, --domain and --server are required")
	}
	if *out == "" {
		*out = filepath.Base(*name) + ".okproxy"
	}
	return issue(f, *out, *replace, func(ca *pki.CA) (*pki.Identity, error) {
		return ca.IssueClient(*name, *server, domains, time.Now())
	})
}

func issue(f *caFlags, out string, replace bool, create func(*pki.CA) (*pki.Identity, error)) error {
	unlock, err := f.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if err := mustNotExist(out); err != nil {
		return err
	}
	registry, err := pki.LoadRegistry(f.path(registryName))
	if err != nil {
		return err
	}
	sealed, err := pki.ReadSecret(f.path(sealedName), 1<<20)
	if err != nil {
		return err
	}
	pass, err := readPassphrase(f.passphraseFD, false)
	if err != nil {
		return err
	}
	ca, err := pki.OpenCA(sealed, pass)
	if err != nil {
		return err
	}
	id, err := create(ca)
	if err != nil {
		return err
	}
	entry, err := id.Entry()
	if err != nil {
		return err
	}
	next, revoked, err := registry.Add(entry, replace, time.Now())
	if errors.Is(err, pki.ErrOwned) {
		return fmt.Errorf("%w; use --replace to revoke it", err)
	}
	if err != nil {
		return err
	}
	// The file first: an identity without an entry is useless, but an entry
	// without its file could already have revoked the old identity.
	if err := pki.WriteIdentity(out, id); err != nil {
		return err
	}
	if err := pki.WriteRegistry(f.path(registryName), next); err != nil {
		os.Remove(out)
		return err
	}

	fmt.Printf("Wrote %s. It contains private keys: move it, do not copy it around.\n", out)
	printIdentity(id)
	for _, old := range revoked {
		fmt.Printf("\nRevoked the previous identity %s %s\n", old.Name, old.Serial)
		for _, d := range old.Domains {
			if !slices.Contains(id.Domains, d) {
				fmt.Printf("  %s has no owner any more\n", d)
			}
		}
	}
	fmt.Printf("\nThe server accepts this only after registry generation %d is installed (okproxy ca export).\n", next.Generation)
	return nil
}

func caRevoke(args []string) error {
	f := newCAFlags("revoke", false)
	if err := f.parse(args, 1); err != nil {
		return err
	}
	unlock, err := f.lock()
	if err != nil {
		return err
	}
	defer unlock()
	registry, err := pki.LoadRegistry(f.path(registryName))
	if err != nil {
		return err
	}
	e, err := findIdentity(registry, f.Arg(0))
	if err != nil {
		return err
	}
	next, err := registry.Revoke(e.Serial)
	if err != nil {
		return err
	}
	if err := pki.WriteRegistry(f.path(registryName), next); err != nil {
		return err
	}
	fmt.Printf("Revoked %s %s %s\n", e.Role, e.Name, e.Serial)
	if e.Role == pki.RoleServer {
		fmt.Println("Clients do not see this. If the server file was stolen, read docs/pq-security.md.")
	} else {
		fmt.Printf("This takes effect when registry generation %d is installed on the server (okproxy ca export).\n", next.Generation)
	}
	return nil
}

// findIdentity accepts a serial, or a name that only one valid identity has.
func findIdentity(r *pki.Registry, arg string) (pki.Entry, error) {
	if e, ok := r.Lookup(strings.ToLower(arg)); ok {
		return e, nil
	}
	var found []pki.Entry
	for _, e := range r.Entries() {
		if e.Name == arg && !e.Revoked {
			found = append(found, e)
		}
	}
	switch len(found) {
	case 0:
		return pki.Entry{}, fmt.Errorf("no serial or unrevoked name %q", arg)
	case 1:
		return found[0], nil
	}
	msg := fmt.Sprintf("%q is not unique, use a serial:", arg)
	for _, e := range found {
		msg += "\n  " + e.Serial + "  " + strings.Join(e.Domains, ",")
	}
	return pki.Entry{}, errors.New(msg)
}

func caList(args []string) error {
	f := newCAFlags("list", false)
	if err := f.parse(args, 0); err != nil {
		return err
	}
	registry, err := pki.LoadRegistry(f.path(registryName))
	if err != nil {
		return err
	}
	return printRegistry(registry)
}

func caExport(args []string) error {
	f := newCAFlags("export", false)
	install := f.String("install", "", "write to this `path` atomically instead of printing")
	if err := f.parse(args, 0); err != nil {
		return err
	}
	registry, err := pki.LoadRegistry(f.path(registryName))
	if err != nil {
		return err
	}
	if *install == "" {
		data, err := registry.Encode()
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(data)
		return err
	}
	// A running server would refuse the older file, but a restarted one could
	// not know, and earlier revocations would be lost.
	if old, err := pki.LoadRegistry(*install); err == nil && old.Generation > registry.Generation {
		return fmt.Errorf("%s has the newer generation %d, this CA directory has %d", *install, old.Generation, registry.Generation)
	}
	if err := pki.WriteRegistry(*install, registry); err != nil {
		return err
	}
	fmt.Printf("Installed registry generation %d as %s\n", registry.Generation, *install)
	return nil
}

func caInspect(args []string) error {
	f := newCAFlags("inspect", false)
	if err := f.parse(args, 1); err != nil {
		return err
	}
	file, err := os.Open(f.Arg(0))
	if err != nil {
		return err
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(file, 16<<20)) // each parser has its own, lower limit
	if err != nil {
		return err
	}
	if bytes.Contains(data, []byte(`"okproxyRegistry"`)) {
		registry, err := pki.ParseRegistry(data)
		if err != nil {
			return err
		}
		return printRegistry(registry)
	}
	if st.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(os.Stderr, "warning: %s contains private keys but has mode %04o, want 0600\n", f.Arg(0), st.Mode().Perm())
	}
	if pki.IsSealedCA(data) {
		fmt.Println("Sealed CA keys, version 1. Everything inside is encrypted.")
		return nil
	}
	id, err := pki.ParseIdentity(data)
	if err != nil {
		return err
	}
	printIdentity(id)
	printTrust(id.Trust)
	return nil
}

func printIdentity(id *pki.Identity) {
	role, names := pki.RoleClient, "domains"
	if id.Server == "" {
		role, names = pki.RoleServer, "host"
	}
	fmt.Printf("  %-13s %s\n", "role", role)
	fmt.Printf("  %-13s %s\n", "name", id.Name)
	fmt.Printf("  %-13s %s\n", "serial", id.Serial)
	fmt.Printf("  %-13s %s\n", names, strings.Join(id.Domains, ", "))
	if id.Server != "" {
		fmt.Printf("  %-13s %s\n", "server", id.Server)
	}
	expires := id.NotAfter.Format(time.RFC3339)
	if time.Now().After(id.NotAfter) {
		expires += "  EXPIRED"
	}
	fmt.Printf("  %-13s %s\n", "expires", expires)
	fmt.Printf("  %-13s %x\n", "ML-DSA-87 key", pki.KeyHash(id.Pair.PQ.Leaf))
	fmt.Printf("  %-13s %x\n", "P-384 key", pki.KeyHash(id.Pair.Classic.Leaf))
}

func printTrust(t *pki.Trust) {
	fmt.Printf("  %-13s %s\n", "ML-DSA-87 CA", pki.Fingerprint(t.PQRoot))
	fmt.Printf("  %-13s %s\n", "P-384 CA", pki.Fingerprint(t.ClassicRoot))
	fmt.Printf("  %-13s %s\n", "CA expires", t.PQRoot.NotAfter.Format(time.RFC3339))
}

func printRegistry(r *pki.Registry) error {
	fmt.Printf("generation %d\n", r.Generation)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "SERIAL\tROLE\tNAME\tSTATUS\tEXPIRES\tDOMAINS")
	now := time.Now()
	for _, e := range r.Entries() {
		status := "valid"
		switch {
		case e.Revoked:
			status = "revoked"
		case !e.Active(now):
			status = "expired"
		case !e.Active(now.Add(renewWarning)):
			status = "renew soon"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", e.Serial, e.Role, e.Name, status, e.NotAfter.Format(time.DateOnly), strings.Join(e.Domains, ","))
	}
	return w.Flush()
}

func mustNotExist(path string) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s already exists", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func readPassphrase(fd int, create bool) (string, error) {
	if fd >= 0 {
		f := os.NewFile(uintptr(fd), "passphrase")
		if f == nil {
			return "", errors.New("bad --passphrase-fd")
		}
		defer f.Close()
		return readLine(f)
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("no terminal to ask for the passphrase, use --passphrase-fd")
	}
	defer tty.Close()
	pass, err := promptHidden(tty, "CA passphrase: ")
	if err != nil || !create {
		return pass, err
	}
	again, err := promptHidden(tty, "Repeat the passphrase: ")
	if err == nil && again != pass {
		err = errors.New("the passphrases differ")
	}
	return pass, err
}

// promptHidden turns the echo off with stty, because the standard library has
// no terminal support.
func promptHidden(tty *os.File, prompt string) (string, error) {
	stty := func(arg string) (string, error) {
		cmd := exec.Command("stty", arg)
		cmd.Stdin = tty
		out, err := cmd.Output()
		if err != nil {
			err = fmt.Errorf("stty %s: %w", arg, err)
		}
		return strings.TrimSpace(string(out)), err
	}
	saved, err := stty("-g")
	if err != nil {
		return "", err
	}
	restore := func() {
		stty(saved)
		fmt.Fprintln(tty)
	}
	// Ctrl-C must not leave the user with a terminal that shows no input.
	interrupted, done := make(chan os.Signal, 1), make(chan struct{})
	signal.Notify(interrupted, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		select {
		case <-interrupted:
			restore()
			os.Exit(130)
		case <-done:
		}
	}()
	defer func() {
		signal.Stop(interrupted)
		close(done)
		restore()
	}()
	if _, err := stty("-echo"); err != nil {
		return "", err
	}
	fmt.Fprint(tty, prompt)
	return readLine(tty)
}

func readLine(r io.Reader) (string, error) {
	const limit = 1024
	line, err := bufio.NewReader(io.LimitReader(r, limit)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if len(line) == limit && !strings.HasSuffix(line, "\n") {
		return "", errors.New("the passphrase is too long") // never use a truncated one
	}
	if line = strings.TrimRight(line, "\r\n"); line == "" {
		return "", errors.New("empty passphrase")
	}
	return line, nil
}
