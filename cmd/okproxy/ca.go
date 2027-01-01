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

  init          [--name NAME] [--passphrase]
  issue-server  --host HOST [--out FILE]
                --renew [--current FILE]    new certificates for the same keys
                --replace [--keep-old]      new keys: clients need new files
  issue-client  --name NAME --domain DOMAIN [--domain ...] --server HOST:PORT [--replace] [--out FILE]
  revoke        NAME|SERIAL
  alias add     NAME|SERIAL DOMAIN   let this client serve DOMAIN too; its file stays as it is
  alias remove  DOMAIN
  list
  export        [--install PATH]     print registry.json, or install it atomically
  inspect       FILE                 show the public data of an okproxy file

Clients accept only the server keys that were valid when their file was issued,
so issue the server first.

All commands except inspect take --dir DIR (default ~/.okproxy-ca). init creates
an unencrypted CA (ca.key) by default; pass --passphrase or --passphrase-fd N to
encrypt it (ca.sealed). issue-* asks for a passphrase, or reads --passphrase-fd N,
only when the CA is encrypted.
`

const (
	keyName      = "ca.key"
	sealedName   = "ca.sealed"
	registryName = "registry.json"
	renewWarning = 30 * 24 * time.Hour
)

var (
	writeIdentity = pki.WriteIdentity
	writeRegistry = pki.WriteRegistry
)

func init() { commands["ca"] = runCA }

func runCA(args []string) error {
	sub := map[string]func([]string) error{
		"init": caInit, "issue-server": caIssueServer, "issue-client": caIssueClient,
		"revoke": caRevoke, "alias": caAlias, "list": caList, "export": caExport, "inspect": caInspect,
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
	passphrase := f.Bool("passphrase", false, "encrypt the CA keys with a passphrase")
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
	if err := mustNotExist(f.path(keyName)); err != nil {
		return err
	}
	if err := mustNotExist(f.path(sealedName)); err != nil {
		return err
	}
	regPath := f.path(registryName)
	hasReg, err := exists(regPath)
	if err != nil {
		return err
	}
	if hasReg {
		reg, err := pki.LoadRegistry(regPath)
		if err != nil {
			return fmt.Errorf("%s already exists and cannot be checked: %w", regPath, err)
		}
		if len(reg.Entries()) > 0 || reg.Generation > 1 {
			return fmt.Errorf("%s already has %d entries; refusing to overwrite the revocation list (use a new --dir for a new CA)", regPath, len(reg.Entries()))
		}
	}
	ca, err := pki.NewCA(*name, time.Now())
	if err != nil {
		return err
	}
	fdSet := false
	f.Visit(func(fl *flag.Flag) {
		if fl.Name == "passphrase-fd" {
			fdSet = true
		}
	})
	if fdSet && f.passphraseFD < 0 {
		return errors.New("bad --passphrase-fd")
	}
	usePassphrase := *passphrase || fdSet
	var (
		fileName string
		data     []byte
	)
	if usePassphrase {
		pass, err := readPassphrase(f.passphraseFD, true)
		if err != nil {
			return err
		}
		data, err = pki.SealCA(ca, pass)
		if err != nil {
			return err
		}
		fileName = sealedName
	} else {
		data, err = pki.EncodeUnencryptedCA(ca)
		if err != nil {
			return err
		}
		fileName = keyName
	}
	// The CA keys come last: until they exist, init can simply run again.
	if err := pki.WriteRegistry(regPath, pki.NewRegistry()); err != nil {
		return err
	}
	if err := pki.WriteSecret(f.path(fileName), data); err != nil {
		return err
	}
	fmt.Printf("Created a CA in %s\n", f.dir)
	printTrust(ca.Trust())
	if usePassphrase {
		fmt.Printf("\nKeep an offline copy of %s and registry.json. There is no recovery\nwithout the file and its passphrase.\n", sealedName)
	} else {
		fmt.Printf("\n%s is not encrypted: anyone with it can create clients and servers.\nNever copy it to the server. Delete it once everything is set up, or keep an\noffline copy if you will need to add or renew identities later.\n", keyName)
	}
	return nil
}

func caIssueServer(args []string) error {
	f := newCAFlags("issue-server", true)
	host := f.String("host", "", "DNS `name` or IP address that clients connect to")
	renew := f.Bool("renew", false, "issue new certificates for the keys in --current; clients need nothing")
	current := f.String("current", "server.okproxy", "current server identity `file`, for --renew")
	replace := f.Bool("replace", false, "make new keys and revoke the current ones; clients need new files")
	keepOld := f.Bool("keep-old", false, "with --replace: keep the current keys valid until you revoke them (never if they were stolen)")
	out := f.String("out", "", "identity `file` to create (default server.okproxy, or server-renewed.okproxy with --renew)")
	if err := f.parse(args, 0); err != nil {
		return err
	}
	if *host == "" {
		return errors.New("--host is required")
	}
	if *renew && *replace {
		return errors.New("--renew keeps the keys and --replace changes them: use one")
	}
	if *keepOld && !*replace {
		return errors.New("--keep-old is only for --replace")
	}
	if *out == "" {
		*out = "server.okproxy"
		if *renew {
			*out = "server-renewed.okproxy"
		}
	}
	name, err := pki.NormalizeHost(*host)
	if err != nil {
		return err
	}
	var old *pki.Identity
	registry, revoked, err := issue(f, *out, request{
		check: func(r *pki.Registry) (err error) {
			if !*renew {
				if n := r.ValidServers(name); n > 0 && !*replace {
					return fmt.Errorf("host %s already has a server identity: use --renew to keep its keys, or --replace for new ones", name)
				} else if n > 1 && *keepOld {
					return fmt.Errorf("host %s already has two valid server identities: revoke the oldest first", name)
				}
				return nil
			}
			if old, err = pki.LoadIdentity(*current); err != nil {
				return err
			}
			e, err := old.Entry()
			if err != nil {
				return err
			}
			if e.Role != pki.RoleServer || e.Domains[0] != name {
				return fmt.Errorf("%s is not a server identity for %s", *current, name)
			}
			if _, ok := r.ValidServer(e.Pin()); !ok {
				return fmt.Errorf("the keys in %s are unknown or revoked: use --replace for new ones", *current)
			}
			return nil
		},
		create: func(ca *pki.CA) (*pki.Identity, error) {
			if *renew {
				return ca.RenewServer(old, time.Now())
			}
			return ca.IssueServer(name, time.Now())
		},
		add: func(r *pki.Registry, e pki.Entry) (*pki.Registry, []pki.Entry, error) {
			if *keepOld {
				next, err := r.AddNextServer(e)
				return next, nil, err
			}
			return r.Add(e, *replace, time.Now())
		},
	})
	if err != nil {
		return err
	}
	if *renew {
		fmt.Printf("\nThe keys are unchanged, so clients need no new file. Replace the file on the\nserver and restart it, then delete %s.\n", *current)
		return nil
	}
	for _, e := range revoked {
		fmt.Printf("\nRevoked the previous server identity %s\n", e.Serial)
	}
	if *keepOld {
		printOutdated(registry, name, "Bring them their files before the server gets the new keys")
		fmt.Println("\nThe old identity stays valid. Revoke it when the server has changed over.")
	} else {
		printOutdated(registry, name, "They cannot connect to a server with the new keys")
	}
	return nil
}

// printOutdated lists the clients that need a new file.
func printOutdated(r *pki.Registry, host, why string) {
	clients := r.Outdated(host, time.Now())
	if len(clients) == 0 {
		return
	}
	fmt.Printf("\nThese clients need a new file (issue-client --replace). %s:\n", why)
	for _, e := range clients {
		fmt.Printf("  %s  %s  %s\n", e.Serial, e.Name, strings.Join(e.Domains, ","))
	}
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
	host, _, err := pki.SplitServer(*server)
	if err != nil {
		return err
	}
	var pins []pki.ServerPin
	registry, revoked, err := issue(f, *out, request{
		check: func(r *pki.Registry) error {
			if pins = r.ServerPins(host, time.Now()); len(pins) > 0 {
				return nil
			}
			if r.ValidServers(host) > 0 {
				return fmt.Errorf("the server identity for %s has expired: run okproxy ca issue-server --renew first", host)
			}
			return fmt.Errorf("no valid server identity was issued for %s: run okproxy ca issue-server --host %s first", host, host)
		},
		create: func(ca *pki.CA) (*pki.Identity, error) {
			return ca.IssueClient(*name, *server, domains, pins, time.Now())
		},
		add: func(r *pki.Registry, e pki.Entry) (*pki.Registry, []pki.Entry, error) {
			next, revoked, err := r.Add(e, *replace, time.Now())
			if errors.Is(err, pki.ErrOwned) {
				err = fmt.Errorf("%w; use --replace to revoke it", err)
			}
			return next, revoked, err
		},
	})
	if err != nil {
		return err
	}
	owned := registry.Domains()
	for _, old := range revoked {
		fmt.Printf("\nRevoked the previous identity %s %s\n", old.Name, old.Serial)
		for _, d := range old.Domains {
			if !slices.Contains(owned, d) {
				fmt.Printf("  %s has no owner any more\n", d)
			}
		}
		for _, a := range old.Aliases {
			if e, ok := registry.Owner(a); !ok {
				fmt.Printf("  the alias %s has no owner any more\n", a)
			} else if slices.Contains(e.Aliases, a) {
				fmt.Printf("  the alias %s now belongs to the new identity\n", a)
			}
		}
	}
	fmt.Printf("\nThe server accepts this only after registry generation %d is installed (okproxy ca export).\n", registry.Generation)
	return nil
}

// request holds what differs between the issue commands.
type request struct {
	check  func(*pki.Registry) error // runs before the passphrase is needed
	create func(*pki.CA) (*pki.Identity, error)
	add    func(*pki.Registry, pki.Entry) (*pki.Registry, []pki.Entry, error)
}

// issue creates an identity file and registers it. It returns the new registry
// and the entries that were revoked.
func issue(f *caFlags, out string, req request) (*pki.Registry, []pki.Entry, error) {
	unlock, err := f.lock()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("no CA found in %s: run okproxy ca init first", f.dir)
		}
		return nil, nil, err
	}
	defer unlock()
	caPath, sealed, err := findCAFile(f)
	if err != nil {
		return nil, nil, err
	}
	registry, err := pki.LoadRegistry(f.path(registryName))
	if err != nil {
		return nil, nil, err
	}
	if err := req.check(registry); err != nil {
		return nil, nil, err
	}
	if err := mustNotExist(out); err != nil {
		return nil, nil, fmt.Errorf("%w: choose another file with --out", err)
	}
	data, err := pki.ReadSecret(caPath, 1<<20)
	if err != nil {
		return nil, nil, err
	}
	var ca *pki.CA
	if sealed {
		var pass string
		pass, err = readPassphrase(f.passphraseFD, false)
		if err != nil {
			return nil, nil, err
		}
		ca, err = pki.OpenCA(data, pass)
	} else {
		ca, err = pki.OpenUnencryptedCA(data)
	}
	if err != nil {
		return nil, nil, err
	}
	id, err := req.create(ca)
	if err != nil {
		return nil, nil, err
	}
	entry, err := id.Entry()
	if err != nil {
		return nil, nil, err
	}
	next, revoked, err := req.add(registry, entry)
	if err != nil {
		return nil, nil, err
	}
	// The file first: an identity without an entry is useless, but an entry
	// without its file could already have revoked the old identity.
	if err := writeIdentity(out, id); err != nil {
		if errors.Is(err, pki.ErrDirSync) {
			return nil, nil, fmt.Errorf("kept %s (serial %s): identity file was renamed into place, but syncing its directory failed (%w); registry was not updated (still generation %d)", out, entry.Serial, err, registry.Generation)
		}
		return nil, nil, err
	}
	if err := writeRegistry(f.path(registryName), next); err != nil {
		if errors.Is(err, pki.ErrDirSync) {
			rev := ""
			if len(revoked) > 0 {
				serials := make([]string, len(revoked))
				for i, r := range revoked {
					serials[i] = r.Serial
				}
				rev = fmt.Sprintf(" (revoking %s)", strings.Join(serials, ", "))
			}
			return nil, nil, fmt.Errorf("kept %s (serial %s): registry generation %d%s was renamed into place, but syncing its directory failed (%w); inspect %s and reconcile before retrying or exporting", out, entry.Serial, next.Generation, rev, err, f.path(registryName))
		}
		os.Remove(out)
		return nil, nil, err
	}

	fmt.Printf("Wrote %s. It contains private keys: move it, do not copy it around.\n", out)
	printIdentity(id)
	return next, revoked, nil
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
	// Someone who finds the old serial in a stolen file means its keys.
	if s, ok := registry.ValidServer(e.Pin()); ok && e.Revoked {
		return fmt.Errorf("serial %s was renewed and its keys are still valid: revoke %s instead", e.Serial, s.Serial)
	}
	next, err := registry.Revoke(e.Serial)
	if err != nil {
		return err
	}
	if err := writeRegistry(f.path(registryName), next); err != nil {
		if errors.Is(err, pki.ErrDirSync) {
			return fmt.Errorf("revoked %s %s %s in registry generation %d, but syncing its directory failed (%w); inspect %s before exporting", e.Role, e.Name, e.Serial, next.Generation, err, f.path(registryName))
		}
		return err
	}
	fmt.Printf("Revoked %s %s %s\n", e.Role, e.Name, e.Serial)
	for _, a := range e.Aliases {
		fmt.Printf("The alias %s has no owner any more.\n", a)
	}
	if e.Role == pki.RoleServer {
		fmt.Println("New client files will not accept its keys. Existing files are not changed by this.")
		printOutdated(next, e.Domains[0], "Until then they still accept the revoked keys")
	} else {
		fmt.Printf("This takes effect when registry generation %d is installed on the server (okproxy ca export).\n", next.Generation)
	}
	return nil
}

// caAlias changes which extra name a client may serve. Like revoke, it needs
// the registry only: the identity of the client does not change.
func caAlias(args []string) error {
	if len(args) == 0 || args[0] != "add" && args[0] != "remove" {
		return errors.New("want okproxy ca alias add NAME|SERIAL DOMAIN, or okproxy ca alias remove DOMAIN")
	}
	add := args[0] == "add"
	f := newCAFlags("alias "+args[0], false)
	positional := 1
	if add {
		positional = 2
	}
	if err := f.parse(args[1:], positional); err != nil {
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
	var (
		next *pki.Registry
		e    pki.Entry
	)
	if add {
		if e, err = findIdentity(registry, f.Arg(0)); err == nil {
			next, err = registry.AddAlias(e.Serial, f.Arg(1), time.Now())
		}
	} else {
		next, e, err = registry.RemoveAlias(f.Arg(0))
	}
	if err != nil {
		return err
	}
	alias, _ := pki.NormalizeDomain(f.Arg(positional - 1)) // valid, or the registry had refused it
	did := "removed the alias " + alias + " from"
	if add {
		did = "added the alias " + alias + " to"
	}
	if err := writeRegistry(f.path(registryName), next); err != nil {
		if errors.Is(err, pki.ErrDirSync) {
			return fmt.Errorf("%s client %s %s in registry generation %d, but syncing its directory failed (%w); inspect %s before exporting", did, e.Name, e.Serial, next.Generation, err, f.path(registryName))
		}
		return err
	}
	fmt.Printf("%s%s client %s %s\n", strings.ToUpper(did[:1]), did[1:], e.Name, e.Serial)
	if add {
		fmt.Printf("The server sends requests for %s to this client. The client needs no new file.\n", alias)
	}
	fmt.Printf("This takes effect when registry generation %d is installed on the server (okproxy ca export).\n", next.Generation)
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
	f := flag.NewFlagSet("okproxy ca inspect", flag.ContinueOnError)
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 1 {
		return fmt.Errorf("want 1 argument(s) after the flags, got %d", f.NArg())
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
	if pki.IsUnencryptedCA(data) {
		ca, err := pki.OpenUnencryptedCA(data)
		if err != nil {
			return err
		}
		fmt.Println("Unencrypted CA keys, version 1. Holds unencrypted CA private keys.")
		printTrust(ca.Trust())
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
		for _, p := range id.ServerPins {
			fmt.Printf("  %-13s ML-DSA-87 %x\n  %-13s P-384     %x\n", "accepts keys", p.PQ, "", p.Classic)
		}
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
	outdated := map[string]bool{}
	for _, s := range r.Entries() {
		if s.Role == pki.RoleServer {
			for _, e := range r.Outdated(s.Domains[0], now) {
				outdated[e.Serial] = true
			}
		}
	}
	for _, e := range r.Entries() {
		status := "valid"
		switch {
		case e.Revoked:
			status = "revoked"
		case !e.Active(now):
			status = "expired"
		case outdated[e.Serial]:
			status = "needs new file" // see Registry.Outdated
		case !e.Active(now.Add(renewWarning)):
			status = "renew soon"
		}
		domains := strings.Join(e.Domains, ",")
		for _, a := range e.Aliases {
			domains += ",alias:" + a
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", e.Serial, e.Role, e.Name, status, e.NotAfter.Format(time.DateOnly), domains)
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

func exists(path string) (bool, error) {
	if _, err := os.Lstat(path); err == nil {
		return true, nil
	} else if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else {
		return false, err
	}
}

func findCAFile(f *caFlags) (path string, sealed bool, err error) {
	keyPath, sealedPath := f.path(keyName), f.path(sealedName)
	hasKey, err := exists(keyPath)
	if err != nil {
		return "", false, err
	}
	hasSealed, err := exists(sealedPath)
	if err != nil {
		return "", false, err
	}
	switch {
	case hasKey && hasSealed:
		return "", false, fmt.Errorf("%s has both %s and %s: remove the one you do not use", f.dir, keyName, sealedName)
	case hasKey:
		return keyPath, false, nil
	case hasSealed:
		return sealedPath, true, nil
	}
	hasRegistry, err := exists(f.path(registryName))
	if err != nil {
		return "", false, err
	}
	if hasRegistry {
		return "", false, fmt.Errorf("the CA keys (%s or %s) are not in %s any more, so this CA cannot issue identities", keyName, sealedName, f.dir)
	}
	return "", false, fmt.Errorf("no CA found in %s: run okproxy ca init first", f.dir)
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
