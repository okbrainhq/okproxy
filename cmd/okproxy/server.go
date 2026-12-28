package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/okbrainhq/okproxy/internal/edge"
	"github.com/okbrainhq/okproxy/internal/server"
)

func init() { commands["server"] = runServer }

func runServer(args []string) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	c, importFrom, err := parseServer(args)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return usageError{err}
	}
	if importFrom != "" {
		res, err := edge.ImportCaddyResult(c.Edge.StateDir, importFrom, log)
		if err != nil {
			return err
		}
		fmt.Printf("Imported %d certificate(s): %s\n", len(res.Imported), strings.Join(res.Imported, " "))
		fmt.Printf("Retained %d certificate(s): %s\n", len(res.Retained), strings.Join(res.Retained, " "))
		fmt.Printf("Usable %d certificate(s): %s\n", len(res.Usable), strings.Join(res.Usable, " "))
		return nil
	}
	s, err := server.New(*c, log)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop) // a second signal ends the program at once
	return s.Run(ctx)
}

// parseServer returns the configuration, and the directory of --import-caddy if
// that is all there is to do.
func parseServer(args []string) (c *server.Config, importFrom string, err error) {
	d := server.DefaultConfig()
	c = &d
	e := edge.Config{HTTPAddr: ":80", HTTPSAddr: ":443", StateDir: "/var/lib/okproxy/acme"}
	f := flag.NewFlagSet("okproxy server", flag.ContinueOnError)
	f.StringVar(&c.IdentityPath, "identity", c.IdentityPath, "server identity `file` from okproxy ca issue-server")
	f.StringVar(&c.RegistryPath, "registry", c.RegistryPath, "registry `file` from okproxy ca export; read again every 5 s")
	f.StringVar(&c.TunnelAddr, "tls-addr", c.TunnelAddr, "`address` for tunnel clients")
	f.StringVar(&c.StatusPath, "status-file", "", "write the status to this `file`, see okproxy status")

	behindProxy := f.Bool("behind-proxy", false, "serve a reverse proxy on this machine (default)")
	f.StringVar(&c.HTTPAddr, "http-addr", c.HTTPAddr, "`address` for the reverse proxy; keep it on loopback")
	f.BoolVar(&c.ForwardClientIP, "forward-client-ip", false, "send the browser's address to targets instead of the proxy's")

	useEdge := f.Bool("edge", false, "serve browsers directly and get certificates by ACME")
	f.StringVar(&e.HTTPAddr, "edge-http-addr", e.HTTPAddr, "`address` for plain HTTP")
	f.StringVar(&e.HTTPSAddr, "edge-https-addr", e.HTTPSAddr, "`address` for HTTPS")
	f.StringVar(&e.StateDir, "edge-state-dir", e.StateDir, "`directory` for the ACME account and the certificates")
	f.StringVar(&e.DirectoryURL, "acme-directory", "", "ACME directory `URL` (default Let's Encrypt)")
	f.StringVar(&e.Contact, "acme-contact", "", "email `address` for the CA (optional)")
	f.BoolVar(&e.AcceptTOS, "accept-tos", false, "accept the terms of service of the CA; required with --edge")
	f.StringVar(&importFrom, "import-caddy", "", "copy the certificates of this Caddy data `directory` to --edge-state-dir and exit")

	f.StringVar(&c.LegacyDir, "legacy-dir", "", "also accept Node clients, with the certs/ and ca/ in this `directory`")
	f.Func("legacy-handover", "`domain` that a Node client may serve while its new owner is not connected (repeatable)", func(s string) error {
		c.LegacyHandover = append(c.LegacyHandover, s)
		return nil
	})

	f.IntVar(&c.MaxStreams, "max-streams", c.MaxStreams, "concurrent requests per client")
	f.Int64Var(&c.MaxBodySize, "max-body-size", c.MaxBodySize, "largest request body in bytes")
	duration := func(p *time.Duration, name, usage string) {
		f.Var((*durationFlag)(p), name, usage+"; `ms`, or a duration like 5m")
	}
	duration(&c.StreamTimeout, "stream-timeout", "end requests without progress")
	duration(&c.KeepAliveInterval, "keepalive-interval", "time between PINGs to clients")
	duration(&c.KeepAliveTimeout, "keepalive-timeout", "disconnect a client that does not answer PINGs")
	duration(&c.HTTPKeepAlive, "http-keepalive-timeout", "keep idle connections of the proxy open; 0 means forever")
	duration(&c.HTTPHeaders, "http-headers-timeout", "time to read a request header, at least the keep-alive timeout + 5 s")
	if err := f.Parse(args); err != nil {
		return nil, "", err
	}
	if f.NArg() > 0 {
		return nil, "", fmt.Errorf("unexpected argument %q", f.Arg(0))
	}

	set := map[string]bool{}
	f.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if importFrom != "" {
		c.Edge = &e
		return c, importFrom, nil
	}
	if *useEdge && *behindProxy {
		return nil, "", errors.New("--edge and --behind-proxy exclude each other")
	}
	var wrong []string // flags of the other mode, which would have no effect
	if *useEdge {
		c.Edge = &e
		wrong = []string{"http-addr", "forward-client-ip", "http-keepalive-timeout", "http-headers-timeout"}
	} else {
		wrong = []string{"edge-http-addr", "edge-https-addr", "edge-state-dir", "acme-directory", "acme-contact", "accept-tos"}
	}
	for _, name := range wrong {
		if set[name] && *useEdge {
			return nil, "", fmt.Errorf("--%s has no effect with --edge", name)
		} else if set[name] {
			return nil, "", fmt.Errorf("--%s needs --edge", name)
		}
	}
	return c, "", nil
}

// durationFlag also takes the plain milliseconds of the Node server.
type durationFlag time.Duration

func (m *durationFlag) String() string { return time.Duration(*m).String() }

func (m *durationFlag) Set(s string) error {
	d, err := time.ParseDuration(s)
	if n, nerr := strconv.ParseInt(s, 10, 32); nerr == nil {
		d, err = time.Duration(n)*time.Millisecond, nil
	}
	if err != nil || d < 0 {
		return errors.New("want milliseconds or a duration like 5m")
	}
	*m = durationFlag(d)
	return nil
}

// usageError is a mistake on the command line. The exit code is 2.
type usageError struct{ error }

func (usageError) ExitCode() int { return 2 }
