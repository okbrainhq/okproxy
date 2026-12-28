package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/okbrainhq/okproxy/internal/app"
	"github.com/okbrainhq/okproxy/internal/client"
	"github.com/okbrainhq/okproxy/internal/pki"
	"github.com/okbrainhq/okproxy/web"
)

func init() { commands["app"] = runApp }

const (
	appPort    = 4781
	appDevPort = 4782
)

// appRunner starts the real tunnel. It stays nil until internal/client is
// complete; then it is
//
//	func(c client.Config, l *slog.Logger) (app.Runner, error) { return client.New(c, l) }
var appRunner func(client.Config, *slog.Logger) (app.Runner, error)

// mockFlag allows both --mock and --mock=failed.
type mockFlag string

func (m *mockFlag) String() string   { return string(*m) }
func (m *mockFlag) IsBoolFlag() bool { return true }
func (m *mockFlag) Set(s string) error {
	if s == "true" {
		s = app.MockScenarios[0]
	}
	if !slices.Contains(app.MockScenarios, s) {
		return fmt.Errorf("choose one of %s", strings.Join(app.MockScenarios, ", "))
	}
	*m = mockFlag(s)
	return nil
}

func runApp(args []string) error {
	f := flag.NewFlagSet("okproxy app", flag.ContinueOnError)
	dev := f.Bool("dev", false, "development instance: port 4782, state in ~/.okproxy-dev")
	port := f.Int("port", 0, "local `port` of the page (default 4781, with --dev 4782)")
	dir := f.String("state-dir", "", "`directory` for settings, identity and logs (default ~/.okproxy)")
	menu := f.Bool("menu", false, "talk to the menu bar app on stdin and stdout")
	printURL := f.Bool("print-url", false, "print the address of the page to stdout")
	var mock mockFlag
	f.Var(&mock, "mock", "do not connect; show a pretended tunnel (needs --state-dir)")
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return appExit{err, 2}
	}
	if f.NArg() > 0 {
		return appExit{fmt.Errorf("unexpected argument %q", f.Arg(0)), 2}
	}
	if mock != "" && *dir == "" {
		return appExit{errors.New("--mock needs --state-dir, so that it cannot change your real settings"), 2}
	}
	if *port == 0 {
		*port = appPort
		if *dev {
			*port = appDevPort
		}
	}
	if *port < 1 || *port > 65535 {
		return appExit{fmt.Errorf("bad port %d", *port), 2}
	}
	if *dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		*dir = filepath.Join(home, ".okproxy")
		if *dev {
			*dir += "-dev"
		}
	}

	o := app.Options{
		Dir: *dir, Port: *port, Version: version, Dev: *dev, Mock: mock != "", Assets: web.Files,
		LoadIdentity: pki.LoadIdentity, ParseIdentity: pki.ParseIdentity, NormalizeDomain: pki.NormalizeDomain,
		NewRunner: appRunner,
	}
	if mock != "" {
		o.NewRunner = app.NewMockRunner(string(mock))
	} else if appRunner == nil {
		o.NewRunner = func(client.Config, *slog.Logger) (app.Runner, error) {
			return nil, errors.New("this build does not contain the tunnel client yet")
		}
	}
	if *menu {
		o.MenuIn, o.MenuOut = os.Stdin, os.Stdout
	}
	o.Ready = func(url string) {
		switch {
		case *printURL && !*menu: // with --menu, stdout carries only JSON
			fmt.Println(url)
		case !*menu:
			fmt.Fprintln(os.Stderr, "OkProxy is ready: open "+url)
		}
	}

	// A write to a menu bar app that is gone must return an error, not kill
	// the process before the tunnel is closed.
	signal.Ignore(syscall.SIGPIPE)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	err := app.Run(ctx, o)
	if err != nil && *menu {
		app.MenuError(os.Stdout, err)
	}
	if errors.Is(err, app.ErrAlreadyRunning) {
		return appExit{err, 3}
	}
	return err
}

// appExit gives an error its own exit code: 2 wrong arguments, 3 already running.
type appExit struct {
	error
	code int
}

func (e appExit) ExitCode() int { return e.code }
func (e appExit) Unwrap() error { return e.error }
