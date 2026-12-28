package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/okbrainhq/okproxy/internal/client"
	"github.com/okbrainhq/okproxy/internal/pki"
)

func init() { commands["client"] = runClient }

const (
	statusInterval = 2 * time.Second // for counters and round trip times
	lastWordLimit  = time.Second     // for a supervisor that does not read
)

// millis is a flag that takes milliseconds, like the Node client, or a Go
// duration. 0 means no limit, which client.Config writes as a negative value.
type millis time.Duration

func (m *millis) String() string {
	if *m < 0 {
		return "0"
	}
	return time.Duration(*m).String()
}

func (m *millis) Set(s string) error {
	if n, err := strconv.ParseUint(s, 10, 32); err == nil {
		s = strconv.FormatUint(n, 10) + "ms"
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return errors.New("want milliseconds or a duration such as 30s; 0 for no limit")
	}
	if d == 0 {
		d = -1
	}
	*m = millis(d)
	return nil
}

func runClient(args []string) error {
	f := flag.NewFlagSet("okproxy client", flag.ContinueOnError)
	c := client.DefaultConfig()
	identity := f.String("identity", "", "identity `file` (*.okproxy); required")
	f.StringVar(&c.Target, "target", "", "local service as `host:port`, for example localhost:3000; required")
	f.StringVar(&c.Server, "server", "", "tunnel server as `host:port` (default: the one in the identity)")
	f.Func("domain", "serve only this `domain` of the identity; can be repeated (default: all)", func(d string) error {
		c.Domains = append(c.Domains, d)
		return nil
	})
	f.BoolVar(&c.Multipath, "multipath", false, "connect over every network interface")
	f.IntVar(&c.ParallelSockets, "parallel-sockets", c.ParallelSockets, "`number` of connections, with --multipath per interface: 1 to 32")
	f.BoolVar(&c.PreserveHost, "preserve-host", false, "send the public host name to the target instead of its own")
	f.Var((*millis)(&c.TargetTimeout), "target-timeout", "`time` for the target to answer: milliseconds or a duration such as 30s, 0 for no limit")
	f.Var((*millis)(&c.TargetKeepAlive), "target-keepalive-timeout", "`time` to keep idle connections to the target, 0 for no limit")
	f.StringVar(&c.Owner, "owner", "okproxy client", "`name` to show to other programs that want to use the same identity")
	f.StringVar(&c.LockDir, "lock-dir", "", "`directory` for the lock of the identity (default ~/.okproxy-locks)")
	statusFD := f.Int("status-fd", 0, "write the status as JSON lines to this open file `descriptor`")
	statusFile := f.String("status-file", "", "keep the current status as JSON in this `file`")
	withStdin := f.Bool("exit-on-stdin-eof", false, "stop when standard input ends, so that the client does not outlive the program that started it")
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return appExit{err, 2}
	}
	switch {
	case f.NArg() > 0:
		return appExit{fmt.Errorf("unexpected argument %q", f.Arg(0)), 2}
	case *identity == "":
		return appExit{errors.New("--identity is missing"), 2}
	case c.Target == "":
		return appExit{errors.New("--target is missing"), 2}
	}

	// A supervisor that is gone must give an error, not kill the process
	// before the tunnel is closed.
	signal.Ignore(syscall.SIGPIPE)
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	out := &reporter{file: *statusFile, log: log}
	if err := out.open(*statusFD); err != nil {
		return appExit{err, 2}
	}

	id, err := pki.LoadIdentity(*identity)
	if err != nil {
		return out.refuse(c, fmt.Errorf("--identity: %w", err))
	}
	c.Identity = id
	tunnel, err := client.New(c, log)
	if err != nil {
		return out.refuse(c, err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), stopSignals()...)
	defer stop()
	context.AfterFunc(ctx, stop) // a second signal ends the process at once
	if *withStdin {
		go func() {
			io.Copy(io.Discard, os.Stdin)
			stop()
		}()
	}
	ended := make(chan struct{})
	reported := make(chan struct{})
	go func() {
		defer close(reported)
		out.follow(tunnel, ended)
	}()
	err = tunnel.Run(ctx)
	close(ended)
	select {
	case <-reported:
	case <-time.After(lastWordLimit):
	}
	if errors.Is(err, client.ErrIdentityInUse) {
		return appExit{err, 3}
	}
	return err
}

// stopSignals leaves out what the caller made us ignore, as nohup does with
// SIGHUP.
func stopSignals() (list []os.Signal) {
	for _, s := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		if !signal.Ignored(s) {
			list = append(list, s)
		}
	}
	return list
}

// reporter tells other programs about the tunnel, as lines and in a file.
type reporter struct {
	lines   io.Writer // nil without --status-fd, or when its reader is gone
	greeted bool      // the line with the version was written
	file    string
	log     *slog.Logger
}

func (r *reporter) open(fd int) error {
	if fd == 0 {
		return nil
	}
	f := os.NewFile(uintptr(fd), "status")
	if fd < 1 || fd == 2 || f == nil {
		return fmt.Errorf("--status-fd %d: want 1, or 3 and above", fd)
	}
	if _, err := f.Stat(); err != nil {
		return fmt.Errorf("--status-fd %d is not open", fd)
	}
	r.lines = f
	return nil
}

// line can block for as long as the reader does, so while a tunnel runs only
// follow may call it.
func (r *reporter) line(s client.Status) {
	if r.lines == nil {
		return
	}
	data, err := json.Marshal(s)
	if err == nil && !r.greeted {
		r.greeted = true
		data = fmt.Appendf(nil, `{"v":%d,"version":%q}`+"\n%s", client.StatusVersion, version, data)
	}
	if err == nil {
		_, err = r.lines.Write(append(data, '\n'))
	}
	if err != nil {
		r.log.Warn("nobody reads the status any more", "error", err)
		r.lines = nil
	}
}

func (r *reporter) save(s client.Status) {
	if r.file == "" {
		return
	}
	data, err := json.Marshal(s)
	if err == nil {
		err = pki.WriteSecret(r.file, append(data, '\n')) // atomic
	}
	if err != nil {
		r.log.Warn("cannot write the status file", "error", err)
	}
}

// refuse reports a tunnel that cannot even be tried.
func (r *reporter) refuse(c client.Config, err error) error {
	s := client.Status{
		Version: client.StatusVersion, State: client.StateFailed, Error: err.Error(), Since: time.Now(),
		Server: c.Server, Target: c.Target, Domains: append([]string{}, c.Domains...), Lanes: []client.Lane{},
	}
	if id := c.Identity; id != nil {
		s.Name, s.CertExpires = id.Name, id.NotAfter
	}
	r.save(s)
	r.line(s)
	return appExit{err, 2}
}

// follow reports changes until the tunnel has ended, and then the last status.
func (r *reporter) follow(tunnel *client.Client, ended <-chan struct{}) {
	tick := time.NewTicker(statusInterval)
	defer tick.Stop()
	last := tunnel.Status()
	r.save(last)
	r.line(last)
	for {
		over := false
		select {
		case <-tunnel.Changed():
			// Often several lanes change together.
			time.Sleep(20 * time.Millisecond)
		case <-tick.C:
		case <-ended:
			over = true
		}
		s := tunnel.Status()
		if summary(s) != summary(last) {
			r.save(s)
		}
		if !reflect.DeepEqual(s, last) {
			r.line(s)
		}
		if last = s; over {
			return
		}
	}
}

// summary is what the status file follows: everything but the numbers.
func summary(s client.Status) string {
	var b strings.Builder
	fmt.Fprintln(&b, s.State, s.Error, s.Since, s.Reconnects)
	for _, l := range s.Lanes {
		fmt.Fprintln(&b, l.Name, l.State, l.Since)
	}
	return b.String()
}
