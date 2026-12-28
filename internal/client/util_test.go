package client

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/client/clienttest"
	"github.com/okbrainhq/okproxy/internal/pki"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// journal keeps the log of a client.
type journal struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (j *journal) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.buf.Write(p)
}

func (j *journal) String() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.buf.String()
}

// rig is a client with its server.
type rig struct {
	*clienttest.Server
	t   *testing.T
	id  *pki.Identity
	c   *Client
	log *journal

	stop  context.CancelFunc
	ended chan error

	mu      sync.Mutex
	started time.Time
	dials   []time.Duration // since start
	via     []string        // interface of each dial
	dialErr func(via *iface) error
	list    []iface
	asleep  time.Duration
}

// newRig prepares a client that is not running yet. With an unbound server the
// connections are pipes, so it works in a synctest bubble.
func newRig(t *testing.T, s *clienttest.Server, edit func(*Config)) *rig {
	t.Helper()
	r := &rig{Server: s, t: t, log: &journal{}, ended: make(chan error, 1), list: []iface{testIface("en0", "192.0.2.1")}}
	r.id = s.Kit.ClientUntil(time.Now().Add(24*time.Hour), "laptop", "a.example.com", "b.example.com")
	cfg := DefaultConfig()
	cfg.Identity, cfg.Target, cfg.LockDir = r.id, "127.0.0.1:1", t.TempDir()
	if edit != nil {
		edit(&cfg)
	}
	r.c = must(New(cfg, slog.New(slog.NewTextHandler(r.log, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	tcp := r.c.dial
	r.c.dial = func(ctx context.Context, via *iface) (net.Conn, error) {
		r.mu.Lock()
		r.dials = append(r.dials, time.Since(r.started))
		name := ""
		if via != nil {
			name = via.name
		}
		r.via = append(r.via, name)
		fail := r.dialErr
		r.mu.Unlock()
		if fail != nil {
			if err := fail(via); err != nil {
				return nil, err
			}
		}
		if s.Addr != "" {
			return tcp(ctx, nil)
		}
		near, far := net.Pipe()
		s.Handle(far)
		return near, nil
	}
	r.c.interfaces = func() ([]iface, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.list, nil
	}
	r.c.wall = func() time.Time {
		r.mu.Lock()
		defer r.mu.Unlock()
		return time.Now().Add(r.asleep)
	}
	return r
}

func testIface(name, ip string) iface { return iface{name, 1, netip.MustParseAddr(ip)} }

// start runs the client until the test ends.
func (r *rig) start() *rig {
	ctx, cancel := context.WithCancel(context.Background())
	r.stop, r.started = cancel, time.Now()
	go func() { r.ended <- r.c.Run(ctx) }()
	r.t.Cleanup(r.end)
	return r
}

func (r *rig) end() {
	r.stop()
	select {
	case err := <-r.ended:
		if err != nil {
			r.t.Errorf("Run: %v", err)
		}
		r.ended <- nil
	case <-time.After(20 * time.Second):
		buf := make([]byte, 1<<20)
		r.t.Fatalf("Run did not end\n%s", buf[:runtime.Stack(buf, true)])
	}
}

func (r *rig) set(f func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f()
}

func (r *rig) dialTimes() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Duration(nil), r.dials...)
}

func (r *rig) wait(what string, ok func(Status) bool) Status {
	r.t.Helper()
	for end := time.Now().Add(5 * time.Minute); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if s := r.c.Status(); ok(s) {
			return s
		}
		if r.Addr != "" && time.Since(r.started) > 40*time.Second { // real time
			break
		}
	}
	r.t.Fatalf("timed out: %s; %+v\n%s", what, r.c.Status(), r.log)
	return Status{}
}

func (r *rig) connected() Status {
	r.t.Helper()
	return r.wait("connected", func(s Status) bool { return s.State == StateConnected })
}

// unchanged fails the test if goroutines are left behind after f.
func unchanged(t *testing.T, f func()) {
	t.Helper()
	before := runtime.NumGoroutine()
	f()
	var now int
	for range 400 {
		if now = runtime.NumGoroutine(); now <= before {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	buf := make([]byte, 1<<20)
	t.Fatalf("%d goroutines before, %d after\n%s", before, now, buf[:runtime.Stack(buf, true)])
}

func contains(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}

var errTest = errors.New("test")

func unmarshal(s string, v any) error { return json.Unmarshal([]byte(s), v) }
