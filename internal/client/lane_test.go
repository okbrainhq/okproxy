package client

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/okbrainhq/okproxy/internal/client/clienttest"
	"github.com/okbrainhq/okproxy/internal/wire"
	"github.com/okbrainhq/okproxy/internal/wire/wiretest"
)

// bubble runs f with virtual time and a client that is ready to start.
func bubble(t *testing.T, edit func(*Config), f func(t *testing.T, r *rig)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) { f(t, newRig(t, clienttest.NewUnbound(t), edit)) })
}

func seconds(s ...float64) (out []time.Duration) {
	for _, v := range s {
		out = append(out, time.Duration(v*float64(time.Second)))
	}
	return out
}

func TestInit(t *testing.T) {
	bubble(t, func(c *Config) { c.Domains = []string{"B.example.com.", "b.example.com"} }, func(t *testing.T, r *rig) {
		r.start().connected()
		init := r.Inits()[0]
		if !slices.Equal(init.Domains, []string{"b.example.com"}) || init.Interface != "default" || init.MaxFrameSize != 1<<20 || init.Credit != wire.DefaultCredit {
			t.Fatalf("%+v", init)
		}
	})
	bubble(t, func(c *Config) { c.ParallelSockets = 32 }, func(t *testing.T, r *rig) {
		r.start().Lanes(32)
		names := map[string]bool{}
		for _, init := range r.Inits() {
			names[init.Interface] = true
			if init.ClientSession != r.Inits()[0].ClientSession || init.Domains == nil || len(init.Domains) != 0 {
				t.Fatalf("%+v", init)
			}
		}
		if len(names) != 32 || !names["default#1"] || !names["default#32"] {
			t.Fatal(names)
		}
		s := r.wait("32 lanes", func(s Status) bool {
			return len(s.Lanes) == 32 && !slices.ContainsFunc(s.Lanes, func(l Lane) bool { return l.State != LaneConnected })
		})
		if s.Lanes[1].Name != "default#2" || s.Lanes[9].Name != "default#10" {
			t.Fatal("lanes are not in order")
		}
	})
}

// The client uses a lane only if the answer belongs to its INIT.
func TestInitAnswers(t *testing.T) {
	t.Parallel()
	edit := func(f func(*wire.ServerInit)) func(*wire.ServerInit) []byte {
		return func(a *wire.ServerInit) []byte { f(a); return must(json.Marshal(a)) }
	}
	for name, answer := range map[string]func(*wire.ServerInit) []byte{
		"not JSON":         func(*wire.ServerInit) []byte { return []byte("hello") },
		"version":          edit(func(a *wire.ServerInit) { a.Version = 1 }),
		"capability":       edit(func(a *wire.ServerInit) { a.Capability = "other" }),
		"another client":   edit(func(a *wire.ServerInit) { a.ClientSession = wire.NewNonce() }),
		"no server nonce":  edit(func(a *wire.ServerInit) { a.ServerSession = "abc" }),
		"no streams":       edit(func(a *wire.ServerInit) { a.MaxConcurrentStreams = 0 }),
		"too many streams": edit(func(a *wire.ServerInit) { a.MaxConcurrentStreams = 4097 }),
		"foreign credit":   edit(func(a *wire.ServerInit) { a.Credit = 65536 }),
	} {
		t.Run(name, func(t *testing.T) {
			bubble(t, nil, func(t *testing.T, r *rig) {
				r.Set(clienttest.EditInit(answer))
				r.start()
				s := r.wait("error", func(s Status) bool { return s.Error != "" })
				if s.State != StateConnecting || !strings.Contains(s.Error, "the server gave an answer that") {
					t.Fatalf("%+v", s)
				}
				time.Sleep(20 * time.Second)
				if d := r.dialTimes(); len(d) < 6 { // not a refusal: at most 3 s apart
					t.Fatal(d)
				}
				r.Set(clienttest.EditInit(nil))
				if s := r.connected(); s.Error != "" {
					t.Fatalf("%+v", s)
				}
			})
		})
	}
	good := wire.ServerInit{Version: 2, Capability: wire.Capability, ClientSession: wire.NewNonce(), ServerSession: wire.NewNonce(), MaxConcurrentStreams: 4096}
	frame := wire.Frame{Type: wire.TypeInit, Payload: must(json.Marshal(good))}
	if a, err := checkInit(frame, good.ClientSession); err != nil || a.MaxConcurrentStreams != 4096 {
		t.Fatal(a, err)
	}
	for _, f := range []wire.Frame{{Stream: 1, Type: frame.Type}, {Type: wire.TypeData}, {Type: frame.Type, Seq: 1}} {
		f.Payload = frame.Payload
		if _, err := checkInit(f, good.ClientSession); err == nil {
			t.Errorf("accepted %+v", f)
		}
	}
}

func TestConnectTimeouts(t *testing.T) {
	bubble(t, nil, func(t *testing.T, r *rig) {
		r.c.dial = func(ctx context.Context, _ *iface) (net.Conn, error) {
			r.set(func() { r.dials = append(r.dials, time.Since(r.started)) })
			<-ctx.Done()
			return nil, ctx.Err()
		}
		r.start()
		time.Sleep(27 * time.Second)
		if d := r.dialTimes(); !slices.Equal(d, seconds(0, 25.5)) {
			t.Fatal(d)
		}
		if s := r.c.Status(); s.Error != "cannot connect: timeout" {
			t.Fatal(s.Error)
		}
	})
	// The server accepts the proof and then never answers INIT.
	bubble(t, nil, func(t *testing.T, r *rig) {
		r.Set(clienttest.Wrap(func(c net.Conn) net.Conn { w := wiretest.Wrap(c); w.StallWrites(true); return w }))
		r.start()
		time.Sleep(11 * time.Second)
		if d := r.dialTimes(); !slices.Equal(d, seconds(0, 10.5)) {
			t.Fatal(d)
		}
	})
}

func TestReconnectDelays(t *testing.T) {
	bubble(t, nil, func(t *testing.T, r *rig) {
		r.dialErr = func(*iface) error {
			return &net.OpError{Op: "dial", Net: "tcp", Err: &net.OpError{Op: "connect", Err: syscall.ECONNREFUSED}}
		}
		r.start()
		time.Sleep(12 * time.Second)
		if d := r.dialTimes(); !slices.Equal(d, seconds(0, .5, 1.5, 3.5, 6.5, 9.5)) {
			t.Fatal(d)
		}
		s := r.c.Status()
		if s.State != StateConnecting || s.Error != "cannot connect: connection refused" || s.Reconnects != 0 || s.Lanes[0].State != LaneConnecting {
			t.Fatalf("%+v", s)
		}
		if n := strings.Count(r.log.String(), "level=WARN"); n != 1 {
			t.Fatalf("%d warnings for one lasting failure\n%s", n, r.log)
		}
		// A success starts from the beginning again.
		r.set(func() { r.dialErr = nil })
		r.connected()
		r.set(func() { r.started, r.dials = time.Now(), nil })
		r.Drop()
		time.Sleep(time.Second)
		if d := r.dialTimes(); !slices.Equal(d, seconds(.5)) {
			t.Fatal(d)
		}
		if s := r.connected(); s.Reconnects != 1 || s.Error != "" {
			t.Fatalf("%+v", s)
		}
	})
}

// A failure that needs a human is not repeated every 3 seconds for ever.
func TestRefusalDelays(t *testing.T) {
	t.Parallel()
	bubble(t, nil, func(t *testing.T, r *rig) {
		r.Set(clienttest.Reject("revoked"))
		r.start()
		time.Sleep(200 * time.Second)
		if d := r.dialTimes(); !slices.Equal(d, seconds(0, .5, 1.5, 3.5, 7.5, 15.5, 31.5, 63.5, 123.5, 183.5)) {
			t.Fatal(d)
		}
		// A network failure in between is retried quickly again.
		r.set(func() {
			r.dials, r.dialErr = nil, func(*iface) error { return errTest }
		})
		time.Sleep(60 * time.Second)
		if d := r.dialTimes(); len(d) < 6 {
			t.Fatal(d)
		}
	})
	// The own last session, which the server has not given up yet, is no reason
	// to wait longer.
	bubble(t, nil, func(t *testing.T, r *rig) {
		r.Set(clienttest.Reject("session-active"))
		r.start()
		time.Sleep(30 * time.Second)
		if d := r.dialTimes(); len(d) < 10 {
			t.Fatal(d)
		}
	})
}

func TestExpiryWhileRunning(t *testing.T) {
	bubble(t, nil, func(t *testing.T, r *rig) {
		id := r.Kit.ClientUntil(time.Now().Add(time.Minute), "phone", "c.example.com")
		r.id, r.c.cfg.Identity = id, id
		r.start().connected()
		time.Sleep(time.Until(r.id.NotAfter))
		n := len(r.dialTimes())
		r.Drop()
		s := r.wait("error", func(s Status) bool { return s.Error != "" })
		if s.State != StateReconnecting || !strings.HasPrefix(s.Error, "the identity has expired on ") || len(r.dialTimes()) != n {
			t.Fatalf("%+v", s)
		}
	})
}

// One lane down means the whole session is down, and the next one has other
// nonces.
func TestLaneLoss(t *testing.T) {
	bubble(t, func(c *Config) { c.ParallelSockets = 3 }, func(t *testing.T, r *rig) {
		var conns []net.Conn
		r.Set(clienttest.Wrap(func(c net.Conn) net.Conn { conns = append(conns, c); return c }))
		old := r.start().Lanes(3)
		r.wait("all up", func(s Status) bool { return s.Lanes[2].State == LaneConnected })
		conns[1].Close()
		synctest.Wait()
		s := r.c.Status()
		if s.State != StateReconnecting || old.Err() == nil || slices.ContainsFunc(s.Lanes, func(l Lane) bool { return l.State != LaneConnecting }) {
			t.Fatalf("%+v", s)
		}
		r.Lanes(3)
		inits := r.Inits()
		if len(inits) != 6 || inits[0].ClientSession == inits[3].ClientSession || inits[3].ClientSession != inits[5].ClientSession {
			t.Fatalf("%+v", inits)
		}
	})
}

// A server that has started over must not get a lane into the old session.
func TestPeerSessionChanged(t *testing.T) {
	bubble(t, func(c *Config) { c.ParallelSockets = 2 }, func(t *testing.T, r *rig) {
		n := 0
		r.Set(clienttest.EditInit(func(a *wire.ServerInit) []byte {
			if n++; n == 2 {
				a.ServerSession = wire.NewNonce()
			}
			return must(json.Marshal(a))
		}))
		old := r.start().Session()
		r.wait("new session", func(s Status) bool { return s.Reconnects == 1 && s.State == StateConnected })
		if old.Err() == nil || !strings.Contains(r.log.String(), "peer-session-changed") {
			t.Fatal(r.log)
		}
	})
}

func TestKeepAlive(t *testing.T) {
	bubble(t, nil, func(t *testing.T, r *rig) {
		// The test plays the server's side of the lane.
		lane := make(chan *wiretest.Conn, 4)
		r.Set(clienttest.Wrap(func(c net.Conn) net.Conn {
			w := wiretest.Wrap(c)
			w.SetRule(func(f wire.Frame) []wire.Frame { return []wire.Frame{f} })
			lane <- w
			return w
		}))
		r.start().connected()
		time.Sleep(time.Second)
		if s := r.c.Status(); s.Lanes[0].State != LaneConnected {
			t.Fatalf("%+v", s)
		}
		// PINGs that are not answered end the lane after 10 s, seen at the next PING.
		w := <-lane
		w.SetRule(wiretest.Drop(func(f wire.Frame) bool { return f.Type == wire.TypePong }))
		at := time.Now()
		r.wait("lane given up", func(s Status) bool { return s.State != StateConnected })
		if d := time.Since(at); d < 10*time.Second || d > 14*time.Second {
			t.Fatal(d)
		}
		if !strings.Contains(r.log.String(), "pong-timeout") {
			t.Fatal(r.log)
		}

		// A lane that takes no bytes for 8 s is dead too. One more PING gets
		// through, because the server is already waiting in Read.
		r.connected()
		w = <-lane
		time.Sleep(100 * time.Millisecond)
		w.StallReads(true)
		at = time.Now()
		r.wait("lane given up", func(s Status) bool { return s.State != StateConnected })
		if d := time.Since(at); d < 11*time.Second || d > 14*time.Second {
			t.Fatal(d)
		}
		if strings.Count(r.log.String(), "pong-timeout") != 1 || !strings.Contains(r.log.String(), "i/o timeout") {
			t.Fatal(r.log)
		}
	})
}

func TestPingInterval(t *testing.T) {
	bubble(t, nil, func(t *testing.T, r *rig) {
		var pings []time.Duration
		start := time.Now()
		r.Set(clienttest.Wrap(func(c net.Conn) net.Conn {
			w := wiretest.Wrap(c)
			w.SetRule(func(f wire.Frame) []wire.Frame {
				if f.Type == wire.TypePong {
					pings = append(pings, time.Since(start).Round(time.Millisecond))
				}
				return []wire.Frame{f}
			})
			w.SetDelay(20 * time.Millisecond)
			return w
		}))
		r.start()
		time.Sleep(10 * time.Second)
		if s := r.c.Status(); s.Lanes[0].RTTMs != 20 {
			t.Errorf("RTT %v ms", s.Lanes[0].RTTMs)
		}
		r.end()
		if len(pings) != 4 || pings[2]-pings[1] != 3*time.Second { // one at once, then every 3 s
			t.Fatal(pings)
		}
	})
}

// During sleep the monotonic clock stands still, so only the wall clock tells.
func TestWakeUp(t *testing.T) {
	sleep := func(r *rig, d time.Duration) { r.set(func() { r.asleep += d }) }
	t.Run("connection survived", func(t *testing.T) {
		bubble(t, nil, func(t *testing.T, r *rig) {
			r.start().connected()
			sleep(r, 10*time.Second)
			time.Sleep(10 * time.Second)
			if s := r.c.Status(); s.State != StateConnected || s.Reconnects != 0 {
				t.Fatalf("%+v", s)
			}
			if !strings.Contains(r.log.String(), "asleep") {
				t.Fatal("not noticed")
			}
		})
	})
	t.Run("connection is dead", func(t *testing.T) {
		bubble(t, nil, func(t *testing.T, r *rig) {
			var lane *wiretest.Conn
			r.Set(clienttest.Wrap(func(c net.Conn) net.Conn { lane = wiretest.Wrap(c); return lane }))
			r.start().connected()
			time.Sleep(time.Second)
			lane.StallReads(true) // the server is gone without a word
			lane.StallWrites(true)
			r.Set(clienttest.Wrap(nil))
			sleep(r, time.Hour)
			at := time.Now()
			r.wait("reconnected", func(s Status) bool { return s.Reconnects == 1 && s.State == StateConnected })
			if d := time.Since(at); d > 6*time.Second { // 3 s to be sure here, 2 s in the server
				t.Fatalf("took %v", d)
			}
		})
	})
	t.Run("attempt from before", func(t *testing.T) {
		bubble(t, nil, func(t *testing.T, r *rig) {
			r.Set(clienttest.Reject("revoked"))
			r.start()
			time.Sleep(130 * time.Second) // now it waits a minute between attempts
			r.Set(clienttest.Reject(""))
			sleep(r, time.Hour)
			at := time.Now()
			r.connected()
			if d := time.Since(at); d > time.Second {
				t.Fatalf("took %v", d)
			}
		})
	})
	t.Run("small steps of the clock", func(t *testing.T) {
		bubble(t, nil, func(t *testing.T, r *rig) {
			r.start().connected()
			sleep(r, 2*time.Second)
			time.Sleep(time.Second)
			sleep(r, -time.Hour)
			time.Sleep(time.Second)
			if strings.Contains(r.log.String(), "asleep") {
				t.Fatal(r.log)
			}
		})
	})
}

func TestStatus(t *testing.T) {
	bubble(t, func(c *Config) { c.Server = "127.0.0.1:1234" }, func(t *testing.T, r *rig) {
		s := r.c.Status()
		if s.Version != 1 || s.State != StateConnecting || s.Lanes == nil || s.Server != "127.0.0.1:1234" || s.Name != "laptop" ||
			!slices.Equal(s.Domains, []string{"a.example.com", "b.example.com"}) || !s.CertExpires.Equal(r.id.NotAfter) {
			t.Fatalf("%+v", s)
		}
		signalled := func() bool {
			synctest.Wait()
			select {
			case <-r.c.Changed():
				return true
			default:
				return false
			}
		}
		r.start().connected()
		if !signalled() {
			t.Fatal("no signal for the connection")
		}
		since := r.c.Status().Since
		time.Sleep(time.Minute)
		if signalled() || !r.c.Status().Since.Equal(since) {
			t.Fatal("a signal without a change")
		}
		r.end()
		if s := r.c.Status(); !signalled() || s.State != StateStopped || len(s.Lanes) != 0 || s.Error != "" {
			t.Fatalf("%+v", s)
		}
		if err := r.c.Run(t.Context()); err == nil {
			t.Fatal("ran twice")
		}
	})
}

func TestNetworkErrorText(t *testing.T) {
	dial := func(err error) error {
		return &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{Port: 4711}, Err: err}
	}
	for want, err := range map[string]error{
		"cannot connect: no such host":            dial(&net.DNSError{Err: "no such host", Name: "limit.example.com", IsNotFound: true}),
		"cannot connect: timeout":                 dial(context.DeadlineExceeded),
		"cannot connect: network is unreachable":  dial(syscall.ENETUNREACH),
		"cannot connect: no route to host":        dial(syscall.EHOSTUNREACH),
		"the server closed the connection":        dial(syscall.ECONNRESET),
		"cannot connect: something else entirely": errors.New("something else entirely"),
	} {
		if got := networkError(err).Error(); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
