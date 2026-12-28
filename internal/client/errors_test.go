package client

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/client/clienttest"
	"github.com/okbrainhq/okproxy/internal/dualauth"
	"github.com/okbrainhq/okproxy/internal/pki"
	"github.com/okbrainhq/okproxy/internal/pki/pkitest"
)

// The web page explains Status.Error to the user and recognizes it by its
// words. client-errors.json lists every error that a user can do something
// about. This test makes each one happen for real and compares the text;
// tests/web/view.test.mjs checks what the page makes of it.
func TestErrorsForThePage(t *testing.T) {
	t.Parallel()
	var want map[string]struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(must(os.ReadFile("../../tests/web/client-errors.json")), &want); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	// over makes one connection fail in virtual time.
	over := func(name string, prepare func(r *rig)) {
		t.Helper()
		bubble(t, nil, func(t *testing.T, r *rig) {
			prepare(r)
			r.start()
			time.Sleep(time.Minute)
			s := r.c.Status()
			if s.State != StateConnecting {
				t.Errorf("%s: %+v", name, s)
			}
			got[name] = s.Error
		})
	}
	for _, reason := range []string{"revoked", "expired", "unknown", "domain-active", "session-active", "limit", "maintenance"} {
		over("server says "+reason, func(r *rig) { r.Set(clienttest.Reject(reason)) })
	}
	over("serial not in the registry", func(r *rig) {
		r.Set(clienttest.Authorize(func(*dualauth.Peer) error { return errTest }))
	})
	over("server closes", func(r *rig) { r.c.dial = pipeTo(func(c net.Conn) { c.Close() }) })
	over("server is silent", func(r *rig) { r.c.dial = pipeTo(func(net.Conn) {}) })
	// Over TCP: when both sides write at once, a pipe blocks.
	overTCP := func(name string, prepare func(r *rig)) {
		t.Helper()
		r := newRig(t, clienttest.New(t), nil)
		prepare(r)
		got[name] = r.start().wait(name, func(s Status) bool { return s.Error != "" }).Error
		r.end()
	}
	overTCP("server has other keys", func(r *rig) {
		r.Set(func(s *clienttest.Server) { s.Kit.ReplaceServer(false) }) // Set takes the lock of the server
	})
	overTCP("server of another CA", func(r *rig) {
		r.Set(func(s *clienttest.Server) { s.Kit = pkitest.New(t) })
	})
	overTCP("server certificate expired", func(r *rig) {
		r.Set(func(s *clienttest.Server) {
			s.Kit.Server = must(s.Kit.CA.IssueServer("127.0.0.1", time.Now().Add(-2*365*24*time.Hour)))
		})
		pin := must(r.Kit.Server.Entry()).Pin()
		r.id = must(r.Kit.CA.IssueClient("laptop", r.Addr, []string{"a.example.com"}, []pki.ServerPin{pin}, time.Now()))
		r.c.cfg.Identity = r.id
	})
	overTCP("not an okproxy server", func(r *rig) {
		web := httptest.NewServer(http.NotFoundHandler())
		t.Cleanup(web.Close)
		r.c.cfg.Server = web.Listener.Addr().String()
	})
	for name, err := range map[string]error{
		"name not found":     &net.DNSError{Err: "no such host", Name: "t.example.com", IsNotFound: true},
		"name server silent": &net.DNSError{Err: "i/o timeout", Name: "t.example.com", IsTimeout: true},
		"name server broken": &net.DNSError{Err: "server misbehaving", Name: "t.example.com"},
		"port closed":        &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)},
		"offline":            &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ENETUNREACH)},
	} {
		over(name, func(r *rig) { r.dialErr = func(*iface) error { return err } })
	}

	k := pkitest.New(t)
	cfg := DefaultConfig()
	cfg.Identity, cfg.Target, cfg.LockDir, cfg.Owner = k.Client("laptop", "a.example.com"), "127.0.0.1:1", t.TempDir(), "OkBrainCC"
	unlock := must(lockIdentity(cfg.LockDir, cfg.Identity, cfg.Owner))
	defer unlock()
	c := must(New(cfg, nil))
	if err := c.Run(t.Context()); !errors.Is(err, ErrIdentityInUse) {
		t.Fatal(err)
	}
	got["identity in use"] = c.Status().Error
	cfg.Identity = k.ClientUntil(time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC), "old", "b.example.com")
	_, err := New(cfg, nil)
	got["identity expired"] = fmt.Sprint(err)

	for _, name := range slices.Sorted(maps.Keys(got)) {
		text := got[name]
		if name == "identity in use" { // the process ID differs
			text = text[:len(text)-len(fmt.Sprintf(" (pid %d)", os.Getpid()))] + " (pid 5)"
		}
		if want[name].Error != text {
			t.Errorf("%s:\n got %q\nwant %q", name, text, want[name].Error)
		}
		delete(want, name)
	}
	for name := range want {
		t.Errorf("no test for %q", name)
	}
}

// pipeTo is a dial function that gives the other end to f.
func pipeTo(f func(net.Conn)) func(context.Context, *iface) (net.Conn, error) {
	return func(context.Context, *iface) (net.Conn, error) {
		near, far := net.Pipe()
		go f(far)
		return near, nil
	}
}

// The pin failure must be about the pins, not about something before them.
func TestRenewedServerIsAccepted(t *testing.T) {
	bubble(t, nil, func(t *testing.T, r *rig) {
		r.Kit.RenewServer()
		r.start().connected()
	})
}
