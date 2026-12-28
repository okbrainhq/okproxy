package client

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/client/clienttest"
	"github.com/okbrainhq/okproxy/internal/pki/pkitest"
)

func TestConfig(t *testing.T) {
	d := DefaultConfig()
	if d.TargetTimeout != 30*time.Second || d.TargetKeepAlive != time.Hour || d.ParallelSockets != 1 {
		t.Fatalf("%+v", d)
	}
	k := pkitest.New(t)
	id := k.Client("laptop", "a.example.com")
	for name, edit := range map[string]func(*Config){
		"no identity":       func(c *Config) { c.Identity = nil },
		"server identity":   func(c *Config) { c.Identity = k.Server },
		"expired identity":  func(c *Config) { c.Identity = k.ClientUntil(time.Now().Add(-time.Hour), "old", "old.example.com") },
		"server":            func(c *Config) { c.Server = "nothing" },
		"no target":         func(c *Config) { c.Target = "" },
		"target no port":    func(c *Config) { c.Target = "localhost" },
		"target IPv6":       func(c *Config) { c.Target = "::1:3000" },
		"target URL":        func(c *Config) { c.Target = "http://localhost:3000" },
		"target port 0":     func(c *Config) { c.Target = "localhost:0" },
		"target port":       func(c *Config) { c.Target = "localhost:65536" },
		"target no host":    func(c *Config) { c.Target = ":3000" },
		"foreign domain":    func(c *Config) { c.Domains = []string{"b.example.com"} },
		"no domain":         func(c *Config) { c.Domains = []string{"*"} },
		"no sockets":        func(c *Config) { c.ParallelSockets = 0 },
		"33 sockets":        func(c *Config) { c.ParallelSockets = 33 },
		"forgotten timeout": func(c *Config) { c.TargetTimeout = 0 },
		"forgotten idle":    func(c *Config) { c.TargetKeepAlive = 0 },
	} {
		c := DefaultConfig()
		c.Identity, c.Target = id, "localhost:3000"
		edit(&c)
		if _, err := New(c, nil); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, target := range []string{"localhost:3000", "192.0.2.1:80", "[::1]:3000", "my_app:1", "devbox2.local:65535"} {
		c := DefaultConfig()
		c.Identity, c.Target, c.Server = id, target, "[::1]:9443"
		if _, err := New(c, nil); err != nil {
			t.Errorf("%s: %v", target, err)
		}
	}
}

// Copies and renewals of one identity exclude each other; others do not.
func TestLock(t *testing.T) {
	k, dir := pkitest.New(t), filepath.Join(t.TempDir(), "locks")
	id := k.Client("laptop", "a.example.com")
	release, err := lockIdentity(dir, id, "OkBrainCC\x1b[31m")
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatal(st, err)
	}
	renewed := k.Replace("laptop", "a.example.com", "more.example.com")
	for range 2 {
		_, err = lockIdentity(dir, renewed, "okproxy client")
		if want := fmt.Sprintf("this identity is already in use by OkBrainCC[31m (pid %d)", os.Getpid()); !errors.Is(err, ErrIdentityInUse) || err.Error() != want {
			t.Fatal(err)
		}
	}
	for _, other := range []func() (func(), error){
		func() (func(), error) { return lockIdentity(dir, k.Client("phone", "p.example.com"), "x") },
		func() (func(), error) {
			return lockIdentity(dir, pkitest.New(t).Client("laptop", "a.example.com"), "x")
		},
	} {
		free, err := other()
		if err != nil {
			t.Fatal(err)
		}
		free()
	}
	release()
	release, err = lockIdentity(dir, renewed, "okproxy client")
	if err != nil {
		t.Fatal(err)
	}
	release()
	if files := must(os.ReadDir(dir)); len(files) != 3 {
		t.Fatal(files) // they stay, or two processes could lock different files
	}
	if _, err := lockIdentity("/proc/nowhere", id, "x"); err == nil || errors.Is(err, ErrIdentityInUse) {
		t.Fatal(err)
	}
}

func TestIdentityInUse(t *testing.T) {
	s := clienttest.New(t)
	first := newRig(t, s, nil).start()
	first.connected()
	cfg := first.c.cfg
	second := must(New(cfg, nil))
	if err := second.Run(t.Context()); !errors.Is(err, ErrIdentityInUse) {
		t.Fatal(err)
	}
	if st := second.Status(); st.State != StateFailed || !strings.Contains(st.Error, "in use by okproxy client (pid ") {
		t.Fatalf("%+v", st)
	}
	if st := first.c.Status(); st.State != StateConnected || st.Reconnects != 0 {
		t.Fatalf("the first one was disturbed: %+v", st)
	}
	first.end()
	release, err := lockIdentity(cfg.LockDir, cfg.Identity, "x")
	if err != nil {
		t.Fatal("the lock outlived the client:", err)
	}
	release()
}
