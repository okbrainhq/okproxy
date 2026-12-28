package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDefaults(t *testing.T) {
	c := DefaultConfig()
	if c.MaxStreams != 100 || c.MaxBodySize != 230686720 || c.StreamTimeout != 300*time.Second || c.KeepAliveInterval != 10*time.Second ||
		c.KeepAliveTimeout != 25*time.Second || c.HTTPKeepAlive != time.Hour || maxWebSockets != 50 {
		t.Errorf("%+v", c)
	}
	s := newSite(t)
	server, err := New(s.config, nil)
	if err != nil {
		t.Fatal(err)
	}
	if server.pollInterval != 5*time.Second || server.listener.initTimeout != 10*time.Second || server.router.idleTimeout != 300*time.Second ||
		server.hub.limits.MaxSessionStreams != 65536 || staleAfter <= 2*server.pollInterval {
		t.Error("a timer or limit differs from the Node server")
	}
}

func TestStop(t *testing.T) {
	t.Parallel()
	for _, edge := range []bool{false, true} {
		t.Run(map[bool]string{false: "behind-proxy", true: "edge"}[edge], func(t *testing.T) {
			t.Parallel()
			s := newSite(t)
			if edge {
				s.withEdge(domain)
			}
			s.config.StatusPath = filepath.Join(t.TempDir(), "status.json")
			id := s.Client("a", domain)
			s.start()
			c := s.connect(id, nil)
			b, ws := s.openWebSocket(c)
			slow := async(s.browser(false), "GET", s.url("/slow"), nil)
			x := c.next()
			x.body()
			x.headers(200, nil)
			x.data("start ")
			stuck := async(s.browser(false), "GET", s.url("/stuck"), nil)
			c.next()
			waiting := s.dial(id) // no INIT yet

			start, stopped := time.Now(), make(chan struct{})
			go func() { s.stop(); close(stopped) }()
			// WebSockets are told at once.
			if got, err := io.ReadAll(b.br); string(got) != string(goingAway) || err != nil {
				t.Errorf("the WebSocket got %q, %v", got, err)
			}
			if _, err := ws.body(); err != nil {
				t.Error("the target:", err)
			}
			if _, err := waiting.Next(soon); err == nil {
				t.Error("an unfinished tunnel connection stays")
			}
			if conn, err := net.Dial("tcp", s.tunnel); err == nil {
				if _, err := conn.Read(make([]byte, 1)); err == nil {
					t.Error("the tunnel port still answers")
				}
				conn.Close()
			}
			// A running request may end.
			x.data("end")
			x.end()
			if r := <-slow; r.err != nil || r.body != "start end" {
				t.Errorf("%+v", r)
			}
			<-stopped
			if d := time.Since(start); d > 10*time.Second {
				t.Errorf("stopping took %v", d)
			}
			// One that never ends is cut.
			if r := <-stuck; r.err == nil && r.StatusCode < 500 {
				t.Errorf("%+v", r)
			}
			c.ended()
			if _, err := os.Stat(s.config.StatusPath); !os.IsNotExist(err) {
				t.Error("the status file is still there:", err)
			}
			if _, err := net.Dial("tcp", s.public); err == nil {
				t.Error("the public port still answers")
			}
		})
	}
}

// A server that cannot start leaves no status behind that looks ready.
func TestCannotStart(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ln := listen(t)
	defer ln.Close()
	taken := ln.Addr().String()
	ctx, cancel := context.WithTimeout(t.Context(), soon)
	defer cancel()
	status := filepath.Join(t.TempDir(), "status.json")
	for name, change := range map[string]func(*Config){
		"tunnel port in use":     func(c *Config) { c.TunnelAddr = taken },
		"public port in use":     func(c *Config) { c.HTTPAddr = taken },
		"unwritable status file": func(c *Config) { c.StatusPath = "/nonexistent/status.json" },
	} {
		c := s.config
		c.TunnelAddr, c.HTTPAddr, c.StatusPath = "127.0.0.1:0", "127.0.0.1:0", status
		change(&c)
		server, err := New(c, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := server.Run(ctx); err == nil {
			t.Errorf("%s: no error", name)
		}
		if _, err := os.Stat(status); !os.IsNotExist(err) {
			t.Errorf("%s: there is a status file, %v", name, err)
		}
	}
}

func TestStatusFile(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ca := s.withLegacy()
	s.config.LegacyHandover = []string{other}
	s.config.StatusPath = filepath.Join(t.TempDir(), "status.json")
	s.config.KeepAliveInterval = 20 * time.Millisecond
	id := s.Client("mac", domain)
	cert, serial := ca.client(nil, other)
	s.start(func(s *Server) { s.pollInterval = 100 * time.Millisecond })
	read := func() *Status {
		t.Helper()
		st, err := ReadStatus(s.config.StatusPath)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	s.eventually("a status file", func() bool { _, err := os.Stat(s.config.StatusPath); return err == nil })
	st := read()
	if st.PID != os.Getpid() || st.Mode != "behind-proxy" || !st.Registry.Healthy || st.Registry.Generation != s.Registry.Generation ||
		st.Legacy == nil || !st.Legacy.Healthy || !st.IdentityExpires.Equal(s.Server.NotAfter) || st.Sessions == nil || len(st.Sessions) != 0 ||
		time.Since(st.Started) > time.Minute || len(st.Handover) != 1 || st.Handover[0].Holder != "" {
		t.Errorf("%+v", st)
	}
	if info, err := os.Stat(s.config.StatusPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Error(info, err)
	}
	s.connect(id, nil, func(o *connectOptions) { o.lanes = 2 })
	s.mustLegacy(ca, cert, nil)
	s.eventually("both sessions with a round-trip time", func() bool {
		st = read()
		return len(st.Sessions) == 2 && len(st.Sessions[0].Lanes) == 2 && st.Sessions[0].Lanes[0].RTTMs > 0
	})
	if e := st.Sessions[0]; e.Key != "dual:"+id.Serial || e.Name != "mac" || !slices.Equal(e.Domains, []string{domain}) || e.Since.IsZero() || e.Lanes[1].Name != "lane-1" {
		t.Errorf("%+v", e)
	}
	if e := st.Sessions[1]; e.Key != "legacy:"+serial || e.Name != "tunnel-client" || st.Handover[0].Holder != e.Key {
		t.Errorf("%+v", e)
	}
	// It is written again even if nothing happens.
	s.eventually("a newer file", func() bool { return read().Updated.After(st.Updated.Add(100 * time.Millisecond)) })
	os.WriteFile(s.RegistryPath, []byte("x"), 0o644)
	s.eventually("the registry is reported", func() bool { return !read().Registry.Healthy })
	if st := read(); st.Registry.Generation != s.Registry.Generation || len(st.Sessions) != 2 {
		t.Errorf("%+v", st)
	}
	// No secrets, and the same file for everybody who reads it.
	data, _ := os.ReadFile(s.config.StatusPath)
	var raw map[string]any
	if json.Unmarshal(data, &raw) != nil || raw["v"] != 1.0 || strings.Contains(string(data), "PRIVATE") {
		t.Errorf("%s", data)
	}
}

func TestStatusProblems(t *testing.T) {
	now := time.Now()
	good := func() *Status {
		return &Status{Version: 1, Updated: now, Registry: RegistryStatus{Health: Health{Healthy: true}}, Sessions: []SessionStatus{{Key: "dual:1", Name: "mac"}}}
	}
	for name, tt := range map[string]struct {
		change   func(*Status)
		expected []string
		want     string
	}{
		"fine":        {func(s *Status) {}, []string{"mac", "dual:1"}, ""},
		"14 s old":    {func(s *Status) { s.Updated = now.Add(-14 * time.Second) }, nil, ""},
		"16 s old":    {func(s *Status) { s.Updated = now.Add(-16 * time.Second) }, nil, "16s old"},
		"registry":    {func(s *Status) { s.Registry.Health = Health{Error: "truncated"} }, nil, "registry: truncated"},
		"legacy":      {func(s *Status) { s.Legacy = &Health{Error: "no CRL"} }, nil, "legacy files: no CRL"},
		"not there":   {func(s *Status) {}, []string{"mac", "dual:2"}, "dual:2 is not connected"},
		"not at all":  {func(s *Status) { s.Sessions = nil }, []string{"mac"}, "mac is not connected"},
		"legacy fine": {func(s *Status) { s.Legacy = &Health{Healthy: true} }, nil, ""},
	} {
		s := good()
		tt.change(s)
		got := strings.Join(s.Problems(tt.expected, now), "; ")
		if tt.want == "" && got != "" || !strings.Contains(got, tt.want) {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
	for _, text := range []string{"", "{}", `{"v":2,"updated":"2026-01-01T00:00:00Z"}`, `{"v":1}`, "null"} {
		if _, err := ParseStatus([]byte(text)); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
}

func TestStatusRegistryProblems(t *testing.T) {
	now := time.Now()
	good := func() *Status {
		return &Status{
			Version: 1, Updated: now,
			Registry: RegistryStatus{Generation: 12, Health: Health{Healthy: true}},
			Legacy:   &Health{Healthy: false, Error: "cannot read CRL"},
		}
	}
	for name, tt := range map[string]struct {
		change func(*Status)
		minGen uint64
		want   string
	}{
		"healthy registry despite legacy error": {func(s *Status) {}, 12, ""},
		"newer generation accepted":             {func(s *Status) {}, 10, ""},
		"older generation":                      {func(s *Status) {}, 13, "registry generation is 12, want at least 13"},
		"registry unhealthy":                    {func(s *Status) { s.Registry.Health = Health{Error: "bad sig"} }, 12, "registry: bad sig"},
		"stale status":                          {func(s *Status) { s.Updated = now.Add(-20 * time.Second) }, 12, "20s old"},
	} {
		s := good()
		tt.change(s)
		got := strings.Join(s.RegistryProblems(tt.minGen, now), "; ")
		if tt.want == "" && got != "" || tt.want != "" && !strings.Contains(got, tt.want) {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

func TestRun(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	taken := listen(t)
	defer taken.Close()
	for _, change := range []func(*Config){
		func(c *Config) { c.TunnelAddr, c.HTTPAddr = taken.Addr().String(), "127.0.0.1:0" },
		func(c *Config) { c.TunnelAddr, c.HTTPAddr = "127.0.0.1:0", taken.Addr().String() },
	} {
		c := s.config
		change(&c)
		server, err := New(c, nil)
		if err != nil {
			t.Fatal(err)
		}
		if server.Run(context.Background()) == nil {
			t.Error("Run with an address in use returned no error")
		}
	}
	// An edge that cannot start ends the whole server.
	s.withEdge(domain)
	s.config.TunnelAddr, s.config.Edge.HTTPSAddr = "127.0.0.1:0", taken.Addr().String()
	server, err := New(s.config, nil)
	if err != nil {
		t.Fatal(err)
	}
	if server.Run(context.Background()) == nil {
		t.Error("Run with an edge address in use returned no error")
	}
}

// The edge follows the registry: a new domain is served, a revoked one is not.
func TestEdgeDomains(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.withEdge(domain, other)
	ca := s.withLegacy()
	ca.client(nil, "old.example.test")
	id := s.Client("a", domain)
	s.start()
	s.connect(id, hi)
	if got := s.server.hub.domains(); !slices.Equal(got, []string{domain, "old.example.test"}) {
		t.Errorf("domains %v", got)
	}
	browser := s.browser(true)
	if res, body, err := fetch(browser, "GET", "https://"+domain+"/", nil); err != nil || body != "hi" || res.Header.Get("Strict-Transport-Security") == "" {
		t.Error(res, body, err)
	}
	if _, _, err := fetch(browser, "GET", "https://"+other+"/", nil); err == nil {
		t.Error("a domain without an owner is served")
	}
	s.connect(s.waitFor(s.Client("b", other)), hi)
	s.eventually("the new domain", func() bool {
		res, _, err := fetch(browser, "GET", "https://"+other+"/", nil)
		return err == nil && res.StatusCode == http.StatusOK && res.ProtoMajor == 2
	})
	s.Revoke(id)
	s.eventually("the revoked domain is gone", func() bool {
		browser.CloseIdleConnections()
		_, _, err := fetch(browser, "GET", "https://"+domain+"/", nil)
		return err != nil
	})
}

// Lanes that lose, repeat and reorder frames do not change what arrives.
func TestDisturbedLanes(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	id := s.Client("a", domain)
	s.start()
	s.connect(id, func(c *call) { c.body(); c.reply(200, strings.Repeat("0123456789", 50000)) }, func(o *connectOptions) {
		o.lanes = 3
		o.setup = disturb()
	})
	for range 20 {
		res, body, err := fetch(s.browser(false), "GET", s.url("/"), nil)
		if err != nil || res.StatusCode != 200 || body != strings.Repeat("0123456789", 50000) {
			t.Fatal(res, len(body), err)
		}
	}
}
