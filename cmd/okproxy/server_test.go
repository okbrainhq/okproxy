package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/dualauth"
	"github.com/okbrainhq/okproxy/internal/pki"
	"github.com/okbrainhq/okproxy/internal/pki/pkitest"
	"github.com/okbrainhq/okproxy/internal/server"
	"github.com/okbrainhq/okproxy/internal/wire"
)

func TestServerFlags(t *testing.T) {
	c, importFrom, err := parseServer(nil)
	if want := server.DefaultConfig(); err != nil || importFrom != "" || !reflect.DeepEqual(*c, want) {
		t.Errorf("without flags: %+v, %v", c, err)
	}
	c, _, err = parseServer(strings.Fields(`--identity i --registry r --tls-addr :1 --http-addr :2 --behind-proxy --legacy-dir l
		--legacy-handover a.example.test --legacy-handover b.example.test --status-file s --forward-client-ip --max-streams 7
		--stream-timeout 1500 --max-body-size 9 --keepalive-interval 2s --keepalive-timeout 5000 --http-keepalive-timeout 0 --http-headers-timeout 1m`))
	want := server.Config{
		IdentityPath: "i", RegistryPath: "r", TunnelAddr: ":1", HTTPAddr: ":2", LegacyDir: "l", LegacyHandover: []string{"a.example.test", "b.example.test"},
		StatusPath: "s", ForwardClientIP: true, MaxStreams: 7, MaxBodySize: 9, StreamTimeout: 1500 * time.Millisecond,
		KeepAliveInterval: 2 * time.Second, KeepAliveTimeout: 5 * time.Second, HTTPHeaders: time.Minute,
	}
	if err != nil || !reflect.DeepEqual(*c, want) {
		t.Errorf("%+v, %v", c, err)
	}
	c, _, err = parseServer(strings.Fields("--edge --edge-http-addr :3 --edge-https-addr :4 --edge-state-dir d --acme-directory https://ca.example.test/ --acme-contact a@example.test --accept-tos"))
	if err != nil || c.Edge == nil || c.Edge.HTTPAddr != ":3" || c.Edge.HTTPSAddr != ":4" || c.Edge.StateDir != "d" ||
		c.Edge.DirectoryURL != "https://ca.example.test/" || c.Edge.Contact != "a@example.test" || !c.Edge.AcceptTOS {
		t.Errorf("%+v, %v", c, err)
	}
	c, importFrom, err = parseServer([]string{"--import-caddy", "data", "--edge-state-dir", "d"})
	if err != nil || importFrom != "data" || c.Edge.StateDir != "d" {
		t.Errorf("%+v, %q, %v", c, importFrom, err)
	}
	for _, args := range []string{
		"--edge --behind-proxy", "--edge --http-addr :1", "--edge --forward-client-ip", "--accept-tos", "--acme-contact x", "--edge-state-dir d",
		"--stream-timeout x", "--stream-timeout -1", "--stream-timeout 99999999999", "--max-streams x", "--nonsense", "extra",
	} {
		if _, _, err := parseServer(strings.Fields(args)); err == nil {
			t.Errorf("%s: no error", args)
		}
	}
}

// testServer runs the real program: start, a client, status, reload, stop.
func testServer(c *caTool) {
	t := c.t
	k := pkitest.New(t)
	id := k.Client("mac", "app.example.test")
	status := filepath.Join(c.dir, "status.json")
	tunnel := freeAddr(t)
	args := []string{"--identity", k.ServerPath, "--registry", k.RegistryPath, "--tls-addr", tunnel, "--http-addr", "127.0.0.1:0", "--status-file", status}

	expect := func(what string, code int, texts []string, args ...string) {
		t.Helper()
		out, got := c.run("", args...)
		if got != code {
			t.Errorf("%s: exit code %d, want %d\n%s", what, got, code, out)
		}
		for _, text := range texts {
			if !strings.Contains(out, text) {
				t.Errorf("%s: no %q in\n%s", what, text, out)
			}
		}
	}
	expect("bad flag", 2, nil, "server", "--nonsense")
	expect("wrong mode", 2, []string{"needs --edge"}, "server", "--accept-tos")
	expect("no identity", 1, []string{"server identity"}, "server", "--identity", "missing")
	expect("no Caddy directory", 1, nil, "server", "--import-caddy", "missing", "--edge-state-dir", filepath.Join(c.dir, "acme"))
	expect("status before the start", 1, []string{"not ready"}, "status", "--status-file", status)

	cmd := exec.Command(c.bin, append([]string{"server"}, args...)...)
	log, err := os.Create(filepath.Join(c.dir, "server.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	expect("ready", 0, []string{fmt.Sprintf("generation %d\n", k.Registry.Generation), "ready\n"}, "status", "--status-file", status, "--wait", "20s")
	expect("client expected", 1, []string{"mac is not connected"}, "status", "--status-file", status, "--expect", "mac", "--wait", "300ms")

	connected := make(chan error, 1)
	go func() {
		time.Sleep(300 * time.Millisecond) // the status command waits for it
		connected <- connectOnce(tunnel, id)
	}()
	expect("client connected", 0, []string{"session dual:" + id.Serial + " mac: app.example.test, 1 lane(s)"},
		"status", "--status-file", status, "--expect", "mac", "--expect", "dual:"+id.Serial, "--wait", "20s")
	if err := <-connected; err != nil {
		t.Error(err)
	}
	k.Revoke(id)
	revoked, loaded := time.Now(), fmt.Sprintf("generation %d\n", k.Registry.Generation)
	for {
		if out, _ := c.run("", "status", "--status-file", status); strings.Contains(out, loaded) {
			break
		}
		if time.Sleep(100 * time.Millisecond); time.Since(revoked) > 15*time.Second { // 5 are promised
			t.Fatal("the server did not load the new registry")
		}
	}
	expect("revoked", 1, []string{"mac is not connected"}, "status", "--status-file", status, "--expect", "mac")

	start := time.Now()
	cmd.Process.Signal(syscall.SIGTERM)
	if err := cmd.Wait(); err != nil || time.Since(start) > 20*time.Second {
		text, _ := os.ReadFile(log.Name())
		t.Errorf("stop: %v after %v\n%s", err, time.Since(start), text)
	}
	expect("status after the stop", 1, []string{"no such file"}, "status", "--status-file", status)
}

func freeAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// connectOnce opens a session that lasts as long as the server wants.
func connectOnce(addr string, id *pki.Identity) error {
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	conn, _, err := dualauth.Client(context.Background(), raw, &dualauth.Config{Identity: id, ServerName: "127.0.0.1", Authorize: dualauth.AllowAny})
	if err != nil {
		return err
	}
	init, _ := json.Marshal(wire.ClientInit{
		Version: wire.Version, Capability: wire.Capability, ClientSession: wire.NewNonce(), Interface: "default", MaxFrameSize: wire.MaxPayload, Domains: []string{},
	})
	if _, err := conn.Write(wire.EncodeFrame(wire.Frame{Type: wire.TypeInit, Payload: init})); err != nil {
		return err
	}
	f, err := wire.ReadFrame(conn)
	if err != nil || !strings.Contains(string(f.Payload), "serverSession") {
		return errors.Join(errors.New("no answer to INIT"), err)
	}
	return wire.NewSession(wire.RoleClient, wire.Limits{}, nil).AddLane(wire.NewLane("default", conn))
}

func TestStatusCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status.json")
	now := time.Now().Format(time.RFC3339Nano)
	old := time.Now().Add(-time.Minute).Format(time.RFC3339Nano)
	serverFile := func(updated, registry, rest string) string {
		return `{"v":1,"pid":7,"mode":"edge","updated":"` + updated + `","registry":` + registry + rest + `}`
	}
	const healthy = `{"generation":5,"healthy":true}`
	sessions := `,"sessions":[{"key":"legacy:12","name":"old","domains":["a.example.test"],"since":"` + now + `","lanes":[{},{}]}]`
	for _, tt := range []struct {
		name, content string
		args          []string
		code          int
	}{
		{"fresh", serverFile(now, healthy, ""), nil, 0},
		{"stale", serverFile(old, healthy, ""), nil, 1},
		{"unhealthy", serverFile(now, `{"generation":5,"healthy":false,"error":"x"}`, ""), nil, 1},
		{"legacy unhealthy", serverFile(now, healthy, `,"legacy":{"healthy":false}`), nil, 1},
		{"registry ok despite legacy unhealthy", serverFile(now, `{"generation":12,"healthy":true}`, `,"legacy":{"healthy":false,"error":"crl missing"}`), []string{"--registry-generation", "12"}, 0},
		{"registry generation too old", serverFile(now, `{"generation":11,"healthy":true}`, `,"legacy":{"healthy":true}`), []string{"--registry-generation", "12"}, 1},
		{"registry unhealthy with flag", serverFile(now, `{"generation":12,"healthy":false,"error":"bad"}`, ""), []string{"--registry-generation", "12"}, 1},
		{"registry stale with flag", serverFile(old, `{"generation":12,"healthy":true}`, ""), []string{"--registry-generation", "12"}, 1},
		{"registry flag on client status", `{"v":1,"state":"connected","name":"mac","server":"s:1"}`, []string{"--registry-generation", "1"}, 1},
		{"by key and name", serverFile(now, healthy, sessions), []string{"--expect", "legacy:12", "--expect", "old"}, 0},
		{"one missing", serverFile(now, healthy, sessions), []string{"--expect", "legacy:12", "--expect", "dual:1"}, 1},
		{"damaged", "{", nil, 1},
		{"client", `{"v":1,"state":"connected","name":"mac","server":"s:1"}`, []string{"--expect", "mac"}, 0},
		{"other client", `{"v":1,"state":"connected","name":"mac"}`, []string{"--expect", "pc"}, 1},
		{"client offline", `{"v":1,"state":"reconnecting","error":"refused"}`, nil, 1},
	} {
		if err := os.WriteFile(path, []byte(tt.content), 0o600); err != nil {
			t.Fatal(err)
		}
		err := runStatus(append([]string{"--status-file", path}, tt.args...))
		if code := codeOf(err); code != tt.code {
			t.Errorf("%s: %d (%v), want %d", tt.name, code, err, tt.code)
		}
	}
	for _, args := range [][]string{
		{}, {"--status-file", path, "extra"}, {"--status-file", path, "--wait", "x"}, {"--nonsense"},
		{"--status-file", path, "--registry-generation", "5", "--expect", "mac"},
	} {
		if err := runStatus(args); codeOf(err) != 2 {
			t.Errorf("%q: %v", args, err)
		}
	}
	summary, _ := loadStatus(path, nil, 0)
	if want := "state reconnecting\nerror refused\n"; !strings.HasPrefix(summary, want) {
		t.Errorf("%q", summary)
	}
	os.WriteFile(path, []byte(serverFile(now, healthy, sessions+`,"legacy":{"healthy":false,"error":"no crl"}`)), 0o600)
	summary, _ = loadStatus(path, nil, 0)
	if !strings.Contains(summary, "\ngeneration 5\nsession legacy:12 old: a.example.test, 2 lane(s), 0 active, since ") ||
		!strings.Contains(summary, "\nregistry healthy\nlegacy unhealthy: no crl\n") {
		t.Errorf("%q", summary)
	}
	summary, problems := loadStatus(path, nil, 5)
	if len(problems) != 0 || !strings.Contains(summary, "\nlegacy unhealthy: no crl\n") {
		t.Errorf("registry-only check: problems=%v summary=%q", problems, summary)
	}
}

func codeOf(err error) int {
	if err == nil {
		return 0
	}
	return exitCode(err)
}
