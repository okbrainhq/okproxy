//go:build linux

package deploygo

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	serverScript = "scripts/deploy/server-go.sh"
	identity1    = "  role          server\n  name          one\n"
	identity2    = "  role          server\n  name          two\n"
)

var liveSettings = map[string]string{
	"DEPLOY_HOST": "deploy@server.example.com", "LIVE_DOMAINS": "app.example.com",
	"EXPECT_SESSIONS": "legacy:2", "ACCEPT_TOS": "yes",
}

func with(base map[string]string, pairs ...string) map[string]string {
	out := map[string]string{}
	for k, v := range base {
		out[k] = v
	}
	for i := 0; i < len(pairs); i += 2 {
		out[pairs[i]] = pairs[i+1]
	}
	return out
}

// newServer is a host with the Node server, Caddy and one connected client.
func newServer(t *testing.T) *sandbox {
	t.Helper()
	s := newSandbox(t)
	legacy := s.root + "/var/lib/okproxy/releases/r1"
	for _, f := range []string{"certs/server-key.pem", "certs/server-cert.pem", "ca/ca-cert.pem", "ca/crl.txt", "ca/issued-domains.json"} {
		s.write(legacy+"/"+f, "old "+f)
	}
	current := s.root + "/var/lib/okproxy/current"
	s.must(os.Symlink(legacy, current))
	s.write(s.dir+"/etc/okproxy.service", "ExecStart="+s.dir+"/bin/true index.js --http-port 8080 --tls-port 9443 --key "+
		current+"/certs/server-key.pem --ca-dir "+current+"/ca --cert-bound-domains --http-host 127.0.0.1\n")
	s.write(s.dir+"/etc/caddy.service", "ExecStart="+s.dir+"/bin/true run\n")
	s.write(s.root+"/etc/caddy/Caddyfile", ":443 {\n    tls {\n        on_demand\n    }\n    reverse_proxy 127.0.0.1:8080\n}\n")
	s.write(s.root+"/caddy/certificates/ca/app.example.com/app.example.com.key", "private")
	s.change(func(st *state) {
		st.reload()
		for _, unit := range []string{"okproxy", "caddy"} {
			st.start(unit)
			st.Enabled[unit] = true
		}
		st.Clients["legacy:2"] = "app.example.com"
		st.UFWActive, st.UFWRules = true, []string{"allow 2222/tcp", "allow 80/tcp", "allow 443/tcp", "allow 9443/tcp"}
	})
	s.binaries("v1")
	s.write(s.local+"/server.okproxy", identity1)
	s.write(s.local+"/registry.json", "generation 1\n")
	s.use()
	return s
}

// use writes the settings of the server tests, changed by pairs.
func (s *sandbox) use(pairs ...string) {
	s.settings(with(with(liveSettings, "DIST", s.local+"/dist", "SERVER_IDENTITY", s.local+"/server.okproxy",
		"REGISTRY", s.local+"/registry.json", "LEGACY_DIR", s.root+"/var/lib/okproxy/current",
		"CADDY_DATA", s.root+"/caddy", "CADDYFILE", s.root+"/etc/caddy/Caddyfile"), pairs...))
}

// goClient connects a new client and uses it for the gate.
func (s *sandbox) goClient() {
	s.change(func(st *state) { st.Clients = map[string]string{"mac": "app.example.com"} })
	s.use("EXPECT_SESSIONS", "mac")
}

// serverAt brings a new host to a stage.
func serverAt(t *testing.T, stage string) *sandbox {
	t.Helper()
	s := newServer(t)
	for _, step := range []struct{ stage, action string }{{"side", "install"}, {"legacy", "cutover"}, {"proxy", "end-legacy"}, {"edge", "edge"}} {
		if step.stage == "proxy" {
			s.goClient()
		}
		s.ok(serverScript, step.action)
		s.expectStage(step.stage)
		if step.stage == stage {
			break
		}
	}
	s.forgetCalls()
	return s
}

func (s *sandbox) unitPath() string {
	return s.root + "/usr/local/lib/systemd/system/okproxy-go.service"
}

// expectStage checks everything that defines a stage: which units run, which
// start at boot, the arguments of the Go server, and that nothing temporary is left.
func (s *sandbox) expectStage(stage string) {
	s.Helper()
	st := s.state()
	active := map[string][]string{
		"node": {"okproxy", "caddy"}, "side": {"okproxy", "okproxy-go", "caddy"}, "legacy": {"okproxy-go", "caddy"},
		"proxy": {"okproxy-go", "caddy"}, "edge": {"okproxy-go"},
	}[stage]
	for _, unit := range []string{"okproxy", "okproxy-go", "caddy"} {
		want := slices.Contains(active, unit)
		if st.Active[unit] != want {
			s.Errorf("stage %s: %s active = %v", stage, unit, st.Active[unit])
		}
		if boot := want && !(stage == "side" && unit == "okproxy-go"); st.Enabled[unit] != boot {
			s.Errorf("stage %s: %s enabled = %v", stage, unit, st.Enabled[unit])
		}
	}
	s.nothingPending()
	if stage == "node" {
		return
	}
	unit := s.read(s.unitPath())
	s.contains(unit, "# stage: "+stage+"\n")
	// What runs must be what would run after a reboot.
	permanent := words(directive(unit, "ExecStart"))
	running := strings.Split(strings.ReplaceAll(strings.Join(st.Running["okproxy-go"], "\n"), ".okproxy.new", ".okproxy"), "\n")
	if permanent[0] != s.root+"/opt/okproxy-go/current/bin/okproxy" || !slices.Equal(running[1:], permanent[1:]) {
		s.Errorf("running   %q\npermanent %q", running, permanent)
	}
	a, _ := filepath.EvalSymlinks(running[0])
	b, _ := filepath.EvalSymlinks(permanent[0])
	if a == "" || a != b {
		s.Errorf("running binary %s, permanent %s", a, b)
	}
}

func (s *sandbox) nothingPending() {
	s.Helper()
	for _, path := range []string{
		"/run/okproxy-go-pending", "/run/systemd/system/okproxy-go.service", "/usr/local/lib/systemd/system/okproxy-go.service.new",
		"/opt/okproxy-go/current.new", "/opt/okproxy-go/deploy/new.okproxy", "/opt/okproxy-go/deploy/okproxy",
		"/var/lib/okproxy/server.okproxy.new", "/var/lib/okproxy/caddy-import",
	} {
		if s.exists(s.root + path) {
			s.Errorf("left behind: %s", path)
		}
	}
	for _, name := range []string{"new.okproxy", "okproxy"} {
		if s.exists(s.home + "/.okproxy-upload/" + name) {
			s.Errorf("left in the home directory: %s", name)
		}
	}
}

func (s *sandbox) deployed() {
	s.Helper()
	s.waitFor("deployment", func(st state) bool { return !st.Active["okproxy-go-deploy"] })
}

func (s *sandbox) deployLog() string {
	s.Helper()
	return s.read(s.root + "/opt/okproxy-go/deploy.log")
}

func TestServerInstall(t *testing.T) {
	s := newServer(t)
	before := s.read(s.root + "/etc/caddy/Caddyfile")
	out := s.ok(serverScript, "install")
	s.contains(out, "The live system was not touched", "RESULT: ok")
	s.expectStage("side")
	args := strings.Join(s.state().Running["okproxy-go"], " ")
	s.contains(args, "--tls-addr 127.0.0.1:9444", "--http-addr 127.0.0.1:8081", "--behind-proxy",
		"--legacy-dir "+s.root+"/var/lib/okproxy/current", "--legacy-handover app.example.com")
	s.lacks(s.calls(), "stop okproxy\n", "stop caddy", "reload caddy", "ufw", "enable okproxy-go")
	if s.read(s.root+"/etc/caddy/Caddyfile") != before {
		t.Error("the Caddyfile changed")
	}
	for path, mode := range map[string]os.FileMode{"server.okproxy": 0o600, "registry.json": 0o644} {
		info, err := os.Stat(s.root + "/var/lib/okproxy/" + path)
		s.must(err)
		if info.Mode().Perm() != mode {
			t.Errorf("%s has mode %v", path, info.Mode())
		}
	}
	s.contains(s.calls(), "install -m 600 -o okproxy -g okproxy")

	// Again, with a new binary and nothing else.
	s.binaries("v2")
	s.contains(s.ok(serverScript, "install"), "The server identity is unchanged", "The registry is unchanged")
	s.expectStage("side")
}

func TestServerInstallOnEmptyHost(t *testing.T) {
	s := newServer(t)
	s.must(os.RemoveAll(s.dir + "/etc"))
	s.must(os.RemoveAll(s.root + "/var"))
	s.change(func(st *state) {
		st.Active, st.Enabled, st.Clients = map[string]bool{}, map[string]bool{}, map[string]string{}
	})
	s.ok(serverScript, "install")
	s.contains(s.calls(), "useradd --system")
	s.contains(s.ok(serverScript, "cutover"), "There is no Node server here")
	st := s.state()
	if !st.Active["okproxy-go"] || !st.Enabled["okproxy-go"] {
		t.Error("the server is not live")
	}
	s.contains(s.read(s.unitPath()), "# stage: proxy")
	s.lacks(strings.Join(st.Running["okproxy-go"], " "), "--legacy")

	// The first client, then HTTPS without Caddy.
	s.goClient()
	s.ok(serverScript, "edge")
	s.contains(s.read(s.unitPath()), "# stage: edge")
	s.fails("Caddy is not installed", serverScript, "rollback")
	if !s.state().Active["okproxy-go"] {
		t.Error("the server stopped")
	}
}

func TestServerInstallRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		prepare func(*sandbox)
		want    string
	}{
		"damaged identity":     {func(s *sandbox) { s.write(s.local+"/server.okproxy", "damaged") }, "the server identity is damaged"},
		"client identity":      {func(s *sandbox) { s.write(s.local+"/server.okproxy", "  role   client\n") }, "not a server identity"},
		"expired identity":     {func(s *sandbox) { s.write(s.local+"/server.okproxy", identity1+"  expires  2020  EXPIRED\n") }, "has expired"},
		"damaged registry":     {func(s *sandbox) { s.write(s.local+"/registry.json", "damaged") }, "the registry is damaged"},
		"not a registry":       {func(s *sandbox) { s.write(s.local+"/registry.json", identity1) }, "this is not a registry"},
		"no identity anywhere": {func(s *sandbox) { os.Remove(s.local + "/server.okproxy") }, "SERVER_IDENTITY is not set"},
		"incomplete old files": {func(s *sandbox) { os.Remove(s.root + "/var/lib/okproxy/current/ca/crl.txt") }, "crl.txt is missing"},
		"damaged upload":       {func(s *sandbox) { s.fault("truncate upload", 1) }, "the upload is damaged"},
		"wrong checksum":       {func(s *sandbox) { s.write(s.local+"/dist/okproxy-linux-amd64", "x") }, "does not match SHA256SUMS"},
		"no build":             {func(s *sandbox) { os.RemoveAll(s.local + "/dist") }, "run scripts/build-go.sh"},
		"wrong processor":      {func(s *sandbox) { s.fault("okproxy version", -1) }, "does not run on this machine"},
		"server not healthy":   {func(s *sandbox) { s.fault("unhealthy", -1) }, "the server is not healthy"},
		"bad domain":           {func(s *sandbox) { s.use("LIVE_DOMAINS", "app.example.com;reboot") }, "bad domain in LIVE_DOMAINS"},
		"line break":           {func(s *sandbox) { s.use("ACME_CONTACT", "a\nExecStartPre=/bin/evil") }, "control character"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newServer(t)
			c.prepare(s)
			s.fails(c.want, serverScript, "install")
			s.expectStage("node")
			if s.exists(s.unitPath()) {
				t.Error("a unit was installed")
			}
		})
	}
}

func TestServerCutover(t *testing.T) {
	s := serverAt(t, "side")
	out := s.ok(serverScript, "cutover")
	s.contains(out, "The gate is passed", "RESULT: ok")
	s.expectStage("legacy")
	args := strings.Join(s.state().Running["okproxy-go"], " ")
	s.contains(args, "--tls-addr :9443", "--http-addr 127.0.0.1:8080", "--behind-proxy", "--legacy-dir", "--legacy-handover app.example.com")
	s.lacks(s.calls(), "caddy\nsystemctl stop", "stop caddy", "reload caddy", "ufw allow")
	s.contains(s.read(s.unitPath()), "Conflicts=okproxy.service\n")

	s.fails("this action needs: side", serverScript, "cutover")
	s.fails("use update", serverScript, "install")
	s.expectStage("legacy")
}

// Every step at which a cutover can break must end with the Node server live.
func TestServerCutoverReturnsToNode(t *testing.T) {
	for name, c := range map[string]struct {
		fault string
		times int
		want  string
	}{
		"Node does not stop":           {"systemctl stop okproxy", 1, "okproxy did not stop"},
		"test instance does not stop":  {"systemctl stop okproxy-go", 1, "okproxy-go did not stop"},
		"systemd refuses the unit":     {"systemctl start okproxy-go", 1, "okproxy-go did not start"},
		"reload fails":                 {"systemctl daemon-reload", 0, ""},
		"old client does not return":   {"no session legacy:2", -1, "not all expected sessions came back"},
		"target answers 502":           {"the new state answers 502", -1, "not all domains work"},
		"server is not healthy":        {"unhealthy", 0, ""},
		"deployment process is killed": {"kill the deployment", 1, "Returning to"},
		"Node starts at second try":    {"no session legacy:2", -1, "The old state is back"},
		"the release is not kept":      {"mv -fT", 1, "The old state is back"},
		"the unit is not kept":         {"mv -f unit", 1, "The old state is back"},
	} {
		t.Run(name, func(t *testing.T) {
			s := serverAt(t, "side")
			unit := s.read(s.unitPath())
			switch name {
			case "the unit is not kept":
				c.fault = "mv -f " + s.unitPath() + ".new"
			case "reload fails":
				// The first reload belongs to the deployment unit itself.
				c.fault, c.times, c.want = "systemctl daemon-reload", 1, "mock fault"
			case "server is not healthy":
				c.fault, c.times, c.want = "okproxy status --status-file "+s.root+"/run/okproxy/status.json --wait 90s", -1, "not all expected"
			case "Node starts at second try":
				s.fault("systemctl start okproxy", 1)
			}
			s.fault(c.fault, c.times)
			s.fails(c.want, serverScript, "cutover")
			s.change(func(st *state) { st.Faults = map[string]int{} })
			s.expectStage("side")
			if s.read(s.unitPath()) != unit {
				t.Error("the permanent unit changed")
			}
			// Nothing stands in the way of the next try.
			s.ok(serverScript, "cutover")
			s.expectStage("legacy")
		})
	}
}

func TestServerCutoverSessionLostAfterGate(t *testing.T) {
	s := serverAt(t, "side")
	s.fault("okproxy status --status-file "+s.root+"/run/okproxy/status.json --wait 15s", -1)
	s.fails("did not stay connected", serverScript, "cutover")
	s.expectStage("side")
}

func TestServerCutoverChecksFirst(t *testing.T) {
	node := func(s *sandbox, old, new string) {
		path := s.dir + "/etc/okproxy.service"
		s.write(path, strings.Replace(s.read(path), old, new, 1))
	}
	for name, c := range map[string]struct {
		prepare func(*sandbox)
		want    string
	}{
		"classic mode":     {func(s *sandbox) { node(s, "--cert-bound-domains ", "") }, "without --cert-bound-domains"},
		"other key":        {func(s *sandbox) { node(s, "/current/certs", "/other/certs") }, "set LEGACY_DIR"},
		"Node is down":     {func(s *sandbox) { s.change(func(st *state) { st.Active["okproxy"] = false }) }, "is not running"},
		"no domains":       {func(s *sandbox) { s.use("LIVE_DOMAINS", "") }, "set LIVE_DOMAINS and EXPECT_SESSIONS"},
		"no sessions":      {func(s *sandbox) { s.use("EXPECT_SESSIONS", "") }, "set LIVE_DOMAINS and EXPECT_SESSIONS"},
		"already broken":   {func(s *sandbox) { s.fault("node is broken", -1) }, "nothing was changed"},
		"side is not well": {func(s *sandbox) { s.fault("unhealthy", -1) }, "run install again"},
		"blocked port": {func(s *sandbox) {
			s.change(func(st *state) { st.UFWRules = []string{"allow 2222/tcp", "deny from 10.0.0.0/8"} })
		}, "deny or reject rules"},
	} {
		t.Run(name, func(t *testing.T) {
			s := serverAt(t, "side")
			c.prepare(s)
			s.fails(c.want, serverScript, "cutover")
			s.lacks(s.calls(), "systemctl stop", "ufw allow")
			if st := s.state(); name != "Node is down" && !st.Active["okproxy"] {
				t.Error("Node was stopped")
			}
			s.nothingPending()
		})
	}
	t.Run("not installed", func(t *testing.T) {
		s := newServer(t)
		s.fails("Run install first", serverScript, "cutover")
		s.expectStage("node")
	})
}

// The connection dies while the server waits for the clients.
func TestServerCutoverSurvivesLostConnection(t *testing.T) {
	for name, stage := range map[string]string{"success": "legacy", "failure": "side"} {
		t.Run(name, func(t *testing.T) {
			s := serverAt(t, "side")
			os.Remove(s.dir + "/in-gate")
			s.fault("lose ssh", 1)
			s.fault("wait for the loss of ssh", -1)
			if name == "failure" {
				s.fault("the new state answers 502", -1)
			}
			out, code := s.run(serverScript, "cutover")
			if code != 255 {
				t.Errorf("exit code %d", code)
			}
			s.contains(out, "The SSH connection was lost", "status")
			s.deployed()
			s.change(func(st *state) { st.Faults = map[string]int{} })
			s.expectStage(stage)
			result := map[string]string{"success": "RESULT: ok", "failure": "RESULT: failed"}[name]
			s.contains(s.ok(serverScript, "status"), result, "Stage:   "+stage)
		})
	}
}

// /run is empty after a reboot, and only the Node server is enabled.
func TestServerRebootDuringCutover(t *testing.T) {
	s := serverAt(t, "side")
	s.fault("reboot", 1)
	s.fails("", serverScript, "cutover")
	st := s.state()
	if !st.Active["okproxy"] || !st.Active["caddy"] || st.Active["okproxy-go"] {
		t.Errorf("after the reboot: %v", st.Active)
	}
	s.ok(serverScript, "install")
	s.ok(serverScript, "cutover")
	s.expectStage("legacy")
}

func TestServerRecoveryFails(t *testing.T) {
	s := serverAt(t, "side")
	s.fault("no session legacy:2", -1)
	s.fault("systemctl start okproxy", -1)
	s.fails("MANUAL ACTION NEEDED: these units do not start: okproxy", serverScript, "cutover")
}

func TestServerEnableFails(t *testing.T) {
	s := serverAt(t, "side")
	s.fault("systemctl enable okproxy-go", 1)
	s.fails("the new state runs, but okproxy-go is not enabled", serverScript, "cutover")
	if st := s.state(); !st.Active["okproxy-go"] || !st.Enabled["okproxy"] {
		t.Error("the live server was stopped, or nothing starts at boot")
	}
}

func TestServerRollback(t *testing.T) {
	for stage, before := range map[string]string{"edge": "proxy", "proxy": "legacy"} {
		t.Run(stage, func(t *testing.T) {
			s := serverAt(t, stage)
			s.ok(serverScript, "rollback")
			s.expectStage(before)
		})
	}
	t.Run("legacy", func(t *testing.T) {
		s := serverAt(t, "legacy")
		// It must also work when the clients are gone.
		s.change(func(st *state) { st.Clients = map[string]string{} })
		s.contains(s.ok(serverScript, "rollback"), "Now active: okproxy")
		s.expectStage("node")
		s.contains(s.read(s.unitPath()), "# stage: side")
		s.fails("run install again", serverScript, "cutover")
		s.expectStage("node")
		s.fails("nothing to go back to", serverScript, "rollback")
		s.change(func(st *state) { st.Clients["legacy:2"] = "app.example.com" })
		s.ok(serverScript, "install")
		s.ok(serverScript, "cutover")
		s.expectStage("legacy")
	})
	t.Run("a Go client would be cut off", func(t *testing.T) {
		s := serverAt(t, "legacy")
		s.change(func(st *state) { st.Clients = map[string]string{"mac": "app.example.com"} })
		s.contains(s.ok(serverScript, "rollback"), " mac: app.example.com", "cannot connect to the Node server")
	})
	t.Run("Node does not start", func(t *testing.T) {
		s := serverAt(t, "legacy")
		s.fault("systemctl start okproxy", -1)
		s.fails("okproxy did not start", serverScript, "rollback")
		s.change(func(st *state) { st.Faults = map[string]int{} })
		s.expectStage("legacy")
	})
	t.Run("Node does not answer", func(t *testing.T) {
		s := serverAt(t, "legacy")
		s.fault("node is broken", -1)
		s.fails("nothing answers on port 8080", serverScript, "rollback")
		s.change(func(st *state) { st.Faults = map[string]int{} })
		s.expectStage("legacy")
	})
	t.Run("on the server without SSH", func(t *testing.T) {
		s := serverAt(t, "legacy")
		cmd := exec.Command("bash", s.root+"/opt/okproxy-go/deploy/server-remote-go.sh", "rollback")
		cmd.Env = s.env
		if out, code := s.finish(cmd); code != 0 {
			t.Fatal(out)
		}
		s.expectStage("node")
	})
}

func TestServerUpdate(t *testing.T) {
	for _, stage := range []string{"legacy", "proxy", "edge"} {
		t.Run(stage, func(t *testing.T) {
			s := serverAt(t, stage)
			old, err := os.Readlink(s.root + "/opt/okproxy-go/current")
			s.must(err)
			s.binaries("v2")
			s.write(s.local+"/server.okproxy", identity2)
			s.write(s.local+"/registry.json", "generation 2\n")
			s.ok(serverScript, "update")
			s.expectStage(stage)
			release, _ := os.Readlink(s.root + "/opt/okproxy-go/current")
			s.contains(release, "/releases/v2-")
			if s.read(s.root+"/var/lib/okproxy/server.okproxy") != identity2 || s.read(s.root+"/var/lib/okproxy/registry.json") != "generation 2\n" {
				t.Error("the identity or the registry is old")
			}

			s.ok(serverScript, "update", "--previous")
			s.expectStage(stage)
			if now, _ := os.Readlink(s.root + "/opt/okproxy-go/current"); now != old {
				t.Errorf("current is %s, want %s", now, old)
			}
			s.contains(s.read(s.root+"/var/lib/okproxy/registry.json"), "generation 2")
		})
	}
	t.Run("keeps two releases", func(t *testing.T) {
		s := serverAt(t, "legacy")
		for _, v := range []string{"v2", "v3", "v4", "v4"} {
			s.binaries(v)
			s.ok(serverScript, "update")
		}
		dirs, _ := filepath.Glob(s.root + "/opt/okproxy-go/releases/*")
		if len(dirs) != 2 || !strings.Contains(dirs[0], "v3-") || !strings.Contains(dirs[1], "v4-") {
			t.Errorf("releases: %v", dirs)
		}
	})
}

func TestServerUpdateReturns(t *testing.T) {
	for name, fault := range map[string]string{
		"client does not return": "wait", "target broken": "the new state answers 502", "killed": "kill the deployment",
	} {
		t.Run(name, func(t *testing.T) {
			s := serverAt(t, "legacy")
			old, _ := os.Readlink(s.root + "/opt/okproxy-go/current")
			s.binaries("v2")
			s.write(s.local+"/server.okproxy", identity2)
			times := 1
			if fault == "wait" {
				fault = "okproxy status --status-file " + s.root + "/run/okproxy/status.json --wait 90s"
			} else if name == "target broken" {
				times = -1
			}
			s.fault(fault, times)
			s.fails("The old state is back", serverScript, "update")
			s.change(func(st *state) { st.Faults = map[string]int{} })
			s.expectStage("legacy")
			if now, _ := os.Readlink(s.root + "/opt/okproxy-go/current"); now != old {
				t.Errorf("current is %s, want %s", now, old)
			}
			if s.read(s.root+"/var/lib/okproxy/server.okproxy") != identity1 {
				t.Error("the identity changed")
			}
		})
	}
	t.Run("reboot", func(t *testing.T) {
		s := serverAt(t, "legacy")
		s.binaries("v2")
		s.fault("reboot", 1)
		s.fails("", serverScript, "update")
		s.contains(strings.Join(s.state().Running["okproxy-go"], " "), "/current/bin/okproxy", ":9443")
		release, _ := os.Readlink(s.root + "/opt/okproxy-go/current")
		s.contains(release, "/v1-")
	})
	t.Run("client is away before", func(t *testing.T) {
		s := serverAt(t, "legacy")
		s.fault("no session legacy:2", -1)
		s.fails("nothing was changed", serverScript, "update")
		s.lacks(s.calls(), "systemctl stop")
	})
}

func TestServerRegistry(t *testing.T) {
	s := serverAt(t, "legacy")
	path := s.root + "/var/lib/okproxy/registry.json"
	s.write(s.local+"/registry.json", "generation 5\n")
	s.contains(s.ok(serverScript, "registry"), "The server uses generation 5 now")
	s.lacks(s.calls(), "systemctl stop", "systemctl start okproxy-go\n", "uname")

	s.contains(s.ok(serverScript, "registry"), "The registry is unchanged")
	s.write(s.local+"/registry.json", "generation 4\n")
	s.fails("the server has registry generation 5, this file has 4", serverScript, "registry")
	s.write(s.local+"/registry.json", "generation 5\nother content\n")
	s.fails("the server has registry generation 5, this file has 5", serverScript, "registry")
	s.write(s.local+"/registry.json", "damaged")
	s.fails("the registry is damaged", serverScript, "registry")
	if got := s.read(path); got != "generation 5\n" {
		t.Errorf("registry: %q", got)
	}

	s.write(s.local+"/registry.json", "generation 6\n")
	s.fault("old generation", -1)
	s.fails("the previous file is back", serverScript, "registry")
	if got := s.read(path); got != "generation 5\n" {
		t.Errorf("registry: %q", got)
	}
	s.change(func(st *state) { st.Faults = map[string]int{} })
	s.expectStage("legacy")
}

func TestServerEndLegacy(t *testing.T) {
	s := serverAt(t, "legacy")
	s.fails("would be cut off", serverScript, "end-legacy")
	s.change(func(st *state) { st.Clients["mac"] = "app.example.com" })
	s.use("EXPECT_SESSIONS", "mac")
	s.fails("session legacy:2", serverScript, "end-legacy") // still connected
	s.expectStage("legacy")

	s.goClient()
	s.fault("okproxy status --status-file "+s.root+"/run/okproxy/status.json --wait 90s", -1)
	s.fails("The old state is back", serverScript, "end-legacy")
	s.change(func(st *state) { st.Faults = map[string]int{} })
	s.expectStage("legacy")

	s.ok(serverScript, "end-legacy")
	s.expectStage("proxy")
	s.lacks(strings.Join(s.state().Running["okproxy-go"], " "), "--legacy")
}

func TestServerEdge(t *testing.T) {
	s := serverAt(t, "proxy")
	caddy := s.snapshot(s.root + "/caddy")
	s.use("EXPECT_SESSIONS", "mac", "ACME_CONTACT", `o'wner+100%$HOME "x"@example.com`)
	s.ok(serverScript, "edge")
	s.expectStage("edge")
	st := s.state()
	s.contains(strings.Join(st.Running["okproxy-go"], " "), "--edge --edge-http-addr :80 --edge-https-addr :443", "--accept-tos",
		`--acme-contact o'wner+100%$HOME "x"@example.com`)
	s.lacks(strings.Join(st.Running["okproxy-go"], " "), "--http-addr", "--import-caddy", "--legacy")
	s.contains(s.read(s.unitPath()), "AmbientCapabilities=CAP_NET_BIND_SERVICE", "Conflicts=okproxy.service caddy.service",
		"ReadWritePaths="+s.root+"/var/lib/okproxy/acme")
	if st.Imported == "" {
		t.Error("no certificates were imported")
	}
	if s.snapshot(s.root+"/caddy") != caddy {
		t.Error("the data of Caddy changed")
	}
}

func TestServerEdgeReturnsToCaddy(t *testing.T) {
	for name, fault := range map[string]string{
		"Caddy does not stop": "systemctl stop caddy", "server does not start": "systemctl start okproxy-go",
		"HTTPS broken": "the new state answers 502", "client does not return": "wait", "killed": "kill the deployment",
	} {
		t.Run(name, func(t *testing.T) {
			s := serverAt(t, "proxy")
			times := 1
			if fault == "wait" {
				fault = "okproxy status --status-file " + s.root + "/run/okproxy/status.json --wait 90s"
			} else if name == "HTTPS broken" {
				times = -1
			}
			s.fault(fault, times)
			s.fails("The old state is back", serverScript, "edge")
			s.change(func(st *state) { st.Faults = map[string]int{} })
			s.expectStage("proxy")
			s.ok(serverScript, "edge")
			s.expectStage("edge")
		})
	}
}

func TestServerEdgeChecksFirst(t *testing.T) {
	for name, c := range map[string]struct {
		prepare func(*sandbox)
		want    string
	}{
		"terms":           {func(s *sandbox) { s.use("EXPECT_SESSIONS", "mac", "ACCEPT_TOS", "") }, "ACCEPT_TOS=yes"},
		"import fails":    {func(s *sandbox) { s.fault("okproxy server", 1) }, "cannot be imported"},
		"no certificates": {func(s *sandbox) { os.RemoveAll(s.root + "/caddy") }, "RESULT: failed"},
		"other domain only": {func(s *sandbox) {
			s.must(os.Rename(s.root+"/caddy/certificates/ca/app.example.com", s.root+"/caddy/certificates/ca/b.example.com"))
		}, "no certificate for app.example.com"},
		"no Caddyfile":     {func(s *sandbox) { os.Remove(s.root + "/etc/caddy/Caddyfile") }, "cannot see what else Caddy serves"},
		"other Caddy site": {func(s *sandbox) { s.write(s.root+"/etc/caddy/Caddyfile", "blog.example.com {\n\troot * /srv\n}\n") }, "root * /srv"},
	} {
		t.Run(name, func(t *testing.T) {
			s := serverAt(t, "proxy")
			c.prepare(s)
			s.fails(c.want, serverScript, "edge")
			s.lacks(s.calls(), "systemctl stop")
			s.expectStage("proxy")
		})
	}
	t.Run("legacy mode is on", func(t *testing.T) {
		s := serverAt(t, "legacy")
		s.fails("End the legacy mode first", serverScript, "edge")
		s.expectStage("legacy")
	})
}

func TestServerFirewall(t *testing.T) {
	order := func(s *sandbox) (calls []string) {
		for line := range strings.Lines(s.calls()) {
			if strings.HasPrefix(line, "ufw ") && !strings.HasPrefix(line, "ufw show") {
				calls = append(calls, strings.TrimSpace(line))
			}
		}
		return calls
	}
	fresh := func(t *testing.T, rules ...string) *sandbox {
		s := newServer(t)
		s.change(func(st *state) { st.UFWActive, st.UFWRules = false, rules })
		return s
	}
	t.Run("order", func(t *testing.T) {
		s := fresh(t)
		s.ok(serverScript, "firewall")
		// SSH listens on 2222; sshd also has 22 in its settings, but not open.
		want := []string{"ufw allow 2222/tcp", "ufw allow 80/tcp", "ufw allow 443/tcp", "ufw allow 9443/tcp",
			"ufw default allow outgoing", "ufw default deny incoming", "ufw --force enable"}
		if got := order(s); !slices.Equal(got, want) {
			t.Errorf("got %q", got)
		}
	})
	t.Run("SSH_PORT wins", func(t *testing.T) {
		s := fresh(t)
		s.use("SSH_PORT", "2022")
		s.ok(serverScript, "firewall")
		s.contains(s.calls(), "ufw allow 2022/tcp", "ssh -T -p 2022 deploy@", "scp -q -P 2022 ")
	})
	for name, c := range map[string]struct {
		prepare func(*sandbox)
		want    string
	}{
		"deny rule":        {func(s *sandbox) { s.change(func(st *state) { st.UFWRules = []string{"deny 22/tcp"} }) }, "deny or reject"},
		"reject range":     {func(s *sandbox) { s.change(func(st *state) { st.UFWRules = []string{"reject 20:30/tcp"} }) }, "deny or reject"},
		"unknown SSH port": {func(s *sandbox) { s.fault("sshd", -1) }, "set SSH_PORT"},
		"unreadable rules": {func(s *sandbox) { s.fault("ufw show", -1) }, "cannot read the UFW rules"},
		"allow is lost":    {func(s *sandbox) { s.fault("ufw forgets", -1) }, "it was not enabled"},
	} {
		t.Run(name, func(t *testing.T) {
			s := fresh(t)
			c.prepare(s)
			s.fails(c.want, serverScript, "firewall")
			s.lacks(s.calls(), "ufw default", "enable\n")
		})
	}
	t.Run("cutover opens a missing port", func(t *testing.T) {
		s := serverAt(t, "side")
		s.change(func(st *state) { st.UFWRules = []string{"allow 2222/tcp"} })
		s.ok(serverScript, "cutover")
		if got := order(s); !slices.Equal(got, []string{"ufw status", "ufw allow 9443/tcp"}) {
			t.Errorf("got %q", got)
		}
	})
}

func TestServerDryRun(t *testing.T) {
	for stage, actions := range map[string][]string{
		"side": {"install", "cutover"}, "legacy": {"update", "registry", "rollback"}, "proxy": {"edge", "rollback"}, "edge": {"update", "rollback"},
	} {
		for _, action := range actions {
			t.Run(action+" at "+stage, func(t *testing.T) {
				s := serverAt(t, stage)
				s.binaries("v9")
				s.write(s.local+"/registry.json", "generation 9\n")
				before, units := s.snapshot(s.root), pretty(s.state())
				out := s.ok(serverScript, action, "--dry-run")
				s.contains(out, "Dry run")
				if action != "registry" {
					s.contains(out, "would run: ctl", "would write")
				}
				if after := s.snapshot(s.root); after != before {
					t.Errorf("files changed:\n%s\n---\n%s", before, after)
				}
				if pretty(s.state()) != units {
					t.Error("units changed")
				}
				s.nothingPending()
			})
		}
	}
	t.Run("first install", func(t *testing.T) {
		s := newServer(t)
		before := s.snapshot(s.root)
		s.contains(s.ok(serverScript, "install", "--dry-run"), "127.0.0.1:9444")
		if s.snapshot(s.root) != before {
			t.Error("files changed")
		}
	})
}

func TestServerOneDeploymentAtATime(t *testing.T) {
	s := serverAt(t, "legacy")
	s.change(func(st *state) { st.Active["okproxy-go-deploy"] = true })
	for _, action := range []string{"update", "rollback", "registry"} {
		s.fails("another deployment is running", serverScript, action)
	}
	s.contains(s.ok(serverScript, "status"), "A deployment is running now")
	s.change(func(st *state) { st.Active["okproxy-go-deploy"] = false })
	s.expectStage("legacy")
}

func TestServerStatus(t *testing.T) {
	s := newServer(t)
	s.contains(s.ok(serverScript, "status"), "Unit:    okproxy active, at boot enabled", "none")
	s.ok(serverScript, "install")
	s.ok(serverScript, "cutover")
	before := s.snapshot(s.root)
	s.contains(s.ok(serverScript, "status"), "Stage:   legacy", "Release: v1-", "session legacy:2", "RESULT: ok")
	if s.snapshot(s.root) != before {
		t.Error("status changed files")
	}
}

func TestServerArguments(t *testing.T) {
	s := newServer(t)
	for want, args := range map[string][]string{
		"usage:": {}, "usage: ": {"explode"}, "unknown option: --force": {"install", "--force"},
		"too many arguments": {"install", "a@b", "c@d"}, "--previous belongs to update": {"install", "--previous"},
		"bad host": {"status", "a@b;reboot"}, "unknown option: -oProxyCommand=x": {"status", "-oProxyCommand=x"},
	} {
		s.fails(want, serverScript, args...)
	}
	s.use("DEPLOY_HOST", "")
	s.fails("no host", serverScript, "status")
	s.use("SSH_PORT", "22 -oX")
	s.fails("SSH_PORT must be a number", serverScript, "status")
	if calls := s.calls(); calls != "" {
		t.Errorf("calls: %s", calls)
	}
	s.use("DEPLOY_HOST", "")
	s.ok(serverScript, "status", "other@host.example.com")
	s.contains(s.calls(), "ssh -T other@host.example.com sh -c")
	os.Remove(s.config)
	s.fails("copy .deploy.server-go.example", serverScript, "status")
}

func TestServerNoValueInRemoteCommands(t *testing.T) {
	s := newServer(t)
	s.use("ACME_CONTACT", `$(touch pwned) 'a' "b" \c`)
	s.ok(serverScript, "install")
	for line := range strings.Lines(s.calls()) {
		if strings.HasPrefix(line, "ssh ") {
			s.lacks(line, "pwned", "example.com/", s.root)
		}
	}
	filepath.Walk(s.dir, func(path string, _ os.FileInfo, _ error) error {
		if filepath.Base(path) == "pwned" {
			t.Error("a setting was executed")
		}
		return nil
	})
}
