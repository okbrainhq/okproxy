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
		"/run/okproxy-go-pending", "/opt/okproxy-go/pending.state", "/opt/okproxy-go/rollback-backup",
		"/run/systemd/system/okproxy-go.service", "/usr/local/lib/systemd/system/okproxy-go.service.new",
		"/opt/okproxy-go/current.new", "/opt/okproxy-go/deploy/new.okproxy", "/opt/okproxy-go/deploy/okproxy",
		"/opt/okproxy-go/deploy/new-registry.json", "/var/lib/okproxy/server.okproxy.new",
		"/var/lib/okproxy/registry.json.new", "/var/lib/okproxy/caddy-import",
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
		"damaged identity":     {func(s *sandbox) { s.write(s.local+"/server.okproxy", "damaged") }, "cannot inspect the server identity"},
		"client identity":      {func(s *sandbox) { s.write(s.local+"/server.okproxy", "  role   client\n") }, "not a server identity"},
		"expired identity":     {func(s *sandbox) { s.write(s.local+"/server.okproxy", identity1+"  expires  2020  EXPIRED\n") }, "has expired"},
		"damaged registry":     {func(s *sandbox) { s.write(s.local+"/registry.json", "damaged") }, "cannot inspect the registry"},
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
	unit := s.read(s.unitPath())
	s.fault("systemctl enable okproxy-go", 1)
	s.fails("failed to enable okproxy-go", serverScript, "cutover")
	// B2: enable failure inside keep must roll back cleanly to the prior stage.
	s.expectStage("side")
	if s.read(s.unitPath()) != unit {
		t.Error("the permanent unit was not restored after enable failure")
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
			// M2: even when the local CA has a newer pending registry, update must NOT publish it.
			s.write(s.local+"/registry.json", "generation 2\n")
			s.ok(serverScript, "update")
			s.expectStage(stage)
			release, _ := os.Readlink(s.root + "/opt/okproxy-go/current")
			s.contains(release, "/releases/v2-")
			if s.read(s.root+"/var/lib/okproxy/server.okproxy") != identity2 {
				t.Error("the identity was not updated")
			}
			if got := s.read(s.root + "/var/lib/okproxy/registry.json"); got != "generation 1\n" {
				t.Errorf("update touched registry: got %q, want generation 1", got)
			}

			// Explicit registry publication updates it separately.
			s.ok(serverScript, "registry")
			if got := s.read(s.root + "/var/lib/okproxy/registry.json"); got != "generation 2\n" {
				t.Errorf("registry: got %q, want generation 2", got)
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
	s.fails("cannot inspect the registry", serverScript, "registry")
	if got := s.read(path); got != "generation 5\n" {
		t.Errorf("registry: %q", got)
	}

	// B1: an unrelated legacy health error must NOT fail a healthy registry update or downgrade it.
	s.write(s.local+"/registry.json", "generation 6\n")
	s.fault("legacy unhealthy", -1)
	out := s.ok(serverScript, "registry")
	s.contains(out, "The server uses generation 6 now", "unrelated legacy health fault")
	if got := s.read(path); got != "generation 6\n" {
		t.Errorf("registry: %q", got)
	}
	s.change(func(st *state) { st.Faults = map[string]int{} })

	// B1: if confirmation times out or registry is unhealthy, NEVER downgrade registry.json on disk.
	s.write(s.local+"/registry.json", "generation 7\n")
	s.fault("old generation", -1)
	s.fails("was kept on disk", serverScript, "registry")
	if got := s.read(path); got != "generation 7\n" {
		t.Errorf("registry was downgraded to %q, must preserve generation 7", got)
	}
	s.change(func(st *state) { st.Faults = map[string]int{} })

	// Re-uploading the identical generation 7 confirms cleanly without ever moving an old file back.
	s.contains(s.ok(serverScript, "registry"), "The registry is unchanged", "The server uses generation 7 now")
	if got := s.read(path); got != "generation 7\n" {
		t.Errorf("registry: %q", got)
	}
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

// newFreshHost creates a completely clean Linux host with no Node, Caddy or prior okproxy state.
func newFreshHost(t *testing.T) *sandbox {
	t.Helper()
	s := newSandbox(t)
	s.binaries("v1")
	s.write(s.local+"/server.okproxy", identity1)
	s.write(s.local+"/registry.json", "generation 1\n")
	s.useFresh()
	return s
}

func (s *sandbox) useFresh(pairs ...string) {
	s.settings(with(map[string]string{
		"DIST":            s.local + "/dist",
		"SERVER_IDENTITY": s.local + "/server.okproxy",
		"REGISTRY":        s.local + "/registry.json",
		"ACCEPT_TOS":      "yes",
		"ACME_CONTACT":    "ops@new.example.com",
		"LIVE_DOMAINS":    "",
		"EXPECT_SESSIONS": "",
	}, pairs...))
}

func TestServerFreshInstallAndLifecycle(t *testing.T) {
	for _, mode := range []string{"local", "ssh"} {
		t.Run(mode, func(t *testing.T) {
			s := newFreshHost(t)
			targetArgs := func(action string, extra ...string) []string {
				args := []string{action}
				if mode == "local" {
					args = append(args, "--local")
				} else {
					args = append(args, "deploy@new-server.example.com")
				}
				return append(args, extra...)
			}

			// Dry-run changes nothing on the fresh host and does not claim live.
			before := s.snapshot(s.root)
			dryOut := s.ok(serverScript, targetArgs("fresh", "--dry-run")...)
			s.contains(dryOut, "Dry run", "Dry run complete: no changes were made", "--edge", "--accept-tos")
			s.lacks(dryOut, "is live")
			if s.snapshot(s.root) != before {
				t.Error("fresh --dry-run changed files")
			}

			// Real fresh install directly to native Go edge (no Node/Caddy, 0 clients connected).
			s.forgetCalls()
			out := s.ok(serverScript, targetArgs("fresh")...)
			s.contains(out, "The Go edge server is live on ports 80, 443 and 9443", "RESULT: ok")
			if mode == "local" {
				s.lacks(s.calls(), "ssh ", "scp ")
			} else {
				s.contains(s.calls(), "ssh -T deploy@new-server.example.com")
			}
			s.nothingPending()
			st := s.state()
			if !st.Active["okproxy-go"] || !st.Enabled["okproxy-go"] {
				t.Fatalf("fresh server not active/enabled: active=%v enabled=%v", st.Active, st.Enabled)
			}
			args := strings.Join(st.Running["okproxy-go"], " ")
			s.contains(args, "--edge", "--edge-http-addr :80", "--edge-https-addr :443", "--tls-addr :9443",
				"--accept-tos", "--acme-contact ops@new.example.com",
				"--identity "+s.root+"/var/lib/okproxy/server.okproxy",
				"--registry "+s.root+"/var/lib/okproxy/registry.json")
			s.lacks(args, "--legacy", "--behind-proxy", "--http-addr", ".new")
			unitText := s.read(s.unitPath())
			s.contains(unitText, "# stage: edge\n", "AmbientCapabilities=CAP_NET_BIND_SERVICE")
			s.lacks(unitText, "okproxy.service", "caddy.service")
			for path, wantMode := range map[string]os.FileMode{"server.okproxy": 0o600, "registry.json": 0o644} {
				info, err := os.Stat(s.root + "/var/lib/okproxy/" + path)
				s.must(err)
				if info.Mode().Perm() != wantMode {
					t.Errorf("%s mode %v, want %v", path, info.Mode(), wantMode)
				}
			}

			// Status works without legacy units.
			stOut := s.ok(serverScript, targetArgs("status")...)
			s.contains(stOut, "Stage:   edge", "Release: v1-", "generation 1", "registry healthy")
			s.lacks(stOut, "Unit:    okproxy ", "Unit:    caddy ")

			// Bootstrap update (before any client connects): updates binary & identity, NEVER touches registry (M2).
			s.binaries("v2")
			s.write(s.local+"/server.okproxy", identity2)
			s.write(s.local+"/registry.json", "generation 2\n")
			s.contains(s.ok(serverScript, targetArgs("update")...), "bootstrap update", "RESULT: ok")
			if s.read(s.root+"/var/lib/okproxy/server.okproxy") != identity2 {
				t.Error("server identity was not updated")
			}
			if got := s.read(s.root + "/var/lib/okproxy/registry.json"); got != "generation 1\n" {
				t.Errorf("bootstrap update modified registry: got %q", got)
			}

			// Separate registry publication updates registry to generation 2.
			s.contains(s.ok(serverScript, targetArgs("registry")...), "The server uses generation 2 now")
			if got := s.read(s.root + "/var/lib/okproxy/registry.json"); got != "generation 2\n" {
				t.Errorf("registry: got %q", got)
			}

			// Roll back binary with update --previous (bootstrap mode).
			s.ok(serverScript, targetArgs("update", "--previous")...)
			rel, _ := os.Readlink(s.root + "/opt/okproxy-go/current")
			s.contains(rel, "/releases/v1-")

			// Once a client connects, update with empty LIVE_DOMAINS/EXPECT_SESSIONS is refused.
			s.change(func(st *state) { st.Clients = map[string]string{"app1": "app1.new.example.com"} })
			s.binaries("v3")
			s.fails("clients are connected; set LIVE_DOMAINS and EXPECT_SESSIONS", serverScript, targetArgs("update")...)

			// Configure LIVE_DOMAINS and EXPECT_SESSIONS and update cleanly.
			s.useFresh("LIVE_DOMAINS", "app1.new.example.com", "EXPECT_SESSIONS", "app1")
			s.ok(serverScript, targetArgs("update")...)
			rel, _ = os.Readlink(s.root + "/opt/okproxy-go/current")
			s.contains(rel, "/releases/v3-")
			s.nothingPending()
		})
	}
}

func TestServerFreshRefuses(t *testing.T) {
	t.Run("missing explicit target even with DEPLOY_HOST set", func(t *testing.T) {
		s := newFreshHost(t)
		s.useFresh("DEPLOY_HOST", "deploy@old-server.example.com")
		s.fails("fresh requires an explicit target", serverScript, "fresh")
		if s.calls() != "" {
			t.Errorf("unexpected remote calls: %s", s.calls())
		}
	})
	t.Run("host and local both given", func(t *testing.T) {
		s := newFreshHost(t)
		s.fails("not both", serverScript, "fresh", "deploy@new.example.com", "--local")
	})
	t.Run("missing ACME consent", func(t *testing.T) {
		s := newFreshHost(t)
		s.useFresh("ACCEPT_TOS", "")
		s.fails("ACCEPT_TOS=yes", serverScript, "fresh", "--local")
	})
	for name, pair := range map[string][]string{
		"LEGACY_DIR":        {"LEGACY_DIR", "/var/lib/okproxy/current"},
		"CADDY_DATA":        {"CADDY_DATA", "/var/lib/caddy"},
		"CADDYFILE":         {"CADDYFILE", "/etc/caddy/Caddyfile"},
		"FORWARD_CLIENT_IP": {"FORWARD_CLIENT_IP", "yes"},
	} {
		t.Run("rejects "+name, func(t *testing.T) {
			s := newFreshHost(t)
			s.useFresh(pair...)
			s.fails("does not allow legacy or Caddy settings", serverScript, "fresh", "--local")
		})
	}
	t.Run("missing SERVER_IDENTITY", func(t *testing.T) {
		s := newFreshHost(t)
		os.Remove(s.local + "/server.okproxy")
		s.fails("fresh requires SERVER_IDENTITY", serverScript, "fresh", "--local")
	})
	t.Run("missing REGISTRY", func(t *testing.T) {
		s := newFreshHost(t)
		os.Remove(s.local + "/registry.json")
		s.fails("fresh requires REGISTRY", serverScript, "fresh", "--local")
	})
	for name, setup := range map[string]func(*sandbox){
		"existing okproxy-go": func(s *sandbox) {
			s.ok(serverScript, "fresh", "--local")
		},
		"existing legacy Node unit": func(s *sandbox) {
			s.write(s.dir+"/etc/okproxy.service", "ExecStart="+s.dir+"/bin/true\n")
			s.change(func(st *state) { st.reload(); st.start("okproxy") })
		},
		"existing legacy dir": func(s *sandbox) {
			s.write(s.root+"/var/lib/okproxy/current/ca/ca-cert.pem", "old")
		},
		"existing server.okproxy": func(s *sandbox) {
			s.write(s.root+"/var/lib/okproxy/server.okproxy", identity1)
		},
		"existing registry.json": func(s *sandbox) {
			s.write(s.root+"/var/lib/okproxy/registry.json", "generation 1\n")
		},
		"active caddy": func(s *sandbox) {
			s.write(s.dir+"/etc/caddy.service", "ExecStart="+s.dir+"/bin/true\n")
			s.change(func(st *state) { st.reload(); st.start("caddy") })
		},
	} {
		t.Run("existing host: "+name, func(t *testing.T) {
			s := newFreshHost(t)
			setup(s)
			s.fails("host is not fresh", serverScript, "fresh", "--local")
		})
	}
}

func TestServerFreshFailureCleanupAndRetry(t *testing.T) {
	for name, setupFault := range map[string]func(*sandbox){
		"unhealthy on first start": func(s *sandbox) {
			s.fault("unhealthy", -1)
		},
		"commit fails moving unit": func(s *sandbox) {
			s.fault("mv -f "+s.unitPath()+".new", 1)
		},
		"commit fails enabling unit": func(s *sandbox) {
			s.fault("systemctl enable okproxy-go", 1)
		},
		"commit fails permanent registry health check": func(s *sandbox) {
			s.fault("okproxy status --status-file "+s.root+"/run/okproxy/status.json --wait 20s", 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newFreshHost(t)
			setupFault(s)
			out := s.fails("failed installation was cleaned up", serverScript, "fresh", "--local")
			s.lacks(out, "The old state is back")
			s.change(func(st *state) { st.Faults = map[string]int{} })
			if s.exists(s.root+"/var/lib/okproxy/server.okproxy") ||
				s.exists(s.root+"/var/lib/okproxy/registry.json") ||
				s.exists(s.root+"/opt/okproxy-go/current") ||
				s.exists(s.unitPath()) {
				t.Error("failed fresh install left permanent artifacts behind")
			}
			s.nothingPending()
			// Retry succeeds cleanly.
			s.ok(serverScript, "fresh", "--local")
			if st := s.state(); !st.Active["okproxy-go"] || !st.Enabled["okproxy-go"] {
				t.Error("retry of fresh install did not leave okproxy-go running and enabled")
			}
		})
	}
}

func TestServerCommitStageRollback(t *testing.T) {
	setupFreshLive := func(t *testing.T) (*sandbox, string) {
		t.Helper()
		s := newFreshHost(t)
		s.ok(serverScript, "fresh", "--local")
		s.change(func(st *state) { st.Clients = map[string]string{"app1": "app1.new.example.com"} })
		s.useFresh("LIVE_DOMAINS", "app1.new.example.com", "EXPECT_SESSIONS", "app1")
		oldRel, err := os.Readlink(s.root + "/opt/okproxy-go/current")
		s.must(err)
		return s, oldRel
	}

	// Failure at every commit stage inside keep must restore identity, release symlink,
	// permanent unit, and enabled state.
	for name, faultFn := range map[string]func(*sandbox){
		"mv current fails after identity moved": func(s *sandbox) {
			s.fault("mv -fT", 1)
		},
		"mv unit fails after identity and current moved": func(s *sandbox) {
			s.fault("mv -f "+s.unitPath()+".new", 1)
		},
		"enable fails after files moved": func(s *sandbox) {
			s.fault("systemctl enable okproxy-go", 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, oldRel := setupFreshLive(t)
			oldUnit := s.read(s.unitPath())
			s.binaries("v2")
			s.write(s.local+"/server.okproxy", identity2)
			faultFn(s)

			out := s.fails("The old state is back.", serverScript, "update", "--local")
			s.contains(out, "RESULT: failed")
			s.change(func(st *state) { st.Faults = map[string]int{} })
			s.nothingPending()

			gotRel, _ := os.Readlink(s.root + "/opt/okproxy-go/current")
			if gotRel != oldRel {
				t.Errorf("current release=%s, want %s", gotRel, oldRel)
			}
			if gotID := s.read(s.root + "/var/lib/okproxy/server.okproxy"); gotID != identity1 {
				t.Errorf("identity was not restored: %q", gotID)
			}
			if gotUnit := s.read(s.unitPath()); gotUnit != oldUnit {
				t.Errorf("permanent unit was not restored")
			}
			st := s.state()
			if !st.Active["okproxy-go"] || !st.Enabled["okproxy-go"] {
				t.Errorf("restored service state bad: active=%v enabled=%v", st.Active, st.Enabled)
			}
		})
	}

	t.Run("disable old unit fails during cutover commit", func(t *testing.T) {
		s := serverAt(t, "side")
		oldUnit := s.read(s.unitPath())
		s.fault("systemctl disable okproxy", 1)
		s.fails("The old state is back.", serverScript, "cutover")
		s.expectStage("side")
		if s.read(s.unitPath()) != oldUnit {
			t.Error("unit not restored after disable failure")
		}
	})

	t.Run("honest failure when recovered service fails health check", func(t *testing.T) {
		s, oldRel := setupFreshLive(t)
		s.binaries("v2")
		s.write(s.local+"/server.okproxy", identity2)
		s.fault("mv -f "+s.unitPath()+".new", 1)
		// Recovery restores files, starts okproxy-go, then health check fails.
		s.fault("okproxy status --status-file "+s.root+"/run/okproxy/status.json --wait 15s", -1)
		out := s.fails("MANUAL ACTION NEEDED", serverScript, "update", "--local")
		s.lacks(out, "The old state is back.")
		if gotRel, _ := os.Readlink(s.root + "/opt/okproxy-go/current"); gotRel != oldRel {
			t.Errorf("current release=%s, want %s", gotRel, oldRel)
		}
		if s.read(s.root+"/var/lib/okproxy/server.okproxy") != identity1 {
			t.Error("identity was not restored")
		}
	})

	t.Run("incomplete restore keeps backup and blocks new deploys until recovered", func(t *testing.T) {
		s, oldRel := setupFreshLive(t)
		s.binaries("v2")
		s.write(s.local+"/server.okproxy", identity2)
		// Fail both permanent unit move and restore move of unit file.
		s.fault("mv -f "+s.unitPath()+".new", 1)
		s.fault("mv -f "+s.unitPath()+".restore", 1)
		out := s.fails("MANUAL ACTION NEEDED: incomplete rollback", serverScript, "update", "--local")
		s.lacks(out, "The old state is back.")
		if !s.exists(s.root + "/opt/okproxy-go/pending.state") {
			t.Fatal("pending.state was deleted despite incomplete rollback")
		}
		s.contains(s.ok(serverScript, "status", "--local"), "interrupted commit pending recovery")
		s.fails("interrupted during commit", serverScript, "update", "--local")

		// Manual recover completes rollback cleanly.
		cmd := exec.Command("bash", s.root+"/opt/okproxy-go/deploy/server-remote-go.sh", "recover")
		cmd.Env = s.env
		s.finish(cmd)
		s.nothingPending()
		if gotRel, _ := os.Readlink(s.root + "/opt/okproxy-go/current"); gotRel != oldRel {
			t.Errorf("current release=%s, want %s", gotRel, oldRel)
		}
		if s.read(s.root+"/var/lib/okproxy/server.okproxy") != identity1 {
			t.Error("identity not restored after manual recover")
		}
	})

	t.Run("reboot mid-commit recovers via boot recovery unit", func(t *testing.T) {
		s, oldRel := setupFreshLive(t)
		s.binaries("v2")
		s.write(s.local+"/server.okproxy", identity2)
		// Trigger a simulated power loss + reboot right after current.new moves over current.
		s.fault("reboot during commit", 1)
		s.fails("", serverScript, "update", "--local")
		s.nothingPending()
		if gotRel, _ := os.Readlink(s.root + "/opt/okproxy-go/current"); gotRel != oldRel {
			t.Errorf("after boot recovery current=%s, want %s", gotRel, oldRel)
		}
		if s.read(s.root+"/var/lib/okproxy/server.okproxy") != identity1 {
			t.Error("after boot recovery identity was not restored")
		}
		st := s.state()
		if !st.Active["okproxy-go"] || !st.Enabled["okproxy-go"] {
			t.Errorf("after boot recovery service not active/enabled: %v %v", st.Active, st.Enabled)
		}
		s.contains(s.deployLog(), "Boot recovery restored the previous permanent state.")
	})
}

func TestServerWebsiteChecks(t *testing.T) {
	setupFreshLive := func(t *testing.T) *sandbox {
		t.Helper()
		s := newFreshHost(t)
		s.ok(serverScript, "fresh", "--local")
		s.change(func(st *state) { st.Clients = map[string]string{"app1": "app1.new.example.com"} })
		s.useFresh("LIVE_DOMAINS", "app1.new.example.com", "EXPECT_SESSIONS", "app1")
		return s
	}

	t.Run("rejects partial transfer (status 200)", func(t *testing.T) {
		s := setupFreshLive(t)
		s.binaries("v2")
		s.fault("curl partial body", -1)
		s.forgetCalls()
		out := s.fails("transfer failed (okproxy probe exit 1, status 200)", serverScript, "update", "--local")
		s.contains(out, "not all domains work", "The old state is back.")
		s.contains(s.calls(), "--connect 127.0.0.1:443 https://app1.new.example.com/")
		s.lacks(s.calls(), "curl ") // which may have no hybrid key exchange
	})

	t.Run("a release without probe uses curl", func(t *testing.T) {
		s := setupFreshLive(t)
		s.change(func(st *state) { st.NoProbe = []string{"v1", "v2"} })
		s.binaries("v2")
		s.ok(serverScript, "update", "--local")
		s.contains(s.calls(), "--resolve app1.new.example.com:443:127.0.0.1 https://app1.new.example.com/")
		s.binaries("v2.1")
		s.change(func(st *state) { st.NoProbe = append(st.NoProbe, "v2.1") })
		s.fault("curl partial body", -1)
		s.fails("transfer failed (curl exit 18, status 200)", serverScript, "update", "--local")
	})

	t.Run("a curl without hybrid key exchange is no outage", func(t *testing.T) {
		s := setupFreshLive(t)
		s.change(func(st *state) { st.OldCurl = true })
		s.binaries("v2")
		s.ok(serverScript, "update", "--local") // okproxy itself asks

		s.change(func(st *state) { st.NoProbe = []string{"v1", "v2", "v3"} })
		s.binaries("v3")
		out := s.fails("this curl has no post-quantum key exchange", serverScript, "update", "--local")
		s.contains(out, "cannot check the website from this machine", "does not mean that the website is down", "OpenSSL 3.5")
		s.lacks(out, "a domain does not work now", "not all domains work", "Switching from")
	})

	t.Run("refuses credentials before any change", func(t *testing.T) {
		s := setupFreshLive(t)
		for _, c := range [][]string{
			{"LIVE_CHECKS", "app1.new.example.com/=200 me:s3cret@app1.new.example.com/=200"},
			{"LIVE_CHECKS", "https://me:s3cret@app1.new.example.com/=200"}, {"LIVE_CHECKS", "me:s3/s3cret@app1.new.example.com=200"},
			{"LIVE_DOMAINS", "me:s3cret@app1.new.example.com"},
		} {
			s.useFresh(append([]string{"LIVE_DOMAINS", "app1.new.example.com", "EXPECT_SESSIONS", "app1"}, c...)...)
			for _, args := range [][]string{{"update", "root@server"}, {"update", "--local"}, {"update", "--local", "--dry-run"}, {"fresh", "--local"}, {"edge", "--local"}, {"status", "--local"}} {
				s.refusesCredentials(c[0]+" contains credentials", serverScript, args...)
			}
		}
	})

	// Only the upload can ask before the change, and scp may have dropped its
	// execute permission.
	t.Run("the upload asks before the change", func(t *testing.T) {
		s := setupFreshLive(t)
		s.change(func(st *state) { st.OldCurl, st.NoProbe = true, []string{"v1"} })
		s.binaries("v2")
		for _, arch := range []string{"amd64", "arm64"} {
			s.must(os.Chmod(s.local+"/dist/okproxy-linux-"+arch, 0o644))
		}
		s.contains(s.ok(serverScript, "update", "--local", "--dry-run"), "Dry run")
		s.ok(serverScript, "update", "--local")

		// But never one that does not match its checksum.
		s.binaries("v3")
		s.fault("truncate upload", 2)
		for _, args := range [][]string{{"update", "root@server", "--dry-run"}, {"update", "root@server"}} {
			s.forgetCalls()
			s.fails("the upload is damaged", serverScript, args...)
			s.lacks(s.calls(), "okproxy probe", "systemctl stop")
		}
	})

	// The gate must ask with a release that can, also when it goes back to one
	// that cannot.
	t.Run("update --previous to a release without probe", func(t *testing.T) {
		s := setupFreshLive(t)
		s.change(func(st *state) { st.NoProbe = []string{"v1"} })
		s.binaries("v2")
		s.ok(serverScript, "update", "--local")
		s.change(func(st *state) { st.OldCurl = true })
		s.ok(serverScript, "update", "--previous", "--local")
	})

	t.Run("rejects unknown-domain 404", func(t *testing.T) {
		s := setupFreshLive(t)
		s.binaries("v2")
		s.fault("curl returns 404 unknown", -1)
		out := s.fails("returned tunnel error (404)", serverScript, "update", "--local")
		s.contains(out, "The old state is back.")
	})

	t.Run("rejects tunnel unknown-domain 404 even if LIVE_CHECKS lists 404", func(t *testing.T) {
		s := setupFreshLive(t)
		s.useFresh("LIVE_DOMAINS", "app1.new.example.com", "EXPECT_SESSIONS", "app1",
			"LIVE_CHECKS", "app1.new.example.com/=200,404")
		s.binaries("v2")
		s.fault("curl returns 404 unknown", -1)
		s.fails("returned tunnel error (404)", serverScript, "update", "--local")
	})

	t.Run("rejects unconfigured 401 and accepts intentional LIVE_CHECKS 401", func(t *testing.T) {
		s := setupFreshLive(t)
		s.fault("curl returns 401", -1)
		s.binaries("v2")
		s.fails("answers 401 (expected 2xx/3xx)", serverScript, "update", "--local")

		s.useFresh("LIVE_DOMAINS", "app1.new.example.com", "EXPECT_SESSIONS", "app1",
			"LIVE_CHECKS", "app1.new.example.com/=401,403")
		s.ok(serverScript, "update", "--local")
	})

	t.Run("supports configured health path in LIVE_CHECKS", func(t *testing.T) {
		s := setupFreshLive(t)
		s.fault("curl path healthz", -1)
		s.binaries("v2")
		s.fails("answers 500", serverScript, "update", "--local")

		s.useFresh("LIVE_DOMAINS", "app1.new.example.com", "EXPECT_SESSIONS", "app1",
			"LIVE_CHECKS", "app1.new.example.com/healthz=200")
		s.ok(serverScript, "update", "--local")
	})

	t.Run("validates LIVE_CHECKS syntax", func(t *testing.T) {
		s := setupFreshLive(t)
		s.useFresh("LIVE_DOMAINS", "app1.new.example.com", "EXPECT_SESSIONS", "app1",
			"LIVE_CHECKS", "other.example.com/=200")
		s.fails("is not in LIVE_DOMAINS", serverScript, "update", "--local")
	})
}

func TestServerEdgeRetryAfterImport(t *testing.T) {
	s := serverAt(t, "proxy")
	s.fault("the new state answers 502", -1)
	out := s.fails("The old state is back.", serverScript, "edge")
	s.contains(out, "Imported 1 certificate(s): app.example.com", "Usable 1 certificate(s): app.example.com")
	s.change(func(st *state) { st.Faults = map[string]int{} })
	s.expectStage("proxy")

	// Retry with unchanged Caddy certs: 0 newly imported, 1 retained, 1 usable -> must succeed (M4).
	out = s.ok(serverScript, "edge")
	s.contains(out, "Imported 0 certificate(s):", "Retained 1 certificate(s): app.example.com", "Usable 1 certificate(s): app.example.com")
	s.expectStage("edge")
}

func TestServerQuotedTildeAndDryRunCleanup(t *testing.T) {
	s := newFreshHost(t)
	s.write(s.home+"/my keys/server.okproxy", identity1)
	s.write(s.home+"/my keys/registry.json", "generation 2\n")
	s.useFresh("SERVER_IDENTITY", "~/my keys/server.okproxy", "REGISTRY", "~/my keys/registry.json")
	beforeRoot := s.snapshot(s.root)
	out := s.ok(serverScript, "fresh", "--local", "--dry-run")
	s.contains(out, "Dry run", "Registry generation 2 (fresh install)", "--edge", "--accept-tos")
	if s.snapshot(s.root) != beforeRoot {
		t.Error("fresh --local --dry-run modified root files")
	}
	if s.exists(s.home + "/.okproxy-upload") {
		t.Error("fresh --local --dry-run left ~/.okproxy-upload behind")
	}

	// Real fresh install, then status and registry --local --dry-run also leave no ~/.okproxy-upload.
	s.ok(serverScript, "fresh", "--local")
	s.ok(serverScript, "status", "--local")
	if s.exists(s.home + "/.okproxy-upload") {
		t.Error("status --local left ~/.okproxy-upload behind")
	}
	s.write(s.home+"/my keys/registry.json", "generation 3\n")
	regDry := s.ok(serverScript, "registry", "--local", "--dry-run")
	s.contains(regDry, "Dry run", "Registry generation 3 (was 2)")
	if s.exists(s.home + "/.okproxy-upload") {
		t.Error("registry --local --dry-run left ~/.okproxy-upload behind")
	}
	if got := s.read(s.root + "/var/lib/okproxy/registry.json"); got != "generation 2\n" {
		t.Errorf("registry --dry-run changed installed registry to %q", got)
	}
}

// TestServerFreshRealBinaryHomeless exercises server-go.sh fresh, retry after
// an earlier inspect failure, status, and immediate registry publication using
// the real compiled okproxy binary (for version, ca inspect, and status) with
// HOME unset in the detached deploy unit and mocked system commands in temp paths.
func TestServerFreshRealBinaryHomeless(t *testing.T) {
	prog := realProgram(t)
	newRealFresh := func(t *testing.T) (*sandbox, string) {
		t.Helper()
		s := newSandbox(t)
		s.change(func(st *state) { st.WriteRealStatus = true })

		// Stage the real compiled okproxy binary into local/dist with SHA256SUMS.
		dist := s.local + "/dist"
		s.must(os.MkdirAll(dist, 0o755))
		data, err := os.ReadFile(prog)
		s.must(err)
		sums := ""
		for _, arch := range []string{"amd64", "arm64"} {
			name := "okproxy-linux-" + arch
			s.must(os.WriteFile(dist+"/"+name, data, 0o755))
			out, err := exec.Command("sha256sum", dist+"/"+name).Output()
			s.must(err)
			sums += strings.Fields(string(out))[0] + "  " + name + "\n"
		}
		s.write(dist+"/SHA256SUMS", sums)

		// Generate throwaway CA, valid server identity, and valid registry in temp dir.
		caDir := s.local + "/ca"
		runCA := func(args ...string) {
			t.Helper()
			cmd := exec.Command(prog, args...)
			cmd.Dir = s.local
			var env []string
			for _, kv := range os.Environ() {
				if !strings.HasPrefix(kv, "HOME=") {
					env = append(env, kv)
				}
			}
			cmd.Env = env
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("okproxy %v: %v\n%s", args, err, out)
			}
		}
		runCA("ca", "init", "--dir", caDir)
		runCA("ca", "issue-server", "--dir", caDir, "--host", "fresh.example.com", "--out", s.local+"/server.okproxy")
		runCA("ca", "export", "--dir", caDir, "--install", s.local+"/registry.json")
		s.useFresh()
		return s, caDir
	}

	t.Run("dry-run, retry after inspect failure, fresh, status, and immediate registry", func(t *testing.T) {
		s, caDir := newRealFresh(t)

		// 1. fresh --dry-run must NOT claim live and must not change target files.
		before := s.snapshot(s.root)
		dryOut := s.ok(serverScript, "fresh", "deploy@new-server.example.com", "--dry-run")
		s.contains(dryOut, "Dry run", "Dry run complete: no changes were made", "Registry generation 2 (fresh install)")
		s.lacks(dryOut, "is live")
		if s.snapshot(s.root) != before {
			t.Error("fresh --dry-run modified target files")
		}

		// 2. Simulate exact remnants left by a prior failed fresh run that aborted
		// right after Release in install_identity (with $HOME unset):
		// /var/lib/okproxy{/acme}, an orphaned release dir, and a failed deploy.log.
		staleRel := s.root + "/opt/okproxy-go/releases/v0-stale123"
		s.write(staleRel+"/bin/okproxy", "#!/bin/sh\nexit 1\n")
		s.must(os.Chmod(staleRel+"/bin/okproxy", 0o755))
		s.must(os.MkdirAll(s.root+"/var/lib/okproxy/acme", 0o700))
		s.write(s.root+"/opt/okproxy-go/deploy.log", "Release v0-stale123\nokproxy ca: $HOME is not defined\nError: the server identity is damaged\nRESULT: failed\n")

		// 3. Retry fresh with the fixed real binary (deploy-runner runs HOME-less).
		out := s.ok(serverScript, "fresh", "deploy@new-server.example.com")
		s.contains(out, "Release v9-", "New server identity", "Registry generation 2 (fresh install)",
			"The Go edge server is live on ports 80, 443 and 9443", "RESULT: ok")
		s.nothingPending()
		if s.exists(staleRel) {
			t.Error("retry did not prune orphaned release from earlier failed fresh")
		}

		// Running okproxy-go must reference permanent paths (not .new).
		st := s.state()
		if !st.Active["okproxy-go"] || !st.Enabled["okproxy-go"] {
			t.Fatalf("fresh server not active/enabled: active=%v enabled=%v", st.Active, st.Enabled)
		}
		runningArgs := strings.Join(st.Running["okproxy-go"], " ")
		s.contains(runningArgs,
			"--identity "+s.root+"/var/lib/okproxy/server.okproxy",
			"--registry "+s.root+"/var/lib/okproxy/registry.json")
		s.lacks(runningArgs, ".new")

		// Verify actual permissions on all created paths and ownership calls.
		for rel, wantMode := range map[string]os.FileMode{
			"/opt/okproxy-go":                                  0o755,
			"/opt/okproxy-go/deploy":                           0o700,
			"/opt/okproxy-go/deploy.log":                       0o600,
			"/opt/okproxy-go/current/bin/okproxy":              0o755,
			"/var/lib/okproxy":                                 0o755,
			"/var/lib/okproxy/acme":                            0o700,
			"/var/lib/okproxy/server.okproxy":                  0o600,
			"/var/lib/okproxy/registry.json":                   0o644,
			"/usr/local/lib/systemd/system/okproxy-go.service": 0o644,
		} {
			info, err := os.Stat(s.root + rel)
			s.must(err)
			if info.Mode().Perm() != wantMode {
				t.Errorf("%s mode = %04o, want %04o", rel, info.Mode().Perm(), wantMode)
			}
		}
		s.contains(s.calls(),
			"install -d -m 700 -o okproxy -g okproxy "+s.root+"/var/lib/okproxy/acme",
			"install -m 600 -o okproxy -g okproxy new.okproxy "+s.root+"/var/lib/okproxy/server.okproxy.new")

		// 4. status right after fresh works with real okproxy ca inspect + real okproxy status.
		stOut := s.ok(serverScript, "status", "deploy@new-server.example.com")
		s.contains(stOut, "Stage:   edge", "Release: v9-", "expires ", "generation 2", "registry healthy", "ready", "RESULT: ok")

		// 5. Immediate registry publication (generation 3) right after fresh succeeds,
		// proving the running server watches permanent registry.json (not removed .new).
		cmd := exec.Command(prog, "ca", "issue-client", "--dir", caDir, "--name", "app1",
			"--domain", "app1.example.com", "--server", "fresh.example.com:9443", "--out", s.local+"/app1.okproxy")
		if cOut, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("issue-client: %v\n%s", err, cOut)
		}
		cmd = exec.Command(prog, "ca", "export", "--dir", caDir, "--install", s.local+"/registry.json")
		if cOut, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("export: %v\n%s", err, cOut)
		}
		regOut := s.ok(serverScript, "registry", "deploy@new-server.example.com")
		s.contains(regOut, "Registry generation 3 (was 2)", "The server uses generation 3 now", "RESULT: ok")
	})

	t.Run("preserves invalid file validation with honest error messages", func(t *testing.T) {
		s, caDir := newRealFresh(t)
		validIdentity := s.read(s.local + "/server.okproxy")

		// Damaged server identity.
		s.write(s.local+"/server.okproxy", "not a valid identity\n")
		out := s.fails("cannot inspect the server identity", serverScript, "fresh", "deploy@new-server.example.com")
		s.contains(out, "not an okproxy identity file")
		s.lacks(out, "the server identity is damaged")
		s.nothingPending()
		if s.exists(s.root+"/var/lib/okproxy/server.okproxy") || s.exists(s.root+"/var/lib/okproxy/registry.json") {
			t.Error("failed fresh left permanent files behind")
		}

		// Client identity passed as server identity.
		cmd := exec.Command(prog, "ca", "issue-client", "--dir", caDir, "--name", "c1",
			"--domain", "c1.example.com", "--server", "fresh.example.com:9443", "--out", s.local+"/client.okproxy")
		if cOut, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("issue-client: %v\n%s", err, cOut)
		}
		s.write(s.local+"/server.okproxy", s.read(s.local+"/client.okproxy"))
		s.fails("this is not a server identity", serverScript, "fresh", "deploy@new-server.example.com")
		s.nothingPending()

		// Damaged registry with valid server identity.
		s.write(s.local+"/server.okproxy", validIdentity)
		s.write(s.local+"/registry.json", `{"okproxyRegistry":1,"generation":0,"entries":[]}`)
		out = s.fails("cannot inspect the registry", serverScript, "fresh", "deploy@new-server.example.com")
		s.contains(out, "generation must be positive")
		s.lacks(out, "the registry is damaged")
		s.nothingPending()
	})
}
