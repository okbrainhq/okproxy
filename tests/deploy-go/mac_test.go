//go:build linux

package deploygo

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

const (
	macScript   = "scripts/deploy/mac-go.sh"
	macIdentity = "  role          client\n  name          mac\n  domains       main.example.com\n"
)

// newMac is a Mac on which the old app runs.
func newMac(t *testing.T) *sandbox {
	t.Helper()
	s := newSandbox(t)
	s.app(s.live(), "OkProxyClient", "")
	s.app(s.local+"/OkProxy Client.app", "OkProxyClient", "v1")
	s.app(s.local+"/OkProxy Client-Dev.app", "OkProxyClient-Dev", "v1")
	s.write(s.local+"/mac.okproxy", macIdentity)
	s.write(s.local+"/canary.okproxy", strings.Replace(macIdentity, "main.", "canary.", 1))
	s.write(s.dir+"/preferences.json", `{"server":"x:9443","target":"devbox2.local:3000","multipath":true,"startClientAutomatically":true}`)
	s.change(func(st *state) { st.System = "Darwin" })
	cmd := exec.Command(s.dir+"/bin/open", s.live())
	cmd.Env = s.env
	if out, code := s.finish(cmd); code != 0 {
		t.Fatal(out)
	}
	s.forgetCalls()
	return s
}

func (s *sandbox) live() string { return s.root + "/Applications/OkProxy Client.app" }

// app makes a bundle. Its program is this test binary, so that pgrep sees it
// under the right path. version is empty for the old app.
func (s *sandbox) app(path, program, version string) {
	s.Helper()
	self, err := os.Executable()
	s.must(err)
	s.must(os.MkdirAll(path+"/Contents/MacOS", 0o755))
	s.must(os.Symlink(self, path+"/Contents/MacOS/"+program))
	s.write(path+"/Contents/Info.plist", "version "+version)
	if version != "" {
		s.write(path+"/Contents/MacOS/okproxy", fakeOkproxy(version))
		s.must(os.Chmod(path+"/Contents/MacOS/okproxy", 0o755))
	}
}

func (s *sandbox) mainArgs(more ...string) []string {
	return append([]string{"main", "--app", s.local + "/OkProxy Client.app", "--identity", s.local + "/mac.okproxy",
		"--url", "https://main.example.com/", "--canary-url", "https://canary.example.com/"}, more...)
}

func (s *sandbox) expectApp(kind string) {
	s.Helper()
	st := s.state()
	if !alive(st.AppPID) || st.AppKind != kind {
		s.Errorf("running app: %q (alive %v), want %q", st.AppKind, alive(st.AppPID), kind)
	}
	if isGo := s.exists(s.live() + "/Contents/MacOS/okproxy"); isGo != (kind == "go") {
		s.Errorf("installed app: go = %v, want %s", isGo, kind)
	}
	nodes := 0
	for _, pid := range st.Apps {
		if strings.Contains(commandLine(pid), "/node/bin/node") {
			nodes++
		}
	}
	if (nodes == 1) != (kind == "old") || nodes > 1 {
		s.Errorf("%d Node clients run with the %s app", nodes, kind)
	}
	for _, path := range []string{
		s.root + "/Applications/.OkProxy Client.new.app", s.root + "/Applications/.OkProxy Client.old.app", s.root + "/Applications/.OkProxy Client.new.app.d",
		s.home + "/.okproxy/rollback/pending", s.home + "/.okproxy/rollback/new.okproxy", s.home + "/Library/LaunchAgents/hq.okbrain.okproxy.switch.plist",
	} {
		if s.exists(path) {
			s.Errorf("left behind: %s", path)
		}
	}
	s.lacks(s.calls(), "sudo")
}

func TestMacMain(t *testing.T) {
	s := newMac(t)
	s.contains(s.ok(macScript, s.mainArgs()...), "It answers 302 again", "RESULT: ok")
	s.expectApp("go")
	if got := s.read(s.home + "/.okproxy/identity.okproxy"); got != macIdentity {
		t.Errorf("identity: %q", got)
	}
	if got := s.read(s.home + "/.okproxy/settings.json"); got != `{"target": "devbox2.local:3000", "multipath": true, "preserveHost": false, "autostart": true}`+"\n" {
		t.Errorf("settings: %s", got)
	}
	info, err := os.Stat(s.home + "/.okproxy/identity.okproxy")
	s.must(err)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("identity mode %v", info.Mode())
	}
	s.contains(s.ok(macScript, "status"), "Installed: the new app", "answers 302", "RESULT: ok")

	// An update keeps the settings and the identity.
	s.write(s.home+"/.okproxy/settings.json", `{"target":"devbox2.local:3000","autostart":true,"note":"changed by the owner"}`)
	s.must(os.RemoveAll(s.local + "/OkProxy Client.app"))
	s.app(s.local+"/OkProxy Client.app", "OkProxyClient", "v2")
	s.ok(macScript, "main", "--app", s.local+"/OkProxy Client.app", "--url", "https://main.example.com/", "--without-canary")
	s.expectApp("go")
	s.contains(s.read(s.live()+"/Contents/Info.plist"), "v2")
	s.contains(s.read(s.home+"/.okproxy/settings.json"), "changed by the owner")

	// Days later, also without the checkout.
	cmd := exec.Command("/bin/bash", s.home+"/.okproxy/rollback/mac-go.sh", "restore")
	cmd.Env = s.env
	out, code := s.finish(cmd)
	if code != 0 {
		t.Fatal(out)
	}
	s.contains(out, "The old app is back", "RESULT: ok")
	s.expectApp("old")
	s.ok(macScript, s.mainArgs()...)
	s.expectApp("go")
}

func TestMacReturnsToOldApp(t *testing.T) {
	for name, c := range map[string]struct {
		fault string
		times int
		want  string
	}{
		"no connection":      {"new app does not connect", -1, "RESULT: restored"},
		"fails after a time": {"new app fails later", 8, "RESULT: restored"},
		"does not start":     {"none", 0, "It does not start"},
		"watchdog killed":    {"kill the watchdog", 1, "The switch was interrupted"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newMac(t)
			s.fault(c.fault, c.times)
			if name == "does not start" {
				s.fault("open", 5)
			}
			out := s.fails(c.want, macScript, s.mainArgs()...)
			s.contains(out, "The old app is back")
			s.expectApp("old")
			s.change(func(st *state) { st.Faults = map[string]int{} })
			s.ok(macScript, s.mainArgs()...)
			s.expectApp("go")
		})
	}
	t.Run("a short gap is fine", func(t *testing.T) {
		s := newMac(t)
		s.fault("new app does not connect", 5)
		s.ok(macScript, s.mainArgs()...)
		s.expectApp("go")
	})
	t.Run("the old app ignores SIGTERM", func(t *testing.T) {
		s := newSandboxMacStubborn(t)
		s.ok(macScript, s.mainArgs()...)
		s.expectApp("go")
	})
	t.Run("an update goes back to the version before", func(t *testing.T) {
		s := newMac(t)
		s.ok(macScript, s.mainArgs()...)
		s.must(os.RemoveAll(s.local + "/OkProxy Client.app"))
		s.app(s.local+"/OkProxy Client.app", "OkProxyClient", "v2")
		s.write(s.local+"/mac.okproxy", macIdentity+"  serial 2\n")
		s.fault("new app fails later", 3)
		s.run(macScript, s.mainArgs()...)
		s.contains(s.read(s.live()+"/Contents/Info.plist"), "v1")
		s.lacks(s.read(s.home+"/.okproxy/identity.okproxy"), "serial 2")
	})
	t.Run("the old app does not connect either", func(t *testing.T) {
		s := newMac(t)
		s.fault("new app does not connect", -1)
		out := s.run2(macScript, func() { s.fault("old app does not connect", -1) }, s.mainArgs()...)
		s.contains(out, "MANUAL ACTION NEEDED", "RESULT: failed")
		s.expectApp("old")
	})
}

func newSandboxMacStubborn(t *testing.T) *sandbox {
	s := newMac(t)
	st := s.state()
	for _, pid := range st.Apps {
		syscall.Kill(pid, syscall.SIGKILL)
	}
	s.waitFor("app end", func(st state) bool { return !alive(st.AppPID) })
	s.fault("app ignores SIGTERM", -1)
	cmd := exec.Command(s.dir+"/bin/open", s.live())
	cmd.Env = s.env
	s.finish(cmd)
	s.waitFor("app start", func(st state) bool { return alive(st.AppPID) })
	return s
}

// run2 calls f as soon as the watchdog has started.
func (s *sandbox) run2(script string, f func(), args ...string) string {
	done := make(chan string)
	go func() {
		out, _ := s.run(script, args...)
		done <- out
	}()
	s.waitFor("watchdog", func(st state) bool { return st.JobPID > 0 })
	f()
	return <-done
}

// The session runs through the tunnel that the switch interrupts.
func TestMacSurvivesLostConnection(t *testing.T) {
	for kind, fault := range map[string]string{"go": "none", "old": "new app does not connect"} {
		t.Run(kind, func(t *testing.T) {
			s := newMac(t)
			s.fault(fault, -1)
			cmd := exec.Command(repo(t)+"/"+macScript, s.mainArgs()...)
			cmd.Env = s.env
			cmd.SysProcAttr = newGroup()
			s.must(cmd.Start())
			s.waitFor("watchdog", func(st state) bool { return st.JobPID > 0 })
			hangUp(cmd.Process.Pid)
			cmd.Wait()
			s.waitFor("switch", func(state) bool {
				data, _ := os.ReadFile(s.home + "/.okproxy/rollback/switch.log")
				return strings.Contains(string(data), "RESULT:")
			})
			s.expectApp(kind)
		})
	}
}

func TestMacChecksFirst(t *testing.T) {
	for name, c := range map[string]struct {
		prepare func(*sandbox)
		args    []string
		want    string
	}{
		"canary is broken": {prepare: func(s *sandbox) { s.fault("canary broken", -1) }, want: "it is your second way in"},
		"no autostart": {prepare: func(s *sandbox) {
			s.write(s.dir+"/preferences.json", `{"target":"a:1","startClientAutomatically":false}`)
		}, want: "Start Client Automatically"},
		"no preferences":   {prepare: func(s *sandbox) { s.fault("defaults", -1) }, want: "cannot read the settings of the old app"},
		"backup damaged":   {prepare: func(s *sandbox) { s.fault("ditto -x", -1) }, want: "ditto -x"},
		"other domain":     {args: []string{"--url", "https://other.example.com/"}, want: "does not include other.example.com"},
		"already broken":   {prepare: func(s *sandbox) { s.fault("old app does not connect", -1) }, want: "answers 502 now"},
		"no watchdog":      {prepare: func(s *sandbox) { s.fault("launchctl bootstrap", -1) }, want: "Nothing was changed"},
		"damaged identity": {prepare: func(s *sandbox) { s.write(s.local+"/mac.okproxy", "damaged") }, want: "the identity file is damaged"},
		"bad target":       {args: []string{"--target", `a","x":"b`}, want: "bad target"},
		"not https":        {args: []string{"--url", "http://main.example.com/"}, want: "must start with https://"},
		"not built":        {args: []string{"--app", "/nonexistent"}, want: "build it with"},
		"Linux":            {prepare: func(s *sandbox) { s.change(func(st *state) { st.System = "Linux" }) }, want: "runs on the Mac itself"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newMac(t)
			pid := s.state().AppPID
			if c.prepare != nil {
				c.prepare(s)
			}
			s.fails(c.want, macScript, s.mainArgs(c.args...)...)
			s.expectApp("old")
			if s.state().AppPID != pid {
				t.Error("the old app was restarted")
			}
		})
	}
	t.Run("second way in", func(t *testing.T) {
		s := newMac(t)
		s.fails("give --canary-url", macScript, "main", "--app", s.local+"/OkProxy Client.app", "--identity", s.local+"/mac.okproxy", "--url", "https://main.example.com/")
		s.fails("there is no backup", macScript, "restore")
	})
	t.Run("macOS refuses to replace the app", func(t *testing.T) {
		s := newMac(t)
		pid := s.state().AppPID
		s.fault("mv "+s.live(), 1)
		s.contains(s.fails("macOS does not let me replace the app", macScript, s.mainArgs()...), "RESULT: restored")
		s.expectApp("old")
		if s.state().AppPID != pid {
			t.Error("the old app was restarted")
		}
	})
}

func TestMacCanary(t *testing.T) {
	s := newMac(t)
	pid := s.state().AppPID
	args := []string{"canary", "--app", s.local + "/OkProxy Client-Dev.app", "--identity", s.local + "/canary.okproxy", "--url", "https://canary.example.com/"}
	s.contains(s.ok(macScript, args...), "The canary works")
	s.expectApp("old")
	if s.state().AppPID != pid {
		t.Error("the live app was restarted")
	}
	s.contains(s.read(s.home+"/.okproxy-dev/settings.json"), `"target": "devbox2.local:3000"`)
	if s.exists(s.home + "/.okproxy/identity.okproxy") {
		t.Error("the canary changed the state of the live app")
	}
	s.fails("the dev app is running", macScript, args...)
	s.fails("canary needs", macScript, "canary", "--app", s.local+"/OkProxy Client-Dev.app")
}
