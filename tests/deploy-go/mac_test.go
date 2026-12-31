//go:build linux

package deploygo

import (
	"os"
	"os/exec"
	"strings"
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
	s.lacks(s.calls(), "sudo")
}

// TestMacGoSuperseded verifies that in-place migration actions (canary, main)
// are disabled because macos/scripts/build.sh builds the isolated side-by-side
// OkProxy Go.app (~/.okproxy-go), and never touch /Applications/OkProxy Client.app
// or ~/.okproxy.
func TestMacGoSuperseded(t *testing.T) {
	s := newMac(t)
	pid := s.state().AppPID
	beforeRoot := s.snapshot(s.root)

	help := s.ok(macScript, "--help")
	s.contains(help, "SUPERSEDED", "scripts/deploy/mac-fresh.sh", "docs/mac-fresh.md")

	for _, args := range [][]string{
		{"canary", "--identity", s.local + "/canary.okproxy", "--url", "https://canary.example.com/"},
		{"canary", "--dry-run", "--identity", s.local + "/canary.okproxy", "--url", "https://canary.example.com/"},
		{"main", "--identity", s.local + "/mac.okproxy", "--url", "https://main.example.com/", "--without-canary"},
		{"main", "--dry-run", "--identity", s.local + "/mac.okproxy", "--url", "https://main.example.com/", "--without-canary"},
	} {
		out := s.fails("superseded", macScript, args...)
		s.contains(out, "scripts/deploy/mac-fresh.sh", "docs/mac-fresh.md")
	}

	s.expectApp("old")
	if s.state().AppPID != pid {
		t.Error("superseded action restarted the legacy app")
	}
	if s.snapshot(s.root) != beforeRoot {
		t.Error("superseded action modified files")
	}
	if s.exists(s.home + "/.okproxy/identity.okproxy") {
		t.Error("superseded action wrote to ~/.okproxy")
	}
}

// TestMacGoStatusAndRestore verifies that read-only status and recovery from an
// existing pre-cutover backup remain available.
func TestMacGoStatusAndRestore(t *testing.T) {
	s := newMac(t)
	s.contains(s.ok(macScript, "status"), "Installed: the old app", "Running:   yes")
	s.fails("there is no backup", macScript, "restore")

	// The curl of macOS may have no hybrid key exchange. That is no outage, and
	// an installed OkProxy Go can ask instead.
	s.write(s.home+"/.okproxy/rollback/job", "MODE=restore\nURL=https://main.example.com/\nBASELINE=''\n")
	s.contains(s.ok(macScript, "status"), "https://main.example.com/ answers 302")
	s.change(func(st *state) { st.OldCurl = true })
	s.contains(s.ok(macScript, "status"), "no post-quantum key exchange (ML-KEM)", "does not mean that the website is down")
	s.app(s.home+"/Applications/OkProxy Go.app", "OkProxyClient", "v1")
	s.contains(s.ok(macScript, "status"), "https://main.example.com/ answers 302")
	s.write(s.home+"/.okproxy/rollback/job", "MODE=restore\nURL=https://me:s3cret@main.example.com/\nBASELINE=''\n")
	s.forgetCalls()
	status := s.ok(macScript, "status")
	s.contains(status, "the saved address contains credentials", "Running:   yes")
	s.lacks(status+s.calls(), "s3cret", "Address:")
	s.write(s.home+"/.okproxy/rollback/app.zip", "")
	for _, args := range [][]string{{"restore"}, {"restore", "--dry-run"}} {
		s.forgetCalls()
		s.lacks(s.fails("or the saved one) contains credentials", macScript, args...)+s.calls(), "s3cret", "launchctl")
	}
	s.expectApp("old")
	s.must(os.RemoveAll(s.home + "/.okproxy/rollback"))
	for _, args := range [][]string{
		{"restore", "--url", "https://me:s3cret@main.example.com/"}, {"restore", "--dry-run", "--url", "me:s3cret@main.example.com"},
		{"restore", "--url", "s3cret.example.com"}, {"main", "--url", "https://main.example.com/", "--canary-url", "https://me:s3cret@canary.example.com/"},
	} {
		s.refusesCredentials(args[len(args)-2]+" ", macScript, args...)
	}
	for _, arg := range []string{"--url=https://me:s3cret@main.example.com/", "https://me:s3cret@main.example.com/"} {
		s.lacks(s.fails("Error: un", macScript, "restore", arg), "s3cret")
	}

	// Create a backup archive of the old app, then verify restore --dry-run works
	// without modifying anything.
	backupDir := s.home + "/.okproxy/rollback"
	s.must(os.MkdirAll(backupDir, 0o755))
	zipCmd := exec.Command(s.dir+"/bin/ditto", "-c", "-k", "--keepParent", s.live(), backupDir+"/app.zip")
	zipCmd.Env = s.env
	if out, code := s.finish(zipCmd); code != 0 {
		t.Fatal(out)
	}
	out := s.ok(macScript, "restore", "--url", "https://main.example.com/", "--dry-run")
	s.contains(out, "Dry run", backupDir+"/app.zip")
	s.expectApp("old")
}
