//go:build linux

// Package deploygo tests the *-go.sh deployment scripts. They run for real, in
// a temp directory, against mocks of ssh, systemctl, curl and the like (see
// mock_test.go). PATH holds only these mocks and a few harmless tools, so a
// forgotten mock is "command not found" and never reaches this machine.
package deploygo

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

var harmless = strings.Fields(`awk base64 basename bash cat chmod cmp cp cut date diff dirname env false
	grep head id ln ls mkdir mktemp readlink rm sed seq sh sha256sum sort sync tail tar tee touch tr true wc`)

func TestMain(m *testing.M) {
	if mock, ok := mocks[filepath.Base(os.Args[0])]; ok {
		os.Exit(mock(os.Args[1:]))
	}
	if os.Getenv("DEPLOY_TEST_CHILD") == "" {
		os.Exit(runAsInit())
	}
	code := m.Run()
	if realDir != "" {
		os.RemoveAll(realDir)
	}
	os.Exit(code)
}

// runAsInit runs the tests in a child and collects every process that the
// detached mocks leave behind. Without it they stay as zombies wherever the
// next parent does not do that, for example in a container.
func runAsInit() int {
	const prSetChildSubreaper = 36
	syscall.RawSyscall(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0)
	tests, err := os.StartProcess("/proc/self/exe", os.Args, &os.ProcAttr{
		Env: append(os.Environ(), "DEPLOY_TEST_CHILD=1"), Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
	})
	if err != nil {
		panic(err)
	}
	code := 1
	for {
		var status syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &status, 0, nil)
		if err == syscall.EINTR {
			continue
		} else if err != nil {
			return code
		}
		if pid == tests.Pid && status.Exited() {
			code = status.ExitStatus()
		}
	}
}

func repo(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

type sandbox struct {
	*testing.T
	dir    string // everything below is inside
	root   string // stands for / on the target
	home   string // the home directory on the target
	local  string // files on "your machine"
	config string
	env    []string
}

func newSandbox(t *testing.T) *sandbox {
	t.Helper()
	t.Parallel()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &sandbox{T: t, dir: dir, root: dir + "/root", home: dir + "/home", local: dir + "/local", config: dir + "/config"}
	bin, tmp := dir+"/bin", dir+"/tmp"
	for _, d := range []string{s.root, s.home, s.local, bin, tmp} {
		s.must(os.MkdirAll(d, 0o755))
	}
	self, err := os.Executable()
	s.must(err)
	for name := range mocks {
		s.must(os.Symlink(self, filepath.Join(bin, name)))
	}
	for _, name := range harmless {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatalf("this test needs %s: %v", name, err)
		}
		s.must(os.Symlink(path, filepath.Join(bin, name)))
	}
	s.env = []string{"PATH=" + bin, "HOME=" + s.home, "TMPDIR=" + tmp, "MOCK_DIR=" + dir, "OKPROXY_TEST_ROOT=" + s.root,
		"OKPROXY_CONFIG=" + s.config, "XDG_RUNTIME_DIR=" + s.root + "/run/user", "LC_ALL=C",
		"GORACE=atexit_sleep_ms=0"} // with -race every mock would take a second longer
	s.change(func(st *state) { *st = newState(dir) })
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("calls:\n%s", s.calls())
		}
		s.change(func(st *state) {
			for _, pid := range slices.Concat(st.Apps, slices.Collect(maps.Values(st.Runners)), []int{st.DeployPID, st.JobRunner}) {
				if pid > 1 {
					syscall.Kill(-pid, syscall.SIGKILL)
				}
			}
		})
	})
	return s
}

func (s *sandbox) must(err error) {
	s.Helper()
	if err != nil {
		s.Fatal(err)
	}
}

func (s *sandbox) write(path, text string) {
	s.Helper()
	s.must(os.MkdirAll(filepath.Dir(path), 0o755))
	s.must(os.WriteFile(path, []byte(text), 0o644))
}

func (s *sandbox) read(path string) string {
	s.Helper()
	data, err := os.ReadFile(path)
	s.must(err)
	return string(data)
}

func (s *sandbox) exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func (s *sandbox) change(f func(*state)) { s.Helper(); s.must(withState(s.dir, f)) }

func (s *sandbox) state() (st state) {
	s.Helper()
	s.change(func(now *state) { st = *now })
	return st
}

func (s *sandbox) calls() string {
	data, _ := os.ReadFile(s.dir + "/calls.log")
	return string(data)
}

func (s *sandbox) forgetCalls() { os.Remove(s.dir + "/calls.log") }

// fault makes the next n calls that start with call fail; n < 0 means all.
func (s *sandbox) fault(call string, n int) { s.change(func(st *state) { st.Faults[call] = n }) }

// run starts a script of the repository and returns its output and exit code.
func (s *sandbox) run(script string, args ...string) (string, int) {
	s.Helper()
	cmd := exec.Command(filepath.Join(repo(s.T), script), args...)
	cmd.Env = s.env
	return s.finish(cmd)
}

func (s *sandbox) finish(cmd *exec.Cmd) (string, int) {
	s.Helper()
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.SysProcAttr = newGroup()
	cmd.WaitDelay = time.Second
	s.must(cmd.Start())
	timer := time.AfterFunc(2*time.Minute, func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) })
	cmd.Wait()
	if !timer.Stop() {
		s.Fatalf("the script hangs:\n%s", out.String())
	}
	return out.String(), cmd.ProcessState.ExitCode()
}

func (s *sandbox) ok(script string, args ...string) string {
	s.Helper()
	out, code := s.run(script, args...)
	if code != 0 {
		s.Fatalf("%s %v: exit %d\n%s", script, args, code, out)
	}
	return out
}

func (s *sandbox) fails(want, script string, args ...string) string {
	s.Helper()
	out, code := s.run(script, args...)
	if code == 0 {
		s.Fatalf("%s %v succeeded\n%s", script, args, out)
	}
	s.contains(out, want)
	return out
}

func (s *sandbox) contains(text string, wants ...string) {
	s.Helper()
	for _, want := range wants {
		if !strings.Contains(text, want) {
			s.Errorf("missing %q in:\n%s", want, text)
		}
	}
}

func (s *sandbox) lacks(text string, bad ...string) {
	s.Helper()
	for _, b := range bad {
		if strings.Contains(text, b) {
			s.Errorf("unexpected %q in:\n%s", b, text)
		}
	}
}

// refusesCredentials runs a script whose settings or arguments contain the
// password s3cret. It must stop before it contacts or changes anything, and
// must not show the password.
func (s *sandbox) refusesCredentials(want, script string, args ...string) {
	s.Helper()
	files := func() string { return s.snapshot(s.root) + s.snapshot(s.home) + s.snapshot(s.dir+"/tmp") }
	s.forgetCalls()
	before := files()
	out := s.fails(want, script, args...)
	s.contains(out, "Nothing was changed")
	s.lacks(out, "s3cret", "RESULT")
	if calls := s.calls(); calls != "" {
		s.Errorf("%s %v called:\n%s", script, args, calls)
	}
	if files() != before {
		s.Errorf("%s %v changed files", script, args)
	}
}

// waitFor polls until the detached part is done.
func (s *sandbox) waitFor(what string, done func(state) bool) {
	s.Helper()
	for range 1500 {
		if done(s.state()) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	s.Fatalf("timeout: %s", what)
}

// snapshot lists every file below dir with its content.
func (s *sandbox) snapshot(dir string) string {
	s.Helper()
	var out strings.Builder
	filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		fmt.Fprint(&out, path, " ", info.Mode())
		if info.Mode().IsRegular() {
			data, _ := os.ReadFile(path)
			fmt.Fprintf(&out, " %q", data)
		} else if info.Mode()&os.ModeSymlink != 0 {
			target, _ := os.Readlink(path)
			fmt.Fprint(&out, " -> ", target)
		}
		out.WriteByte('\n')
		return nil
	})
	return out.String()
}

// binaries writes release binaries for Linux whose version is v.
func (s *sandbox) binaries(v string) {
	s.Helper()
	dist := s.local + "/dist"
	sums := ""
	for _, arch := range []string{"amd64", "arm64"} {
		name := "okproxy-linux-" + arch
		s.write(dist+"/"+name, fakeOkproxy(v+" "+arch))
		out, err := exec.Command("sha256sum", dist+"/"+name).Output()
		s.must(err)
		sums += strings.Fields(string(out))[0] + "  " + name + "\n"
	}
	s.write(dist+"/SHA256SUMS", sums)
}

func fakeOkproxy(v string) string {
	return fmt.Sprintf("#!/bin/sh\n# %s\nexec okproxy-mock %s \"$@\"\n", v, strings.Fields(v)[0])
}

// settings writes the configuration file; values are quoted for bash.
func (s *sandbox) settings(values map[string]string) {
	s.Helper()
	var lines []string
	for name, value := range values {
		lines = append(lines, name+"='"+strings.ReplaceAll(value, "'", `'\''`)+"'")
	}
	slices.Sort(lines)
	s.write(s.config, strings.Join(lines, "\n")+"\n")
}

func newGroup() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

// hangUp is what a lost connection does to the programs of the session.
func hangUp(group int) { syscall.Kill(-group, syscall.SIGHUP) }

func pretty(v any) string {
	data, _ := json.MarshalIndent(v, "", "  ")
	return string(data)
}
