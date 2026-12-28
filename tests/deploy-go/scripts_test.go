//go:build linux

package deploygo

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func scripts(t *testing.T) []string {
	t.Helper()
	files, _ := filepath.Glob(repo(t) + "/scripts/deploy/*-go.sh")
	if len(files) != 6 {
		t.Fatalf("found %d scripts", len(files))
	}
	files = append(files, repo(t)+"/scripts/deploy/mac-fresh.sh")
	return append(files, repo(t)+"/scripts/build-go.sh")
}

func TestScriptSyntax(t *testing.T) {
	for _, file := range scripts(t) {
		if out, err := exec.Command("bash", "-n", file).CombinedOutput(); err != nil {
			t.Errorf("%s", out)
		}
	}
	if _, err := exec.LookPath("shellcheck"); err != nil {
		t.Skip("shellcheck is not installed")
	}
	if out, err := exec.Command("shellcheck", append([]string{"-S", "warning", "-x"}, scripts(t)...)...).CombinedOutput(); err != nil {
		t.Errorf("%s", out)
	}
}

// The scripts must not do these things on any host.
func TestScriptRules(t *testing.T) {
	forbidden := regexp.MustCompile(`\b(apt|apt-get|dnf|yum|brew|npm|sshd_config|eval)\b|curl[^|\n]*\|\s*(ba)?sh|ufw (reset|disable|delete)`)
	unguarded := regexp.MustCompile(`\brm -[rf]+ [^\n]*"\$(\w+|\{\w+\})["/]`)
	for _, file := range scripts(t) {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if m := forbidden.FindString(string(data)); m != "" {
			t.Errorf("%s: %q", file, m)
		}
		// rm needs ${VAR:?}: an empty variable must not turn into /.
		if m := unguarded.FindString(string(data)); m != "" {
			t.Errorf("%s: %q", file, m)
		}
		if strings.Contains(file, "/deploy/") && strings.Count(string(data), " EXIT\n") > strings.Count(string(data), `trap "$1" EXIT`) {
			t.Errorf("%s: use at_exit", file)
		}
		if strings.HasSuffix(file, "mac-go.sh") && regexp.MustCompile(`(?m)^[^#\n]*\bsudo `).Match(data) {
			t.Errorf("%s uses sudo", file)
		}
	}
}

// Each example must be valid bash and name every setting that its script knows.
func TestExampleSettings(t *testing.T) {
	for script, example := range map[string]string{"server-go.sh": ".deploy.server-go.example", "client-go.sh": ".deploy.client-go.example"} {
		cmd := exec.Command("bash", "-euc", `. "$1"`, "-", repo(t)+"/"+example)
		cmd.Env = []string{"HOME=/home/me"} // some environments make bash read /etc/bashrc
		if out, err := cmd.CombinedOutput(); err != nil || len(out) > 0 {
			t.Errorf("%s: %v %s", example, err, out)
		}
		text, err := os.ReadFile(repo(t) + "/" + example)
		if err != nil {
			t.Fatal(err)
		}
		source, err := os.ReadFile(repo(t) + "/scripts/deploy/" + script)
		if err != nil {
			t.Fatal(err)
		}
		_, defaults, _ := strings.Cut(string(source), "\nCONFIG=")
		_, defaults, _ = strings.Cut(defaults, "\n")
		defaults, _, _ = strings.Cut(defaults, "\n[ -f")
		names := func(pattern, text string) (out []string) {
			for _, m := range regexp.MustCompile(pattern).FindAllStringSubmatch(text, -1) {
				out = append(out, m[1])
			}
			slices.Sort(out)
			return slices.Compact(out)
		}
		if a, b := names(`(?m)^(?:# )?([A-Z_]+)=`, string(text)), names(`([A-Z_]+)=`, defaults); len(b) < 10 || !slices.Equal(a, b) {
			t.Errorf("%s has  %q\n%s knows %q", example, a, script, b)
		}
	}
}

// systemd itself must accept the units.
func TestUnitsAreValid(t *testing.T) {
	if _, err := exec.LookPath("systemd-analyze"); err != nil {
		t.Skip("systemd-analyze is not installed")
	}
	me, err := exec.Command("id", "-un").Output()
	if err != nil {
		t.Fatal(err)
	}
	verify := func(t *testing.T, path string, args ...string) {
		t.Helper()
		// systemd-analyze knows only units with their final name and real users.
		text, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		copied := t.TempDir() + "/" + filepath.Base(path)
		text = regexp.MustCompile(`(?m)^(User)=.*\nGroup=.*$`).ReplaceAll(text, []byte("$1="+strings.TrimSpace(string(me))))
		if err := os.WriteFile(copied, text, 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("systemd-analyze", append(append([]string{"verify", "--man=no"}, args...), copied)...)
		out, err := cmd.CombinedOutput()
		if err != nil || strings.Contains(string(out), filepath.Base(path)) {
			t.Errorf("%v\n%s", err, out)
		}
	}
	for _, stage := range []string{"side", "legacy", "proxy", "edge"} {
		t.Run(stage, func(t *testing.T) {
			s := serverAt(t, stage)
			verify(t, s.unitPath())
			verify(t, s.root+"/usr/local/lib/systemd/system/okproxy-recovery-go.service")
			s.ok(serverScript, "status")
			// The unit of the deployment itself stays in /run until the next boot.
			verify(t, s.root+"/run/systemd/system/okproxy-go-deploy.service")
		})
	}
	t.Run("fresh edge", func(t *testing.T) {
		s := newFreshHost(t)
		s.ok(serverScript, "fresh", "--local")
		verify(t, s.unitPath())
		verify(t, s.root+"/usr/local/lib/systemd/system/okproxy-recovery-go.service")
	})
	for _, scope := range []string{"system", "user"} {
		t.Run(scope, func(t *testing.T) {
			s := newClient(t, scope)
			s.useClient("SCOPE", scope, "TARGET", `we"ird\ho$t%n:80`, "CHECK_URL", "")
			s.ok(clientScript, "install")
			_, _, unit := s.clientFiles(scope)
			verify(t, unit, "--"+scope)
		})
	}
}

const fakeGo = `#!/bin/sh
echo "$CGO_ENABLED $GOOS/$GOARCH $*" >>"$MOCK_DIR/go.log"
if [ "$GOOS/$GOARCH" = "$BREAK" ]; then exit 1; fi
while [ "$1" != -o ]; do shift; done
echo "binary $GOOS $GOARCH" >"$2"
`

func TestBuild(t *testing.T) {
	s := newSandbox(t)
	for name, text := range map[string]string{"go": fakeGo, "git": "#!/bin/sh\necho v1.2-3-gabc\n"} {
		s.write(s.dir+"/bin/"+name, text)
		s.must(os.Chmod(s.dir+"/bin/"+name, 0o755))
	}
	out := s.dir + "/out dir"
	s.ok("scripts/build-go.sh", out)
	for _, target := range []string{"linux-amd64", "linux-arm64", "darwin-arm64", "darwin-amd64"} {
		s.contains(s.read(out+"/okproxy-"+target), "binary "+strings.ReplaceAll(target, "-", " "))
	}
	for line := range strings.Lines(s.read(s.dir + "/go.log")) {
		s.contains(line, "0 ", " build -trimpath ", "main.version=v1.2-3-gabc", " ./cmd/okproxy")
	}
	check := exec.Command("sha256sum", "-c", "SHA256SUMS")
	check.Dir = out
	if text, err := check.CombinedOutput(); err != nil || strings.Count(string(text), ": OK") != 4 {
		t.Errorf("%v\n%s", err, text)
	}

	before := s.snapshot(out)
	s.env = append(s.env, "BREAK=darwin/arm64")
	s.fails("", "scripts/build-go.sh", out)
	if s.snapshot(out) != before {
		t.Error("a failed build changed the old one")
	}
}

// The scripts read the output of the real `okproxy ca inspect`.
func TestRealInspectOutput(t *testing.T) {
	dir := t.TempDir()
	okproxy := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(dir+"/okproxy", args...)
		cmd.Dir = dir
		if args[1] != "inspect" {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			w.WriteString("a passphrase for tests only\n")
			w.Close()
			defer r.Close()
			cmd.ExtraFiles = []*os.File{r}
			cmd.Args = append(cmd.Args, "--dir", "ca", "--passphrase-fd", "3")
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	build := exec.Command("go", "build", "-o", dir+"/okproxy", "./cmd/okproxy")
	build.Dir = repo(t)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	okproxy("ca", "init")
	okproxy("ca", "issue-server", "--host", "t.example.com", "--out", "server.okproxy")
	okproxy("ca", "issue-client", "--name", "mac", "--domain", "app.example.com", "--domain", "b.example.com", "--server", "t.example.com:9443", "--out", "mac.okproxy")
	for file, pattern := range map[string]string{
		"server.okproxy":   `(?m)^ *role +server\n(.*\n)*^ *expires `,
		"mac.okproxy":      `(?m)^ *role +client\n(.*\n)*^ *domains +app\.example\.com, b\.example\.com$`,
		"ca/registry.json": `^generation \d+\n`,
	} {
		if out := okproxy("ca", "inspect", file); !regexp.MustCompile(pattern).MatchString(out) {
			t.Errorf("%s: no %s in\n%s", file, pattern, out)
		}
	}
}
