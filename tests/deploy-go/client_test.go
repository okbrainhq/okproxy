//go:build linux

package deploygo

import (
	"os"
	"strings"
	"testing"
)

const (
	clientScript   = "scripts/deploy/client-go.sh"
	clientIdentity = "  role          client\n  name          a0\n  domains       a0.example.com, b0.example.com\n"
)

// newClient is a Linux machine that still runs the old Node client.
func newClient(t *testing.T, scope string) *sandbox {
	t.Helper()
	s := newSandbox(t)
	s.write(s.dir+"/etc/okproxy-client-a0.service", "ExecStart="+s.dir+"/bin/true index.js\n")
	s.change(func(st *state) {
		st.reload()
		st.start("okproxy-client-a0")
		st.Enabled["okproxy-client-a0"] = true
	})
	s.binaries("v1")
	s.write(s.local+"/a0.okproxy", clientIdentity)
	s.useClient("SCOPE", scope)
	return s
}

func (s *sandbox) useClient(pairs ...string) {
	s.settings(with(map[string]string{
		"DEPLOY_HOST": "azero@client.example.com", "DIST": s.local + "/dist", "CLIENT_NAME": "a0", "IDENTITY": s.local + "/a0.okproxy",
		"TARGET": "localhost:3000", "OLD_UNIT": "okproxy-client-a0", "CHECK_URL": "https://a0.example.com/",
	}, pairs...))
}

func (s *sandbox) clientFiles(scope string) (base, identity, unit string) {
	if scope == "user" {
		return s.home + "/.local/share/okproxy-client-go/a0", s.home + "/.okproxy-go/clients/a0.okproxy",
			s.home + "/.local/share/systemd/user/okproxy-client-go-a0.service"
	}
	return s.root + "/opt/okproxy-client-go/a0", s.root + "/var/lib/okproxy-client/a0.okproxy",
		s.root + "/usr/local/lib/systemd/system/okproxy-client-go-a0.service"
}

// expectClient checks which client runs and starts at boot, and that nothing
// temporary is left.
func (s *sandbox) expectClient(scope, want string) {
	s.Helper()
	st := s.state()
	for name, unit := range map[string]string{"old": "okproxy-client-a0", "new": "okproxy-client-go-a0"} {
		if st.Active[unit] != (name == want) || st.Enabled[unit] != (name == want) {
			s.Errorf("want the %s client: %s active %v, enabled %v", want, unit, st.Active[unit], st.Enabled[unit])
		}
	}
	base, identity, unit := s.clientFiles(scope)
	for _, path := range []string{
		base + "/current.new", base + "/pending.state", base + "/rollback-backup",
		base + "/deploy/okproxy", base + "/deploy/new.okproxy", identity + ".new", unit + ".new",
		s.root + "/run/systemd/system/okproxy-client-go-a0.service", s.root + "/run/user/systemd/user/okproxy-client-go-a0.service",
		s.home + "/.okproxy-upload/new.okproxy",
	} {
		if s.exists(path) {
			s.Errorf("left behind: %s", path)
		}
	}
}

func TestClientInstall(t *testing.T) {
	for _, scope := range []string{"system", "user"} {
		t.Run(scope, func(t *testing.T) {
			s := newClient(t, scope)
			s.contains(s.ok(clientScript, "install"), "is connected and starts at boot", "RESULT: ok")
			s.expectClient(scope, "new")
			_, identity, unit := s.clientFiles(scope)
			info, err := os.Stat(identity)
			s.must(err)
			if info.Mode().Perm() != 0o600 {
				t.Errorf("identity mode %v", info.Mode())
			}
			text := s.read(unit)
			args := strings.Join(words(directive(text, "ExecStart")), " ")
			s.contains(args, "client --identity "+identity+" --target localhost:3000", "--parallel-sockets 1")
			s.contains(text, "RestartPreventExitStatus=2", "NoNewPrivileges=true")
			if scope == "system" {
				s.contains(text, "User=okproxy-client", "ProtectSystem=strict")
				s.contains(s.calls(), "useradd --system", "sudo bash")
			} else {
				s.lacks(text, "User=", "ProtectSystem")
				s.lacks(s.calls(), "sudo", "useradd", "systemctl is", "systemctl start")
				s.contains(s.calls(), "loginctl enable-linger")
			}

			// The same again, then a new binary, then back.
			s.ok(clientScript, "install")
			s.binaries("v2")
			s.ok(clientScript, "update")
			s.contains(s.ok(clientScript, "status"), "Release: v2-", "state connected")
			s.ok(clientScript, "update", "--previous")
			s.contains(s.ok(clientScript, "status"), "Release: v1-")
			s.expectClient(scope, "new")

			s.contains(s.ok(clientScript, "uninstall"), "okproxy-client-a0 runs again")
			s.expectClient(scope, "old")
			if s.exists(identity) || s.exists(unit) {
				t.Error("the identity or the unit is still there")
			}
			s.fails("not installed", clientScript, "update")
			s.ok(clientScript, "install")
			s.expectClient(scope, "new")
		})
	}
}

// The registry that allows the new identity ends the old one, so the tunnel is
// down when the update starts.
func TestClientRenewal(t *testing.T) {
	s := newClient(t, "system")
	s.ok(clientScript, "install")
	_, identity, _ := s.clientFiles("system")

	s.fault("public address broken", 1)
	s.fails("nothing was changed", clientScript, "update")

	renewed := clientIdentity + "  serial        2\n"
	s.write(s.local+"/a0.okproxy", renewed)
	s.fault("not connected", -1)
	s.fails("the client did not connect", clientScript, "update")
	s.expectClient("system", "new")
	if s.read(identity) != clientIdentity {
		t.Error("the old identity is gone")
	}
	s.change(func(st *state) { st.Faults = map[string]int{} })
	s.ok(clientScript, "update")
	s.expectClient("system", "new")
	if s.read(identity) != renewed {
		t.Error("the identity is still the old one")
	}
}

func TestClientInstallLocalAndNew(t *testing.T) {
	s := newClient(t, "system")
	s.must(os.Remove(s.dir + "/etc/okproxy-client-a0.service"))
	s.change(func(st *state) { st.Active, st.Enabled = map[string]bool{}, map[string]bool{} })
	s.useClient("OLD_UNIT", "", "CHECK_URL", "", "MULTIPATH", "yes", "PRESERVE_HOST", "yes", "PARALLEL_SOCKETS", "4", "TARGET", `we"ird\ho$t%n:80`)
	s.ok(clientScript, "install", "--local")
	s.lacks(s.calls(), "ssh ", "scp ")
	s.contains(strings.Join(s.state().Running["okproxy-client-go-a0"], " "),
		`--target we"ird\ho$t%n:80 `, "--multipath", "--preserve-host", "--parallel-sockets 4")
	s.expectClient("system", "new")
}

func TestClientReturnsToOldUnit(t *testing.T) {
	for _, scope := range []string{"system", "user"} {
		user := map[string]string{"user": "systemctl --user "}[scope]
		if user == "" {
			user = "systemctl "
		}
		for name, c := range map[string]struct {
			fault string
			times int
			want  string
		}{
			"no connection":   {"not connected", -1, "the client did not connect"},
			"address broken":  {"public address broken", -1, "the address does not work"},
			"does not start":  {user + "start okproxy-client-go-a0", 1, "did not start"},
			"old keeps going": {user + "stop okproxy-client-a0", 1, "did not stop"},
			"killed":          {"kill the deployment", 1, "Returning to"},
		} {
			t.Run(scope+" "+name, func(t *testing.T) {
				s := newClient(t, scope)
				s.fault(c.fault, c.times)
				s.fails(c.want, clientScript, "install")
				s.change(func(st *state) { st.Faults = map[string]int{} })
				s.expectClient(scope, "old")
				s.ok(clientScript, "install")
				s.expectClient(scope, "new")
			})
		}
	}
}

// The session may run through the very tunnel that is being replaced.
func TestClientSurvivesLostConnection(t *testing.T) {
	for want, fault := range map[string]string{"new": "none", "old": "not connected"} {
		t.Run(want, func(t *testing.T) {
			s := newClient(t, "system")
			s.fault("lose ssh", 1)
			s.fault("wait for the loss of ssh", -1)
			s.fault(fault, -1)
			if _, code := s.run(clientScript, "install"); code != 255 {
				t.Errorf("exit code %d", code)
			}
			s.waitFor("deployment", func(st state) bool { return !st.Active["okproxy-client-go-a0-deploy"] })
			s.expectClient("system", want)
		})
	}
}

func TestClientReboot(t *testing.T) {
	s := newClient(t, "system")
	s.fault("reboot", 1)
	s.fails("", clientScript, "install")
	if st := s.state(); !st.Active["okproxy-client-a0"] || st.Active["okproxy-client-go-a0"] {
		t.Errorf("after the reboot: %v", st.Active)
	}
}

func TestClientRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		pairs []string
		want  string
	}{
		"name":        {[]string{"CLIENT_NAME", "../x"}, "CLIENT_NAME may only have"},
		"no name":     {[]string{"CLIENT_NAME", ""}, "CLIENT_NAME is not set"},
		"no target":   {[]string{"TARGET", ""}, "TARGET is not set"},
		"scope":       {[]string{"SCOPE", "all"}, "SCOPE must be"},
		"sockets":     {[]string{"PARALLEL_SOCKETS", "4 --x"}, "PARALLEL_SOCKETS must be a number"},
		"line break":  {[]string{"TARGET", "a:1\nExecStartPre=/bin/evil"}, "control character"},
		"old unit":    {[]string{"OLD_UNIT", "nothing"}, "there is no unit nothing"},
		"no identity": {[]string{"IDENTITY", "/nonexistent"}, "IDENTITY is not set"},
		"address":     {[]string{"CHECK_URL", "https://a0.example.com/", "OLD_UNIT", "okproxy-client-b0"}, "there is no unit"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newClient(t, "system")
			s.useClient(c.pairs...)
			s.fails(c.want, clientScript, "install")
			s.expectClient("system", "old")
			s.lacks(s.calls(), "systemctl stop")
		})
	}
	t.Run("server identity", func(t *testing.T) {
		s := newClient(t, "system")
		s.write(s.local+"/a0.okproxy", identity1)
		s.fails("not a client identity", clientScript, "install")
		s.expectClient("system", "old")
	})
	t.Run("host and local", func(t *testing.T) {
		s := newClient(t, "system")
		s.fails("not both", clientScript, "install", "a@b", "--local")
	})
}

func TestClientDryRun(t *testing.T) {
	t.Run("system", func(t *testing.T) {
		s := newClient(t, "system")
		before := s.snapshot(s.root)
		for _, action := range []string{"install", "uninstall"} {
			s.contains(s.ok(clientScript, action, "--dry-run"), "Dry run", "would run")
		}
		if s.snapshot(s.root) != before {
			t.Error("files changed")
		}
		if s.exists(s.home + "/.okproxy-upload") {
			t.Error("dry-run left ~/.okproxy-upload behind")
		}
		s.expectClient("system", "old")
	})

	t.Run("user scope quoted tilde", func(t *testing.T) {
		// Quoted ~/ paths in config work with --local --dry-run and never touch ~/.okproxy.
		s2 := newClient(t, "user")
		s2.must(os.Remove(s2.dir + "/etc/okproxy-client-a0.service"))
		s2.change(func(st *state) { st.Active, st.Enabled = map[string]bool{}, map[string]bool{} })
		s2.write(s2.home+"/my keys/a0.okproxy", clientIdentity)
		s2.useClient("SCOPE", "user", "OLD_UNIT", "", "CHECK_URL", "", "IDENTITY", "~/my keys/a0.okproxy")
		out := s2.ok(clientScript, "install", "--local", "--dry-run")
		s2.contains(out, "Dry run", s2.home+"/.okproxy-go/clients/a0.okproxy")
		s2.lacks(out, s2.home+"/.okproxy/")
		if s2.exists(s2.home+"/.okproxy-upload") || s2.exists(s2.home+"/.okproxy") {
			t.Error("user-scope dry-run touched ~/.okproxy or left ~/.okproxy-upload")
		}
	})
}

func TestClientWebsiteChecks(t *testing.T) {
	t.Run("asks without curl", func(t *testing.T) {
		s := newClient(t, "system")
		s.change(func(st *state) { st.OldCurl = true })
		s.ok(clientScript, "install")
		s.contains(s.calls(), " https://a0.example.com/")
		s.lacks(s.calls(), "curl ")
		s.expectClient("system", "new")
	})

	t.Run("a curl without hybrid key exchange is no outage", func(t *testing.T) {
		s := newClient(t, "system")
		s.change(func(st *state) { st.OldCurl, st.NoProbe = true, []string{"v1"} })
		out := s.fails("this curl has no post-quantum key exchange", clientScript, "install")
		s.contains(out, "cannot check the website from this machine", "does not mean that the website is down")
		s.lacks(out, "the address does not work", "Switching from")
		s.expectClient("system", "old")
	})

	t.Run("refuses credentials before any change", func(t *testing.T) {
		s := newClient(t, "system")
		for url, want := range map[string]string{
			"https://me:s3cret@a0.example.com/": "CHECK_URL contains credentials", "https://me:s3/s3cret@a0.example.com/": "CHECK_URL contains credentials",
			"me:s3cret@a0.example.com": "CHECK_URL contains credentials", "s3cret.example.com": "CHECK_URL must start with http:// or https://",
		} {
			s.useClient("CHECK_URL", url)
			for _, args := range [][]string{{"install"}, {"install", "--dry-run"}, {"install", "--local"}, {"update"}, {"uninstall"}, {"status"}} {
				s.refusesCredentials(want, clientScript, args...)
			}
		}
		s.expectClient("system", "old")
		// As the message says: without them, 401 is fine.
		s.fault("curl returns 401", -1)
		s.useClient("CHECK_STATUS", "401")
		s.ok(clientScript, "install")
	})

	t.Run("a release without probe uses curl", func(t *testing.T) {
		s := newClient(t, "system")
		s.change(func(st *state) { st.NoProbe = []string{"v1"} })
		s.fault("curl partial body", -1)
		s.fails("transfer failed (curl exit 18, status 200)", clientScript, "install")
		s.expectClient("system", "old")
	})

	t.Run("rejects partial transfer (status 200)", func(t *testing.T) {
		s := newClient(t, "system")
		s.fault("curl partial body", -1)
		out := s.fails("transfer failed (okproxy probe exit 1, status 200)", clientScript, "install")
		s.contains(out, "The old state is back.")
		s.expectClient("system", "old")
	})

	t.Run("rejects unknown-domain 404", func(t *testing.T) {
		s := newClient(t, "system")
		s.fault("curl returns 404 unknown", -1)
		out := s.fails("returned tunnel error (404)", clientScript, "install")
		s.contains(out, "The old state is back.")
		s.expectClient("system", "old")
	})

	t.Run("rejects unconfigured 401 and accepts explicit CHECK_STATUS", func(t *testing.T) {
		s := newClient(t, "system")
		s.fault("curl returns 401", -1)
		s.fails("answers 401 (expected 2xx/3xx)", clientScript, "install")
		s.expectClient("system", "old")

		s.useClient("SCOPE", "system", "CHECK_STATUS", "401,403")
		s.ok(clientScript, "install")
		s.expectClient("system", "new")
	})

	t.Run("validates CHECK_STATUS syntax", func(t *testing.T) {
		s := newClient(t, "system")
		s.useClient("SCOPE", "system", "CHECK_STATUS", "200;bad")
		s.fails("CHECK_STATUS must be comma-separated 3-digit HTTP codes", clientScript, "install")
	})
}

func TestClientCommitStageRollbackAndInstallIdentity(t *testing.T) {
	t.Run("update commit failure restores identity, release and unit", func(t *testing.T) {
		s := newClient(t, "system")
		s.useClient("SCOPE", "system", "OLD_UNIT", "", "CHECK_URL", "")
		s.must(os.Remove(s.dir + "/etc/okproxy-client-a0.service"))
		s.change(func(st *state) { st.Active, st.Enabled = map[string]bool{}, map[string]bool{} })
		s.ok(clientScript, "install", "--local")

		base, identity, unit := s.clientFiles("system")
		oldRel, err := os.Readlink(base + "/current")
		s.must(err)
		oldUnit := s.read(unit)

		s.binaries("v2")
		s.write(s.local+"/a0.okproxy", clientIdentity+"  serial        2\n")
		s.fault("mv -f "+unit+".new", 1)
		out := s.fails("The old state is back.", clientScript, "update", "--local")
		s.contains(out, "RESULT: failed")
		if gotRel, _ := os.Readlink(base + "/current"); gotRel != oldRel {
			t.Errorf("current=%s, want %s", gotRel, oldRel)
		}
		if s.read(identity) != clientIdentity {
			t.Error("client identity was not restored")
		}
		if s.read(unit) != oldUnit {
			t.Error("client unit was not restored")
		}
	})

	t.Run("install refuses missing IDENTITY file instead of silent fallback", func(t *testing.T) {
		s := newClient(t, "system")
		s.useClient("SCOPE", "system", "OLD_UNIT", "", "CHECK_URL", "")
		s.must(os.Remove(s.dir + "/etc/okproxy-client-a0.service"))
		s.change(func(st *state) { st.Active, st.Enabled = map[string]bool{}, map[string]bool{} })
		s.ok(clientScript, "install", "--local")

		os.Remove(s.local + "/a0.okproxy")
		s.fails("first install requires a fresh .okproxy file", clientScript, "install", "--local")
		// update without local IDENTITY keeps installed identity as documented.
		s.binaries("v2")
		s.contains(s.ok(clientScript, "update", "--local"), "keeps its installed identity")
	})
}
