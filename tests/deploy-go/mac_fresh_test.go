//go:build darwin || linux

package deploygo

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const macFreshScript = "scripts/deploy/mac-fresh.sh"

type freshEnv struct {
	t        *testing.T
	root     string
	home     string
	repo     string
	bin      string
	logFile  string
	srcProd  string
	srcDev   string
	idGood   string
	idServer string
	idExp    string
	env      []string
}

func repoRootForFresh(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func newFreshEnv(t *testing.T) *freshEnv {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	bin := filepath.Join(root, "bin")
	logFile := filepath.Join(root, "calls.log")
	mustMkdir(t, home, 0o755)
	mustMkdir(t, bin, 0o755)

	// Seed legacy state and legacy preferences to prove mac-fresh.sh never touches them.
	legacyState := filepath.Join(home, ".okproxy")
	mustMkdir(t, legacyState, 0o700)
	mustWrite(t, filepath.Join(legacyState, "sentinel.txt"), "legacy-do-not-touch\n", 0o600)
	legacyPrefsDir := filepath.Join(home, "Library", "Preferences")
	mustMkdir(t, legacyPrefsDir, 0o755)
	mustWrite(t, filepath.Join(legacyPrefsDir, "hq.okbrain.okproxy.client.plist"), "legacy-plist-bytes\n", 0o600)

	f := &freshEnv{
		t:        t,
		root:     root,
		home:     home,
		repo:     repoRootForFresh(t),
		bin:      bin,
		logFile:  logFile,
		srcProd:  filepath.Join(root, "dist", "OkProxy Go.app"),
		srcDev:   filepath.Join(root, "dist", "OkProxy Go-Dev.app"),
		idGood:   filepath.Join(root, "mac-new.okproxy"),
		idServer: filepath.Join(root, "server.okproxy"),
		idExp:    filepath.Join(root, "expired.okproxy"),
	}

	f.makeBundle(f.srcProd, "OkProxyGo", "hq.okbrain.okproxy.go", ".okproxy-go", "4781", "false", "okproxy v1-test")
	f.makeBundle(f.srcDev, "OkProxyGo-Dev", "hq.okbrain.okproxy.go.dev", ".okproxy-go-dev", "4782", "false", "okproxy v1-dev")

	mustWrite(t, f.idGood, "  role          client\n  name          mac-new\n  server        new.example.com:9443\n  domains       app.example.com, api.example.com\n", 0o600)
	mustWrite(t, f.idServer, "  role          server\n  name          srv\n  domains       new.example.com\n", 0o600)
	mustWrite(t, f.idExp, "  role          client\n  name          old\n  server        new.example.com:9443\n  domains       app.example.com\n  status        EXPIRED\n", 0o600)

	// Install portable mocks in bin/ ahead of system PATH.
	f.writeMock("uname", `#!/bin/sh
if [ "$1" = "-s" ]; then echo Darwin; else /usr/bin/uname "$@"; fi
`)
	f.writeMock("id", `#!/bin/sh
if [ "$1" = "-u" ]; then echo 501; else /usr/bin/id "$@"; fi
`)
	f.writeMock("codesign", `#!/bin/sh
echo "codesign $*" >> "$MOCK_LOG"
exit 0
`)
	f.writeMock("open", `#!/bin/sh
echo "open $*" >> "$MOCK_LOG"
exit 0
`)
	f.writeMock("defaults", `#!/bin/sh
echo "defaults $*" >> "$MOCK_LOG"
echo "ERROR: fresh install must never call defaults" >&2
exit 99
`)
	f.writeMock("curl", `#!/bin/sh
echo "curl $*" >> "$MOCK_LOG"
printf '000'
exit 7
`)
	// Mock PlistBuddy parses simple <key>K</key><string|integer|true|false> XML entries.
	f.writeMock("PlistBuddy", `#!/bin/sh
key=""
file=""
while [ $# -gt 0 ]; do
  case "$1" in
    -c) key="${2#Print :}"; shift 2 ;;
    *) file="$1"; shift ;;
  esac
done
awk -v k="$key" '
  index($0, "<key>" k "</key>") { found=1; next }
  found {
    if (index($0, "<true/>")) { print "true"; exit }
    if (index($0, "<false/>")) { print "false"; exit }
    gsub(/.*<(string|integer)>/, "")
    gsub(/<\/(string|integer)>.*/, "")
    gsub(/^[ \t]+|[ \t]+$/, "")
    print
    exit
  }
' "$file"
`)
	// Mock pgrep reads a table of "PID CMDLINE" lines from $MOCK_PROCS if present.
	f.writeMock("pgrep", `#!/bin/sh
if [ "$1" = "-f" ]; then shift; fi
pat="$1"
[ -f "$MOCK_PROCS" ] || exit 1
found=0
while IFS= read -r line; do
  [ -n "$line" ] || continue
  pid="${line%% *}"
  cmd="${line#* }"
  if printf '%s\n' "$cmd" | grep -Eq "$pat"; then
    printf '%s\n' "$pid"
    found=1
  fi
done < "$MOCK_PROCS"
[ "$found" = 1 ]
`)
	// Mock kill logs signals and removes targeted PIDs from $MOCK_PROCS.
	f.writeMock("kill", `#!/bin/sh
sig=""
case "$1" in -*) sig="$1"; shift ;; esac
for p in "$@"; do
  echo "kill $sig $p" >> "$MOCK_LOG"
  if [ -f "$MOCK_PROCS" ]; then
    grep -v "^$p " "$MOCK_PROCS" > "$MOCK_PROCS.tmp" || true
    mv -f "$MOCK_PROCS.tmp" "$MOCK_PROCS"
  fi
done
exit 0
`)

	bashEnv := filepath.Join(root, "bash_env.sh")
	mustWrite(t, bashEnv, "enable -n kill\n", 0o644)

	f.env = []string{
		"HOME=" + home,
		"PATH=" + bin + ":/usr/bin:/bin:/usr/sbin:/sbin",
		"BASH_ENV=" + bashEnv,
		"MOCK_LOG=" + logFile,
		"MOCK_PROCS=" + filepath.Join(root, "procs.txt"),
	}
	return f
}

func (f *freshEnv) writeMock(name, body string) {
	f.t.Helper()
	mustWrite(f.t, filepath.Join(f.bin, name), body, 0o755)
}

func (f *freshEnv) makeBundle(path, execName, bundleID, stateName, port, importLegacy, ver string) {
	f.t.Helper()
	macosDir := filepath.Join(path, "Contents", "MacOS")
	mustMkdir(f.t, macosDir, 0o755)
	mustWrite(f.t, filepath.Join(macosDir, execName), "#!/bin/sh\nexit 0\n", 0o755)
	mustWrite(f.t, filepath.Join(macosDir, "okproxy"), `#!/bin/sh
case "$1" in
  version) echo "`+ver+`" ;;
  ca)
    if [ "$2" = "inspect" ]; then
      cat "$3"
    else
      exit 1
    fi
    ;;
  *) exit 1 ;;
esac
`, 0o755)
	boolTag := "<false/>"
	if importLegacy == "true" {
		boolTag = "<true/>"
	}
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key>
  <string>` + execName + `</string>
  <key>CFBundleIdentifier</key>
  <string>` + bundleID + `</string>
  <key>AppStateDirectoryName</key>
  <string>` + stateName + `</string>
  <key>AppPort</key>
  <integer>` + port + `</integer>
  <key>AppImportLegacy</key>
  ` + boolTag + `
</dict></plist>
`
	mustWrite(f.t, filepath.Join(path, "Contents", "Info.plist"), plist, 0o644)
}

func (f *freshEnv) run(args ...string) (string, int) {
	f.t.Helper()
	cmd := exec.Command("/bin/bash", append([]string{filepath.Join(f.repo, macFreshScript)}, args...)...)
	cmd.Env = f.env
	out, err := cmd.CombinedOutput()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return string(out), exitErr.ExitCode()
		}
		f.t.Fatalf("exec failed: %v", err)
	}
	return string(out), 0
}

func (f *freshEnv) ok(args ...string) string {
	f.t.Helper()
	out, code := f.run(args...)
	if code != 0 {
		f.t.Fatalf("mac-fresh.sh %v failed (exit %d):\n%s", args, code, out)
	}
	return out
}

func (f *freshEnv) fails(args ...string) string {
	f.t.Helper()
	out, code := f.run(args...)
	if code == 0 {
		f.t.Fatalf("mac-fresh.sh %v unexpectedly succeeded:\n%s", args, out)
	}
	return out
}

func (f *freshEnv) assertLegacyUntouched() {
	f.t.Helper()
	data, err := os.ReadFile(filepath.Join(f.home, ".okproxy", "sentinel.txt"))
	if err != nil || string(data) != "legacy-do-not-touch\n" {
		f.t.Fatalf("legacy ~/.okproxy was modified: err=%v data=%q", err, string(data))
	}
	pdata, err := os.ReadFile(filepath.Join(f.home, "Library", "Preferences", "hq.okbrain.okproxy.client.plist"))
	if err != nil || string(pdata) != "legacy-plist-bytes\n" {
		f.t.Fatalf("legacy plist was modified: err=%v data=%q", err, string(pdata))
	}
	if calls, err := os.ReadFile(f.logFile); err == nil {
		if strings.Contains(string(calls), "defaults ") {
			f.t.Fatalf("mac-fresh.sh invoked defaults:\n%s", string(calls))
		}
	}
}

func TestMacFreshDryRunAndInstallIsolation(t *testing.T) {
	f := newFreshEnv(t)

	// Dry run validates everything and touches zero files.
	out := f.ok("install",
		"--app", f.srcProd,
		"--identity", f.idGood,
		"--target", "localhost:3000",
		"--domain", "APP.EXAMPLE.COM.",
		"--multipath",
		"--autostart",
		"--dry-run",
	)
	for _, want := range []string{
		"Dry run: nothing will be changed.",
		filepath.Join(f.home, "Applications", "OkProxy Go.app"),
		"hq.okbrain.okproxy.go",
		filepath.Join(f.home, ".okproxy-go"),
		"server=new.example.com:9443",
		"domains=app.example.com",
		"server=from-identity",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("dry-run output missing %q:\n%s", want, out)
		}
	}
	if _, err := os.Stat(filepath.Join(f.home, "Applications", "OkProxy Go.app")); err == nil {
		t.Fatal("dry-run created app bundle")
	}
	if _, err := os.Stat(filepath.Join(f.home, ".okproxy-go")); err == nil {
		t.Fatal("dry-run created state dir")
	}
	if calls, _ := os.ReadFile(f.logFile); strings.Contains(string(calls), "open ") {
		t.Fatalf("dry-run called open:\n%s", string(calls))
	}

	// Real install into ~/Applications (no sudo) with pre-seeded identity and settings.
	out = f.ok("install",
		"--app", f.srcProd,
		"--identity", f.idGood,
		"--target", "localhost:3000",
		"--domain", "APP.EXAMPLE.COM.",
		"--multipath",
		"--autostart",
	)
	if !strings.Contains(out, "Installed "+filepath.Join(f.home, "Applications", "OkProxy Go.app")) {
		t.Fatalf("unexpected install output:\n%s", out)
	}

	stateDir := filepath.Join(f.home, ".okproxy-go")
	info, err := os.Stat(stateDir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode: err=%v mode=%o", err, info.Mode().Perm())
	}
	idInfo, err := os.Stat(filepath.Join(stateDir, "identity.okproxy"))
	if err != nil || idInfo.Mode().Perm() != 0o600 {
		t.Fatalf("identity mode: err=%v mode=%o", err, idInfo.Mode().Perm())
	}

	rawSettings, err := os.ReadFile(filepath.Join(stateDir, "settings.json"))
	if err != nil {
		t.Fatalf("read settings.json: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawSettings, &parsed); err != nil {
		t.Fatalf("invalid settings.json %q: %v", string(rawSettings), err)
	}
	if _, hasServer := parsed["server"]; hasServer {
		t.Fatalf("fresh settings.json must NOT set server override: %s", string(rawSettings))
	}
	if parsed["target"] != "localhost:3000" || parsed["multipath"] != true || parsed["autostart"] != true {
		t.Fatalf("unexpected settings.json: %s", string(rawSettings))
	}
	doms, _ := parsed["domains"].([]any)
	if len(doms) != 1 || doms[0] != "app.example.com" {
		t.Fatalf("unexpected domains in settings.json: %s", string(rawSettings))
	}

	calls, _ := os.ReadFile(f.logFile)
	if !strings.Contains(string(calls), "open "+filepath.Join(f.home, "Applications", "OkProxy Go.app")) {
		t.Fatalf("expected open of fresh app, got:\n%s", string(calls))
	}

	status := f.ok("status")
	for _, want := range []string{
		"Installed:   yes (okproxy v1-test, bundle ID hq.okbrain.okproxy.go)",
		"Identity:    present (name=mac-new, server=new.example.com:9443)",
		"Settings:    present",
	} {
		if !strings.Contains(status, want) {
			t.Fatalf("status missing %q:\n%s", want, status)
		}
	}

	f.assertLegacyUntouched()
}

func TestMacFreshSafetyRefusals(t *testing.T) {
	f := newFreshEnv(t)

	// Refuse legacy state dirs.
	for _, badDir := range []string{
		filepath.Join(f.home, ".okproxy"),
		filepath.Join(f.home, ".okproxy/sub"),
		filepath.Join(f.home, ".okproxy-dev"),
	} {
		out := f.fails("install", "--app", f.srcProd, "--state-dir", badDir, "--dry-run")
		if !strings.Contains(out, "refusing to use legacy state directory") {
			t.Fatalf("expected legacy state refusal for %s, got:\n%s", badDir, out)
		}
	}

	// Refuse a bundle with legacy bundle ID or AppImportLegacy=true or legacy state dir.
	badLegacyID := filepath.Join(f.root, "bad-id", "OkProxy Go.app")
	f.makeBundle(badLegacyID, "OkProxyGo", "hq.okbrain.okproxy.client", ".okproxy-go", "4781", "false", "okproxy v1")
	if out := f.fails("install", "--app", badLegacyID, "--dry-run"); !strings.Contains(out, "expected 'hq.okbrain.okproxy.go'") {
		t.Fatalf("expected bundle ID refusal, got:\n%s", out)
	}

	badImport := filepath.Join(f.root, "bad-import", "OkProxy Go.app")
	f.makeBundle(badImport, "OkProxyGo", "hq.okbrain.okproxy.go", ".okproxy-go", "4781", "true", "okproxy v1")
	if out := f.fails("install", "--app", badImport, "--dry-run"); !strings.Contains(out, "AppImportLegacy=false") {
		t.Fatalf("expected AppImportLegacy refusal, got:\n%s", out)
	}

	badState := filepath.Join(f.root, "bad-state", "OkProxy Go.app")
	f.makeBundle(badState, "OkProxyGo", "hq.okbrain.okproxy.go", ".okproxy", "4781", "false", "okproxy v1")
	if out := f.fails("install", "--app", badState, "--dry-run"); !strings.Contains(out, "AppStateDirectoryName") {
		t.Fatalf("expected AppStateDirectoryName refusal, got:\n%s", out)
	}

	// Refuse server identity, expired identity, uncovered domain, autostart without identity.
	if out := f.fails("install", "--app", f.srcProd, "--identity", f.idServer, "--dry-run"); !strings.Contains(out, "not a client identity") {
		t.Fatalf("expected server identity refusal, got:\n%s", out)
	}
	if out := f.fails("install", "--app", f.srcProd, "--identity", f.idExp, "--dry-run"); !strings.Contains(out, "expired") {
		t.Fatalf("expected expired identity refusal, got:\n%s", out)
	}
	if out := f.fails("install", "--app", f.srcProd, "--identity", f.idGood, "--target", "localhost:3000", "--domain", "other.example.com", "--dry-run"); !strings.Contains(out, "not covered by identity") {
		t.Fatalf("expected uncovered domain refusal, got:\n%s", out)
	}
	if out := f.fails("install", "--app", f.srcProd, "--target", "localhost:3000", "--autostart", "--dry-run"); !strings.Contains(out, "--autostart requires --identity") {
		t.Fatalf("expected autostart-without-identity refusal, got:\n%s", out)
	}

	// Refuse non-writable install dir (no sudo).
	roDir := filepath.Join(f.root, "readonly-apps")
	mustMkdir(t, roDir, 0o555)
	defer os.Chmod(roDir, 0o755)
	if out := f.fails("install", "--app", f.srcProd, "--install-dir", roDir, "--dry-run"); !strings.Contains(out, "cannot write") {
		t.Fatalf("expected non-writable dir refusal, got:\n%s", out)
	}

	f.assertLegacyUntouched()
}

func TestMacFreshUpdateRestartAndUninstallIsolation(t *testing.T) {
	f := newFreshEnv(t)
	appPath := filepath.Join(f.home, "Applications", "OkProxy Go.app")
	procsFile := filepath.Join(f.root, "procs.txt")

	// Initial install with settings.
	f.ok("install", "--app", f.srcProd, "--identity", f.idGood, "--target", "localhost:3000", "--no-launch")

	// Refuse silently clobbering settings.json without --overwrite-settings.
	if out := f.fails("install", "--app", f.srcProd, "--target", "localhost:4000", "--no-launch"); !strings.Contains(out, "already exists") {
		t.Fatalf("expected settings.json overwrite protection, got:\n%s", out)
	}

	// Simulate BOTH legacy OkProxy Client (PID 111) AND fresh OkProxy Go (PIDs 222, 223) running.
	procs := "111 /Applications/OkProxy Client.app/Contents/MacOS/OkProxyClient\n" +
		"112 " + filepath.Join(f.home, ".okproxy", "node", "bin", "node") + " apps/client/index.js\n" +
		"222 " + filepath.Join(appPath, "Contents", "MacOS", "OkProxyGo") + "\n" +
		"223 " + filepath.Join(appPath, "Contents", "MacOS", "okproxy") + " app --menu\n"
	mustWrite(t, procsFile, procs, 0o644)

	// Update without --restart fails cleanly.
	if out := f.fails("install", "--app", f.srcProd, "--no-launch"); !strings.Contains(out, "already running") {
		t.Fatalf("expected running-app refusal, got:\n%s", out)
	}

	// Build v2 bundle and update with --restart.
	srcV2 := filepath.Join(f.root, "dist-v2", "OkProxy Go.app")
	f.makeBundle(srcV2, "OkProxyGo", "hq.okbrain.okproxy.go", ".okproxy-go", "4781", "false", "okproxy v2-test")
	// Note: when mock kill stops 222, also clear 223 to simulate child exiting on stdin EOF.
	f.writeMock("kill", `#!/bin/sh
sig=""
case "$1" in -*) sig="$1"; shift ;; esac
for p in "$@"; do
  echo "kill $sig $p" >> "$MOCK_LOG"
  if [ "$p" = "222" ]; then
    grep -Ev '^(222|223) ' "$MOCK_PROCS" > "$MOCK_PROCS.tmp" || true
    mv -f "$MOCK_PROCS.tmp" "$MOCK_PROCS"
  fi
done
exit 0
`)

	out := f.ok("install", "--app", srcV2, "--restart", "--no-launch")
	if !strings.Contains(out, "Installed "+appPath+" (okproxy v2-test)") {
		t.Fatalf("expected v2 install, got:\n%s", out)
	}

	// Legacy processes 111 & 112 MUST still be untouched in MOCK_PROCS and NEVER killed.
	remProcs, _ := os.ReadFile(procsFile)
	if !strings.Contains(string(remProcs), "111 /Applications/OkProxy Client.app") || !strings.Contains(string(remProcs), "112 ") {
		t.Fatalf("legacy processes were disturbed:\n%s", string(remProcs))
	}
	calls, _ := os.ReadFile(f.logFile)
	if strings.Contains(string(calls), "kill -TERM 111") || strings.Contains(string(calls), "112") {
		t.Fatalf("legacy process was signaled:\n%s", string(calls))
	}
	if !strings.Contains(string(calls), "kill -TERM 222") {
		t.Fatalf("expected SIGTERM to fresh OkProxyGo PID 222, got:\n%s", string(calls))
	}

	// Uninstall dry-run changes nothing.
	dryUninstall := f.ok("uninstall", "--purge-state", "--dry-run")
	if !strings.Contains(dryUninstall, "Dry run: nothing will be changed.") {
		t.Fatalf("unexpected uninstall dry-run:\n%s", dryUninstall)
	}
	if _, err := os.Stat(appPath); err != nil {
		t.Fatal("uninstall --dry-run removed app")
	}

	// Uninstall without --purge-state removes app, keeps ~/.okproxy-go.
	f.ok("uninstall")
	if _, err := os.Stat(appPath); err == nil {
		t.Fatal("uninstall did not remove OkProxy Go.app")
	}
	if _, err := os.Stat(filepath.Join(f.home, ".okproxy-go", "identity.okproxy")); err != nil {
		t.Fatal("uninstall without --purge-state removed state dir")
	}

	// Uninstall with --purge-state removes ~/.okproxy-go, legacy ~/.okproxy stays untouched.
	f.ok("uninstall", "--purge-state")
	if _, err := os.Stat(filepath.Join(f.home, ".okproxy-go")); err == nil {
		t.Fatal("uninstall --purge-state did not remove ~/.okproxy-go")
	}
	f.assertLegacyUntouched()
}

func TestMacFreshDevMode(t *testing.T) {
	f := newFreshEnv(t)
	devApp := filepath.Join(f.home, "Applications", "OkProxy Go-Dev.app")
	devState := filepath.Join(f.home, ".okproxy-go-dev")

	out := f.ok("install", "--dev", "--app", f.srcDev, "--no-launch")
	if !strings.Contains(out, "Installed "+devApp) {
		t.Fatalf("unexpected dev install output:\n%s", out)
	}
	if _, err := os.Stat(devApp); err != nil {
		t.Fatalf("dev app not installed: %v", err)
	}
	if _, err := os.Stat(devState); err != nil {
		t.Fatalf("dev state dir not created: %v", err)
	}

	status := f.ok("status", "--dev")
	if !strings.Contains(status, "hq.okbrain.okproxy.go.dev") || !strings.Contains(status, "127.0.0.1:4782") {
		t.Fatalf("unexpected dev status:\n%s", status)
	}

	f.ok("uninstall", "--dev", "--purge-state")
	if _, err := os.Stat(devApp); err == nil {
		t.Fatal("dev uninstall left app")
	}
	if _, err := os.Stat(devState); err == nil {
		t.Fatal("dev uninstall --purge-state left state dir")
	}
	f.assertLegacyUntouched()
}

func mustMkdir(t *testing.T, path string, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, perm); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
}

func mustWrite(t *testing.T, path, content string, perm os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
