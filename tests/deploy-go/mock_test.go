//go:build linux

package deploygo

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

// The test binary is every mocked command: bin/systemctl is a link to it, and
// TestMain calls the function for that name. All of them share one state file.
var mocks map[string]func(args []string) int

func init() {
	mocks = map[string]func([]string) int{
		"ssh": ssh, "scp": scp, "sudo": sudo, "systemctl": systemctl, "deploy-runner": deployRunner, "unit-runner": unitRunner,
		"okproxy-mock": okproxy, "curl": curl, "ufw": ufw, "ss": ss, "sshd": sshd, "runuser": runuser,
		"install": install, "mv": move, "sleep": sleep, "uname": uname, "loginctl": quiet("loginctl"),
		"useradd": quiet("useradd"), "chown": quiet("chown"), "restorecon": quiet("restorecon"),
		"open": openApp, "OkProxyClient": fakeApp, "OkProxyClient-Dev": fakeApp, "node": fakeApp, "pgrep": pgrep, "launchctl": launchctl, "job-runner": jobRunner,
		"defaults": defaults, "plutil": plutil, "ditto": ditto,
	}
}

type state struct {
	Dir     string // the sandbox
	Active  map[string]bool
	Enabled map[string]bool
	Loaded  map[string]string // unit files as of the last daemon-reload
	Running map[string][]string
	Faults  map[string]int
	Clients map[string]string // session name -> domain

	UFWActive bool
	UFWRules  []string
	UFWDeny   bool

	Real            bool           // units and curl run for real, see real_test.go
	NoProbe         []string       // versions of okproxy without the command probe
	OldCurl         bool           // curl has no hybrid key exchange
	WriteRealStatus bool           // mocked okproxy-go writes real status.json for real `okproxy status`
	Runners         map[string]int // unit to the process that runs it

	DeployPID       int
	Imported        string // argument of --import-caddy
	ImportedDomains []string

	// Mac
	System            string // uname -s
	AppPID            int
	AppKind           string // old or go
	Apps              []int  // every process that `open` started
	JobRunner, JobPID int
}

func newState(dir string) state {
	return state{
		Dir:    dir,
		Active: map[string]bool{}, Enabled: map[string]bool{}, Loaded: map[string]string{}, Running: map[string][]string{},
		Faults: map[string]int{}, Clients: map[string]string{}, Runners: map[string]int{}, System: "Linux",
	}
}

// withState runs f while no other mock can use the state.
func withState(dir string, f func(*state)) error {
	lock, err := os.OpenFile(dir+"/state.lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	st := newState(dir)
	if data, err := os.ReadFile(dir + "/state.json"); err == nil {
		if err := json.Unmarshal(data, &st); err != nil {
			return err
		}
	}
	f(&st)
	// Some tests kill the mocks at any moment, so replace the file in one step.
	if err := os.WriteFile(dir+"/state.tmp", []byte(pretty(st)), 0o600); err != nil {
		return err
	}
	return os.Rename(dir+"/state.tmp", dir+"/state.json")
}

func mockDir() string { return os.Getenv("MOCK_DIR") }

func use(f func(*state)) {
	if err := withState(mockDir(), f); err != nil {
		panic(err)
	}
}

// record logs the call and reports whether a fault was ordered for it.
func record(name string, args []string) (failed bool) {
	call := strings.Join(append([]string{name}, args...), " ")
	f, err := os.OpenFile(mockDir()+"/calls.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	fmt.Fprintln(f, call)
	f.Close()
	use(func(st *state) {
		for prefix := range st.Faults {
			if strings.HasPrefix(call+" ", prefix+" ") && st.fault(prefix) {
				failed = true
			}
		}
	})
	if failed {
		fmt.Fprintln(os.Stderr, "mock fault:", call)
	}
	return failed
}

func (st *state) fault(name string) bool {
	n := st.Faults[name]
	if n > 0 {
		st.Faults[name] = n - 1
	}
	return n != 0
}

func quiet(name string) func([]string) int {
	return func(args []string) int {
		if record(name, args) {
			return 1
		}
		return 0
	}
}

func execute(name string, args ...string) int {
	path, err := exec.LookPath(name)
	if err != nil {
		fmt.Fprintln(os.Stderr, name+": command not found")
		return 127
	}
	fmt.Fprintln(os.Stderr, syscall.Exec(path, append([]string{name}, args...), os.Environ()))
	return 126
}

func detached(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd
}

// --------------------------------------------------------------- your machine

func ssh(args []string) int {
	if record("ssh", args) {
		return 255
	}
	command := args[len(args)-1]
	cmd := exec.Command("sh", "-c", command) // like the login shell on the target
	cmd.Dir = os.Getenv("HOME")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return 255
	}
	lost := false
	use(func(st *state) { lost = strings.Contains(command, "remote-go.sh") && st.fault("lose ssh") })
	if lost {
		waitForFile(mockDir() + "/in-gate")
		syscall.Kill(-cmd.Process.Pid, syscall.SIGHUP)
		cmd.Wait()
		os.WriteFile(mockDir()+"/ssh-is-gone", nil, 0o600)
		return 255
	}
	cmd.Wait()
	return cmd.ProcessState.ExitCode()
}

func waitForFile(path string) {
	for range 1000 {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func scp(args []string) int {
	if record("scp", args) {
		return 1
	}
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if args[0] == "-P" {
			args = args[1:]
		}
		args = args[1:]
	}
	_, dir, _ := strings.Cut(args[len(args)-1], ":")
	files := args[:len(args)-1]
	use(func(st *state) {
		if st.fault("truncate upload") {
			os.WriteFile(files[0], []byte("half"), 0o600)
		}
	})
	return execute("cp", append(files, filepath.Join(os.Getenv("HOME"), dir))...)
}

func sudo(args []string) int { record("sudo", args); return execute(args[0], args[1:]...) }

func sleep([]string) int { time.Sleep(3 * time.Millisecond); return 0 }

func uname(args []string) int {
	use(func(st *state) {
		if args[0] == "-s" {
			fmt.Println(st.System)
		} else {
			fmt.Println("x86_64")
		}
	})
	return 0
}

// ----------------------------------------------------------------- the target

func runuser(args []string) int {
	record("runuser", args)
	if len(args) < 4 || args[0] != "-u" || args[2] != "--" {
		return 1
	}
	return execute(args[3], args[4:]...)
}

// install drops the owner, which only root could set.
func install(args []string) int {
	if record("install", args) {
		return 1
	}
	var rest []string
	for i := 0; i < len(args); i++ {
		if args[i] == "-o" || args[i] == "-g" {
			i++
			continue
		}
		rest = append(rest, args[i])
	}
	return execute("/usr/bin/install", rest...)
}

func move(args []string) int {
	if record("mv", args) {
		return 1
	}
	var rebootAfter bool
	var group int
	use(func(st *state) {
		if len(args) > 0 && strings.Contains(strings.Join(args, " "), "/current.new ") && st.fault("reboot during commit") {
			rebootAfter = true
			group = st.DeployPID
		}
	})
	if rebootAfter {
		// Complete the move (partial commit), then simulate a sudden power loss
		// and reboot before the rest of keep runs.
		cmd := exec.Command("/usr/bin/mv", args...)
		cmd.Run()
		performReboot()
		if group > 1 {
			syscall.Kill(-group, syscall.SIGKILL)
		}
		return 1
	}
	var writeStatus bool
	use(func(st *state) { writeStatus = st.WriteRealStatus })
	if writeStatus {
		cmd := exec.Command("/usr/bin/mv", args...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				return ee.ExitCode()
			}
			return 1
		}
		use(func(st *state) {
			if st.Active["okproxy-go"] {
				st.writeMockServerStatus(st.Running["okproxy-go"])
			}
		})
		return 0
	}
	return execute("/usr/bin/mv", args...)
}

// unitDirs is in the order of precedence of systemd. The units that were there
// before, such as the Node server, are in etc.
func (st *state) unitDirs() []string {
	return []string{
		st.Dir + "/root/run/systemd/system", st.Dir + "/root/usr/local/lib/systemd/system",
		st.Dir + "/root/run/user/systemd/user", st.Dir + "/home/.local/share/systemd/user",
		st.Dir + "/etc",
	}
}

func (st *state) unitFile(unit string) string {
	for _, dir := range st.unitDirs() {
		if data, err := os.ReadFile(dir + "/" + unit + ".service"); err == nil {
			return string(data)
		}
	}
	return ""
}

func (st *state) reload() {
	st.Loaded = map[string]string{}
	for _, dir := range slices.Backward(st.unitDirs()) {
		files, _ := filepath.Glob(dir + "/*.service")
		for _, f := range files {
			data, _ := os.ReadFile(f)
			st.Loaded[strings.TrimSuffix(filepath.Base(f), ".service")] = string(data)
		}
	}
}

func directive(unit, name string) string {
	for line := range strings.Lines(unit) {
		if value, ok := strings.CutPrefix(line, name+"="); ok {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// words undoes the quoting of an ExecStart line like systemd.
func words(line string) (out []string) {
	for line = strings.TrimSpace(line); line != ""; line = strings.TrimSpace(line) {
		var word strings.Builder
		quoted := line[0] == '"'
		i := 0
		if quoted {
			i = 1
		}
		for ; i < len(line); i++ {
			c := line[i]
			if quoted && c == '"' {
				i++
				break
			}
			if !quoted && c == ' ' {
				break
			}
			if c == '\\' || (c == '%' || c == '$') && i+1 < len(line) && line[i+1] == c {
				i++
				c = line[i]
			} else if c == '%' || c == '$' {
				c = '?' // systemd would replace it
			}
			word.WriteByte(c)
		}
		out = append(out, word.String())
		line = line[i:]
	}
	return out
}

func option(args []string, name string) string {
	if i := slices.Index(args, name); i >= 0 && i+1 < len(args) {
		return args[i+1]
	}
	return ""
}

func ports(unit string, args []string) (out []string) {
	switch unit {
	case "okproxy":
		return []string{"9443", "8080"}
	case "caddy":
		return []string{"80", "443"}
	}
	for _, name := range []string{"--tls-addr", "--http-addr", "--edge-http-addr", "--edge-https-addr"} {
		if a := option(args, name); a != "" {
			out = append(out, a[strings.LastIndex(a, ":")+1:])
		}
	}
	return out
}

// start returns false only if systemctl start would fail. A server that cannot
// bind its port starts and then dies, as with a real one.
func (st *state) start(unit string) bool {
	text := st.Loaded[unit]
	if text == "" {
		return false
	}
	for _, other := range strings.Fields(directive(text, "Conflicts")) {
		st.Active[strings.TrimSuffix(other, ".service")] = false
	}
	args := words(directive(text, "ExecStart"))
	if len(args) == 0 {
		return false
	}
	if _, err := os.Stat(args[0]); err != nil {
		return false
	}
	if st.Real {
		return st.launch(unit, text)
	}
	for other, active := range st.Active {
		if active && other != unit {
			for _, p := range ports(other, st.Running[other]) {
				if slices.Contains(ports(unit, args), p) {
					st.Active[unit] = false
					return true
				}
			}
		}
	}
	st.Active[unit], st.Running[unit] = true, args
	if st.WriteRealStatus && unit == "okproxy-go" {
		st.writeMockServerStatus(args)
	}
	return true
}

func (st *state) writeMockServerStatus(args []string) {
	statusFile := option(args, "--status-file")
	if statusFile == "" {
		return
	}
	regPath := option(args, "--registry")
	var regGen uint64
	regHealthy := true
	regErr := ""
	if data, err := os.ReadFile(regPath); err != nil {
		regHealthy = false
		regErr = err.Error()
	} else {
		var parsed struct {
			Generation uint64 `json:"generation"`
		}
		if err := json.Unmarshal(data, &parsed); err != nil || parsed.Generation == 0 {
			regHealthy = false
			regErr = "invalid registry json"
		} else {
			regGen = parsed.Generation
		}
	}
	if st.fault("unhealthy") {
		regHealthy = false
		regErr = "mock unhealthy"
	}
	now := time.Now().UTC()
	payload := map[string]any{
		"v":               1,
		"pid":             os.Getpid(),
		"mode":            "edge",
		"started":         now,
		"updated":         now,
		"identityExpires": now.Add(365 * 24 * time.Hour),
		"registry": map[string]any{
			"generation": regGen,
			"healthy":    regHealthy,
			"error":      regErr,
		},
		"sessions": []any{},
	}
	os.MkdirAll(filepath.Dir(statusFile), 0o700)
	data, _ := json.MarshalIndent(payload, "", "  ")
	os.WriteFile(statusFile, append(data, '\n'), 0o600)
}

func systemctl(args []string) int {
	failed := record("systemctl", args)
	isUser := false
	if len(args) > 0 && args[0] == "--user" {
		isUser = true
		args = args[1:]
	}
	command, unit := args[0], args[len(args)-1]
	if failed {
		return 1
	}
	code := 0
	use(func(st *state) {
		if st.Real && !strings.HasSuffix(unit, "-deploy") {
			st.Active[unit] = alive(st.Runners[unit])
		}
		has := func() {
			if st.unitFile(unit) == "" {
				code = 4
			}
		}
		switch command {
		case "daemon-reload":
			st.reload()
		case "reset-failed":
		case "is-active":
			word := "inactive"
			if st.Active[unit] {
				word = "active"
			} else {
				code = 3
			}
			if !slices.Contains(args, "--quiet") {
				fmt.Println(word)
			}
		case "is-enabled":
			fmt.Println(map[bool]string{true: "enabled", false: "disabled"}[st.Enabled[unit]])
		case "cat":
			has()
		case "show":
			fmt.Printf("{ path=/usr/local/bin/node ; argv[]=%s ; ignore_errors=no }\n", directive(st.Loaded[unit], "ExecStart"))
		case "enable", "disable":
			has()
			st.Enabled[unit] = command == "enable"
			if slices.Contains(args, "--now") {
				if command == "disable" {
					st.stop(unit)
				} else if !st.start(unit) {
					code = 1
				}
			}
		case "stop":
			st.stop(unit)
		case "start":
			if !strings.HasSuffix(unit, "-deploy") {
				if !st.start(unit) {
					code = 1
				}
				return
			}
			scope := "system"
			if isUser {
				scope = "user"
			}
			cmd := detached("deploy-runner", unit, st.Loaded[unit], scope)
			if err := cmd.Start(); err != nil {
				panic(err)
			}
			st.Active[unit], st.DeployPID = true, cmd.Process.Pid
		default:
			fmt.Fprintln(os.Stderr, "mock systemctl: unknown command", args)
			code = 1
		}
	})
	return code
}

func (st *state) stop(unit string) {
	if pid := st.Runners[unit]; st.Real && alive(pid) {
		syscall.Kill(pid, syscall.SIGTERM)
		for alive(pid) {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if st.WriteRealStatus && unit == "okproxy-go" {
		if statusFile := option(st.Running[unit], "--status-file"); statusFile != "" {
			os.Remove(statusFile)
		}
	}
	st.Active[unit] = false
}

func (st *state) launch(unit, text string) bool {
	run := st.Dir + "/root/run"
	if directive(text, "WantedBy") == "default.target" {
		run = os.Getenv("XDG_RUNTIME_DIR")
	}
	log, err := os.OpenFile(st.Dir+"/"+unit+".log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	defer log.Close()
	cmd := detached("unit-runner", text, run)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		panic(err)
	}
	st.Active[unit], st.Runners[unit] = true, cmd.Process.Pid
	return true
}

// unitRunner is systemd for one unit, as far as the scripts depend on it: the
// runtime directory, the restarts and the exit code that prevents them.
func unitRunner(args []string) int {
	unit := args[0]
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	if name := directive(unit, "RuntimeDirectory"); name != "" {
		dir := args[1] + "/" + name
		if err := os.MkdirAll(dir, 0o700); err != nil {
			panic(err)
		}
		defer os.RemoveAll(dir)
	}
	for {
		w := words(directive(unit, "ExecStart"))
		cmd := exec.Command(w[0], w[1:]...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Start(); err != nil {
			panic(err)
		}
		ended := make(chan struct{})
		go func() { cmd.Wait(); close(ended) }()
		select {
		case <-stop:
			cmd.Process.Signal(syscall.SIGTERM)
			<-ended
			return 0
		case <-ended:
		}
		code := cmd.ProcessState.ExitCode()
		fmt.Println("unit-runner: exit code", code)
		if slices.Contains(strings.Fields(directive(unit, "RestartPreventExitStatus")), fmt.Sprint(code)) {
			return 0
		}
		select {
		case <-stop:
			return 0
		case <-time.After(200 * time.Millisecond): // RestartSec, but faster
		}
	}
}

// deployRunner is systemd for the deployment unit: ExecStopPost runs however
// ExecStart ended. System deploy units run without HOME, matching real systemd.
func deployRunner(args []string) int {
	stripHome := len(args) < 3 || args[2] != "user"
	var env []string
	if stripHome {
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, "HOME=") {
				env = append(env, kv)
			}
		}
	}
	for _, name := range []string{"ExecStart", "ExecStopPost"} {
		w := words(directive(args[1], name))
		cmd := exec.Command(w[0], w[1:]...)
		if stripHome {
			cmd.Env = env
		}
		cmd.Run()
	}
	use(func(st *state) { st.Active[args[0]] = false })
	return 0
}

// reboot kills the deployment, empties /run and starts the enabled units.
func (st *state) reboot() {
	os.RemoveAll(st.Dir + "/root/run")
	os.MkdirAll(st.Dir+"/root/run", 0o755)
	st.Active = map[string]bool{}
	st.reload()
	for unit, enabled := range st.Enabled {
		if enabled && directive(st.Loaded[unit], "Type") != "oneshot" {
			st.start(unit)
		}
	}
}

// performReboot simulates a full reboot including enabled oneshot boot-recovery
// units with ConditionPathExists before starting normal services.
func performReboot() {
	var oneshots [][]string
	var deployUnits []string
	use(func(st *state) {
		for u, active := range st.Active {
			if active && strings.HasSuffix(u, "-deploy") {
				deployUnits = append(deployUnits, u)
			}
		}
		os.RemoveAll(st.Dir + "/root/run")
		os.MkdirAll(st.Dir+"/root/run", 0o755)
		st.Active = map[string]bool{}
		// Keep deploy unit marked active until boot finishes so the caller's
		// detach loop doesn't race ahead of the simulated reboot.
		for _, u := range deployUnits {
			st.Active[u] = true
		}
		st.reload()
		for unit, enabled := range st.Enabled {
			if !enabled {
				continue
			}
			text := st.Loaded[unit]
			if directive(text, "Type") != "oneshot" {
				continue
			}
			cond := directive(text, "ConditionPathExists")
			if cond != "" {
				if _, err := os.Stat(cond); err != nil {
					continue
				}
			}
			if w := words(directive(text, "ExecStart")); len(w) > 0 {
				oneshots = append(oneshots, w)
			}
		}
	})
	for _, w := range oneshots {
		exec.Command(w[0], w[1:]...).Run()
	}
	use(func(st *state) {
		for _, u := range deployUnits {
			st.Active[u] = false
		}
		st.reload()
		for unit, enabled := range st.Enabled {
			if enabled && directive(st.Loaded[unit], "Type") != "oneshot" {
				st.start(unit)
			}
		}
	})
}

func serverStatus(st *state, unit string, expect []string, minGen int) (lines []string, ok bool) {
	args := st.Running[unit]
	if !st.Active[unit] || st.fault("unhealthy") {
		return []string{"the server is not healthy"}, false
	}
	registry, regReadErr := os.ReadFile(option(args, "--registry"))
	generation := strings.TrimSpace(string(registry))
	if st.fault("old generation") {
		generation = "generation 0"
	}
	genNum := 0
	fmt.Sscanf(generation, "generation %d", &genNum)
	regHealthy := regReadErr == nil && !st.fault("registry unhealthy")
	legacyUnhealthy := st.fault("legacy unhealthy")

	lines, ok = append(lines, generation), true
	if regHealthy {
		lines = append(lines, "registry healthy")
	} else {
		errMsg := "bad signature"
		if regReadErr != nil {
			errMsg = regReadErr.Error()
		}
		lines = append(lines, "registry unhealthy: "+errMsg)
		ok = false
	}
	if legacyUnhealthy {
		lines = append(lines, "legacy unhealthy: crl missing")
		if minGen == 0 {
			ok = false
		}
	}
	if minGen > 0 {
		if genNum < minGen {
			lines = append(lines, fmt.Sprintf("registry generation is %d, want at least %d", genNum, minGen))
			ok = false
		}
		return lines, ok
	}
	var connected []string
	if option(args, "--tls-addr") == ":9443" {
		for name, domain := range st.Clients {
			if strings.HasPrefix(name, "legacy:") && option(args, "--legacy-dir") == "" || st.Faults["no session "+name] != 0 {
				continue
			}
			connected = append(connected, name)
			if key := name; strings.HasPrefix(key, "legacy:") {
				lines = append(lines, "session "+key+" old: "+domain+", 1 lane(s)")
			} else {
				lines = append(lines, "session dual:"+strings.Repeat("a", 32)+" "+name+": "+domain+", 1 lane(s)")
			}
		}
	}
	for _, name := range expect {
		if !slices.Contains(connected, name) {
			lines, ok = append(lines, "missing session "+name), false
		}
	}
	return lines, ok
}

func okproxy(args []string) int {
	version, args := args[0], args[1:]
	if record("okproxy", args) {
		return 1
	}
	switch args[0] {
	case "version":
		fmt.Println("okproxy", version)
	case "ca": // inspect FILE: the fake files are what inspect prints
		data, err := os.ReadFile(args[2])
		if err != nil || strings.Contains(string(data), "damaged") {
			fmt.Fprintln(os.Stderr, "not an okproxy file")
			return 1
		}
		os.Stdout.Write(data)
	case "server":
		dir := option(args, "--import-caddy")
		if _, err := os.Stat(dir + "/certificates"); err != nil {
			return 1
		}
		found, _ := filepath.Glob(dir + "/certificates/*/*")
		for i := range found {
			found[i] = filepath.Base(found[i])
		}
		var imported, retained []string
		use(func(st *state) {
			st.Imported = dir
			for _, d := range found {
				if slices.Contains(st.ImportedDomains, d) {
					retained = append(retained, d)
				} else {
					imported = append(imported, d)
					st.ImportedDomains = append(st.ImportedDomains, d)
				}
			}
		})
		fmt.Printf("Imported %d certificate(s): %s\n", len(imported), strings.Join(imported, " "))
		fmt.Printf("Retained %d certificate(s): %s\n", len(retained), strings.Join(retained, " "))
		fmt.Printf("Usable %d certificate(s): %s\n", len(found), strings.Join(found, " "))
	case "status":
		return okproxyStatus(args)
	case "probe":
		return okproxyProbe(version, args)
	default:
		return 2
	}
	return 0
}

// okproxyProbe sees the same websites as curl, but always has hybrid key exchange.
func okproxyProbe(version string, args []string) int {
	code, body, rc := "000", "", 0
	missing := false
	url := args[len(args)-1]
	use(func(st *state) {
		if missing = slices.Contains(st.NoProbe, version); !missing && url != "--help" {
			if st.System == "Darwin" {
				code = macAnswer(st, url)
				return
			}
			code, body, rc = st.answer(url, option(args, "--connect") == "127.0.0.1:443", "")
		}
	})
	switch {
	case missing:
		fmt.Fprintln(os.Stderr, `okproxy: unknown command "probe"`)
		return 2
	case url == "--help":
		return 0
	}
	if file := option(args, "--output"); file != "" {
		os.WriteFile(file, []byte(body), 0o600)
	}
	fmt.Println(code)
	if rc != 0 || code == "000" {
		return 1
	}
	return 0
}

func okproxyStatus(args []string) int {
	file := option(args, "--status-file")
	unit := filepath.Base(filepath.Dir(file))
	if unit == "okproxy" {
		unit = "okproxy-go"
	}
	var expect []string
	minGen := 0
	for i, a := range args {
		if a == "--expect" && i+1 < len(args) {
			expect = append(expect, args[i+1])
		}
		if a == "--registry-generation" && i+1 < len(args) {
			fmt.Sscanf(args[i+1], "%d", &minGen)
		}
	}
	if option(args, "--wait") != "" {
		os.WriteFile(mockDir()+"/in-gate", nil, 0o600)
		var lost, kill, reboot bool
		var group int
		use(func(st *state) {
			lost = st.Faults["wait for the loss of ssh"] != 0
			kill, reboot = st.fault("kill the deployment"), st.fault("reboot")
			if group = st.DeployPID; reboot {
				st.reboot()
			}
		})
		if lost {
			waitForFile(mockDir() + "/ssh-is-gone")
		}
		if kill {
			syscall.Kill(os.Getppid(), syscall.SIGKILL)
			return 1
		}
		if reboot {
			syscall.Kill(-group, syscall.SIGKILL)
		}
	}
	code := 0
	use(func(st *state) {
		if strings.HasPrefix(unit, "okproxy-client") {
			if !st.Active[unit] || st.fault("not connected") {
				fmt.Println("state reconnecting\nrefused by the server")
				code = 1
			} else {
				fmt.Println("state connected")
			}
			return
		}
		lines, ok := serverStatus(st, unit, expect, minGen)
		fmt.Println(strings.Join(lines, "\n"))
		if !ok {
			code = 1
		}
	})
	return code
}

func curl(args []string) int {
	record("curl", args)
	real := false
	if use(func(st *state) { real = st.Real }); real {
		return execute("/usr/bin/curl", args...)
	}
	url := args[len(args)-1]
	// Otherwise a proxy or a curlrc could answer instead of this address.
	if (option(args, "--resolve") != "" || strings.HasPrefix(url, "http://127.0.0.1")) &&
		(args[0] != "-q" || option(args, "--noproxy") != "*") {
		fmt.Fprintln(os.Stderr, "mock curl: the request is not pinned:", args)
		return 99
	}
	outFile := option(args, "-o")
	code := "000"
	body := ""
	rc := 0
	use(func(st *state) {
		// The Go edge refuses a curl without hybrid key exchange. Caddy does not.
		hybridOnly := strings.HasPrefix(url, "https://") && !st.Active["caddy"]
		switch {
		case st.OldCurl && slices.Contains(args, "--curves"):
			rc = 59
		case st.OldCurl && hybridOnly:
			rc = 35
		case st.System == "Darwin":
			code = macAnswer(st, url)
		default:
			domain, _, _ := strings.Cut(strings.TrimPrefix(url, "https://"), "/")
			local := option(args, "--resolve") == domain+":443:127.0.0.1"
			code, body, rc = st.answer(url, local, strings.TrimPrefix(option(args, "-H"), "Host: "))
		}
	})
	if outFile != "" && outFile != "/dev/null" {
		os.WriteFile(outFile, []byte(body), 0o600)
	}
	fmt.Print(code)
	if rc != 0 {
		return rc
	}
	if code == "000" {
		return 7
	}
	return 0
}

// answer is what a website says. local means that the request goes to this
// machine whatever DNS says; host is the Host header, if it is not in the URL.
// rc is the exit code of curl if the transfer breaks off.
func (st *state) answer(url string, local bool, host string) (code, body string, rc int) {
	code = "000"
	// Faults that simulate realistic transfer and HTTP edge cases.
	_, noTrial := os.Stat(st.Dir + "/root/run/systemd/system/okproxy-go.service")
	_, noClientTrial := os.Stat(st.Dir + "/root/run/systemd/system/okproxy-client-go-a0.service")
	_, noUserTrial := os.Stat(st.Dir + "/root/run/user/systemd/user/okproxy-client-go-a0.service")
	inTrial := noTrial == nil || noClientTrial == nil || noUserTrial == nil

	if strings.HasPrefix(url, "https://a0.") { // through the internet, for the client tests
		if st.Active["okproxy-client-a0"] || st.Active["okproxy-client-go-a0"] {
			code, body = "200", "ok"
			if st.fault("curl returns 401") {
				code, body = "401", "Unauthorized"
			}
		} else {
			code, body = "502", "Tunnel client not connected for a0.example.com"
		}
		if st.Active["okproxy-client-go-a0"] {
			switch {
			case st.fault("public address broken"):
				code, body = "502", "Bad Gateway"
			case st.fault("curl partial body"):
				code, body, rc = "200", "truncated", 18
			case st.fault("curl returns 404 unknown"):
				code, body = "404", "Unknown tunnel domain"
			}
		}
		return
	}
	domain := host
	reqPath := "/"
	if rest, ok := strings.CutPrefix(url, "http://127.0.0.1:8080"); ok && rest != "" {
		reqPath = rest
	}
	goArgs := st.Running["okproxy-go"]
	live := st.Active["okproxy-go"] && option(goArgs, "--http-addr") == "127.0.0.1:8080"
	if rest, ok := strings.CutPrefix(url, "https://"); ok {
		d, p, hasSlash := strings.Cut(rest, "/")
		domain = d
		if hasSlash {
			reqPath = "/" + p
		}
		edge := st.Active["okproxy-go"] && slices.Contains(goArgs, "--edge")
		if !local || !edge && !st.Active["caddy"] {
			return
		}
		live = live || edge
	}
	if live && inTrial && st.fault("the new state answers 502") {
		code, body = "502", "Bad Gateway"
	} else if live && inTrial && st.fault("curl partial body") {
		code, body, rc = "200", "truncated", 18
	} else if live && inTrial && st.fault("curl returns 404 unknown") {
		code, body = "404", "Unknown tunnel domain"
	} else if live && st.fault("curl returns 401") {
		code, body = "401", "Unauthorized"
	} else if live && st.fault("curl path healthz") {
		if reqPath == "/healthz" {
			code, body = "200", "healthy"
		} else {
			code, body = "500", "root broken"
		}
	} else if live || st.Active["okproxy"] && st.Faults["node is broken"] == 0 {
		code, body = "404", "Unknown tunnel domain"
		if slices.Contains(clientDomains(st), domain) {
			code, body = "200", "ok"
		}
	}
	return
}

func clientDomains(st *state) (out []string) {
	for _, d := range st.Clients {
		out = append(out, d)
	}
	return out
}

func ufw(args []string) int {
	if record("ufw", args) {
		return 1
	}
	code := 0
	use(func(st *state) {
		switch strings.Join(args, " ") {
		case "status":
			fmt.Println(map[bool]string{true: "Status: active", false: "Status: inactive"}[st.UFWActive])
		case "show added":
			fmt.Println("Added user rules (see 'ufw status' for running firewall):")
			for _, r := range st.UFWRules {
				fmt.Println("ufw " + r)
			}
		case "default deny incoming":
			st.UFWDeny = true
		case "default allow outgoing":
		case "--force enable":
			st.UFWActive = true
		default:
			if args[0] != "allow" {
				code = 1
			} else if st.Faults["ufw forgets"] == 0 {
				st.UFWRules = append(st.UFWRules, strings.Join(args, " "))
			}
		}
	})
	return code
}

func ss([]string) int {
	fmt.Println("LISTEN 0 128 0.0.0.0:2222 0.0.0.0:*\nLISTEN 0 128 [::]:9443 [::]:*")
	return 0
}

func sshd([]string) int {
	failed := record("sshd", nil)
	if failed {
		return 1
	}
	fmt.Println("port 22\nport 2222\npermitrootlogin no")
	return 0
}

// --------------------------------------------------------------------- the Mac

// alive does not count a process that ended but was not collected yet.
func alive(pid int) bool {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	return pid > 1 && err == nil && !bytes.Contains(stat, []byte(") Z "))
}

func macAnswer(st *state, url string) string {
	switch {
	case strings.Contains(url, "canary"):
		if st.Faults["canary broken"] != 0 {
			return "404"
		}
		return "200"
	case !alive(st.AppPID):
		return "502"
	case st.AppKind == "go":
		if st.fault("kill the watchdog") {
			syscall.Kill(st.JobPID, syscall.SIGKILL)
		}
		if st.Faults["new app fails later"] > 0 {
			st.Faults["new app fails later"]--
			if st.Faults["new app fails later"] == 0 {
				st.Faults["new app does not connect"] = -1
			}
		}
		if st.fault("new app does not connect") {
			return "502"
		}
	case st.fault("old app does not connect"):
		return "502"
	}
	return "302"
}

func openApp(args []string) int {
	if record("open", args) {
		return 1
	}
	app := args[len(args)-1]
	files, _ := filepath.Glob(app + "/Contents/MacOS/OkProxyClient*")
	if len(files) != 1 {
		return 1
	}
	code := 0
	use(func(st *state) {
		if !strings.Contains(app, "-Dev") && alive(st.AppPID) {
			return // open only activates a running app
		}
		launch := func(args ...string) int {
			cmd := detached(files[0])
			cmd.Args = args
			if err := cmd.Start(); err != nil {
				code = 1
				return 0
			}
			st.Apps = append(st.Apps, cmd.Process.Pid)
			return cmd.Process.Pid
		}
		pid := launch(files[0])
		if strings.Contains(app, "-Dev") {
			return
		}
		st.AppPID, st.AppKind = pid, "go"
		if _, err := os.Stat(app + "/Contents/MacOS/okproxy"); err != nil {
			st.AppKind = "old"
			home := os.Getenv("HOME") + "/.okproxy"
			launch(home+"/node/bin/node", home+"/repo/apps/client/index.js", "--server", "x:9443")
		}
	})
	return code
}

func fakeApp([]string) int {
	stubborn := false
	use(func(st *state) { stubborn = st.Faults["app ignores SIGTERM"] != 0 })
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM)
	for {
		select {
		case <-c:
			if !stubborn {
				return 0
			}
		case <-time.After(100 * time.Millisecond):
			if _, err := os.Stat(mockDir()); err != nil {
				return 0 // the test is over
			}
		}
	}
}

// commandLine is empty for a process that ended.
func commandLine(pid int) string {
	data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	return strings.TrimSpace(strings.ReplaceAll(string(data), "\x00", " "))
}

func pgrep(args []string) int {
	if len(args) != 4 || args[0] != "-U" || args[2] != "-f" {
		return 2
	}
	pattern, code := regexp.MustCompile(args[3]), 1
	use(func(st *state) {
		for _, pid := range st.Apps {
			if line := commandLine(pid); line != "" && pattern.MatchString(line) {
				fmt.Println(pid)
				code = 0
			}
		}
	})
	return code
}

var plistStrings = regexp.MustCompile(`<string>(.*?)</string>`)

func launchctl(args []string) int {
	if record("launchctl", args) {
		return 5
	}
	code := 0
	use(func(st *state) {
		if args[0] == "bootout" {
			if !alive(st.JobRunner) {
				code = 3
				return
			}
			syscall.Kill(-st.JobRunner, syscall.SIGKILL)
			return
		}
		data, err := os.ReadFile(args[2])
		if err != nil {
			code = 5
			return
		}
		var command []string
		for _, m := range plistStrings.FindAllStringSubmatch(string(data), -1)[1:] {
			command = append(command, m[1])
		}
		cmd := detached("job-runner", command...)
		if err := cmd.Start(); err != nil {
			panic(err)
		}
		st.JobRunner = cmd.Process.Pid
	})
	return code
}

// jobRunner is launchd with KeepAlive/SuccessfulExit=false.
func jobRunner(args []string) int {
	for range 5 {
		cmd := exec.Command(args[0], args[1:]...)
		if err := cmd.Start(); err != nil {
			panic(err)
		}
		use(func(st *state) { st.JobPID = cmd.Process.Pid })
		if cmd.Wait() == nil {
			return 0
		}
	}
	return 1
}

func defaults(args []string) int {
	if record("defaults", args) || args[0] != "export" {
		return 1
	}
	return execute("cp", mockDir()+"/preferences.json", args[2])
}

// plutil supports `-extract KEY raw -o - FILE` for the two files in use.
func plutil(args []string) int {
	data, err := os.ReadFile(args[len(args)-1])
	if err != nil {
		return 1
	}
	if args[1] == `OkProxyClient\.settings\.v1` {
		fmt.Println(base64.StdEncoding.EncodeToString(data))
		return 0
	}
	var values map[string]any
	if json.Unmarshal(data, &values) != nil || values[args[1]] == nil {
		return 1
	}
	fmt.Println(values[args[1]])
	return 0
}

func ditto(args []string) int {
	if record("ditto", args) {
		return 1
	}
	a, b := args[len(args)-2], args[len(args)-1]
	switch args[0] {
	case "-c":
		return execute("tar", "-cf", b, "-C", filepath.Dir(a), filepath.Base(a))
	case "-x":
		os.MkdirAll(b, 0o755)
		return execute("tar", "-xf", a, "-C", b)
	}
	return execute("cp", "-R", a, b)
}
