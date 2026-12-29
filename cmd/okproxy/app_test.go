package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestAppProgram runs the real program with a home directory of its own.
func TestAppProgram(t *testing.T) {
	home, bin := t.TempDir(), program(t)
	command := func(args ...string) *exec.Cmd {
		c := exec.CommandContext(t.Context(), bin, append([]string{"app"}, args...)...)
		c.Env = append(os.Environ(), "HOME="+home)
		return c
	}
	for _, args := range [][]string{
		{"--nonsense"}, {"extra"}, {"--mock"}, {"--mock=maybe", "--state-dir", home},
		{"--port", "70000"}, {"--menu", "--menu-socket", filepath.Join(home, "menu.sock")},
	} {
		c := command(args...)
		if out, _ := c.CombinedOutput(); c.ProcessState.ExitCode() != 2 {
			t.Errorf("%v: exit code %d\n%s", args, c.ProcessState.ExitCode(), out)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".okproxy-go")); err == nil {
		t.Fatal("a refused start touched the state directory")
	}
	if _, err := os.Stat(filepath.Join(home, ".okproxy")); err == nil {
		t.Fatal("a refused start touched the legacy state directory")
	}

	port := freePort(t)
	app := command("--dev", "--menu", "--port", port)
	stdin, _ := app.StdinPipe()
	stdout, _ := app.StdoutPipe()
	if err := app.Start(); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(20*time.Second, func() { app.Process.Kill() })
	out := bufio.NewReader(stdout)
	line, _ := out.ReadString('\n')
	if line != `{"url":"http://127.0.0.1:`+port+`/"}`+"\n" {
		t.Fatalf("first line %q", line)
	}
	resp, err := http.Get("http://127.0.0.1:" + port + "/")
	if err != nil {
		t.Fatal(err)
	}
	html, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(html), "OkProxy") {
		t.Fatal(resp.Status)
	}

	second := command("--dev", "--menu", "--port", port)
	answer, _ := second.Output()
	var message struct{ Error string }
	if second.ProcessState.ExitCode() != 3 || json.Unmarshal(answer, &message) != nil || !strings.Contains(message.Error, "already running") {
		t.Fatalf("second app: exit code %d, %q", second.ProcessState.ExitCode(), answer)
	}

	stdin.Close()
	io.Copy(io.Discard, out)
	if err := app.Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".okproxy-go-dev", "logs", "okproxy.log")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".okproxy-dev")); err == nil {
		t.Fatal("fresh Go dev app touched legacy ~/.okproxy-dev")
	}
	if _, err := os.Stat(filepath.Join(home, ".okproxy")); err == nil {
		t.Fatal("fresh Go dev app touched legacy ~/.okproxy")
	}
}

func TestAppMenuSocketProgram(t *testing.T) {
	home, bin := t.TempDir(), program(t)
	stateDir := filepath.Join(home, "state")
	// Use /tmp for the Unix socket path so it stays within macOS's 104-byte sun_path limit.
	sockBase, err := os.MkdirTemp("/tmp", "okp-sock-*")
	if err != nil {
		sockBase = t.TempDir()
	} else {
		t.Cleanup(func() { os.RemoveAll(sockBase) })
	}
	sockDir := filepath.Join(sockBase, "okproxy-go")
	sockPath := filepath.Join(sockDir, "menu.sock")
	port := freePort(t)

	app := exec.CommandContext(t.Context(), bin, "app", "--state-dir", stateDir, "--port", port, "--menu-socket", sockPath)
	app.Env = append(os.Environ(), "HOME="+home)
	if err := app.Start(); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(20*time.Second, func() { app.Process.Kill() })

	// Wait for the socket to appear and connect.
	var conn net.Conn
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
		var err error
		if conn, err = net.Dial("unix", sockPath); err == nil {
			break
		}
	}
	if conn == nil {
		t.Fatalf("menu socket %s never became dialable", sockPath)
	}
	defer conn.Close()

	// Verify directory 0700 and socket 0600 permissions.
	if st, err := os.Lstat(sockDir); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("sock dir mode: %v %v", st, err)
	}
	if st, err := os.Lstat(sockPath); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("sock mode: %v %v", st, err)
	}

	r := bufio.NewReader(conn)
	line1, err := r.ReadString('\n')
	if err != nil || line1 != `{"url":"http://127.0.0.1:`+port+`/"}`+"\n" {
		t.Fatalf("first line: %q err=%v", line1, err)
	}
	line2, err := r.ReadString('\n')
	if err != nil || !strings.Contains(line2, `"identities":[]`) {
		t.Fatalf("second line: %q err=%v", line2, err)
	}
	conn.Close()

	// SIGTERM stops the app cleanly and removes the socket.
	if err := app.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := app.Wait(); err != nil {
		t.Fatalf("SIGTERM exit: %v", err)
	}
	if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket still exists after SIGTERM: %v", err)
	}
}
