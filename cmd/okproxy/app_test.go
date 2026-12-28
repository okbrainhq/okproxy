package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	for _, args := range [][]string{{"--nonsense"}, {"extra"}, {"--mock"}, {"--mock=maybe", "--state-dir", home}, {"--port", "70000"}} {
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
