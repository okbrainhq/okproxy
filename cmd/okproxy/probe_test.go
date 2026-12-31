package main

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

// probeCommand runs the real command, so that exit codes and output are what
// the deployment scripts see. The test server's certificate is trusted through
// SSL_CERT_FILE.
func probeCommand(t *testing.T, roots string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	return probeCommandEnv(t, roots, nil, args...)
}

func probeCommandEnv(t *testing.T, roots string, env []string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^TestProbeHelper$")
	cmd.Env = append(os.Environ(), "OKPROXY_PROBE_ARGS="+strings.Join(args, "\n"), "SSL_CERT_FILE="+roots, "SSL_CERT_DIR="+t.TempDir())
	cmd.Env = append(cmd.Env, env...)
	var out, errs strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errs
	cmd.Run()
	return out.String(), errs.String(), cmd.ProcessState.ExitCode()
}

func TestProbeHelper(t *testing.T) {
	args, ok := os.LookupEnv("OKPROXY_PROBE_ARGS")
	if !ok {
		t.Skip("only for probeCommand")
	}
	os.Args = append([]string{"okproxy", "probe"}, strings.Split(args, "\n")...)
	main()
	os.Exit(0)
}

func probeSite(t *testing.T, groups []tls.CurveID, handler http.HandlerFunc) (address, roots string) {
	t.Helper()
	s := httptest.NewUnstartedServer(handler)
	s.TLS = &tls.Config{CurvePreferences: groups}
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	roots = t.TempDir() + "/roots.pem"
	if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return s.Listener.Addr().String(), roots
}

func TestProbe(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("macOS does not read SSL_CERT_FILE")
	}
	t.Parallel()
	site := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case "/partial":
			w.Header().Set("Content-Length", "100")
			io.WriteString(w, "half")
		case "/slow":
			select {
			case <-r.Context().Done():
			case <-time.After(20 * time.Second):
			}
		default:
			w.WriteHeader(http.StatusTeapot)
			io.WriteString(w, "I am "+r.Host)
		}
	}
	// The edge, and a proxy such as an old Caddy.
	for name, groups := range map[string][]tls.CurveID{
		"hybrid only":    {tls.X25519MLKEM768, tls.SecP384r1MLKEM1024},
		"classical only": {tls.X25519},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			addr, roots := probeSite(t, groups, site)
			file := t.TempDir() + "/body"
			// example.com is a name in the certificate of httptest.
			out, errs, code := probeCommand(t, roots, "--connect", addr, "--output", file, "https://example.com/x")
			if body, _ := os.ReadFile(file); code != 0 || out != "418\n" || string(body) != "I am example.com" {
				t.Errorf("exit %d, %q, %q, body %q", code, out, errs, body)
			}
			if out, errs, code := probeCommand(t, roots, "https://"+addr+"/redirect"); code != 0 || out != "302\n" {
				t.Errorf("redirect: exit %d, %q, %q", code, out, errs)
			}
			if out, errs, code := probeCommand(t, roots, "https://"+addr+"/partial"); code != 1 || out != "200\n" || !strings.Contains(errs, "okproxy probe: ") {
				t.Errorf("partial: exit %d, %q, %q", code, out, errs)
			}
			if out, errs, code := probeCommand(t, roots, "--timeout", "300ms", "https://"+addr+"/slow"); code != 1 || out != "000\n" || !strings.Contains(errs, "deadline exceeded") {
				t.Errorf("slow: exit %d, %q, %q", code, out, errs)
			}
			// Certificates count: this name is not in it.
			if out, errs, code := probeCommand(t, roots, "--connect", addr, "https://other.test/"); code != 1 || out != "000\n" || !strings.Contains(errs, "certificate") {
				t.Errorf("wrong name: exit %d, %q, %q", code, out, errs)
			}
		})
	}
}

// The credentials of the URL count, and never show up.
func TestProbeCredentials(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("macOS does not read SSL_CERT_FILE")
	}
	t.Parallel()
	addr, roots := probeSite(t, []tls.CurveID{tls.X25519MLKEM768}, func(w http.ResponseWriter, r *http.Request) {
		if user, password, _ := r.BasicAuth(); user != "me" || password != "s3cret@/x" {
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	for userinfo, want := range map[string]string{"": "401\n", "me:wrong@": "401\n", "me@": "401\n", "me:s3cret%40%2Fx@": "200\n"} {
		if out, errs, code := probeCommand(t, roots, "https://"+userinfo+addr+"/"); code != 0 || out != want || errs != "" {
			t.Errorf("%q: exit %d, %q, %q", userinfo, code, out, errs)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	for _, args := range [][]string{
		{"https://me:s3cret@" + ln.Addr().String() + "/"},           // refused
		{"--connect", addr, "https://me:s3cret@other.test/"},        // wrong certificate
		{"https://me:s3cret/x@a.test/"}, {"ftp://me:s3cret@a.test"}, // refused before asking
		{"https://me:s3cret%zz@a.test/"}, {"me:s3cret@a.test"},
	} {
		if out, errs, code := probeCommand(t, roots, args...); code == 0 || errs == "" || strings.Contains(out+errs, "s3cret") || strings.Contains(out+errs, "me:") {
			t.Errorf("%q: exit %d, %q, %q", args, code, out, errs)
		}
	}
}

// These settings only change the defaults of crypto/tls. They must not make a
// healthy edge look broken, nor the proxy in front with --behind-proxy.
func TestProbeWithoutDefaultHybrid(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("macOS does not read SSL_CERT_FILE")
	}
	t.Parallel()
	for _, group := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519, tls.CurveP256, tls.CurveP384} {
		addr, roots := probeSite(t, []tls.CurveID{group}, func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, r.TLS.CurveID.String())
		})
		for _, setting := range []string{"", "tlsmlkem=0", "tlssecpmlkem=0"} {
			file := t.TempDir() + "/body"
			out, errs, code := probeCommandEnv(t, roots, []string{"GODEBUG=" + setting}, "--output", file, "https://"+addr+"/")
			if body, _ := os.ReadFile(file); code != 0 || out != "200\n" || string(body) != group.String() {
				t.Errorf("%v, GODEBUG=%s: exit %d, %q, %q, body %q", group, setting, code, out, errs, body)
			}
		}
	}
}

// Every answer except wrong options starts with a code, as with curl.
func TestProbeOutputErrors(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("macOS does not read SSL_CERT_FILE")
	}
	t.Parallel()
	addr, roots := probeSite(t, []tls.CurveID{tls.X25519MLKEM768}, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") })
	if out, errs, code := probeCommand(t, roots, "--output", t.TempDir()+"/missing/body", "https://"+addr+"/"); code != 1 || out != "000\n" || !strings.Contains(errs, "no such file") {
		t.Errorf("cannot create: exit %d, %q, %q", code, out, errs)
	}
	if _, err := os.Stat("/dev/full"); err != nil {
		return
	}
	// The website did answer, so its code stays.
	if out, errs, code := probeCommand(t, roots, "--output", "/dev/full", "https://"+addr+"/"); code != 1 || out != "200\n" || !strings.Contains(errs, "no space") {
		t.Errorf("cannot write: exit %d, %q, %q", code, out, errs)
	}
}

func TestProbeUsage(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{}, {"ftp://a.test/"}, {"a.test"}, {"https://a.test/", "x"}, {"--timeout", "0s", "https://a.test/"},
		{"--connect", "nowhere", "https://a.test/"}, {"--insecure", "https://a.test/"}} {
		if err := runProbe(args); err == nil || exitCode(err) != 2 {
			t.Errorf("%q: %v", args, err)
		}
	}
	// This is how the scripts find out whether a release has the command.
	if err := runProbe([]string{"--help"}); err != nil {
		t.Error(err)
	}
}

func TestProbeRefusedConnection(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	if status, err := probe(context.Background(), "https://a.test/", ln.Addr().String(), io.Discard); status != 0 || err == nil {
		t.Errorf("%d, %v", status, err)
	}
}
