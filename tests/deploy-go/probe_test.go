//go:build linux

package deploygo

import (
	"crypto/tls"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// url_probe with the real okproxy and the real curl, against a website with the
// key exchange policy of the edge.
func TestRealProbe(t *testing.T) {
	t.Parallel()
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl is not installed")
	}
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, password, _ := r.BasicAuth(); r.URL.Path == "/private" && (user != "me" || password != "s3cret") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		io.WriteString(w, "hello")
	}))
	site.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}}
	site.EnableHTTP2 = true
	site.StartTLS()
	defer site.Close()

	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(dir+"/roots.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: site.Certificate().Raw}), 0o600))
	must(os.MkdirAll(dir+"/with/current/bin", 0o755))
	must(os.MkdirAll(dir+"/old/current/bin", 0o755))
	must(os.Symlink(realProgram(t), dir+"/with/current/bin/okproxy"))
	must(os.WriteFile(dir+"/old/current/bin/okproxy", []byte("#!/bin/sh\necho 'okproxy: unknown command' >&2\nexit 2\n"), 0o755))
	// A curl whose TLS library has never heard of ML-KEM. The handshake that
	// fails is real.
	must(os.Mkdir(dir+"/bin", 0o755))
	must(os.WriteFile(dir+"/bin/curl", []byte("#!/bin/sh\ncase \"$*\" in *--curves*) printf 000; exit 59 ;; esac\nexec "+curl+" --curves X25519 \"$@\"\n"), 0o755))

	probeURL := func(base, path, url string) string {
		t.Helper()
		cmd := exec.Command("bash", "-euc", `. "$1"; BASE=$2 rc=0
url_probe body "$3" || rc=$?
echo "rc=$rc code=$PROBE_CODE blind=$PROBE_BLIND error=$PROBE_ERROR body=$(cat body)"`, "-", repo(t)+"/scripts/deploy/lib-go.sh", dir+"/"+base, url)
		cmd.Dir = t.TempDir()
		must(os.WriteFile(cmd.Dir+"/body", nil, 0o600))
		cmd.Env = append(os.Environ(), "PATH="+path+os.Getenv("PATH"), "SSL_CERT_FILE="+dir+"/roots.pem", "CURL_CA_BUNDLE="+dir+"/roots.pem")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return string(out)
	}
	probe := func(base, path string) string {
		t.Helper()
		return probeURL(base, path, site.URL+"/")
	}
	if out := probe("with", dir+"/bin:"); out != "rc=0 code=202 blind= error= body=hello\n" {
		t.Errorf("okproxy: %s", out)
	}
	if out := probe("old", dir+"/bin:"); !strings.HasPrefix(out, "rc=59 code=000 blind=yes error=curl exit 35: this curl has no post-quantum") {
		t.Errorf("old curl: %s", out)
	}
	// The curl of this machine either works or says why not.
	if out := probe("old", ""); out != "rc=0 code=202 blind= error= body=hello\n" && !strings.Contains(out, "blind=yes") {
		t.Errorf("curl: %s", out)
	}

	// The scheme has no case: okproxy still asks, and an old curl is still blind.
	upper := strings.Replace(site.URL, "https://", "HTTPS://", 1) + "/"
	if out := probeURL("with", dir+"/bin:", upper); out != "rc=0 code=202 blind= error= body=hello\n" {
		t.Errorf("okproxy, HTTPS://: %s", out)
	}
	if out := probeURL("old", dir+"/bin:", upper); !strings.Contains(out, "blind=yes") {
		t.Errorf("old curl, HTTPS://: %s", out)
	}
	// Credentials work the same with both.
	private := strings.Replace(site.URL, "https://", "https://me:s3cret@", 1) + "/private"
	if out := probeURL("with", dir+"/bin:", private); !strings.HasPrefix(out, "rc=0 code=202 ") {
		t.Errorf("okproxy, credentials: %s", out)
	}
	if out := probeURL("old", "", private); !strings.HasPrefix(out, "rc=0 code=202 ") && !strings.Contains(out, "blind=yes") {
		t.Errorf("curl, credentials: %s", out)
	}
}

// Neither a proxy from the environment nor a curlrc may answer instead of the
// pinned address.
func TestPinnedCurl(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not installed")
	}
	answer := func(text string) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, text) }))
		t.Cleanup(s.Close)
		return s
	}
	site, proxy := answer("site"), answer("proxy")
	dir := t.TempDir()
	bash := func(env []string, script string, args ...string) string {
		t.Helper()
		cmd := exec.Command("bash", append([]string{"-euc", ". \"$1\"; shift; " + script, "-", repo(t) + "/scripts/deploy/lib-go.sh"}, args...)...)
		cmd.Dir = dir
		cmd.Env = append(append(os.Environ(), "no_proxy=", "NO_PROXY="), env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return string(out)
	}
	if err := os.WriteFile(dir+"/.curlrc", []byte("proxy = "+proxy.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, env := range [][]string{{"http_proxy=" + proxy.URL}, {"ALL_PROXY=" + proxy.URL}, {"CURL_HOME=" + dir, "HOME=" + dir}} {
		if out := bash(env, `http_probe body "$1"; cat body`, site.URL); out != "proxy" {
			t.Errorf("%s: the test proves nothing: %q", env, out)
		}
		if out := bash(env, `http_probe --pinned body "$1"; cat body`, site.URL); out != "site" {
			t.Errorf("%s: %q answered", env, out)
		}
	}

	// url_probe pins both its first request and the one with --curves.
	if err := os.Mkdir(dir+"/bin", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/bin/curl", []byte("#!/bin/sh\necho \"$*\" >>calls\nprintf 000\nexit 35\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	bash([]string{"PATH=" + dir + "/bin:" + os.Getenv("PATH")}, `BASE=$PWD/none; url_probe body HTTPS://app.test/x 127.0.0.1 || :`)
	data, err := os.ReadFile(dir + "/calls")
	if err != nil {
		t.Fatal(err)
	}
	calls := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(calls) != 2 || !strings.Contains(calls[1], "--curves X25519MLKEM768") {
		t.Fatalf("calls: %q", calls)
	}
	for _, call := range calls {
		if !strings.HasPrefix(call, "-q --noproxy * ") || !strings.Contains(call, "--resolve app.test:443:127.0.0.1") {
			t.Errorf("not pinned: %s", call)
		}
	}
}

func TestShownURL(t *testing.T) {
	t.Parallel()
	for _, script := range []string{"lib-go.sh", "mac-go.sh"} {
		for url, want := range map[string]string{
			"https://a.test/x?y":          "https://a.test/x?y",
			"HTTPS://me:s3cret@a.test/x":  "HTTPS://***@a.test/x",
			"https://token@a.test":        "https://***@a.test",
			"https://me:s3@cret@a.test/@": "https://***@a.test/@",
			"https://me:s3cret/x@a.test/": "(URL not shown: it may contain a password)",
		} {
			out, err := exec.Command("bash", "-euc", `eval "$(sed -n '/^shown_url() {/,/^}/p' "$1")"; shown_url "$2"`, "-",
				repo(t)+"/scripts/deploy/"+script, url).CombinedOutput()
			if err != nil || string(out) != want {
				t.Errorf("%s, %s: %q, %v", script, url, out, err)
			}
		}
	}
}
