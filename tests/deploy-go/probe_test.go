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

	probe := func(base, path string) string {
		t.Helper()
		cmd := exec.Command("bash", "-euc", `. "$1"; BASE=$2 rc=0
url_probe body "$3" || rc=$?
echo "rc=$rc code=$PROBE_CODE blind=$PROBE_BLIND error=$PROBE_ERROR body=$(cat body)"`, "-", repo(t)+"/scripts/deploy/lib-go.sh", dir+"/"+base, site.URL+"/")
		cmd.Dir = t.TempDir()
		must(os.WriteFile(cmd.Dir+"/body", nil, 0o600))
		cmd.Env = append(os.Environ(), "PATH="+path+os.Getenv("PATH"), "SSL_CERT_FILE="+dir+"/roots.pem", "CURL_CA_BUNDLE="+dir+"/roots.pem")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return string(out)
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
}
