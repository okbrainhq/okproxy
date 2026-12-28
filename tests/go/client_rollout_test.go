package e2e

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFreshClientRollout(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.serve() // No clients in the registry yet.
	linux, mac := w.browser(domain), w.browser(other)
	w.issue("azero", domain)
	linux.becomes(502, "Tunnel client not connected for "+domain)
	w.connect("azero")

	// A new request alone could miss a disconnect followed by a fast reconnect.
	// Send a different message on the original WebSocket after each change.
	s := linux.open()
	checkLinux := func(stage string) {
		t.Helper()
		w.must(s.send(opText, []byte(stage)))
		if op, data, err := s.receive(); err != nil || op != opText || string(data) != stage {
			t.Fatalf("%s: WebSocket echo: %d %q %v", stage, op, data, err)
		}
		linux.want("/hello", 200, "hello")
	}
	checkLinux("before addition")
	mac.want("/hello", 404, "Unknown tunnel domain")
	w.issue("okbraincc", other)
	mac.becomes(502, "Tunnel client not connected for "+other)
	checkLinux("registry reloaded")

	// Give the next client a distinguishable target so swapped routes fail.
	app := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		io.WriteString(rw, "okbraincc")
	}))
	t.Cleanup(app.Close)
	w.targetAddr = app.Listener.Addr().String()
	second := w.connect("okbraincc")
	w.ready("azero", "okbraincc")
	mac.want("/hello", 200, "okbraincc")
	checkLinux("both connected")

	second.stop()
	mac.becomes(502, "Tunnel client not connected for "+other)
	checkLinux("second stopped")

	w.connect("okbraincc")
	mac.want("/hello", 200, "okbraincc")
	w.ca("revoke", "okbraincc")
	w.export()
	w.waitStatus("okbraincc.json", "revoked", func(s status) bool {
		return s.State == "reconnecting" && s.Error == "the server refused this identity: revoked"
	})
	mac.becomes(404, "Unknown tunnel domain")
	w.ready("azero")
	checkLinux("second revoked")
}
