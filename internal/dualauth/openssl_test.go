package dualauth

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/okbrainhq/okproxy/internal/pki"
)

// OpenSSL is an independent implementation of the same standards. It checks
// our certificates and the server side of TLS.
//
// It connects without a client certificate: Go 1.27.4 and 1.27.5 do not list
// ML-DSA in signature_algorithms_cert (go.dev/issue/84037), so OpenSSL holds
// its certificate back. Go clients are not affected.
func TestOpenSSLInterop(t *testing.T) {
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	if out, _ := exec.Command(bin, "list", "-signature-algorithms").Output(); !bytes.Contains(out, []byte("ML-DSA-87")) {
		t.Skip("openssl has no ML-DSA")
	}
	w := shared()
	dir := t.TempDir()
	write := func(name string, c tls.Certificate) string {
		data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Leaf.Raw})
		path := filepath.Join(dir, name)
		if err := pki.WriteSecret(path, data); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ca, classicCA := write("ca.pem", w.ca.PQ), write("ca2.pem", w.ca.Classic)
	for _, args := range [][]string{
		{"sslclient", "-CAfile", ca, write("client.pem", w.client.Pair.PQ)},
		{"sslserver", "-CAfile", classicCA, write("server2.pem", w.server.Pair.Classic)},
	} {
		out, err := exec.Command(bin, append([]string{"verify", "-x509_strict", "-purpose"}, args...)...).CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("OK")) {
			t.Fatalf("openssl verify: %v %s", err, out)
		}
	}

	for _, tc := range []struct {
		group string
		ok    bool
	}{{"SecP384r1MLKEM1024", true}, {"X25519", false}, {"secp384r1", false}} {
		t.Run(tc.group, func(t *testing.T) {
			ln := must(net.Listen("tcp", "127.0.0.1:0"))
			defer ln.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, "s_client", "-connect", ln.Addr().String(), "-servername", host,
				"-verify_hostname", host, "-verify_return_error", "-CAfile", ca, "-alpn", ALPN,
				"-tls1_3", "-groups", tc.group)
			var log bytes.Buffer
			cmd.Stdout, cmd.Stderr = &log, &log
			in := must(cmd.StdinPipe())
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
			raw, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			cfg := w.serverCfg().ServerTLS()
			cfg.ClientAuth, cfg.VerifyConnection = tls.NoClientCert, nil
			err = tls.Server(raw, cfg).HandshakeContext(ctx)
			raw.Close()
			in.Close()
			cmd.Wait()
			if (err == nil) != tc.ok {
				t.Fatalf("handshake error = %v\n%s", err, &log)
			}
		})
	}
}
