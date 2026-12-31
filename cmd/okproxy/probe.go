package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

func init() { commands["probe"] = runProbe }

// runProbe fetches a website once for the deployment scripts. They cannot rely
// on curl for this: the edge accepts only post-quantum hybrid key exchange, and
// the curl of many systems has none.
//
// It offers hybrid and classical groups, because the address may also belong to
// another proxy such as Caddy. The policy is enforced by the edge, not here.
// Certificates are always verified.
//
// Like curl -w '%{http_code}', it prints the status code, or 000 without an
// answer, also if the output file cannot be created. It exits with 0 only if the
// whole answer arrived and was written. Redirects are not followed.
//
// A URL with credentials is refused: they would end up in process lists and
// logs. No message contains the URL.
func runProbe(args []string) error {
	f := flag.NewFlagSet("okproxy probe", flag.ContinueOnError)
	output := f.String("output", "", "write the response body to this `file`")
	connect := f.String("connect", "", "connect to this `host:port` instead of the one in the URL")
	timeout := f.Duration("timeout", 15*time.Second, "limit for the whole request")
	switch err := f.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		return nil
	case err != nil:
		return usageError{err}
	case f.NArg() != 1 || *timeout <= 0:
		return usageError{errors.New("usage: okproxy probe [--output FILE] [--connect HOST:PORT] [--timeout DURATION] URL")}
	}
	if err := checkProbeURL(f.Arg(0)); err != nil {
		return usageError{err}
	}
	if *connect != "" {
		_, port, err := net.SplitHostPort(*connect)
		if _, bad := strconv.ParseUint(port, 10, 16); err != nil || bad != nil || strings.Contains(*connect, "@") {
			return usageError{errors.New("--connect is not HOST:PORT")} // it may be a URL
		}
	}
	body := io.Discard
	closeBody := func() error { return nil }
	if *output != "" {
		file, err := os.Create(*output)
		if err != nil {
			fmt.Println("000")
			return err
		}
		body, closeBody = file, file.Close
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	status, err := probe(ctx, f.Arg(0), *connect, body)
	if closeErr := closeBody(); err == nil {
		err = closeErr
	}
	fmt.Printf("%03d\n", status)
	return err
}

// checkProbeURL has the same rules as check_url in scripts/deploy/lib-go.sh. An
// @ is refused everywhere, because in a password with a / or # that is not
// escaped, it does not end up in the user information.
func checkProbeURL(address string) error {
	if strings.Contains(address, "@") {
		return errors.New("the URL contains credentials, or another @ (write that as %40): remove the credentials and use a public page. A status such as 401 is an answer too")
	}
	if u, err := url.Parse(address); err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Hostname() == "" {
		return errors.New("the last argument is not an http or https URL")
	}
	return nil
}

// probeGroups is explicit so that GODEBUG=tlsmlkem=0 or tlssecpmlkem=0, which
// only change the defaults, cannot make a healthy edge look broken.
var probeGroups = []tls.CurveID{
	tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, // what the edge accepts
	tls.SecP256r1MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521, // for other proxies
}

// probe returns the status code, also if the body breaks off after it.
func probe(ctx context.Context, address, connect string, body io.Writer) (int, error) {
	transport := &http.Transport{
		Proxy:              http.ProxyFromEnvironment,
		TLSClientConfig:    &tls.Config{CurvePreferences: probeGroups},
		ForceAttemptHTTP2:  true,
		DisableCompression: true,
		DisableKeepAlives:  true,
	}
	if connect != "" {
		transport.Proxy = nil
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, connect)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "okproxy-probe/1")
	// RoundTrip instead of a http.Client, which would follow redirects.
	res, err := transport.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	_, err = io.Copy(body, res.Body)
	return res.StatusCode, err
}
