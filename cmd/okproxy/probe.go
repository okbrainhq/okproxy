package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

func init() { commands["probe"] = runProbe }

// runProbe fetches a website once for the deployment scripts. They cannot rely
// on curl for this: the edge accepts only post-quantum hybrid key exchange, and
// the curl of many systems has none.
//
// It offers what crypto/tls offers by default, hybrid and classical groups,
// because the address may also belong to another proxy such as Caddy. The policy
// is enforced by the edge, not here. Certificates are always verified.
//
// Like curl -w '%{http_code}', it prints the status code, or 000 without an
// answer. It exits with 0 only if the whole answer arrived. Redirects are not
// followed.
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
	if u, err := url.Parse(f.Arg(0)); err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
		return usageError{fmt.Errorf("not an http or https URL: %q", f.Arg(0))}
	}
	if *connect != "" {
		if _, _, err := net.SplitHostPort(*connect); err != nil {
			return usageError{fmt.Errorf("--connect: %w", err)}
		}
	}
	body := io.Discard
	if *output != "" {
		file, err := os.Create(*output)
		if err != nil {
			return err
		}
		defer file.Close()
		body = file
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	status, err := probe(ctx, f.Arg(0), *connect, body)
	fmt.Printf("%03d\n", status)
	return err
}

// probe returns the status code, also if the body breaks off after it.
func probe(ctx context.Context, address, connect string, body io.Writer) (int, error) {
	transport := &http.Transport{
		Proxy:              http.ProxyFromEnvironment,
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
