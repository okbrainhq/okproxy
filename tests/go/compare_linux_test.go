package e2e

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestCompareWithNode measures Node and Go in the same way, on an otherwise idle
// machine. The browser and the target are in this process, everything talks over
// loopback, and the client has one connection to the server.
//
//	OKPROXY_BENCH=1 go test -count=1 -v -run TestCompareWithNode ./tests/go
func TestCompareWithNode(t *testing.T) {
	if os.Getenv("OKPROXY_BENCH") == "" {
		t.Skip("set OKPROXY_BENCH=1 to measure")
	}
	var table strings.Builder
	fmt.Fprintf(&table, "%-15s %9s %9s %9s %9s %10s %7s %9s %11s %11s\n", "server / client", "1: req/s", "32: req/s", "32: p50", "32: p99",
		"CPU us/req", "MiB/s", "CPU s/GiB", "idle MiB", "peak MiB")
	for _, c := range []struct {
		name  string
		start func(w *world) (server, client *process)
	}{
		{"Node / Node", func(w *world) (*process, *process) {
			w.nodeServer()
			server := w.nodeServe()
			client, _ := w.nodeClient("old", domain)
			return server, client
		}},
		{"Go / Node", func(w *world) (*process, *process) {
			w.nodeServer()
			server := w.serve("--legacy-dir", w.legacyDir)
			client, _ := w.nodeClient("old", domain)
			return server, client
		}},
		{"Go / Go", func(w *world) (*process, *process) {
			w.issue("laptop", domain)
			return w.serve(), w.connect("laptop")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			server, client := c.start(w)
			both := []*process{server, client}
			b := w.browser(domain)
			b.becomes(200, "hello")
			time.Sleep(time.Second)
			idle := []float64{server.memory("VmRSS"), client.memory("VmRSS")}
			// A session ends after 65,536 requests, so stay below that.
			one, _, _, _ := b.load(1, 10_000, 3*time.Second)
			many, p50, p99, cpu := b.load(32, 45_000, 6*time.Second, both...)
			var speeds []float64
			const size = 1 << 30
			before := cpuTime(both)
			for range 5 {
				speeds = append(speeds, b.download(size))
			}
			perGiB := (cpuTime(both) - before) / 5
			slices.Sort(speeds)
			fmt.Fprintf(&table, "%-15s %9.0f %9.0f %7.2fms %7.2fms %10.0f %7.0f %9.2f %11s %11s\n", c.name, one, many, p50, p99, cpu*1e6,
				speeds[2], perGiB, fmt.Sprintf("%.0f + %.0f", idle[0], idle[1]), fmt.Sprintf("%.0f + %.0f", server.memory("VmHWM"), client.memory("VmHWM")))
		})
	}
	t.Logf("memory and CPU: server and client\n%s", table.String())
}

func (w *world) nodeServe() *process {
	w.Helper()
	p := w.start("Node server", w.node("apps/server/index.js", "--http-host", "127.0.0.1", "--http-port", portOf(w.public), "--tls-port", portOf(w.tunnel),
		"--key", w.legacyDir+"/certs/server-key.pem", "--cert", w.legacyDir+"/certs/server-cert.pem", "--ca", w.legacyDir+"/ca/ca-cert.pem",
		"--ca-dir", w.legacyDir+"/ca", "--cert-bound-domains", "--issued-domain-index", w.legacyDir+"/ca/issued-domains.json"))
	return p
}

func portOf(addr string) string { return addr[strings.LastIndexByte(addr, ':')+1:] }

// load sends small requests from n browsers at a time, until one of the limits.
func (b *browser) load(n int, most int64, d time.Duration, p ...*process) (perSecond, p50, p99, cpu float64) {
	b.Helper()
	var sent atomic.Int64
	var mu sync.Mutex
	var all []time.Duration
	var workers sync.WaitGroup
	before, start := cpuTime(p), time.Now()
	for range n {
		workers.Go(func() {
			var times []time.Duration
			for time.Since(start) < d && sent.Add(1) <= most {
				t := time.Now()
				if res, body, err := b.do("GET", "/hello", nil); err != nil || res.StatusCode != 200 || body != "hello" {
					b.Errorf("%v %q %v", res, body, err)
					return
				}
				times = append(times, time.Since(t))
			}
			mu.Lock()
			defer mu.Unlock()
			all = append(all, times...)
		})
	}
	workers.Wait()
	if b.Failed() {
		b.FailNow()
	}
	if len(all) == 0 {
		return math.NaN(), math.NaN(), math.NaN(), math.NaN()
	}
	slices.Sort(all)
	ms := func(q float64) float64 { return all[int(q*float64(len(all)-1))].Seconds() * 1000 }
	return float64(len(all)) / time.Since(start).Seconds(), ms(.5), ms(.99), (cpuTime(p) - before) / float64(len(all))
}

// download returns MiB per second.
func (b *browser) download(size int64) float64 {
	b.Helper()
	start := time.Now()
	res, err := b.client.Get(fmt.Sprintf("%s://%s/zero?size=%d", b.proto, b.host, size))
	if err != nil || res.StatusCode != http.StatusOK {
		b.Fatal(res, err)
	}
	defer res.Body.Close()
	if n, err := io.Copy(io.Discard, res.Body); n != size || err != nil {
		b.Errorf("download: %d bytes, %v", n, err)
	}
	return float64(size) / (1 << 20) / time.Since(start).Seconds()
}

// memory returns a value of /proc/PID/status in MiB.
func (p *process) memory(field string) float64 {
	p.w.Helper()
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", p.Process.Pid))
	p.w.must(err)
	match := regexp.MustCompile(field + `:\s+(\d+) kB`).FindSubmatch(data)
	kB, err := strconv.ParseFloat(string(match[1]), 64)
	p.w.must(err)
	return kB / 1024
}

// cpuTime returns the seconds of all processors that the processes have used.
func cpuTime(list []*process) (seconds float64) {
	for _, p := range list {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", p.Process.Pid))
		p.w.must(err)
		fields := strings.Fields(string(data[strings.LastIndexByte(string(data), ')')+2:]))
		for _, f := range fields[11:13] { // utime and stime, in ticks of 10 ms
			n, err := strconv.ParseFloat(f, 64)
			p.w.must(err)
			seconds += n / 100
		}
	}
	return seconds
}
