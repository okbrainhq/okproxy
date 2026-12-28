package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestNetwork runs in network namespaces of its own, which needs no root: the
// client is in one of them, with two interfaces, and the server in another.
func TestNetwork(t *testing.T) {
	if inNamespace == "" {
		t.Parallel()
		if out, err := exec.Command("unshare", "-rn", "ip", "link").CombinedOutput(); err != nil {
			t.Skipf("no network namespaces here: %v %s", err, out)
		}
		cmd := exec.Command("unshare", "-rn", "--kill-child", os.Args[0], "-test.run=^TestNetwork$", "-test.v", "-test.timeout=8m")
		cmd.Env = append(os.Environ(), "E2E_NAMESPACE=1", "E2E_RELEASE="+release, "E2E_PROGRAM="+program)
		cmd.SysProcAttr = childAttr()
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		t.Logf("%s", out)
		return
	}

	n := newNetwork(t)
	t.Run("the route moves", n.testRoute)
	t.Run("multipath", n.testMultipath)
	t.Run("silent interface", n.testSilence)
}

// network has the client side a1, a2 and the server side b1, b2. The server is
// reached at one address over both.
type network struct{ server string }

const serverHost = "10.9.9.9"

func newNetwork(t *testing.T) *network {
	sleep := exec.Command("unshare", "-n", "sleep", "600")
	sleep.SysProcAttr = childAttr()
	if err := sleep.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sleep.Process.Kill(); sleep.Wait() })
	n := &network{server: strconv.Itoa(sleep.Process.Pid)}
	own, _ := os.Readlink("/proc/self/ns/net")
	for range 500 { // until it has its own namespace
		if ns, _ := os.Readlink("/proc/" + n.server + "/ns/net"); ns != own && ns != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	ip(t, "link set lo up")
	n.there(t, "link set lo up")
	n.there(t, "addr add "+serverHost+"/32 dev lo")
	for i := 1; i <= 2; i++ {
		ip(t, fmt.Sprintf("link add a%d type veth peer name b%d netns %s", i, i, n.server))
		ip(t, fmt.Sprintf("addr add 10.0.%d.2/24 dev a%d", i, i))
		n.there(t, fmt.Sprintf("addr add 10.0.%d.1/24 dev b%d", i, i))
		n.there(t, fmt.Sprintf("link set b%d up", i))
		n.up(t, i)
	}
	return n
}

func ip(t *testing.T, args string) string {
	t.Helper()
	out, err := exec.Command("ip", strings.Fields(args)...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %s: %v %s", args, err, out)
	}
	return string(out)
}

func (n *network) inServer() []string { return []string{"nsenter", "-t", n.server, "-n"} }

func (n *network) there(t *testing.T, args string) {
	t.Helper()
	cmd := append(append(n.inServer(), "ip"), strings.Fields(args)...)
	if out, err := exec.Command(cmd[0], cmd[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("ip %s: %v %s", args, err, out)
	}
}

func (n *network) up(t *testing.T, i int) {
	t.Helper()
	ip(t, fmt.Sprintf("link set a%d up", i))
	ip(t, fmt.Sprintf("route replace default via 10.0.%d.1 dev a%d metric %d", i, i, 100*i))
}

func (n *network) down(t *testing.T, i int) { t.Helper(); ip(t, fmt.Sprintf("link set a%d down", i)) }

// sent returns the bytes that left through an interface.
func sent(t *testing.T, device string) (bytes int64) {
	t.Helper()
	var links []struct {
		Stats64 struct{ TX struct{ Bytes int64 } }
	}
	if err := json.Unmarshal([]byte(ip(t, "-s -j link show "+device)), &links); err != nil || len(links) != 1 {
		t.Fatal(err)
	}
	return links[0].Stats64.TX.Bytes
}

func (n *network) world(t *testing.T) *world {
	t.Helper()
	w := newWorldAt(t, serverHost)
	w.prefix = n.inServer()
	w.tunnel, w.public = serverHost+":9443", serverHost+":8080"
	w.issue("laptop", domain)
	w.serve()
	return w
}

// browserVia is a browser that uses one interface.
func (w *world) browserVia(device string) *browser {
	b := w.browser(domain)
	dialer := net.Dialer{Control: func(_, _ string, c syscall.RawConn) (err error) {
		if e := c.Control(func(fd uintptr) {
			err = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, device)
		}); e != nil {
			return e
		}
		return err
	}}
	b.dial = func() (net.Conn, error) { return dialer.Dial("tcp", w.public) }
	b.client.Transport.(*http.Transport).DialContext = func(context.Context, string, string) (net.Conn, error) { return b.dial() }
	b.forwardedFor = "10.0." + device[1:] + ".2"
	return b
}

func (w *world) lanes(names ...string) status {
	w.Helper()
	return w.waitStatus("laptop.json", fmt.Sprint("connected lanes ", names), func(s status) bool {
		var connected []string
		for _, l := range s.Lanes {
			if l.State == "connected" {
				connected = append(connected, l.Name)
			}
		}
		slices.Sort(connected)
		return s.State == "connected" && slices.Equal(connected, names)
	})
}

// A client without multipath follows the route of the computer.
func (n *network) testRoute(t *testing.T) {
	w := n.world(t)
	p := w.connect("laptop")
	w.browserVia("a2").exercise(1 << 20)
	n.down(t, 1)
	start := time.Now()
	s := w.waitStatus("laptop.json", "connected again", func(s status) bool { return s.State == "connected" && s.Reconnects == 1 })
	t.Logf("connected again after %v", time.Since(start))
	w.ready("laptop")
	w.browserVia("a2").exercise(1 << 20)
	n.up(t, 1)
	p.stop()
	if s.connectedLanes() != 1 {
		t.Errorf("%+v", s)
	}
}

func (n *network) testMultipath(t *testing.T) {
	w := n.world(t)
	p := w.connect("laptop", "--multipath", "--parallel-sockets", "2")
	all := []string{"a1#1", "a1#2", "a2#1", "a2#2"}
	w.lanes(all...)
	b := w.browserVia("a1")

	// What goes over all lanes is on both interfaces.
	before := []int64{sent(t, "a1"), sent(t, "a2")}
	const size = 10 << 20
	if _, body, err := b.do("GET", fmt.Sprintf("/blob?size=%d", size), nil); err != nil || len(body) != size {
		t.Errorf("download: %d bytes, %v", len(body), err)
	}
	w.eventually("both interfaces carry the answer", func() bool {
		return sent(t, "a1")-before[0] >= size && sent(t, "a2")-before[1] >= size
	})
	b.exercise(large)

	n.down(t, 2)
	w.lanes(all[:2]...)
	b.exercise(1 << 20)
	n.up(t, 2)
	w.lanes(all...)
	b.exercise(1 << 20)
	p.stop()
}

// The interface stays up, but nothing arrives any more, as with bad Wi-Fi.
func (n *network) testSilence(t *testing.T) {
	w := n.world(t)
	p := w.connect("laptop", "--multipath", "--parallel-sockets", "2")
	w.lanes("a1#1", "a1#2", "a2#1", "a2#2")
	ip(t, "neigh replace 10.0.1.1 lladdr 02:00:00:00:00:99 dev a1 nud permanent")
	start := time.Now()
	w.lanes("a2#1", "a2#2")
	t.Logf("without the silent interface after %v", time.Since(start))
	w.ready("laptop")
	w.browserVia("a2").exercise(1 << 20)
	ip(t, "neigh del 10.0.1.1 dev a1")
	w.lanes("a1#1", "a1#2", "a2#1", "a2#2")
	w.browserVia("a1").exercise(1 << 20)
	p.stop()
}
