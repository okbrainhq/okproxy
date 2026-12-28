package client

import (
	"net"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/okbrainhq/okproxy/internal/client/clienttest"
	"github.com/okbrainhq/okproxy/internal/wire"
)

func names(list []iface) (out []string) {
	for _, i := range list {
		out = append(out, i.name)
	}
	return out
}

func TestCandidates(t *testing.T) {
	var all []iface
	for _, name := range []string{"en0", "en7", "eth0", "enp3s0", "wlan0", "wg0", "br-lan", "lo", "lo0", "awdl0", "llw0", "utun4", "bridge100", "vmenet0", "anpi1", "gif0", "stf0", "ap1", "ap"} {
		all = append(all, testIface(name, "192.0.2.1"))
	}
	all = append(all, testIface("en5", "169.254.7.7"))
	if got := names(candidates(all)); !slices.Equal(got, []string{"en0", "en7", "eth0", "enp3s0", "wlan0", "wg0", "br-lan"}) {
		t.Fatal(got)
	}
	if len(all) != 20 {
		t.Fatal("the list of the caller was changed")
	}
}

func TestDetector(t *testing.T) {
	wifi, cable, moved := testIface("en0", "192.0.2.1"), testIface("en7", "192.0.2.7"), testIface("en0", "198.51.100.1")
	var d detector
	expect := func(what string, want ...iface) {
		t.Helper()
		if got := d.active(); !slices.Equal(got, want) {
			t.Fatalf("%s: %v", what, got)
		}
	}
	d.listed([]iface{wifi, cable})
	expect("before a probe")
	d.probed(cable, false)
	d.probed(wifi, false)
	expect("never reached the server")
	d.probed(cable, true)
	d.probed(wifi, true)
	expect("both", wifi, cable)
	d.probed(wifi, false)
	d.probed(wifi, false)
	expect("two failures", wifi, cable)
	d.probed(wifi, true) // starts counting again
	d.probed(wifi, false)
	d.probed(wifi, false)
	expect("two failures again", wifi, cable)
	d.probed(wifi, false)
	expect("three failures", cable)
	d.probed(wifi, true)
	d.listed([]iface{moved, cable})
	expect("new address", cable)
	d.probed(moved, true)
	expect("new address works", moved, cable)
	d.listed([]iface{moved})
	expect("unplugged", moved)
	d.probed(cable, false) // a late probe
	expect("late probe", moved)
}

func TestSystemInterfaces(t *testing.T) {
	list, err := systemInterfaces()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.IsSortedFunc(list, func(a, b iface) int { return strings.Compare(a.name, b.name) }) {
		t.Error("not sorted")
	}
	for _, i := range list {
		if sys, err := net.InterfaceByIndex(i.index); err != nil || sys.Name != i.name || !i.ip.Is4() || i.ip.IsLoopback() {
			t.Errorf("%+v, %v", i, err)
		}
	}
}

// Without multipath any change of the network closes the lanes.
func TestNetworkChange(t *testing.T) {
	bubble(t, func(c *Config) { c.ParallelSockets = 2 }, func(t *testing.T, r *rig) {
		old := r.start().Lanes(2)
		time.Sleep(time.Second)
		for i, list := range [][]iface{
			{testIface("en0", "198.51.100.9")},
			{testIface("en0", "198.51.100.9"), testIface("en7", "192.0.2.7")},
			{},
		} {
			at := time.Now()
			r.set(func() { r.list = list })
			s := r.wait("new session", func(s Status) bool { return s.Reconnects == i+1 && s.State == StateConnected })
			if d := time.Since(at); d > 300*time.Millisecond { // seen within 200 ms, no delay before the new attempt
				t.Fatalf("%v: took %v; %+v", list, d, s)
			}
		}
		if old.Err() == nil {
			t.Fatal("the old session is alive")
		}
		time.Sleep(time.Minute)
		if s := r.c.Status(); s.Reconnects != 3 {
			t.Fatal("reconnected without a change")
		}
	})
}

// A dial that hangs on the old network does not delay the new one.
func TestNetworkChangeDuringDial(t *testing.T) {
	bubble(t, nil, func(t *testing.T, r *rig) {
		r.Set(clienttest.Reject("limit"))
		r.start()
		time.Sleep(200 * time.Second)
		n := len(r.dialTimes())
		r.Set(clienttest.Reject(""))
		at := time.Now()
		r.set(func() { r.list = []iface{testIface("en0", "198.51.100.9")} })
		r.connected()
		if d := time.Since(at); d > 300*time.Millisecond || len(r.dialTimes()) != n+1 {
			t.Fatal(d, r.dialTimes())
		}
	})
}

func TestMultipath(t *testing.T) {
	t.Parallel()
	wifi, cable := testIface("en0", "192.0.2.1"), testIface("en7", "192.0.2.7")
	up := func(names ...string) func(Status) bool {
		return func(s Status) bool {
			var got []string
			for _, l := range s.Lanes {
				if l.State == LaneConnected {
					got = append(got, l.Name)
				}
			}
			return slices.Equal(got, names)
		}
	}
	bubble(t, func(c *Config) { c.Multipath, c.ParallelSockets = true, 2 }, func(t *testing.T, r *rig) {
		r.list = []iface{wifi, testIface("utun3", "10.0.0.1")}
		r.start()
		r.wait("Wi-Fi", up("en0#1", "en0#2"))
		first := r.Session()

		// A second interface joins the running session.
		r.set(func() { r.list = []iface{wifi, cable} })
		at := time.Now()
		r.wait("both", up("en0#1", "en0#2", "en7#1", "en7#2"))
		if d := time.Since(at); d > time.Second || r.Session() != first {
			t.Fatal(d, "or a new session")
		}
		if slices.Contains(r.via, "utun3") || !slices.Contains(r.via, "en7") {
			t.Fatal(r.via)
		}

		// Two failed probes are tolerated, the third is not. Then its lanes go
		// and the session with them.
		r.set(func() {
			r.dialErr = func(via *iface) error {
				if *via == cable {
					return syscall.ENETUNREACH
				}
				return nil
			}
		})
		at = time.Now()
		s := r.wait("cable dropped", func(s Status) bool { return s.Reconnects == 1 && up("en0#1", "en0#2")(s) })
		if d := time.Since(at); d < 4*time.Second || d > 7*time.Second || len(s.Lanes) != 2 {
			t.Fatalf("after %v: %+v", d, s)
		}
		if !strings.Contains(r.log.String(), "interface-retired") {
			t.Fatal(r.log)
		}

		// An interface that disappears is dropped at once, also with a new address.
		r.set(func() { r.dialErr = nil })
		r.wait("both", up("en0#1", "en0#2", "en7#1", "en7#2"))
		moved := testIface("en7", "198.51.100.7")
		r.set(func() { r.list = []iface{wifi, moved} })
		at = time.Now()
		r.wait("recreated", func(s Status) bool { return s.Reconnects == 2 && up("en0#1", "en0#2", "en7#1", "en7#2")(s) })
		if d := time.Since(at); d > 2*time.Second {
			t.Fatal(d)
		}
		r.set(func() { r.list = []iface{wifi} })
		time.Sleep(250 * time.Millisecond)
		synctest.Wait()
		if s := r.c.Status(); s.Reconnects != 3 || len(s.Lanes) != 2 {
			t.Fatalf("%+v", s)
		}

		// Without any interface the status says why.
		r.set(func() { r.list = nil })
		s = r.wait("reason", func(s Status) bool { return s.Error != "" })
		if s.State != StateReconnecting || !strings.Contains(s.Error, "network is unreachable") || len(s.Lanes) != 0 {
			t.Fatalf("%+v", s)
		}
	})

	// 40 interfaces with 32 sockets each do not exceed the limit of a session.
	bubble(t, func(c *Config) { c.Multipath, c.ParallelSockets = true, 32 }, func(t *testing.T, r *rig) {
		r.list = []iface{wifi, cable, testIface("we:ird", "192.0.2.8")}
		r.start().Lanes(wire.MaxLanes)
		time.Sleep(10 * time.Second)
		if s := r.c.Status(); len(s.Lanes) != wire.MaxLanes || s.Reconnects != 0 {
			t.Fatalf("%d lanes", len(s.Lanes))
		}
	})
	bubble(t, func(c *Config) { c.Multipath = true }, func(t *testing.T, r *rig) {
		r.list = []iface{testIface("we:ird", "192.0.2.8")}
		r.start().Session()
		if init := r.Inits()[0]; init.Interface != "wexird" {
			t.Fatal(init.Interface)
		}
	})
}

// Real sockets use the address of their interface.
func TestDialFromInterface(t *testing.T) {
	s := clienttest.New(t)
	cfg := DefaultConfig()
	cfg.Identity, cfg.Target, cfg.LockDir = s.Kit.Client("laptop", "a.example.com"), "127.0.0.1:1", t.TempDir()
	c := must(New(cfg, nil))
	list := must(net.InterfaceAddrs())
	via := iface{"lo", 0, testIface("", "127.0.0.1").ip}
	for _, i := range must(net.Interfaces()) {
		if i.Flags&net.FlagLoopback != 0 {
			via.name, via.index = i.Name, i.Index
		}
	}
	conn, err := c.dial(t.Context(), &via)
	if err != nil {
		t.Fatal(err, list)
	}
	defer conn.Close()
	if host, _, _ := net.SplitHostPort(conn.LocalAddr().String()); host != "127.0.0.1" {
		t.Fatal(host)
	}
	via.ip = testIface("", "192.0.2.77").ip // no longer ours
	if conn, err := c.dial(t.Context(), &via); err == nil {
		conn.Close()
		t.Fatal("dialed from a foreign address")
	}
}
