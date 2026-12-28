package client

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sync"
	"syscall"
	"time"
)

const (
	watchInterval = 200 * time.Millisecond
	probeInterval = 2 * time.Second
	probeTimeout  = 5 * time.Second
	probesAtOnce  = 8
	probeFailures = 2 // tolerated in a row

	// wakeGap is the time between two looks at the clock that must mean sleep.
	// Go's timers and deadlines stand still while a Mac or a Linux machine
	// sleeps, so without this check a dead connection would only be noticed
	// some ten seconds after waking up. The wall clock shows the gap.
	wakeGap = 3 * time.Second
)

// iface is a network interface and its first IPv4 address.
type iface struct {
	name  string
	index int
	ip    netip.Addr
}

// systemInterfaces lists the running interfaces with an IPv4 address, except
// loopback, sorted by name.
func systemInterfaces() ([]iface, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []iface
	for _, i := range all {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagRunning == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue // it has just disappeared
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				ip, _ := netip.AddrFromSlice(n.IP.To4())
				out = append(out, iface{i.Name, i.Index, ip})
				break
			}
		}
	}
	slices.SortFunc(out, func(a, b iface) int { return cmp.Compare(a.name, b.name) })
	return out, nil
}

// virtualInterface matches interfaces of macOS that never lead to the internet
// by themselves.
var virtualInterface = regexp.MustCompile(`^((lo|awdl|llw|utun|bridge|vmenet|anpi|gif|stf)\d*$|ap)`)

// candidates returns the interfaces that may carry lanes of their own.
func candidates(all []iface) []iface {
	return slices.DeleteFunc(slices.Clone(all), func(i iface) bool {
		return virtualInterface.MatchString(i.name) || i.ip.IsLinkLocalUnicast()
	})
}

// detector chooses the interfaces for multipath from what the system lists and
// from probes of the server. It does no I/O.
type detector struct {
	usable map[iface]int // with the number of failed probes in a row
}

// listed drops interfaces that are gone. One with a new address counts as gone
// and comes back after a successful probe.
func (d *detector) listed(now []iface) {
	maps.DeleteFunc(d.usable, func(i iface, _ int) bool { return !slices.Contains(now, i) })
}

func (d *detector) probed(i iface, ok bool) {
	failures, known := d.usable[i]
	switch {
	case ok:
		if d.usable == nil {
			d.usable = map[iface]int{}
		}
		d.usable[i] = 0
	case known && failures < probeFailures:
		d.usable[i]++
	default:
		delete(d.usable, i)
	}
}

func (d *detector) active() []iface {
	return slices.SortedFunc(maps.Keys(d.usable), func(a, b iface) int { return cmp.Compare(a.name, b.name) })
}

// watchNetwork looks for changes of the network and for sleep until ctx ends.
func (c *Client) watchNetwork(ctx context.Context) {
	tick := time.NewTicker(watchInterval)
	defer tick.Stop()
	var (
		known   []iface // as listed last
		first   = true
		looked  = c.wall()
		d       detector
		probing chan map[iface]error // nil while no probe runs
		probed  time.Time
	)
	for {
		now := c.wall()
		// Round strips the monotonic reading, which stands still during sleep.
		woke := now.Round(0).Sub(looked.Round(0)) > wakeGap
		looked = now
		if list, err := c.interfaces(); err == nil {
			changed := !first && !slices.Equal(list, known)
			known, first = list, false
			switch {
			case c.cfg.Multipath:
				d.listed(candidates(known))
				c.useInterfaces(ctx, d.active())
				if probing == nil && (woke || changed || time.Since(probed) >= probeInterval) {
					probed, probing = time.Now(), make(chan map[iface]error, 1)
					results, targets := probing, candidates(known)
					c.wg.Go(func() { results <- c.probe(ctx, targets) })
				}
			case changed:
				c.networkChanged()
			}
		}
		if woke {
			c.log.Info("the computer was asleep, checking the connection")
			c.awake()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case results := <-probing:
			probing = nil
			reason := errors.New("cannot connect: network is unreachable, no network interface can be used")
			for i, err := range results {
				d.probed(i, err == nil)
				if err != nil {
					reason = networkError(err)
				}
			}
			if len(d.usable) == 0 && ctx.Err() == nil { // no lane exists that could tell
				c.report("none", reason)
			}
		}
	}
}

// probe tries to reach the server from every interface.
func (c *Client) probe(ctx context.Context, targets []iface) map[iface]error {
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		results = map[iface]error{}
		slots   = make(chan struct{}, probesAtOnce)
	)
	for _, i := range targets {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			ctx, cancel := context.WithTimeout(ctx, probeTimeout)
			defer cancel()
			conn, err := c.dial(ctx, &i)
			if err == nil {
				conn.Close()
			}
			mu.Lock()
			defer mu.Unlock()
			results[i] = err
		})
	}
	wg.Wait()
	return results
}

// dialServer opens a TCP connection to the server, through via if it is set.
func (c *Client) dialServer(ctx context.Context, via *iface) (net.Conn, error) {
	d, network := net.Dialer{KeepAlive: 30 * time.Second}, "tcp"
	if via != nil {
		network = "tcp4"
		d.LocalAddr = &net.TCPAddr{IP: via.ip.AsSlice()}
		d.Control = func(_, _ string, raw syscall.RawConn) error {
			// An old kernel may refuse this. The source address remains, which
			// is all the Node client ever used.
			return raw.Control(func(fd uintptr) { bindToInterface(int(fd), *via) })
		}
	}
	return d.DialContext(ctx, network, c.cfg.Server)
}
