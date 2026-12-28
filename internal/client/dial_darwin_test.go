package client

import (
	"net"
	"net/netip"
	"syscall"
	"testing"

	"github.com/okbrainhq/okproxy/internal/client/clienttest"
)

// A connection that is only waiting must keep its place in home routers.
func TestTCPKeepAlive(t *testing.T) {
	r := newRig(t, clienttest.New(t), nil)
	conn := must(r.c.dialServer(t.Context(), nil))
	defer conn.Close()
	idle := 0
	raw := must(conn.(*net.TCPConn).SyscallConn())
	raw.Control(func(fd uintptr) { idle, _ = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_KEEPALIVE) })
	if idle != 30 {
		t.Fatalf("the first keep-alive packet comes after %d s", idle)
	}
}

// Binding to an interface on macOS sets IP_BOUND_IF to its interface index.
func TestBindToInterface(t *testing.T) {
	r := newRig(t, clienttest.New(t), nil)
	var lo iface
	for _, i := range must(net.Interfaces()) {
		if i.Flags&net.FlagLoopback != 0 {
			lo = iface{name: i.Name, index: i.Index, ip: netip.MustParseAddr("127.0.0.1")}
			break
		}
	}
	if lo.index == 0 {
		t.Fatal("no loopback interface")
	}
	conn := must(r.c.dialServer(t.Context(), &lo))
	defer conn.Close()
	var bound int
	var optErr error
	raw := must(conn.(*net.TCPConn).SyscallConn())
	raw.Control(func(fd uintptr) {
		bound, optErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF)
	})
	if optErr != nil {
		t.Fatalf("getsockopt IP_BOUND_IF: %v", optErr)
	}
	if bound != lo.index {
		t.Fatalf("IP_BOUND_IF = %d, want %d (%s)", bound, lo.index, lo.name)
	}
}
