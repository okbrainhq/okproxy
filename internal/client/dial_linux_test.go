package client

import (
	"net"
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
	raw.Control(func(fd uintptr) { idle, _ = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE) })
	if idle != 30 {
		t.Fatalf("the first keep-alive packet comes after %d s", idle)
	}
}
