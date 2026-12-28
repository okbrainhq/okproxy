package client

import "syscall"

// bindToInterface makes a socket use one interface, whatever the routes say.
func bindToInterface(fd int, i iface) error {
	return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_BOUND_IF, i.index)
}
