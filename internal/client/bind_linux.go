package client

import "syscall"

// bindToInterface makes a socket use one interface. With only a source address,
// Linux would still send everything through the interface of the default route.
func bindToInterface(fd int, i iface) error { return syscall.BindToDevice(fd, i.name) }
