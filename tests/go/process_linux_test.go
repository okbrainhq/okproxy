package e2e

import "syscall"

// childAttr ends a process with the tests, however they end.
func childAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL} }
