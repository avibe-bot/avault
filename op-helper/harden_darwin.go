//go:build darwin

package main

import "syscall"

// harden: no core dump. That no debugger attaches is the hardened runtime's doing, by the signature
// (no get-task-allow), not this program's.
func harden() error {
	return syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0})
}
