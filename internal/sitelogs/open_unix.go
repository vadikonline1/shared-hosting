//go:build unix

package sitelogs

import "syscall"

// openFlags: opening a FIFO put in place of a log must not hang.
const openFlags = syscall.O_NONBLOCK
