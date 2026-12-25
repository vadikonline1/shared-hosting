//go:build unix

package files

import "syscall"

// openNonblock: opening a FIFO put in place of a file must not hang.
const openNonblock = syscall.O_NONBLOCK
