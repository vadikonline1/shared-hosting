//go:build unix

package sitelogs

import (
	"io/fs"
	"syscall"
)

// openFlags: opening a FIFO put in place of a log must not hang.
const openFlags = syscall.O_NONBLOCK

// fileID tells a log from the new one that took its name after a rotation.
func fileID(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 1
}
