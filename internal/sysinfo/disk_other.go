//go:build !unix

package sysinfo

func diskUsage(string) (uint64, uint64) { return 0, 0 }

// DiskFree is not known here.
func DiskFree(string) (uint64, bool) { return 0, false }
