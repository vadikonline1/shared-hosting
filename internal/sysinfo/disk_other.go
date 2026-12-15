//go:build !unix

package sysinfo

func diskUsage(string) (uint64, uint64) { return 0, 0 }
