//go:build !unix

package sitelogs

import "io/fs"

const openFlags = 0

func fileID(fs.FileInfo) uint64 { return 1 }
