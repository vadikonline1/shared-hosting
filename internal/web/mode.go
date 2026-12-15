package web

import "io/fs"

func modeOf(m uint64) fs.FileMode { return fs.FileMode(m) & 0o777 }
