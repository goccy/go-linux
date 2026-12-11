//go:build !unix

package hostfs

import "io/fs"

// openGuard is empty: the host has no flags to guard an open with.
const openGuard = 0

// identity is zeros: a FileInfo carries no inode number, device or
// link count here. Windows knows them of an open file, which is where
// Dir reads them (dir_windows.go).
func identity(fs.FileInfo) (ino, dev, nlink uint64) { return 0, 0, 0 }
