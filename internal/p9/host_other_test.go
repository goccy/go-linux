//go:build !windows

package p9_test

import "io/fs"

// hostCountsFiles tells that the host reports how many files its file
// system holds.
const hostCountsFiles = true

// guestPerm is the permission bits the guest sees of a host file whose
// bits were set to perm: the same.
func guestPerm(perm uint32) uint32 { return perm }

// hostPerm is the permission bits the host reports of a regular file
// whose bits were set to perm: the same.
func hostPerm(perm fs.FileMode) fs.FileMode { return perm }

// hostDirPerm is the permission bits the host reports of a directory
// made with perm, before its umask: the same.
func hostDirPerm(perm fs.FileMode) fs.FileMode { return perm }
