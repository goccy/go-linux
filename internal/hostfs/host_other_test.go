//go:build !windows

package hostfs

import "io/fs"

// notUTF8 is a link target the host stores that is not UTF-8.
const notUTF8 = "\xff"

// guestPerm is the permission bits the guest sees of a host file whose
// bits were set to perm: the same.
func guestPerm(perm uint32) uint32 { return perm }

// hostPerm is the permission bits the host reports of a regular file
// whose bits were set to perm: the same.
func hostPerm(perm fs.FileMode) fs.FileMode { return perm }
