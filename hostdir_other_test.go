//go:build !windows

package linux_test

import "io/fs"

// hostPerm is the permission bits the host reports of a regular file
// the guest gave the mode perm: the same.
func hostPerm(perm fs.FileMode) fs.FileMode { return perm }
