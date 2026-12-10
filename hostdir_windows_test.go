package linux_test

import "io/fs"

// hostPerm is the permission bits the host reports of a regular file
// the guest gave the mode perm: Windows keeps only whether the file
// can be written.
func hostPerm(perm fs.FileMode) fs.FileMode {
	if perm&0o200 == 0 {
		return 0o444
	}
	return 0o666
}
