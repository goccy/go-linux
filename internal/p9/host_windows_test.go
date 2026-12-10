package p9_test

import "io/fs"

// hostCountsFiles tells that the host reports how many files its file
// system holds: Windows does not.
const hostCountsFiles = false

// guestPerm is the permission bits the guest sees of a host file whose
// bits were set to perm: Windows keeps only whether the file can be
// written.
func guestPerm(perm uint32) uint32 {
	if perm&0o200 == 0 {
		return 0o555
	}
	return 0o777
}

// hostPerm is the permission bits the host reports of a regular file
// whose bits were set to perm: Windows keeps only whether the file can
// be written.
func hostPerm(perm fs.FileMode) fs.FileMode {
	if perm&0o200 == 0 {
		return 0o444
	}
	return 0o666
}

// hostDirPerm is the permission bits the host reports of a directory
// made with perm: Windows keeps only whether it can be written.
func hostDirPerm(perm fs.FileMode) fs.FileMode {
	if perm&0o200 == 0 {
		return 0o555
	}
	return 0o777
}
