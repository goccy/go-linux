package hostfs

import "io/fs"

// notUTF8 is a link target the host stores that is not UTF-8: Windows
// names are UTF-16, and half of a surrogate pair alone has no UTF-8
// form.
const notUTF8 = "\xed\xa0\x80"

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
