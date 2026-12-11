//go:build !windows

package p9

import "syscall"

// systemErrnos is empty: the host's errors are the ones hostErrnos
// names.
var systemErrnos map[syscall.Errno]Errno
