//go:build linux || freebsd

package kernel

import (
	"syscall"
	"time"
	"unsafe"
)

// threadTime returns the processor time the calling thread has used.
func threadTime() (time.Duration, error) {
	var used syscall.Timespec
	if _, _, errno := syscall.RawSyscall(syscall.SYS_CLOCK_GETTIME, clockThreadTime, uintptr(unsafe.Pointer(&used)), 0); errno != 0 {
		return 0, errno
	}
	return time.Duration(used.Nano()), nil
}
