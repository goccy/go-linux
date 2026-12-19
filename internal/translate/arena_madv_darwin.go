//go:build arm64 || amd64

package translate

import (
	"syscall"
	"unsafe"
)

// madvFreeReusable is macOS's MADV_FREE_REUSABLE: the pages leave the
// process's footprint at once (MADV_DONTNEED there only advises).
const madvFreeReusable = 7

// release drops the pages of b: their content is not kept.
func release(b []byte) {
	if len(b) == 0 {
		return
	}
	syscall.Syscall(syscall.SYS_MADVISE, uintptr(unsafe.Pointer(unsafe.SliceData(b))), uintptr(len(b)), madvFreeReusable) //nolint:errcheck // advice: memory left is no fault
}
