package kernel

import (
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

// threadBasicInfo is macOS's THREAD_BASIC_INFO and struct thread_basic_info.
const threadBasicInfo = 3

type threadBasicInfoData struct {
	userTime, systemTime struct{ seconds, microseconds int32 }
	_                    [6]int32
}

// threadTime returns the processor time the calling thread has used. (The
// clock for it, CLOCK_THREAD_CPUTIME_ID, is 42 times too slow in an amd64
// program on an arm64 Mac: Rosetta leaves its ticks unscaled.)
func threadTime() (time.Duration, error) {
	self, _, _ := syscall_syscall(libc_pthread_self_trampoline_addr, 0, 0, 0)              //nolint:errcheck // it cannot fail
	port, _, _ := syscall_syscall(libc_pthread_mach_thread_np_trampoline_addr, self, 0, 0) //nolint:errcheck // it cannot fail for the thread itself
	var info threadBasicInfoData
	count := uint32(unsafe.Sizeof(info) / unsafe.Sizeof(int32(0)))
	status, _, _ := syscall_syscall6(libc_thread_info_trampoline_addr, port, threadBasicInfo, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&count)), 0, 0) //nolint:errcheck // it returns its error
	if int32(status) != 0 {
		return 0, fmt.Errorf("thread_info failed: %d", int32(status))
	}
	seconds := int64(info.userTime.seconds) + int64(info.systemTime.seconds)
	microseconds := int64(info.userTime.microseconds) + int64(info.systemTime.microseconds)
	return time.Duration(seconds)*time.Second + time.Duration(microseconds)*time.Microsecond, nil
}

//go:cgo_import_dynamic libc_pthread_self pthread_self "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic libc_pthread_mach_thread_np pthread_mach_thread_np "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic libc_thread_info thread_info "/usr/lib/libSystem.B.dylib"

var (
	libc_pthread_self_trampoline_addr           uintptr
	libc_pthread_mach_thread_np_trampoline_addr uintptr
	libc_thread_info_trampoline_addr            uintptr
)

//go:linkname syscall_syscall syscall.syscall
func syscall_syscall(fn, a1, a2, a3 uintptr) (r1, r2 uintptr, err syscall.Errno)

//go:linkname syscall_syscall6 syscall.syscall6
func syscall_syscall6(fn, a1, a2, a3, a4, a5, a6 uintptr) (r1, r2 uintptr, err syscall.Errno)
