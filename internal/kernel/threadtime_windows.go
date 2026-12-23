package kernel

import (
	"syscall"
	"time"
	"unsafe"
)

var getThreadTimes = syscall.NewLazyDLL("kernel32.dll").NewProc("GetThreadTimes")

// currentThread is what GetCurrentThread returns: a handle that is the
// calling thread's in every thread.
const currentThread = ^uintptr(1)

// threadTime returns the processor time the calling thread has used. Windows
// counts it in ticks of its timer, about 16 ms each.
func threadTime() (time.Duration, error) {
	var created, exited, kernel, user syscall.Filetime
	if ok, _, err := getThreadTimes.Call(currentThread, uintptr(unsafe.Pointer(&created)), uintptr(unsafe.Pointer(&exited)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user))); ok == 0 {
		return 0, err
	}
	// In units of 100 ns.
	units := func(t syscall.Filetime) int64 { return int64(t.HighDateTime)<<32 | int64(t.LowDateTime) }
	return time.Duration(units(kernel)+units(user)) * 100, nil
}
