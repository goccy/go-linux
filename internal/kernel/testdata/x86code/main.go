// Command x86code has an arm64 process change x86-64 code that an x86-64
// process keeps running, in memory the two share: a function that returns
// a number. Built for arm64 it writes each new number into the function
// and waits until the other process has got it from a call; built for
// amd64 it calls the function until it is told to stop, and stores what
// each call returned. An x86 processor sees a change of the code it runs
// without being told of it.
//
//	x86code CPU FILE
package main

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"
)

// shared is the memory the processes share: a page of data and one of
// code.
type shared struct {
	got  uint32 // what the last call returned
	stop uint32
	_    [4096 - 8]byte
	code [4096]byte
}

// The function, mov $n, %eax; ret, begins at codeStart, so that n is
// aligned.
const (
	codeStart = 3
	numberAt  = codeStart + 1
)

func main() {
	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "x86code:", err)
		os.Exit(1)
	}
}

// run is the process's side in the file name, which holds a shared, with
// every thread on CPU cpu.
func run(cpu, name string) error {
	n, err := strconv.Atoi(cpu)
	if err != nil {
		return err
	}
	// The mask is a thread's, which exec keeps for the program it starts:
	// this one again, whose threads inherit it.
	runtime.LockOSThread()
	want := uint64(1) << n
	var have uint64
	if _, _, e := syscall.RawSyscall(syscall.SYS_SCHED_GETAFFINITY, 0, 8, uintptr(unsafe.Pointer(&have))); e != 0 {
		return e
	}
	if have != want {
		if _, _, e := syscall.RawSyscall(syscall.SYS_SCHED_SETAFFINITY, 0, 8, uintptr(unsafe.Pointer(&want))); e != 0 {
			return e
		}
		return syscall.Exec("/proc/self/exe", os.Args, os.Environ())
	}
	runtime.UnlockOSThread()
	f, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	mem, err := syscall.Mmap(int(f.Fd()), 0, int(unsafe.Sizeof(shared{})), protection, syscall.MAP_SHARED)
	if err != nil {
		return err
	}
	return side((*shared)(unsafe.Pointer(&mem[0])))
}
