// Command codereuse runs code of its own making in many pages, on two CPUs:
// one writes it (in every other page, the one that runs it), the other runs
// it, in some pages often enough to have it translated. Built for arm64 it writes each page's
// function once; built for amd64 it writes it again after it has run, which
// an x86 processor sees without being told of it. A machine that runs one
// after the other gives the second pages the first ran code in. It prints
// ok, or how often old code ran.
package main

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

const pages = 5000

func main() {
	mem, err := syscall.Mmap(-1, 0, pages*4096, syscall.PROT_READ|syscall.PROT_WRITE|syscall.PROT_EXEC, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		fmt.Fprintln(os.Stderr, "codereuse:", err)
		os.Exit(1)
	}
	var wg sync.WaitGroup
	var step atomic.Uint32
	waitFor := func(n int) {
		for step.Load() != uint32(n) {
		}
	}
	old := 0
	onCPU(&wg, 0, func() {
		for k := range pages {
			code := mem[k*4096+0x800:]
			if k%2 == 0 {
				writeFunction(code, 1)
			}
			step.Store(uint32(4*k + 1))
			waitFor(4*k + 2)
			if runtime.GOARCH == "amd64" {
				writeFunction(code, 2)
			}
			step.Store(uint32(4*k + 3))
			waitFor(4*k + 4)
		}
	})
	onCPU(&wg, 1, func() {
		for k := range pages {
			code := &mem[k*4096+0x800]
			waitFor(4*k + 1)
			if k%2 != 0 {
				writeFunction(mem[k*4096+0x800:], 1)
			}
			calls := 10
			if runtime.GOARCH == "amd64" && k%4 < 2 {
				calls = 1
			}
			for range calls {
				callFunction(code)
			}
			step.Store(uint32(4*k + 2))
			waitFor(4*k + 3)
			if runtime.GOARCH == "amd64" && callFunction(code) != 2 {
				old++
			}
			step.Store(uint32(4*k + 4))
		}
	})
	wg.Wait()
	if old != 0 {
		fmt.Println("old code ran", old, "times of", pages)
		return
	}
	fmt.Println("ok")
}

// writeFunction writes a function that returns n.
func writeFunction(code []byte, n byte) {
	if runtime.GOARCH == "arm64" {
		copy(code, []byte{n << 5, 0, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6}) // mov x0, #n; ret
		return
	}
	copy(code, []byte{0xb8, n, 0, 0, 0, 0xc3}) // mov $n, %eax; ret
}

func callFunction(code *byte) uint32 {
	f := &code
	return (*(*func() uint32)(unsafe.Pointer(&f)))()
}

// onCPU runs f on a thread of its own on CPU n.
func onCPU(wg *sync.WaitGroup, n int, f func()) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		runtime.LockOSThread() // and the thread ends with the goroutine
		mask := uint64(1) << n
		if _, _, e := syscall.RawSyscall(syscall.SYS_SCHED_SETAFFINITY, 0, 8, uintptr(unsafe.Pointer(&mask))); e != 0 {
			panic(e)
		}
		f()
	}()
}
