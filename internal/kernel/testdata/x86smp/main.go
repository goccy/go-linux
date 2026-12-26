// Command x86smp, built for amd64, runs what threads of an x86-64 program
// expect of each other's CPUs: that one runs the code another wrote, once it
// has seen what the other stored after it, and that locked instructions and
// the aligned moves of 16 bytes are one access, also of code that has just
// been written. Each thread has a CPU to itself. It prints ok, or what did
// not hold.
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

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "x86smp:", err)
		os.Exit(1)
	}
	fmt.Println("ok")
}

func run() error {
	for i, w := range writers {
		if err := changedCode(w); err != nil {
			return fmt.Errorf("code written in way %d: %w", i, err)
		}
	}
	if err := wholeAccesses(); err != nil {
		return err
	}
	return firstAccesses()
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

func codePages(n int) []byte {
	mem, err := syscall.Mmap(-1, 0, n*4096, syscall.PROT_READ|syscall.PROT_WRITE|syscall.PROT_EXEC, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		panic(err)
	}
	return mem
}

// The writers store v at p, each with an instruction of its own kind.
//
//go:noescape
func storePlain(p *uint32, v uint32)

//go:noescape
func storeLocked(p *uint32, v uint32)

//go:noescape
func storeRepeated(p *uint32, v uint32)

//go:noescape
func storeVector(p *uint32, v uint32)

// storeAligned stores with RFLAGS.AC set, which asks for a fault at every
// access that is not aligned.
//
//go:noescape
func storeAligned(p *uint32, v uint32)

var writers = []func(p *uint32, v uint32){storePlain, storeLocked, storeRepeated, storeVector, storeAligned, storeByKernel}

var pipe = func() (fds [2]int) {
	if err := syscall.Pipe(fds[:]); err != nil {
		panic(err)
	}
	return fds
}()

func storeByKernel(p *uint32, v uint32) {
	b := *(*[4]byte)(unsafe.Pointer(&v))
	syscall.Write(pipe[1], b[:])
	syscall.Read(pipe[0], unsafe.Slice((*byte)(unsafe.Pointer(p)), 4))
}

// callWhile loads *version, calls code and compares, until *stop is not 0
// or a call has returned less than the version: it returns both then.
//
//go:noescape
func callWhile(code unsafe.Pointer, version, stop *uint32) (got, want uint32)

// changedCode has a thread rewrite a function that returns a number, with
// larger and larger ones, each told of in a version after it, and others
// call it, which make no system call.
func changedCode(write func(p *uint32, v uint32)) error {
	mem := codePages(1)
	defer syscall.Munmap(mem)
	const at = 64
	mem[at-1], mem[at+4] = 0xb8, 0xc3 // mov $n, %eax; ret
	number := (*uint32)(unsafe.Pointer(&mem[at]))
	var version, stop uint32
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for n := 1; n < len(errs); n++ {
		onCPU(&wg, n, func() {
			if got, want := callWhile(unsafe.Pointer(&mem[at-1]), &version, &stop); got < want {
				errs[n] = fmt.Errorf("a call on CPU %d returned %d after %d was written", n, got, want)
				atomic.StoreUint32(&stop, 1)
			}
		})
	}
	onCPU(&wg, 0, func() {
		data := (*uint32)(unsafe.Pointer(&mem[2048]))
		for v := uint32(1); v <= 1000 && atomic.LoadUint32(&stop) == 0; v++ {
			write(number, v)
			atomic.StoreUint32(&version, v)
			if v%4 == 0 {
				for range v % 256 { // stores beside the code, and time for calls
					storePlain(data, v)
				}
			}
		}
		atomic.StoreUint32(&stop, 1)
	})
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// block is what the threads of wholeAccesses share: every access of it is
// of all of one field.
type block struct {
	pair    [2]uint64 // CMPXCHG16B adds one to both
	halves  [2]uint64 // MOVDQA stores the same in both
	count   uint64    // LOCK XADD
	odd     [16]byte  // LOCK INCQ of 8 bytes at 3
	torn    uint64    // how often halves' two were not the same
	unequal uint64    // how often pair's two were not
}

// The functions are called in place, and copied to a page that is written
// after each call.
func bodies() (code, end unsafe.Pointer)

// call calls code, accessAll or a copy of it, with b.
//
//go:noescape
func call(code unsafe.Pointer, b *block, x uint64)

func wholeAccesses() error {
	for _, inCode := range []bool{false, true} {
		if err := wholeAccessesOf(inCode); err != nil {
			return fmt.Errorf("block beside code: %v: %w", inCode, err)
		}
	}
	return nil
}

// wholeAccessesOf is wholeAccesses of a block in a page of its own, or
// (inCode) in one whose code runs all the time.
func wholeAccessesOf(inCode bool) error {
	page := codePages(1)
	defer syscall.Munmap(page)
	b := (*block)(unsafe.Pointer(&page[2048]))
	const cpus, rounds = 4, 4000
	var wg sync.WaitGroup
	for n := range cpus {
		onCPU(&wg, n, func() {
			code, end := bodies()
			mem := codePages(1)
			defer syscall.Munmap(mem)
			copy(mem, unsafe.Slice((*byte)(code), uintptr(end)-uintptr(code)))
			if n == 0 && inCode {
				copy(page, mem[:2048])
				code = unsafe.Pointer(&page[0])
			}
			for i := range rounds {
				if i%8 == 0 {
					mem[4095]++
					call(unsafe.Pointer(&mem[0]), b, uint64(n)<<32|uint64(i))
				} else {
					call(code, b, uint64(n)<<32|uint64(i))
				}
			}
		})
	}
	wg.Wait()
	const all = cpus * rounds
	if odd := *(*uint64)(unsafe.Pointer(&b.odd[3])); b.pair != [2]uint64{all, all} || b.count != all || odd != all {
		return fmt.Errorf("after %d additions: CMPXCHG16B %d, LOCK XADD %d, LOCK INC of an odd address %d", all, b.pair, b.count, odd)
	}
	if b.torn != 0 || b.unequal != 0 {
		return fmt.Errorf("%d loads of 16 bytes saw half of a store, %d of CMPXCHG16B's", b.torn, b.unequal)
	}
	return nil
}

// add16 adds one to both halves of the 16 bytes at p with CMPXCHG16B, which
// it has not read before.
//
//go:noescape
func add16(p unsafe.Pointer)

// firstAccesses has every CPU add to 16 bytes of pages none has touched, at
// the same time.
func firstAccesses() error {
	const pages, cpus, adds = 1500, 4, 10
	mem := codePages(pages)
	defer syscall.Munmap(mem)
	var wg sync.WaitGroup
	var at [cpus]atomic.Uint32
	for n := range cpus {
		onCPU(&wg, n, func() {
			for k := range pages {
				at[n].Store(uint32(k + 1))
				for o := range cpus {
					// The CPUs are to go on at the same time, but where they
					// run in turn, the one that waits has to let go of it.
					for spins := 1; at[o].Load() <= uint32(k); spins++ {
						if spins%1000 == 0 {
							syscall.RawSyscall(syscall.SYS_SCHED_YIELD, 0, 0, 0)
						}
					}
				}
				for range adds {
					add16(unsafe.Pointer(&mem[k*4096]))
				}
			}
		})
	}
	wg.Wait()
	lost := 0
	for k := range pages {
		if *(*[2]uint64)(unsafe.Pointer(&mem[k*4096])) != [2]uint64{cpus * adds, cpus * adds} {
			lost++
		}
	}
	if lost != 0 {
		return fmt.Errorf("CMPXCHG16B lost additions in %d of %d pages it was the first to touch", lost, pages)
	}
	return nil
}
