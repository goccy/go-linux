// Command smpguest runs in the guest, on every CPU it has, the
// instructions whose meaning depends on the other CPUs: load and
// store-exclusive loops on shared words of each size, and the barriers
// of message passing. It prints "ok" when every update arrived and no
// message was seen before its data, and what went wrong otherwise.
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

func xadd64(p *uint64, d uint64)
func xadd32(p *uint32, d uint32)
func xadd16(p *uint16, d uint16)
func xadd8(p *uint8, d uint8)
func xaddPair(p *[2]uint64, d uint64)
func publish(data, flag *uint64, v uint64)
func observe(data, flag *uint64) (f, d uint64)
func callCode(code uintptr) uint64
func codeChanged(code uintptr)

const rounds = 20000

func main() {
	threads := runtime.NumCPU()
	runtime.GOMAXPROCS(threads)
	var failed []string

	// Exclusive increments of one word of each size, by every thread.
	var c struct {
		w64 uint64
		w32 uint32
		w16 uint16
		w8  uint8
	}
	// An exclusive pair of X registers takes a 16-byte aligned address.
	buf := make([]uint64, 4)
	pair := (*[2]uint64)(unsafe.Add(unsafe.Pointer(&buf[0]), (16-uintptr(unsafe.Pointer(&buf[0]))%16)%16))
	var wg sync.WaitGroup
	for range threads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range rounds {
				xadd64(&c.w64, 1)
				xadd32(&c.w32, 1)
				xadd16(&c.w16, 1)
				xadd8(&c.w8, 1)
				xaddPair(pair, 1)
			}
		}()
	}
	wg.Wait()
	want := uint64(threads * rounds)
	for _, got := range []struct {
		name      string
		got, want uint64
	}{
		{"64-bit", c.w64, want},
		{"32-bit", uint64(c.w32), want},
		{"16-bit", uint64(c.w16), want & 0xffff},
		{"8-bit", uint64(c.w8), want & 0xff},
		{"pair, low", pair[0], want},
		{"pair, high", pair[1], want},
	} {
		if got.got != got.want {
			failed = append(failed, fmt.Sprintf("%s exclusive increments: %d, want %d", got.name, got.got, got.want))
		}
	}

	// Message passing: a writer stores the data, then the flag, with a
	// barrier between; readers that see a flag must see its data.
	var data, flag uint64
	var late int
	var mu sync.Mutex
	done := make(chan struct{})
	for range threads - 1 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := 0
			for {
				select {
				case <-done:
					mu.Lock()
					late += n
					mu.Unlock()
					return
				default:
				}
				if f, d := observe(&data, &flag); d < f {
					n++
				}
			}
		}()
	}
	for v := uint64(1); v <= rounds*10; v++ {
		publish(&data, &flag, v)
	}
	close(done)
	wg.Wait()
	if late != 0 {
		failed = append(failed, fmt.Sprintf("a flag was seen before its data %d times", late))
	}

	// Code written on one CPU and run on another: the writer says the
	// code changed (IC IVAU), the runner synchronizes (ISB, in
	// callCode) and must run the new code.
	if threads > 1 {
		if msg := crossModifiedCode(); msg != "" {
			failed = append(failed, msg)
		}
	}

	if len(failed) != 0 {
		for _, f := range failed {
			fmt.Println(f)
		}
		os.Exit(1)
	}
	fmt.Println("ok", threads)
}

// onCPU runs the calling goroutine on CPU cpu alone.
func onCPU(cpu int) error {
	runtime.LockOSThread()
	var mask [16]uint64
	mask[cpu/64] = 1 << (cpu % 64)
	const sysSchedSetaffinity = 122 // arm64
	if _, _, errno := syscall.RawSyscall(sysSchedSetaffinity, 0, unsafe.Sizeof(mask), uintptr(unsafe.Pointer(&mask))); errno != 0 {
		return errno
	}
	return nil
}

// crossModifiedCode has CPU 1 run a function of two instructions (MOVZ
// x0, #v; RET) often enough to translate it, while CPU 0 rewrites its v,
// says so (codeChanged) and waits for CPU 1 to return the new value. A
// side that fails stores stop, which ends the other's waits.
func crossModifiedCode() string {
	mem, err := syscall.Mmap(-1, 0, 4096, syscall.PROT_READ|syscall.PROT_WRITE|syscall.PROT_EXEC, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		return fmt.Sprintf("mmap of code: %v", err)
	}
	code := uintptr(unsafe.Pointer(&mem[0]))
	words := (*[2]uint32)(unsafe.Pointer(&mem[0]))
	movz := func(v uint32) uint32 { return 0xd2800000 | v<<5 }
	words[0], words[1] = movz(0), 0xd65f03c0 // RET
	codeChanged(code)
	const versions = 50
	const stop = ^uint32(0)
	var version atomic.Uint32 // the value the code returns now, or stop
	errs := make(chan string, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // the runner
		defer wg.Done()
		if err := onCPU(1); err != nil {
			errs <- fmt.Sprintf("runner on CPU 1: %v", err)
			version.Store(stop)
			return
		}
		for v := uint32(0); v < versions; v++ {
			for cur := version.Load(); cur != v; cur = version.Load() {
				if cur == stop {
					return
				}
			}
			// Run it as often as it takes to be translated.
			for range 100 {
				if got := callCode(code); got != uint64(v) {
					errs <- fmt.Sprintf("version %d of code changed on another CPU returned %d", v, got)
					version.Store(stop)
					return
				}
			}
			version.Store(v | 1<<31)
		}
	}()
	go func() { // the writer
		defer wg.Done()
		if err := onCPU(0); err != nil {
			errs <- fmt.Sprintf("writer on CPU 0: %v", err)
			version.Store(stop)
			return
		}
		for v := uint32(1); v < versions; v++ {
			for {
				cur := version.Load()
				if cur == stop {
					return
				}
				if cur == (v-1)|1<<31 {
					break
				}
			}
			words[0] = movz(v)
			codeChanged(code)
			version.Store(v)
		}
	}()
	wg.Wait()
	select {
	case e := <-errs:
		return e
	default:
		return ""
	}
}
