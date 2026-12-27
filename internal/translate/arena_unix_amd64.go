//go:build (darwin && !ios) || linux

package translate

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

func enter(entry, target, s uintptr, budget int64) int64

// arena is the memory of translated x86-64 code: a ring of chunks
// (chunks.go), each of the stubs, then blocks, which jump to their
// chunk's stubs. Code is never writable and executable at once: the
// pages the translator writes are writable only meanwhile (mprotect).
type arena struct {
	mem   []byte
	base  uintptr
	ring  ring
	stubs [numStubs]uintptr // the first chunk's
	// entries: of an arm64 guest's code, and of an x86-64 guest's.
	entries [2]uintptr
	// stubbed: each chunk has its stubs (written the first time a block
	// goes into it).
	stubbed []bool
	// stubCode is the stubs' code, which each chunk has at its start.
	stubCode []byte
	// state is the memory of the CPU's state (newState): accessible up
	// to its link slots, and of each chunk's slots the first
	// linksOpen[k] bytes.
	state     []byte
	linksOpen [maxChunks]int
}

// newArena reserves an arena of chunks chunks.
func newArena(chunks int) (*arena, error) {
	// CMPXCHG16B, which CASP (stubCAS16) and a store-exclusive of a pair
	// on several CPUs (cas128) are: every x86-64 processor but the first
	// few has it.
	if _, _, ecx, _ := cpuid(1, 0); ecx&(1<<13) == 0 {
		return nil, errors.New("translate: the processor has no CMPXCHG16B")
	}
	// LAHF and SAHF in 64-bit mode (x86flags.go), which the same ones lack.
	if last, _, _, _ := cpuid(1<<31, 0); last <= 1<<31 {
		return nil, errors.New("translate: the processor has no LAHF")
	}
	if _, _, ecx, _ := cpuid(1<<31+1, 0); ecx&1 == 0 {
		return nil, errors.New("translate: the processor has no LAHF")
	}
	mem, err := syscall.Mmap(-1, 0, chunks*arenaChunk, syscall.PROT_NONE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		return nil, fmt.Errorf("translate: reserving code memory: %w", err)
	}
	a := &arena{mem: mem, base: uintptr(unsafe.Pointer(unsafe.SliceData(mem)))}
	stubs, entries, offs := x86StubCode()
	a.stubCode = stubs
	if err := a.write(0, stubs); err != nil {
		syscall.Munmap(mem) //nolint:errcheck // the error above is the one to report
		return nil, err
	}
	a.ring = newRing(chunks, align(len(stubs)))
	a.stubbed = make([]bool, chunks)
	a.stubbed[0] = true
	for k, e := range entries {
		a.entries[k] = a.base + uintptr(e)
	}
	for i, o := range offs {
		a.stubs[i] = a.base + uintptr(o)
	}
	return a, nil
}

// place writes a translation into the current chunk, which it fits
// (ring.fits), and returns its address.
func (a *arena) place(t translation) (uintptr, error) {
	n := len(t.code)
	if !a.ring.fits(n) {
		panic("translate: a translation placed where it does not fit")
	}
	k := a.ring.cur
	if !a.stubbed[k] {
		if err := a.write(k*arenaChunk, a.stubCode); err != nil {
			return 0, err
		}
		a.stubbed[k] = true
	}
	off := a.ring.spot()
	addr := a.base + uintptr(off)
	stubs := a.base + uintptr(k*arenaChunk)
	code := append([]byte(nil), t.code...)
	for _, r := range t.x86Refs {
		target := int64(a.stubs[r.stub]-a.base) + int64(stubs)
		rel := target - int64(addr) - int64(r.at+4)
		binary.LittleEndian.PutUint32(code[r.at:], uint32(int32(rel)))
	}
	if err := a.write(off, code); err != nil {
		return 0, err
	}
	a.ring.took(n)
	return addr, nil
}

// write puts code at byte offset off, through a writable window over the
// pages it covers, closed again whatever happens meanwhile.
func (a *arena) write(off int, code []byte) (err error) {
	page := syscall.Getpagesize()
	lo := off &^ (page - 1)
	hi := (off + len(code) + page - 1) &^ (page - 1)
	win := a.mem[lo:hi]
	if err := syscall.Mprotect(win, syscall.PROT_READ|syscall.PROT_WRITE); err != nil {
		return fmt.Errorf("translate: making code memory writable: %w", err)
	}
	defer func() {
		if e := syscall.Mprotect(win, syscall.PROT_READ|syscall.PROT_EXEC); e != nil && err == nil {
			err = fmt.Errorf("translate: making code executable: %w", e)
		}
	}()
	copy(a.mem[off:], code)
	return nil
}

// run enters translated code at target, of an x86-64 guest's code (x86) or
// an arm64 one's.
func (a *arena) run(target uintptr, s *state, budget int64, x86 bool) int64 {
	entry := a.entries[0]
	if x86 {
		entry = a.entries[1]
	}
	return enter(entry, target, uintptr(unsafe.Pointer(&s.misc[0])), budget)
}

// Available reports whether translated code runs here: amd64 Linux and
// macOS, in a process that may map memory executable.
func Available() error {
	a, err := newArena(minChunks)
	if err != nil {
		return err
	}
	return a.release()
}

// release gives the arena's memory back; it must not run code again.
func (a *arena) release() error {
	if a.mem == nil {
		return nil
	}
	err := syscall.Munmap(a.mem)
	a.mem = nil
	if a.state != nil {
		if e := syscall.Munmap(a.state); err == nil {
			err = e
		}
		a.state = nil
	}
	return err
}
