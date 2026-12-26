//go:build (darwin && !ios) || linux

package translate

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"
)

func enter(entry, target, s uintptr, budget int64) int64
func enterSync(entry, target, s uintptr, budget int64) int64
func syncCode(start, end uintptr)

// arena is the memory of translated code: a ring of chunks (chunks.go),
// each of the stubs, then blocks. A block lies in one chunk and branches
// to that chunk's stubs, within reach of a B. The stubs are the same
// code in each chunk (they branch only among themselves), written when a
// block first goes into it. Code is never writable and executable at
// once: it is writable only while the translator writes it (reserveCode,
// writable, executable): the pages written, for the whole process
// (mprotect); on macOS where threads switch MAP_JIT memory, the arena,
// for the translator's thread alone.
type arena struct {
	mem   []byte
	base  uintptr
	ring  ring
	stubs [numStubs]uintptr // the first chunk's
	entry uintptr
	// stubbed: each chunk has its stubs (written the first time a block
	// goes into it).
	stubbed []bool
	// stubCode is the stubs' code, which each chunk has at its start.
	stubCode []uint32
	// fresh: code was written since translated code last ran.
	fresh bool
	// state is the memory of the CPU's state (newState): accessible up
	// to its link slots, and of each chunk's slots the first
	// linksOpen[k] bytes.
	state     []byte
	linksOpen [maxChunks]int
}

// newArena reserves an arena of chunks chunks.
func newArena(chunks int) (*arena, error) {
	mem, err := reserveCode(chunks * arenaChunk)
	if err != nil {
		return nil, fmt.Errorf("translate: reserving code memory: %w", err)
	}
	a := &arena{mem: mem, base: uintptr(unsafe.Pointer(unsafe.SliceData(mem)))}
	stubs, entry, offs := stubCode()
	a.stubCode = stubs
	if err := a.write(0, stubs); err != nil {
		syscall.Munmap(mem) //nolint:errcheck // the error above is the one to report
		return nil, err
	}
	a.ring = newRing(chunks, align(4*len(stubs)))
	a.stubbed = make([]bool, chunks)
	a.stubbed[0] = true
	a.entry = a.base + uintptr(4*entry)
	for i, o := range offs {
		a.stubs[i] = a.base + uintptr(4*o)
	}
	a.fresh = true
	return a, nil
}

// place writes a translation into the current chunk, which it fits
// (ring.fits), and returns its address.
func (a *arena) place(t translation) (uintptr, error) {
	n := 4 * len(t.words)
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
	words := append([]uint32(nil), t.words...)
	for _, r := range t.refs {
		target := int64(a.stubs[r.stub]-a.base) + int64(stubs)
		off := (target - int64(addr) - 4*int64(r.at)) / 4
		words[r.at] = 0x14000000 | uint32(off)&0x3ffffff
	}
	if err := a.write(off, words); err != nil {
		return 0, err
	}
	a.ring.took(n)
	return addr, nil
}

// write puts words at byte offset off, through a writable window over
// the pages they cover, closed again whatever happens meanwhile.
func (a *arena) write(off int, words []uint32) (err error) {
	page := syscall.Getpagesize()
	lo := off &^ (page - 1)
	hi := (off + 4*len(words) + page - 1) &^ (page - 1)
	win := a.mem[lo:hi]
	if err := writable(win); err != nil {
		return err
	}
	defer func() {
		if e := executable(win); err == nil {
			err = e
		}
	}()
	for i, w := range words {
		binary.LittleEndian.PutUint32(a.mem[off+4*i:], w)
	}
	syncCode(a.base+uintptr(off), a.base+uintptr(off+4*len(words)))
	a.fresh = true
	return nil
}

// reserveProtected reserves size bytes of address space for the arena,
// inaccessible until the translator writes it.
func reserveProtected(size int) ([]byte, error) {
	return syscall.Mmap(-1, 0, size, syscall.PROT_NONE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
}

// protectWritable makes the arena's pages win writable, and not
// executable, for the translator to write them.
func protectWritable(win []byte) error {
	if err := syscall.Mprotect(win, syscall.PROT_READ|syscall.PROT_WRITE); err != nil {
		return fmt.Errorf("translate: making code memory writable: %w", err)
	}
	return nil
}

// protectExecutable makes the arena's pages win executable again, and
// not writable.
func protectExecutable(win []byte) error {
	if err := syscall.Mprotect(win, syscall.PROT_READ|syscall.PROT_EXEC); err != nil {
		return fmt.Errorf("translate: making code executable: %w", err)
	}
	return nil
}

// run enters translated code at target. Which guest's code it is does not
// matter here: its registers are in the same of the host's.
func (a *arena) run(target uintptr, s *state, budget int64, _ bool) int64 {
	sp := uintptr(unsafe.Pointer(&s.misc[0]))
	if a.fresh {
		a.fresh = false
		return enterSync(a.entry, target, sp, budget)
	}
	return enter(a.entry, target, sp, budget)
}

// Available reports whether translated code runs here: arm64 Linux and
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
