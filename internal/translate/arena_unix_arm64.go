//go:build darwin || linux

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

// arena is the memory of translated code (arenaSize bytes): chunks
// (arenaChunk) of the stubs, then blocks, one after the other until the
// last chunk is full; then it starts over after the first chunk's
// stubs. A block lies in one chunk and branches to that chunk's stubs:
// every one is within reach of a B. The stubs are the same code in each
// chunk (they branch only among themselves), written when a block first
// goes into it. Code is never writable and executable at once: it is writable
// only while the translator writes it (reserveCode, writable,
// executable): the pages written, for the whole process (mprotect); on
// macOS where threads switch MAP_JIT memory, the arena, for the
// translator's thread alone.
type arena struct {
	mem   []byte
	base  uintptr
	used  int
	stubs [numStubs]uintptr // the first chunk's
	entry uintptr
	// start is where blocks begin in a chunk, after its stubs.
	start int
	// stubCode is the stubs' code; chunks have it written in the first
	// chunks of them.
	stubCode []uint32
	chunks   int
	// fresh: code was written since translated code last ran.
	fresh bool
	// state is the memory of the CPU's state (newState), accessible in
	// its first stateOpen bytes.
	state     []byte
	stateOpen int
}

func newArena() (*arena, error) {
	mem, err := reserveCode()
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
	a.chunks = 1
	a.entry = a.base + uintptr(4*entry)
	for i, o := range offs {
		a.stubs[i] = a.base + uintptr(4*o)
	}
	a.start = align(4 * len(stubs))
	a.used = a.start
	a.fresh = true
	return a, nil
}

func align(n int) int { return (n + 15) &^ 15 }

// spot is the offset where n bytes of code go next: at used, past the
// stubs of used's chunk if used is at its start (the last block ended
// the chunk before), or after the stubs of the next chunk if the code
// would cross into it; false when the arena is full.
func (a *arena) spot(n int) (int, bool) {
	off := a.used
	chunk := off / arenaChunk
	if off%arenaChunk < a.start {
		off = chunk*arenaChunk + a.start
	}
	if (off+n-1)/arenaChunk != chunk {
		off = (chunk+1)*arenaChunk + a.start
	}
	return off, off+n <= len(a.mem) && n <= arenaChunk-a.start
}

// fits reports whether a translation of n words fits the arena.
func (a *arena) fits(n int) bool {
	_, ok := a.spot(4 * n)
	return ok
}

// place writes a translation and returns its address; false when the
// arena is full.
func (a *arena) place(t translation) (uintptr, bool, error) {
	n := 4 * len(t.words)
	off, ok := a.spot(n)
	if !ok {
		return 0, false, nil
	}
	chunk := off / arenaChunk
	for a.chunks <= chunk {
		if err := a.write(a.chunks*arenaChunk, a.stubCode); err != nil {
			return 0, false, err
		}
		a.chunks++
	}
	addr := a.base + uintptr(off)
	stubs := a.base + uintptr(chunk*arenaChunk)
	words := append([]uint32(nil), t.words...)
	for _, r := range t.refs {
		target := int64(a.stubs[r.stub]-a.base) + int64(stubs)
		off := (target - int64(addr) - 4*int64(r.at)) / 4
		words[r.at] = 0x14000000 | uint32(off)&0x3ffffff
	}
	if err := a.write(off, words); err != nil {
		return 0, false, err
	}
	a.used = align(off + n)
	return addr, true, nil
}

// reset forgets every block: the next one goes after the stubs.
func (a *arena) reset() { a.used = a.start }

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

// reserveProtected reserves the arena's address space, inaccessible
// until the translator writes it.
func reserveProtected() ([]byte, error) {
	return syscall.Mmap(-1, 0, arenaSize, syscall.PROT_NONE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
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

// run enters translated code at target.
func (a *arena) run(target uintptr, s *state, budget int64) int64 {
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
	a, err := newArena()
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

// newState maps the memory of a CPU's state: zero pages the system
// gives as they are first touched (the garbage collector would clear a
// reused allocation all through). The link slots, most of it, are
// reserved inaccessible and opened as they are taken (openLinks), so
// that a system that commits writable memory when it is mapped
// (overcommit off, an address space limit) counts only those in use. It
// goes with the arena (release).
func (a *arena) newState() (*state, error) {
	mem, err := syscall.Mmap(-1, 0, int(unsafe.Sizeof(state{})), syscall.PROT_NONE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		return nil, fmt.Errorf("translate: mapping the state: %w", err)
	}
	a.state = mem
	if err := a.openState(int(unsafe.Offsetof(state{}.links))); err != nil {
		return nil, err
	}
	return (*state)(unsafe.Pointer(unsafe.SliceData(mem))), nil
}

// linksStep is how much of the link slots openLinks opens at a time.
const linksStep = 1 << 20

// openLinks makes the first n link slots of the state accessible.
func (a *arena) openLinks(n int) error {
	return a.openState(int(unsafe.Offsetof(state{}.links)) + 16*n)
}

// openState makes the state's first size bytes accessible, if they are
// not yet: from the end of what is open, in steps of linksStep.
func (a *arena) openState(size int) error {
	if size <= a.stateOpen {
		return nil
	}
	end := min((size+linksStep-1)&^(linksStep-1), len(a.state))
	if err := syscall.Mprotect(a.state[a.stateOpen:end], syscall.PROT_READ|syscall.PROT_WRITE); err != nil {
		return fmt.Errorf("translate: opening the state's link slots: %w", err)
	}
	a.stateOpen = end
	return nil
}
