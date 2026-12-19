//go:build darwin || linux

package translate

import (
	"fmt"
	"syscall"
	"unsafe"
)

func enter(entry, target, s uintptr, budget int64) int64

// arena is the memory of translated x86-64 code (arenaSize bytes): the
// stubs, then blocks, one after the other until it is full; then it
// starts over after the stubs. A rel32 reaches the stubs from anywhere
// in it. Code is never writable and executable at once: the pages the
// translator writes are writable only meanwhile (mprotect).
type arena struct {
	mem   []byte
	base  uintptr
	used  int
	stubs [numStubs]uintptr
	entry uintptr
	// start is where blocks begin, after the stubs.
	start int
	// state is the memory of the CPU's state (newState), accessible in
	// its first stateOpen bytes.
	state     []byte
	stateOpen int
}

func newArena() (*arena, error) {
	mem, err := syscall.Mmap(-1, 0, arenaSize, syscall.PROT_NONE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		return nil, fmt.Errorf("translate: reserving code memory: %w", err)
	}
	a := &arena{mem: mem, base: uintptr(unsafe.Pointer(unsafe.SliceData(mem)))}
	stubs, entry, offs := x86StubCode()
	if err := a.write(0, stubs); err != nil {
		syscall.Munmap(mem) //nolint:errcheck // the error above is the one to report
		return nil, err
	}
	a.entry = a.base + uintptr(entry)
	for i, o := range offs {
		a.stubs[i] = a.base + uintptr(o)
	}
	a.start = align(len(stubs))
	a.used = a.start
	return a, nil
}

func align(n int) int { return (n + 15) &^ 15 }

// fits reports whether a translation of n bytes fits the arena.
func (a *arena) fits(n int) bool { return a.used+n <= len(a.mem) }

// place writes a translation and returns its address; false when the
// arena is full.
func (a *arena) place(t translation) (uintptr, bool, error) {
	n := len(t.code)
	if a.used+n > len(a.mem) {
		return 0, false, nil
	}
	addr := a.base + uintptr(a.used)
	code := append([]byte(nil), t.code...)
	for _, r := range t.x86Refs {
		rel := int64(a.stubs[r.stub]) - int64(addr) - int64(r.at+4)
		code[r.at], code[r.at+1], code[r.at+2], code[r.at+3] = byte(rel), byte(rel>>8), byte(rel>>16), byte(rel>>24)
	}
	if err := a.write(a.used, code); err != nil {
		return 0, false, err
	}
	a.used = align(a.used + n)
	return addr, true, nil
}

// reset forgets every block: the next one goes after the stubs.
func (a *arena) reset() { a.used = a.start }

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

// run enters translated code at target.
func (a *arena) run(target uintptr, s *state, budget int64) int64 {
	return enter(a.entry, target, uintptr(unsafe.Pointer(&s.misc[0])), budget)
}

// Available reports whether translated code runs here: amd64 Linux and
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
