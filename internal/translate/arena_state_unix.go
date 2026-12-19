//go:build (darwin || linux) && (arm64 || amd64)

package translate

import (
	"fmt"
	"syscall"
	"unsafe"
)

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
