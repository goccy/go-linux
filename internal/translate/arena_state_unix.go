//go:build (arm64 || amd64) && ((darwin && !ios) || linux)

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

func newRing(n, start int) ring {
	r := ring{n: n, start: start, fill: make([]int, n)}
	for k := range r.fill {
		r.fill[k] = start
	}
	return r
}

func align(n int) int { return (n + 15) &^ 15 }

// spot is the arena offset where n bytes go next, in the current chunk
// (fits).
func (r *ring) spot() int { return r.cur*arenaChunk + r.fill[r.cur] }

// took records that n bytes went at spot.
func (r *ring) took(n int) { r.fill[r.cur] = align(r.fill[r.cur] + n) }

// linksStep is how much of a chunk's link slots openLinks opens at a
// time.
const linksStep = 1 << 20

// openLinks makes the link slots of chunk k up to its n-th accessible:
// each chunk's from its first on (chunks.go, slotsPerChunk), in steps of
// linksStep.
func (a *arena) openLinks(k, n int) error {
	base := int(unsafe.Offsetof(state{}.links)) + 16*k*slotsPerChunk
	end := min((16*n+linksStep-1)&^(linksStep-1), 16*slotsPerChunk)
	if end <= a.linksOpen[k] {
		return nil
	}
	// From the page that holds the first byte not yet open: mprotect
	// takes whole pages, and opening one again does nothing.
	lo := (base + a.linksOpen[k]) &^ (syscall.Getpagesize() - 1)
	if err := syscall.Mprotect(a.state[lo:base+end], syscall.PROT_READ|syscall.PROT_WRITE); err != nil {
		return fmt.Errorf("translate: opening the state's link slots: %w", err)
	}
	a.linksOpen[k] = end
	return nil
}

// decommit gives back to the system the memory of chunk k's code (after
// its stubs, which stay) and of its link slots, which the chunk, emptied,
// writes again before they are read.
func (a *arena) decommit(k int) {
	page := syscall.Getpagesize()
	lo := (k*arenaChunk + a.ring.start + page - 1) &^ (page - 1)
	release(a.mem[lo : (k+1)*arenaChunk])
	base := int(unsafe.Offsetof(state{}.links)) + 16*k*slotsPerChunk
	if lo, hi := (base+page-1)&^(page-1), (base+a.linksOpen[k])&^(page-1); lo < hi {
		release(a.state[lo:hi])
	}
}

// openState makes the state's first size bytes accessible.
func (a *arena) openState(size int) error {
	if err := syscall.Mprotect(a.state[:size], syscall.PROT_READ|syscall.PROT_WRITE); err != nil {
		return fmt.Errorf("translate: opening the state: %w", err)
	}
	return nil
}
