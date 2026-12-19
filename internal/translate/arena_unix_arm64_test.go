//go:build arm64 && (darwin || linux)

package translate

import (
	"encoding/binary"
	"runtime/debug"
	"testing"
)

// fill uses up the arena: the next block placed resets it.
func (a *arena) fill() { a.used = len(a.mem) }

// Close gives the code memory back, once: a second Close does nothing.
func TestCloseReleasesTheCode(t *testing.T) {
	c, err := New()
	if err != nil {
		t.Skip(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if c.arena.mem != nil {
		t.Error("the code memory is still mapped")
	}
	if err := c.Close(); err != nil {
		t.Errorf("a second Close: %v", err)
	}
}

// Translated code is never writable outside the translator's writes: a
// store into the stubs, or into code just written, faults.
func TestCodeIsNotWritable(t *testing.T) {
	a, err := newArena()
	if err != nil {
		t.Skip(err)
	}
	defer a.release() //nolint:errcheck // the test's result is the fault
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	faulted := func(i int) (f bool) {
		defer func() { f = recover() != nil }()
		a.mem[i] = 0
		return false
	}
	if !faulted(0) {
		t.Error("a store into the stubs did not fault")
	}
	if err := a.write(a.start, []uint32{0xd503201f}); err != nil {
		t.Fatal(err)
	}
	if !faulted(a.start) {
		t.Error("a store into code just written did not fault")
	}
}

// A block that would cross into the next chunk goes after that chunk's
// stubs, which it branches to: its TLB misses, page cache fills, links,
// dispatch and exits all work from there. The last chunk's, out of a B's
// reach of the first's stubs.
func TestBlocksInALaterChunk(t *testing.T) {
	le := binary.LittleEndian
	const va, data = 0x400000, 0x600000
	m := newMachine(t)
	code, d := m.page(), m.page()
	m.put(code,
		0xf9400261, // ldr x1, [x19]
		0xf9000661, // str x1, [x19, #8]
		0xf9400262, // ldr x2, [x19]
		0x14000002, // b +8
		0xd503201f, // nop
		0xf9400663, // ldr x3, [x19, #8]
		0xd4000001, // svc #0
	)
	m.mapPage(va, code, pteR|pteX)
	m.mapPage(data, d, pteR|pteW)
	for k := range uint64(7) {
		m.hot(va + 4*k)
	}
	le.PutUint64(m.mem[d:], 0x1234)
	le.PutUint64(m.mem[testRegs+8*19:], data)
	const last = (arenaChunks - 1) * arenaChunk
	m.cpu.arena.used = last - 16
	for round := range 3 {
		if ev := m.run(va); ev != evSyscall || m.reg(1) != 0x1234 || m.reg(2) != 0x1234 || m.reg(3) != 0x1234 {
			t.Fatalf("round %d: event %d, x1 %#x, x2 %#x, x3 %#x", round, ev, m.reg(1), m.reg(2), m.reg(3))
		}
	}
	if m.cpu.arena.chunks != arenaChunks {
		t.Errorf("%d chunks have the stubs; want %d", m.cpu.arena.chunks, arenaChunks)
	}
	n := 0
	for _, b := range m.cpu.blocks {
		if b.n > 0 {
			n++
			if int(b.addr) < last+m.cpu.arena.start {
				t.Errorf("the block at %#x is at offset %#x, not after the last chunk's stubs", b.pc, b.addr)
			}
		}
	}
	if n < 2 {
		t.Errorf("%d blocks with code; want the two", n)
	}
}

// The last chunk full, the next block resets the arena.
func TestArenaFullAfterTheLastChunk(t *testing.T) {
	a, err := newArena()
	if err != nil {
		t.Skip(err)
	}
	defer a.release() //nolint:errcheck // nothing to do about it
	a.used = arenaSize - 8
	if a.fits(16) {
		t.Error("16 bytes fit in the 8 left")
	}
	a.used = (arenaChunks-1)*arenaChunk - 8
	if !a.fits(16) {
		t.Error("16 bytes do not fit, with the last chunk empty")
	}
	if off, _ := a.spot(16); off != (arenaChunks-1)*arenaChunk+a.start {
		t.Errorf("16 bytes go at %#x; want after the last chunk's stubs", off)
	}
}

// Code never goes over a chunk's stubs: not when the last block ended
// its chunk before, nor when it would cross into the next.
func TestCodeNeverOverAChunksStubs(t *testing.T) {
	a, err := newArena()
	if err != nil {
		t.Skip(err)
	}
	defer a.release() //nolint:errcheck // nothing to do about it
	for k := 1; k < arenaChunks; k++ {
		for _, used := range []int{k*arenaChunk - 16, k * arenaChunk, k*arenaChunk + 16, k*arenaChunk + a.start - 16} {
			a.used = used
			for _, n := range []int{16, 64, 4096} {
				off, ok := a.spot(n)
				if !ok {
					t.Fatalf("used %#x: %d bytes do not fit", used, n)
				}
				if o := off % arenaChunk; o < a.start || o+n > arenaChunk {
					t.Errorf("used %#x: %d bytes go at %#x, over the stubs or past the chunk", used, n, off)
				}
				if off < used {
					t.Errorf("used %#x: %d bytes go at %#x, before it", used, n, off)
				}
			}
		}
	}
}

// The link slots are opened as they are taken: those past what is open
// fault, those opened are written.
func TestLinkSlotsOpenAsTaken(t *testing.T) {
	c, err := New()
	if err != nil {
		t.Skip(err)
	}
	defer c.Close() //nolint:errcheck // the test's result is the faults
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	faulted := func(s int) (f bool) {
		defer func() { f = recover() != nil }()
		c.st.links[s][1] = 1
		return false
	}
	first := linksStep / 16 // the first slot past the first step
	if !faulted(first + 100) {
		t.Fatal("a slot that is not open did not fault")
	}
	if err := c.arena.openLinks(first + 101); err != nil {
		t.Fatal(err)
	}
	if faulted(first + 100) {
		t.Error("an opened slot faulted")
	}
	if !faulted(2*first + 100) {
		t.Error("a slot past the opened step did not fault")
	}
}
