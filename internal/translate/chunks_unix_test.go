//go:build (arm64 || amd64) && ((darwin && !ios) || linux)

package translate

import (
	"encoding/binary"
	"runtime/debug"
	"testing"
)

// evictFirstNext makes the last chunk current and full, so that the
// next block placed empties the first chunk (the oldest).
func (c *CPU) evictFirstNext() {
	r := &c.arena.ring
	r.cur = r.n - 1
	r.fill[r.cur] = arenaChunk
}

// The ring places blocks in its current chunk after the stubs, goes on
// to the next chunk when one is full, and wraps around.
func TestRing(t *testing.T) {
	r := newRing(3, 64)
	if !r.fits(arenaChunk-64) || r.fits(arenaChunk-63) || r.spot() != 64 {
		t.Fatalf("an empty ring: fits %v, spot %d", r.fits(arenaChunk-64), r.spot())
	}
	r.took(100)
	if r.spot() != 64+112 || r.empty(0) || r.used() != 64+112 {
		t.Errorf("after 100 bytes: spot %d, used %d", r.spot(), r.used())
	}
	for k := 1; k <= 3; k++ {
		r.advance()
		if r.cur != k%3 || r.spot() != k%3*arenaChunk+64 {
			t.Errorf("advance %d: chunk %d, spot %#x", k, r.cur, r.spot())
		}
	}
	if !r.empty(0) {
		t.Error("the first chunk, current again, is not empty")
	}
}

// Blocks in the last chunk, out of a B's reach of the first's stubs,
// branch to their own chunk's: their TLB misses, page cache fills,
// links, dispatch and exits all work from there.
func TestBlocksInTheLastChunk(t *testing.T) {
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
	r := &m.cpu.arena.ring
	r.cur = r.n - 1
	last := r.cur * arenaChunk
	for round := range 3 {
		if ev := m.run(va); ev != evSyscall || m.reg(1) != 0x1234 || m.reg(2) != 0x1234 || m.reg(3) != 0x1234 {
			t.Fatalf("round %d: event %d, x1 %#x, x2 %#x, x3 %#x", round, ev, m.reg(1), m.reg(2), m.reg(3))
		}
	}
	if !m.cpu.arena.stubbed[r.cur] {
		t.Error("the last chunk has no stubs")
	}
	n := 0
	for _, b := range m.cpu.blocks {
		if b.n > 0 {
			n++
			if int(b.addr) < last+r.start {
				t.Errorf("the block at %#x is at offset %#x, not after the last chunk's stubs", b.pc, b.addr)
			}
		}
	}
	if n < 2 {
		t.Errorf("%d blocks with code; want the two", n)
	}
}

// Emptying a chunk leaves nothing that leads into it: no link slot, no
// jump cache address; the code its blocks translated runs again,
// translated anew, and so does code of other chunks that linked to it.
func TestEvictionLeavesNoWayIn(t *testing.T) {
	const va, vb = 0x400000, 0x500000
	m := newMachine(t)
	a, b := m.page(), m.page()
	m.put(a, 0xd2800020, 0xd4000001) // va: movz x0, #1; svc #0
	// vb: add x0, x0, #1; b va (another page)
	back := int32(va) - int32(vb+4)
	m.put(b, 0x91000400, 0x14000000|uint32(back/4)&0x3ffffff)
	m.mapPage(va, a, pteR|pteX)
	m.mapPage(vb, b, pteR|pteX)
	m.hot(va)
	m.hot(vb)
	run := func(pc uint64, want uint64) {
		t.Helper()
		for range 2 {
			if ev := m.run(pc); ev != evSyscall || m.reg(0) != want {
				t.Fatalf("from %#x: event %d, x0 %d; want a system call with x0 %d", pc, ev, m.reg(0), want)
			}
		}
	}
	run(va, 1) // va's block in chunk 0
	m.cpu.arena.ring.advance()
	run(vb, 1) // vb's in chunk 1, linked to va's
	m.cpu.evict(0)
	k := m.cpu.arena.ring
	// Its blocks' code: its stubs stay (the unlinked stub is one).
	lo, hi := uint64(m.cpu.arena.base)+uint64(k.start), uint64(m.cpu.arena.base)+arenaChunk
	for j := range m.cpu.chunks {
		for s := range m.cpu.chunks[j].nlinks {
			if l := m.cpu.st.links[j*slotsPerChunk+s][0]; l >= lo && l < hi {
				t.Errorf("slot %d of chunk %d leads into the emptied chunk", s, j)
			}
		}
	}
	for i, e := range m.cpu.st.jump {
		if e[1] >= lo && e[1] < hi {
			t.Errorf("jump cache entry %d leads into the emptied chunk", i)
		}
	}
	if m.cpu.pages[a] != nil {
		t.Error("the emptied chunk's page keeps its record, of records given back")
	}
	if !k.empty(0) || len(m.cpu.chunks[0].blocks) != 0 || m.cpu.stats.Evictions != 1 {
		t.Fatalf("chunk 0 not emptied: %d blocks, %d evictions", len(m.cpu.chunks[0].blocks), m.cpu.stats.Evictions)
	}
	m.hot(va) // its record went with the chunk: translated anew
	run(vb, 1)
	run(va, 1)
}

// The link slots are opened as they are taken: those of a chunk past
// what is open fault, those opened are written.
func TestLinkSlotsOpenAsTaken(t *testing.T) {
	c, err := New(0)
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
	step := linksStep / 16
	for _, k := range []int{0, 3} {
		s := k*slotsPerChunk + step + 100 // past the first step of chunk k
		if !faulted(s) {
			t.Fatalf("chunk %d: a slot that is not open did not fault", k)
		}
		if err := c.arena.openLinks(k, step+101); err != nil {
			t.Fatal(err)
		}
		if faulted(s) {
			t.Errorf("chunk %d: an opened slot faulted", k)
		}
		if !faulted(s + 2*step) {
			t.Errorf("chunk %d: a slot past the opened step did not fault", k)
		}
	}
	if !faulted(2 * slotsPerChunk) {
		t.Error("a slot of a chunk never opened did not fault")
	}
}

// A link within a page from a block of another chunk into the emptied
// one goes back to the unlinked stub too: such links are not undone
// when their pages' blocks go, and that block's code stays.
func TestEvictionUndoesLinksWithinAPage(t *testing.T) {
	const va = 0x400000
	m := newMachine(t)
	a := m.page()
	m.put(a, 0xd2800020, 0xd4000001)      // va: movz x0, #1; svc #0
	m.put(a+0x10, 0x91000400, 0x17fffffb) // va+0x10: add x0, x0, #1; b va (-0x14)
	m.mapPage(va, a, pteR|pteX)
	m.hot(va)
	if ev := m.run(va); ev != evSyscall {
		t.Fatalf("event %d", ev)
	}
	m.cpu.arena.ring.advance()
	m.hot(va + 0x10)
	for range 2 {
		if ev := m.run(va + 0x10); ev != evSyscall || m.reg(0) != 1 {
			t.Fatalf("event %d, x0 %d", ev, m.reg(0))
		}
	}
	if m.cpu.chunks[1].nlinks == 0 {
		t.Fatal("the second block took no link slot: the test does not test what it says")
	}
	m.cpu.evict(0)
	lo, hi := uint64(m.cpu.arena.base)+uint64(m.cpu.arena.ring.start), uint64(m.cpu.arena.base)+arenaChunk
	for s := range m.cpu.chunks[1].nlinks {
		if l := m.cpu.st.links[slotsPerChunk+s][0]; l >= lo && l < hi {
			t.Errorf("slot %d of chunk 1 leads into the emptied chunk", s)
		}
	}
}

// A virtual page that maps two linear pages in turn drops the other's
// blocks at each remap: their ids leave their page's list, which stays as
// long as the blocks of the page that live, however many chunks go round.
func TestPageListsHoldLiveBlocks(t *testing.T) {
	m := newMachine(t)
	const va = 0x400000
	a, b := m.page(), m.page()
	m.put(a, 0xd2800020, 0xd4000001) // movz x0, #1; svc #0
	m.put(b, 0xd2800040, 0xd4000001) // movz x0, #2; svc #0
	c := m.cpu
	for i := range 2000 {
		for _, p := range []struct{ lin, x0 uint64 }{{a, 1}, {b, 2}} {
			m.mapPage(va, p.lin, pteR|pteX)
			c.FlushRange(va, va+pageSize)
			m.hot(va)
			if ev := m.run(va); ev != evSyscall || m.reg(0) != p.x0 {
				t.Fatalf("cycle %d: event %d, x0 %d; want a system call with x0 %d", i, ev, m.reg(0), p.x0)
			}
		}
		if i%100 == 99 {
			c.nextChunk() // as a full chunk would: the oldest goes
		}
	}
	for _, lin := range []uint64{a, b} {
		if p := c.pages[lin]; p != nil && len(p.ids) > 1 {
			t.Errorf("page %#x lists %d blocks; want its one", lin, len(p.ids))
		}
	}
	if c.stats.Evictions == 0 {
		t.Error("no chunk emptied: the test does not test what it says")
	}
}

// Code goes into a chunk again after it was emptied and its memory given
// back, and runs.
func TestEmptiedChunkTakesCodeAgain(t *testing.T) {
	const va = 0x400000
	m := newMachine(t)
	a := m.page()
	m.put(a, 0xd2800020, 0x91000400, 0xd4000001) // movz x0, #1; add x0, x0, #1; svc #0
	m.mapPage(va, a, pteR|pteX)
	m.hot(va)
	if ev := m.run(va); ev != evSyscall || m.reg(0) != 2 {
		t.Fatalf("event %d, x0 %d", ev, m.reg(0))
	}
	r := &m.cpu.arena.ring
	r.advance()
	m.cpu.evict(0)
	r.cur = r.n - 1 // the next chunk is the emptied one
	r.fill[r.cur] = arenaChunk
	m.hot(va)
	for range 2 {
		if ev := m.run(va); ev != evSyscall || m.reg(0) != 2 {
			t.Fatalf("from the emptied chunk: event %d, x0 %d", ev, m.reg(0))
		}
	}
	if r.cur != 0 || r.empty(0) {
		t.Errorf("the block went into chunk %d; want the emptied chunk 0", r.cur)
	}
}
