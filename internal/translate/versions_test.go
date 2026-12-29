package translate

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"testing"
)

// switchTo has the CPU run the address space with page tables root, as the
// kernel's kw_set_pgd does.
func (m *machine) switchTo(root uint64) {
	binary.LittleEndian.PutUint64(m.mem[testCPU+cpuPGD:], root)
	m.cpu.FlushAll()
}

// consistent reports what of the CPU's tables contradicts what versions.go
// says of them.
func (m *machine) consistent() error {
	c := m.cpu
	c.drainLinked()
	epochs := map[uint64]*version{}
	for vpn, p := range c.vpages {
		if p.now != nil && c.pages[p.now.lin] == nil {
			return fmt.Errorf("page %#x is in use without a record of its linear page", vpn)
		}
		if v := p.now; v != nil && *c.pages[v.lin].code != *v.code {
			return fmt.Errorf("page %#x is in use with other code than its linear page's", vpn)
		}
		for _, v := range p.versions {
			if o := epochs[v.epoch]; o != nil {
				return fmt.Errorf("epoch %#x is of versions of pages %#x and %#x", v.epoch, o.vpn, vpn)
			}
			if n := v.epoch >> 48; n == 0 || n > epochCount {
				return fmt.Errorf("a version of page %#x has epoch %#x", vpn, v.epoch)
			}
			epochs[v.epoch] = v
			for _, id := range v.ids {
				if got, ok := c.byPC.get(c.blocks, c.blocks[id].tag); !ok || got != id {
					return fmt.Errorf("block %d of page %#x is not in the table", id, vpn)
				}
			}
		}
	}
	for i, e := range c.st.epochs {
		if e == 0 || e == noEpoch {
			continue
		}
		v := epochs[e]
		if v == nil || c.known(v.vpn) != v || epochIndex(v.vpn) != uint64(i) {
			return fmt.Errorf("state.epochs[%#x] = %#x is of no known version", i, e)
		}
	}
	for i, e := range c.st.jump {
		if epochs[e[0]&^(1<<48-1)] == nil || e[0] == invalidTag {
			continue
		}
		if id, ok := c.byPC.get(c.blocks, e[0]); !ok || uint64(c.code(&c.blocks[id])) != e[1] {
			return fmt.Errorf("jump cache entry %d leads to other code than its tag's", i)
		}
	}
	for _, s := range c.farLinked {
		l := c.st.links[s]
		v := c.known(l[1] >> 12)
		if v == nil {
			return fmt.Errorf("a link leads to %#x, whose page's version is not known", l[1])
		}
		if id, ok := c.byPC.get(c.blocks, l[1]^v.epoch); !ok || uint64(c.code(&c.blocks[id])) != l[0] {
			return fmt.Errorf("a link to %#x leads to other code", l[1])
		}
	}
	return nil
}

// Two processes with other code at the same addresses switch back and forth:
// each runs its own, translated once, and comes back with one return to Go
// for the page, not one for each block.
func TestCodeOfAProcessComesBack(t *testing.T) {
	const va, blocks = 0x400000, 8
	m := newMachine(t)
	roots := []uint64{testRoot, m.page()}
	for k, root := range roots {
		p := m.page()
		m.mapIn(root, va, p, pteR|pteX)
		for b := range uint64(blocks) {
			// movz x1, #next; movk x1, #0x40, lsl #16; br x1
			m.put(p+b*0x40, 0xd2800001|uint32(b+1)*0x40<<5, 0xf2a00801, 0xd61f0020)
		}
		m.put(p+blocks*0x40, 0xd2800000|uint32(k+1)<<5, 0xd4000001) // movz x0, #k+1; svc #0
	}
	for round := range 5 {
		before := m.cpu.stats
		for k, root := range roots {
			m.switchTo(root)
			if ev := m.run(va); ev != evSyscall || m.x0() != uint64(k+1) {
				t.Fatalf("round %d: event %d, x0 %d; want a system call with x0 %d", round, ev, m.x0(), k+1)
			}
		}
		if round == 0 {
			continue
		}
		s := m.cpu.stats
		if n := s.Translated - before.Translated; n != 0 {
			t.Errorf("round %d: %d blocks translated again", round, n)
		}
		if n := s.Lookups - before.Lookups; n != 0 {
			t.Errorf("round %d: %d returns to Go for code of a page looked at", round, n)
		}
	}
	if err := m.consistent(); err != nil {
		t.Error(err)
	}
}

// The same code at the same address in another page of memory, as of a
// program started again, runs without being translated again.
func TestSameCodeInAnotherPage(t *testing.T) {
	const va = 0x400000
	m := newMachine(t)
	for k := range 4 {
		p := m.page()
		m.put(p, 0xd2800020, 0xd4000001) // movz x0, #1; svc #0
		m.mapPage(va, p, pteR|pteX)
		m.cpu.FlushAll()
		if ev := m.run(va); ev != evSyscall || m.x0() != 1 {
			t.Fatalf("page %d: event %d, x0 %d; want a system call with x0 1", k, ev, m.x0())
		}
	}
	if n := m.cpu.stats.Translated; n != 1 {
		t.Errorf("%d blocks translated; want 1", n)
	}
}

// The kernel writes a page of code, and code of it is translated before the
// guest says that it changed (IC IVAU): that translation is not taken for
// one of what the page held before, when it holds that again.
func TestCodeWrittenBeforeItIsSaid(t *testing.T) {
	const va, at = 0x400000, 0x100
	m := newMachine(t)
	p := m.page()
	m.put(p, 0xd2800020, 0xd4000001)    // movz x0, #1; svc #0
	m.put(p+at, 0xd28000a0, 0xd4000001) // movz x0, #5; svc #0
	m.mapPage(va, p, pteR|pteX)
	m.run(va)
	m.put(p+at, 0xd2800060) // movz x0, #3
	le := binary.LittleEndian
	le.PutUint64(m.mem[testRegs+regsPC:], va+at)
	le.PutUint64(m.mem[testCPU+cpuBudget:], 100)
	m.cpu.Run(m.mem, testCPU, testRegs, m.kwemuStoresAndNops, func() {})
	m.run(va + at)
	m.put(p+at, 0xd28000a0)
	m.cpu.FlushAll()
	if ev := m.run(va + at); ev != evSyscall || m.x0() != 5 {
		t.Errorf("event %d, x0 %d; want a system call with x0 5", ev, m.x0())
	}
}

// Epochs are taken again once all were given out: a version that takes one
// of a version dropped finds none of its entries in the jump cache.
func TestEpochsTakenAgain(t *testing.T) {
	const va = 0x400000
	m := newMachine(t)
	p := m.page()
	m.mapPage(va, p, pteR|pteX)
	m.cpu.lastEpoch = epochCount - maxVersions - 2
	m.cpu.budget = 1 << 30 // room for the copies of as many versions
	for k := range uint32(4 * maxVersions) {
		m.put(p, 0xd2800000|(k+1)<<5, 0xd4000001) // movz x0, #k+1; svc #0
		m.cpu.FlushAll()
		for range maxVersions/4 + 1 { // past version.cold
			le := binary.LittleEndian
			le.PutUint64(m.mem[testRegs+regsPC:], va)
			le.PutUint64(m.mem[testCPU+cpuBudget:], 100)
			if ev := m.cpu.Run(m.mem, testCPU, testRegs, m.kwemuStoresAndNops, func() {}); ev != evSyscall || m.x0() != uint64(k+1) {
				t.Fatalf("content %d: event %d, x0 %d; want a system call with x0 %d", k, ev, m.x0(), k+1)
			}
		}
		if err := m.consistent(); err != nil {
			t.Fatalf("content %d: %v", k, err)
		}
	}
	if n := len(m.cpu.vpages[va>>12].versions); n != maxVersions {
		t.Errorf("%d versions are kept; want %d", n, maxVersions)
	}
	if m.cpu.lastEpoch != epochCount || m.cpu.stats.Resets != 0 {
		t.Errorf("last epoch %#x, %d resets: the test does not test what it says", m.cpu.lastEpoch, m.cpu.stats.Resets)
	}
}

// With every epoch that of a live version, room is made for another.
func TestEpochsRunOut(t *testing.T) {
	const va = 0x400000
	m := newMachine(t)
	m.cpu.lastEpoch = epochCount - 3
	m.cpu.budget = 1 << 30 // room for the copies of as many versions
	for k := range uint64(8) {
		p := m.page()
		m.put(p, 0xd2800000|uint32(k+1)<<5, 0xd4000001)
		m.mapPage(va+k<<12, p, pteR|pteX)
		if ev := m.run(va + k<<12); ev != evSyscall || m.x0() != k+1 {
			t.Fatalf("page %d: event %d, x0 %d; want a system call with x0 %d", k, ev, m.x0(), k+1)
		}
	}
	if m.cpu.stats.Resets == 0 {
		t.Error("no reset: the test does not test what it says")
	}
}

// Code that changes all the time is left to kwemu, code that changed as often
// and then stays is translated.
func TestCodeThatChangesAllTheTime(t *testing.T) {
	const va, contents = 0x400000, 2000
	m := newMachine(t)
	p := m.page()
	m.mapPage(va, p, pteR|pteX)
	le := binary.LittleEndian
	run := func(want uint64) {
		t.Helper()
		le.PutUint64(m.mem[testRegs+regsPC:], va)
		le.PutUint64(m.mem[testCPU+cpuBudget:], 100)
		if ev := m.cpu.Run(m.mem, testCPU, testRegs, m.kwemuStoresAndNops, func() {}); ev != evSyscall || m.x0() != want {
			t.Fatalf("event %d, x0 %d; want a system call with x0 %d", ev, m.x0(), want)
		}
	}
	for k := range uint32(contents) {
		m.put(p, 0xd2800000|(k+1)<<5, 0xd4000001) // movz x0, #k+1; svc #0
		m.cpu.FlushAll()
		run(uint64(k + 1))
	}
	if n := m.cpu.stats.Translated; n > 8 {
		t.Errorf("%d of %d contents translated", n, contents)
	}
	for range maxVersions {
		run(contents)
	}
	ran := m.cpu.stats.Kwemu
	if run(contents); m.cpu.stats.Kwemu != ran {
		t.Error("code that stays is still kwemu's")
	}
}

// Processes have pages at one address that differ in one byte, the last of
// the page: each content has translations of its own. Those of code that goes
// on in the next page are for its first bytes, whatever the rest.
func TestContentsThatDifferInOneByte(t *testing.T) {
	const va = 0x400000
	for name, g := range versionsGuests {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			pc := uint64(va + 0x10)
			if name == "x86-64" {
				pc = va + 0xffe // goes on in the next page
			}
			var roots, first, next [4]uint64
			for i := range roots {
				roots[i], first[i], next[i] = m.page(), m.page(), m.page()
				g.fill(m.mem[first[i]:][:pageSize], 1)
				g.fill(m.mem[next[i]:][:pageSize], 2)
				m.mapIn(roots[i], va, first[i], pteR|pteX)
				m.mapIn(roots[i], va+pageSize, next[i], pteR|pteX)
			}
			m.mem[first[1]+0xf80]++ // the first page: another content
			m.mem[next[2]+0xfff]++  // the next page, past what the first's code reads
			run := func(i int) {
				t.Helper()
				m.switchTo(roots[i])
				pages := map[uint64]uint64{va: first[i], va + pageSize: next[i]}
				fetch := func(at uint64) (byte, bool) {
					pa, ok := pages[at&^0xfff]
					return m.mem[pa+at&0xfff], ok
				}
				if ev := g.run(m, pc, g.interpreter(m, fetch)); ev != evSyscall {
					t.Fatalf("process %d: event %d", i, ev)
				}
				if err := m.consistent(); err != nil {
					t.Fatal(err)
				}
			}
			for i, versions := range []int{1, 2, 2, 2} {
				run(i)
				if n := len(m.cpu.vpages[va>>12].versions); n != versions {
					t.Errorf("%d versions after process %d; want %d", n, i, versions)
				}
			}
		})
	}
}

// Pages that are copied only to be compared, as the next page of code already
// translated, count against the budget too.
func TestCopiesOfNextPagesAreBounded(t *testing.T) {
	const va, pages = 0x400000, 1000
	g := versionsGuests["x86-64"]
	m := newMachineOf(t, 8<<20+pages*pageSize)
	first := m.page()
	g.fill(m.mem[first:][:pageSize], 1)
	m.mapPage(va, first, pteR|pteX)
	c := m.cpu
	c.budget = c.used() + pages/4*pageSize
	for i := range pages {
		next := m.page()
		g.fill(m.mem[next:][:pageSize], 2)
		m.mapPage(va+pageSize, next, pteR|pteX)
		c.FlushRange(va+pageSize, va+2*pageSize)
		at := map[uint64]uint64{va: first, va + pageSize: next}
		kwemu := g.interpreter(m, func(a uint64) (byte, bool) {
			pa, ok := at[a&^0xfff]
			return m.mem[pa+a&0xfff], ok
		})
		if ev := g.run(m, va+0xffe, kwemu); ev != evSyscall || m.x0() != 0x201 {
			t.Fatalf("page %d: event %d, result %#x", i, ev, m.x0())
		}
		if u, most := c.used(), c.budget+4*pageSize; u > most {
			t.Fatalf("after %d pages the translations take %d bytes; want at most %d", i+1, u, most)
		}
	}
	if err := m.consistent(); err != nil {
		t.Error(err)
	}
}

// The records of pages no process has mapped any more go as a chunk is
// emptied.
func TestUnusedPagesGoWithAChunk(t *testing.T) {
	const va = 0x400000
	g := versionsGuests["arm64"]
	m := newMachine(t)
	c := m.cpu
	for k := range byte(20) {
		p := m.page()
		g.fill(m.mem[p:][:pageSize], k+1)
		m.mapPage(va, p, pteR|pteX)
		c.FlushAll()
		if ev := g.run(m, va+0x10, m.kwemuStoresAndNops); ev != evSyscall || m.x0() != uint64(k)+1 {
			t.Fatalf("content %d: event %d, result %#x", k, ev, m.x0())
		}
		if k == 9 {
			c.nextChunk()
		}
	}
	c.evictOldest()
	if len(c.pages) != 1 {
		t.Errorf("%d page records are left; want that of the page in use", len(c.pages))
	}
	if err := m.consistent(); err != nil {
		t.Error(err)
	}
}

// An instruction goes on in the next page, whose own translations go to make
// room for its block.
func TestNextPageGoesToMakeRoom(t *testing.T) {
	const va = 0x400000
	g := versionsGuests["x86-64"]
	m := newMachine(t)
	c, err := New(1) // the fewest chunks: two
	if err != nil {
		t.Fatal(err)
	}
	c.features = m.cpu.features
	m.cpu = c
	pages := map[uint64]uint64{va: m.page(), va + pageSize: m.page()}
	for at, k := range map[uint64]byte{va: 1, va + pageSize: 2} {
		g.fill(m.mem[pages[at]:][:pageSize], k)
		m.mapPage(at, pages[at], pteR|pteX)
	}
	kwemu := g.interpreter(m, func(at uint64) (byte, bool) {
		pa, ok := pages[at&^0xfff]
		return m.mem[pa+at&0xfff], ok
	})
	g.run(m, va+pageSize+0x10, kwemu)
	c.nextChunk()
	g.run(m, va+0x10, kwemu)
	c.arena.ring.fill[c.arena.ring.cur] = arenaChunk // full
	if ev := g.run(m, va+0xffe, kwemu); ev != evSyscall || m.x0() != 0x201 {
		t.Errorf("event %d, result %#x; want a system call with 0x201", ev, m.x0())
	}
	if c.stats.Evictions == 0 {
		t.Error("no chunk emptied: the test does not test what it says")
	}
	if err := m.consistent(); err != nil {
		t.Error(err)
	}
}

// A program is started again and again, the second of two pages of its code,
// into which an instruction of the first goes on, mapped only once it is
// reached: its code is not translated at each start.
func TestNextPageMappedLater(t *testing.T) {
	const va = 0x400000
	g := versionsGuests["x86-64"]
	m := newMachine(t)
	p, q := m.page(), m.page()
	g.fill(m.mem[p:][:pageSize], 1)
	g.fill(m.mem[q:][:pageSize], 2)
	for start := range 6 {
		root := m.page()
		m.mapIn(root, va, p, pteR|pteX)
		m.switchTo(root)
		before := m.cpu.stats.Translated
		pages := map[uint64]uint64{va: p}
		kwemu := g.interpreter(m, func(at uint64) (byte, bool) {
			pa, ok := pages[at&^0xfff]
			return m.mem[pa+at&0xfff], ok
		})
		if ev := g.run(m, va+0x10, kwemu); ev != evSyscall || m.x0() != 1 {
			t.Fatalf("start %d: event %d, result %#x", start, ev, m.x0())
		}
		if ev := g.run(m, va+0xffe, kwemu); ev != evFault {
			t.Fatalf("start %d: event %d before the next page is mapped", start, ev)
		}
		m.mapIn(root, va+pageSize, q, pteR|pteX)
		pages[va+pageSize] = q
		if ev := g.run(m, va+0xffe, kwemu); ev != evSyscall || m.x0() != 0x201 {
			t.Fatalf("start %d: event %d, result %#x", start, ev, m.x0())
		}
		if n := m.cpu.stats.Translated - before; start > 1 && n != 0 {
			t.Errorf("start %d: %d blocks translated again", start, n)
		}
	}
	if err := m.consistent(); err != nil {
		t.Error(err)
	}
}

// versionsGuest is a guest of an architecture in TestVersionsAgainstAModel.
// Its pages of code have an identity k and these entries:
//
//	0x010  returns k
//	0x020  branches to 0x010 of the next virtual page
//	0x030  branches through a register to 0x010 of the page at modelFar
//	0xffe  (x86-64) returns k | k' << 8, k' being the next page's, from an
//	       instruction that lies in both
type versionsGuest struct {
	entries []uint64
	fill    func(page []byte, k byte)
	run     func(m *machine, pc uint64, kwemu func() uint32) uint32
	// insn runs the instruction at pc on the registers r (0: the result, 1:
	// the branch's) and returns the next pc, and whether it was a system call.
	insn func(fetch func(uint64) (byte, bool), r *[2]uint64, pc uint64) (next uint64, syscall, ok bool)
	pc   uint64 // in the registers' memory
}

// interpreter stands in for kwemu: it runs the budget from the registers in
// memory, on the memory fetch reads.
func (g versionsGuest) interpreter(m *machine, fetch func(uint64) (byte, bool)) func() uint32 {
	le := binary.LittleEndian
	return func() uint32 {
		left := le.Uint64(m.mem[testCPU+cpuBudget:])
		pc := le.Uint64(m.mem[testRegs+g.pc:])
		r := [2]uint64{le.Uint64(m.mem[testRegs:]), le.Uint64(m.mem[testRegs+8:])}
		ev := uint32(evBudget)
		for ; left > 0 && ev == evBudget; left-- {
			next, syscall, ok := g.insn(fetch, &r, pc)
			if !ok {
				ev = evFault
				break
			}
			pc = next
			if syscall {
				ev = evSyscall
			}
		}
		le.PutUint64(m.mem[testCPU+cpuBudget:], left)
		le.PutUint64(m.mem[testRegs+g.pc:], pc)
		le.PutUint64(m.mem[testRegs:], r[0])
		le.PutUint64(m.mem[testRegs+8:], r[1])
		return ev
	}
}

const (
	modelNear = 0x40000000
	modelFar  = modelNear + epochEntries<<12 // its entry of state.epochs is modelNear's
)

func bytesAt(fetch func(uint64) (byte, bool), pc uint64, n int) (v uint64, ok bool) {
	for k := range n {
		b, ok := fetch(pc + uint64(k))
		if !ok {
			return 0, false
		}
		v |= uint64(b) << (8 * k)
	}
	return v, true
}

var versionsGuests = map[string]versionsGuest{
	"arm64": {
		entries: []uint64{0x10, 0x20, 0x30},
		fill: func(page []byte, k byte) {
			le := binary.LittleEndian
			movz := 0xd2800000 | uint32(k)<<5
			for i, w := range []uint32{movz, 0xd4000001} {
				le.PutUint32(page[0x10+4*i:], w)
			}
			for i, w := range []uint32{movz, 0x14000000 | (0x1010-0x24)/4} {
				le.PutUint32(page[0x20+4*i:], w)
			}
			for i, w := range []uint32{0xd2800001 | 0x10<<5, 0xf2a00001 | modelFar>>16<<5, 0xd61f0020} {
				le.PutUint32(page[0x30+4*i:], w)
			}
		},
		run: func(m *machine, pc uint64, kwemu func() uint32) uint32 {
			le := binary.LittleEndian
			le.PutUint64(m.mem[testRegs+regsPC:], pc)
			le.PutUint64(m.mem[testCPU+cpuBudget:], 1<<30)
			return m.cpu.Run(m.mem, testCPU, testRegs, kwemu, func() {})
		},
		insn: func(fetch func(uint64) (byte, bool), r *[2]uint64, pc uint64) (uint64, bool, bool) {
			v, ok := bytesAt(fetch, pc, 4)
			w := uint32(v)
			switch {
			case !ok:
				return pc, false, false
			case w == 0xd4000001:
				return pc + 4, true, true
			case w == 0xd61f0020:
				return r[1], false, true
			case w>>26 == 5:
				return pc + uint64(int32(w<<6)>>6*4), false, true
			case w&0xffe00000 == 0xd2800000:
				r[w&31] = v >> 5 & 0xffff
			case w&0xffe00000 == 0xf2a00000:
				r[w&31] = r[w&31]&0xffff | v>>5&0xffff<<16
			}
			return pc + 4, false, true
		},
		pc: regsPC,
	},
	"x86-64": {
		entries: []uint64{0x10, 0x20, 0x30, 0xffe},
		fill: func(page []byte, k byte) {
			copy(page, []byte{k, 0, 0, 0x0f, 0x05})
			copy(page[0x10:], []byte{0xb8, k, 0, 0, 0, 0x0f, 0x05})                                            // mov eax, k; syscall
			copy(page[0x20:], []byte{0xb8, k, 0, 0, 0, 0xe9, 0xe6, 0x0f, 0, 0})                                // mov eax, k; jmp
			copy(page[0x30:], []byte{0xb9, 0x10, 0, modelFar >> 16 & 0xff, modelFar >> 24 & 0xff, 0xff, 0xe1}) // mov ecx, target; jmp rcx
			copy(page[0xffe:], []byte{0xb8, k})
		},
		run: func(m *machine, pc uint64, kwemu func() uint32) uint32 {
			le := binary.LittleEndian
			le.PutUint32(m.mem[testRegs+x64MXCSR:], 0x1f80)
			le.PutUint64(m.mem[testRegs+x64RFLAGS:], 0x202)
			le.PutUint64(m.mem[testRegs+x64RIP:], pc)
			le.PutUint64(m.mem[testCPU+cpuBudget:], 1<<30)
			return m.cpu.RunX86(m.mem, testCPU, testRegs, kwemu, func() {})
		},
		insn: func(fetch func(uint64) (byte, bool), r *[2]uint64, pc uint64) (uint64, bool, bool) {
			op, ok := bytesAt(fetch, pc, 1)
			if !ok {
				return pc, false, false
			}
			n := map[uint64]int{0xb8: 5, 0xb9: 5, 0xe9: 5, 0x0f: 2, 0xff: 2}[op]
			v, ok := bytesAt(fetch, pc, n)
			v >>= 8
			switch {
			case !ok:
				return pc, false, false
			case op == 0x0f:
				return pc + 2, true, true
			case op == 0xff:
				return r[1], false, true
			case op == 0xe9:
				return pc + 5 + v, false, true
			}
			r[op&1] = v
			return pc + 5, false, true
		},
		pc: x64RIP,
	},
}

// Processes, their mappings and the content of their pages change at random,
// each change said to the CPU as the kernel says it (or not said, where the
// kernel does not); the guest's code runs as the pages are at the time.
func TestVersionsAgainstAModel(t *testing.T) {
	for arch, g := range versionsGuests {
		t.Run(arch, func(t *testing.T) {
			for seed := range uint64(60) {
				t.Run(fmt.Sprint(seed), func(t *testing.T) { versionsAgainstAModel(t, g, arch == "x86-64", seed) })
			}
		})
	}
}

func versionsAgainstAModel(t *testing.T, g versionsGuest, x86 bool, seed uint64) {
	le := binary.LittleEndian
	rng := rand.New(rand.NewPCG(seed, 1))
	m := newMachine(t)
	defer func() { m.cpu.Close() }() //nolint:errcheck // the test's result is what it ran
	if seed%4 == 1 {
		m.cpu.lastEpoch = epochCount - 5
		m.cpu.budget = 1 << 30 // room for the copies of as many versions
	}
	if seed%3 == 2 {
		host.coldRuns = 3
		defer func() { host.coldRuns = 1 }()
	}
	if seed%4 == 2 {
		// The fewest chunks, so that one that fills up empties one in use.
		c, err := New(1)
		if err != nil {
			t.Fatal(err)
		}
		c.features = m.cpu.features
		m.cpu.Close() //nolint:errcheck // as above
		m.cpu = c
	}
	roots := []uint64{testRoot, m.page(), m.page()}
	vas := []uint64{modelNear, modelNear + pageSize, modelFar, modelFar + pageSize}
	type where struct{ root, va uint64 }
	mapped := map[where]uint64{}
	pages := make([]uint64, 6)
	for k := range pages {
		pages[k] = m.page()
		g.fill(m.mem[pages[k]:][:pageSize], byte(k%3+1))
	}
	root := roots[0]
	fetch := func(va uint64) (byte, bool) {
		p, ok := mapped[where{root, va &^ 0xfff}]
		return m.mem[p+va&0xfff], ok
	}
	kwemu := g.interpreter(m, fetch)
	mapAt := func(w where, pa uint64) {
		old, was := mapped[w]
		mapped[w] = pa
		m.mapIn(w.root, w.va, pa, pteR|pteX)
		if was && old != pa && w.root == root {
			m.cpu.FlushRange(w.va, w.va+pageSize)
		}
	}
	for step := range 600 {
		what := ""
		switch op := rng.IntN(20); {
		case op < 3:
			root = roots[rng.IntN(len(roots))]
			what = fmt.Sprintf("switch to %#x", root)
			m.switchTo(root)
		case op < 6: // of another process, too, which is not said
			w := where{roots[rng.IntN(len(roots))], vas[rng.IntN(len(vas))]}
			pa := pages[rng.IntN(len(pages))]
			what = fmt.Sprintf("map %#x to %#x in %#x", w.va, pa, w.root)
			mapAt(w, pa)
		case op == 6:
			w := where{roots[rng.IntN(len(roots))], vas[rng.IntN(len(vas))]}
			if _, ok := mapped[w]; !ok {
				continue
			}
			what = fmt.Sprintf("unmap %#x in %#x", w.va, w.root)
			delete(mapped, w)
			le.PutUint64(m.mem[m.entryIn(w.root, w.va):], 0)
			if w.root == root {
				m.cpu.FlushRange(w.va, w.va+pageSize)
			}
		case op < 9:
			pa := pages[rng.IntN(len(pages))]
			k := byte(rng.IntN(4) + 1)
			what = fmt.Sprintf("fill %#x with %d", pa, k)
			g.fill(m.mem[pa:][:pageSize], k)
			if x86 {
				m.cpu.CodeWritten(pa, pageSize)
				break
			}
			// Code may run before the change is said: old or new.
			g.run(m, vas[rng.IntN(len(vas))]+g.entries[rng.IntN(len(g.entries))], kwemu)
			for w, at := range mapped {
				if at == pa && w.root == root {
					m.cpu.FlushRange(w.va, w.va+pageSize)
				}
			}
		case op == 9 && rng.IntN(4) == 0:
			// Room for a block or none: it fills up as one is translated.
			what = "the chunk nearly full"
			r := &m.cpu.arena.ring
			r.fill[r.cur] = max(r.fill[r.cur], arenaChunk-rng.IntN(64)*16)
		default:
			pc := vas[rng.IntN(len(vas))] + g.entries[rng.IntN(len(g.entries))]
			what = fmt.Sprintf("run %#x", pc)
			var r [2]uint64
			want, done := uint32(evFault), false
			for at := pc; !done; {
				next, syscall, ok := g.insn(fetch, &r, at)
				if syscall {
					want = evSyscall
				}
				at, done = next, syscall || !ok
			}
			ev := g.run(m, pc, kwemu)
			if ev != want || ev == evSyscall && m.x0() != r[0] {
				t.Fatalf("step %d: %s: event %d, result %#x; want event %d, %#x", step, what, ev, m.x0(), want, r[0])
			}
		}
		if step%16 != 0 {
			continue
		}
		if err := m.consistent(); err != nil {
			t.Fatalf("step %d: after %s: %v", step, what, err)
		}
	}
	if s := m.cpu.stats; s.Revived == 0 || s.Refused != 0 {
		t.Errorf("%d blocks came back, %d were refused: the test does not test what it says", s.Revived, s.Refused)
	}
}

// entryIn is where the entry of va's page is in the tables at root.
func (m *machine) entryIn(root, va uint64) uint64 {
	table := root
	for level := 3; level > 0; level-- {
		table = binary.LittleEndian.Uint64(m.mem[table+(va>>(12+9*uint(level))&511)*8:]) >> 10 << 12
	}
	return table + (va>>12&511)*8
}
