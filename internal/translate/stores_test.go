package translate

import (
	"encoding/binary"
	"maps"
	"testing"
)

// Every page stored in outside kwemu is told of after its last store: by
// Stores, or before, where the page's TLB entry goes, whatever kept a copy
// of it. Stores tells of a page once for the stores before it.
func TestStoresTellsOfEveryPage(t *testing.T) {
	m := newMachine(t)
	m.cpu.shared = NewShared()
	const code = 0x400000
	// Three pages of one TLB set, which has two ways.
	const a = 0x10000000
	const b, c = a + tlbSets*pageSize, a + 2*tlbSets*pageSize
	const exclusive = 0x20001000
	p := m.page()
	m.put(p,
		0xf9000261, // str x1, [x19], whose page a page cache keeps
		0xf9000061, // str x1, [x3]
		0xf9000081, // str x1, [x4]
		0xf9000265, // str x5, [x19]
		0xc85f7cc7, // ldxr x7, [x6]
		0xc8087cc5, // stxr w8, x5, [x6]
		0xd4000001, // svc #0
	)
	m.mapPage(code, p, pteR|pteX)
	le := binary.LittleEndian
	pages := map[uint64]uint64{} // the linear page of each address
	for g, va := range map[int]uint64{19: a, 3: b, 4: c, 6: exclusive} {
		pages[va] = m.page()
		m.mapPage(va, pages[va], pteR|pteW)
		le.PutUint64(m.mem[testRegs+8*g:], va)
	}

	told := map[uint64]uint64{} // what each page held when last told of
	m.cpu.OnStores(func(page uint64) { told[page] = le.Uint64(m.mem[page:]) })
	for round := uint64(1); round <= 3; round++ {
		clear(told)
		le.PutUint64(m.mem[testRegs+8:], 10*round)
		le.PutUint64(m.mem[testRegs+8*5:], 10*round+5)
		for i := range uint64(7) { // a miss goes on from its instruction
			m.hot(code + 4*i)
		}
		le.PutUint64(m.mem[testRegs+regsPC:], code)
		le.PutUint64(m.mem[testCPU+cpuBudget:], 1<<40)
		// kwemu runs the svc, which follows an instruction Go runs.
		if ev := m.cpu.Run(m.mem, testCPU, testRegs, m.kwemuStoresAndNops, func() {}); ev != evSyscall || m.reg(8) != 0 {
			t.Fatalf("event %d, store-exclusive's status %d", ev, m.reg(8))
		}
		m.cpu.Stores()
		want := map[uint64]uint64{
			pages[a]: 10*round + 5, pages[b]: 10 * round, pages[c]: 10 * round, pages[exclusive]: 10*round + 5,
		}
		if !maps.Equal(told, want) {
			t.Fatalf("round %d: told of %v, want %v", round, told, want)
		}
		clear(told)
		if m.cpu.Stores(); len(told) != 0 {
			t.Fatalf("round %d: told again of %v", round, told)
		}
	}
}

// So is a page that code is translated from after a store to it, which
// takes its TLB entry away.
func TestStoresTellsOfAPageTranslatedSince(t *testing.T) {
	m := newMachine(t)
	m.cpu.shared = NewShared()
	const code, data, alias = 0x400000, 0x10000000, 0x20000000
	p, page := m.page(), m.page()
	m.put(p, 0xf9000261, 0xd61f0060) // str x1, [x19]; br x3
	m.put(page+8, 0xd4000001)        // svc #0
	m.mapPage(code, p, pteR|pteX)
	m.mapPage(data, page, pteR|pteW)
	m.mapPage(alias, page, pteR|pteX)
	le := binary.LittleEndian
	le.PutUint64(m.mem[testRegs+8:], 10)
	le.PutUint64(m.mem[testRegs+8*3:], alias+8)
	le.PutUint64(m.mem[testRegs+8*19:], data)
	told := map[uint64]uint64{}
	m.cpu.OnStores(func(page uint64) { told[page] = le.Uint64(m.mem[page:]) })
	for _, pc := range []uint64{code, code + 4, alias + 8} {
		m.hot(pc)
	}
	if ev := m.run(code); ev != evSyscall {
		t.Fatalf("event %d", ev)
	}
	m.cpu.Stores()
	if want := map[uint64]uint64{page: 10}; !maps.Equal(told, want) {
		t.Fatalf("told of %v, want %v", told, want)
	}
}
