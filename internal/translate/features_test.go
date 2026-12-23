package translate

import (
	"encoding/binary"
	"testing"
)

// An instruction of a feature the guest turned off (kw.isa=) ends a
// translation before it, on either host's translator: kwemu raises it
// as illegal.
func TestFeaturesTurnedOffAreNotTranslated(t *testing.T) {
	withLSE(t)
	// add x0, x0, #1; ldadd x1, x2, [x3]; svc #0
	words := []uint32{0x91000400, 0xf8210062, 0xd4000001}
	for _, h := range []struct {
		name string
		isa  isa
	}{{"arm64", arm64ISA}, {"amd64", amd64ISA}} {
		if n := h.isa.translateUpTo(0x401000, words, ISAKwemu, false, nil).n; n != 3 {
			t.Errorf("%s with LSE: translated %d instructions, want 3", h.name, n)
		}
		if n := h.isa.translateUpTo(0x401000, words, ISAKwemu&^ISALSE, false, nil).n; n != 1 {
			t.Errorf("%s without LSE: translated %d instructions, want 1", h.name, n)
		}
	}
}

// The translator takes an optional feature's instruction only once
// kwemu ran one: before, it leaves it to kwemu, which raises it as
// illegal where the kernel turned the feature off.
func TestFeaturesLearnedFromKwemu(t *testing.T) {
	withLSE(t)
	m := newMachine(t)
	m.cpu.features = 0 // nothing seen yet
	const va, data = 0x400000, 0x500000
	p := m.page()
	m.put(p, 0xf8210062, 0xd4000001)       // ldadd x1, x2, [x3]; svc #0
	m.put(p+0x100, 0xd503201f, 0xd4000001) // nop; svc #0
	m.mapPage(va, p, pteR|pteX)
	dp := m.page()
	m.mapPage(data, dp, pteR|pteW)
	le := binary.LittleEndian
	le.PutUint64(m.mem[testRegs+8:], 5)     // x1
	le.PutUint64(m.mem[testRegs+24:], data) // x3
	// Translated code in the page too (its record kept with the page's).
	m.hot(va + 0x100)
	if ev := m.run(va + 0x100); ev != evSyscall {
		t.Fatalf("event %d; want a system call", ev)
	}
	m.hot(va)
	// The block is not translated with the LDADD: kwemu, asked, retires
	// it (stand-in: the pc moves on, x2 is set) and ends the run.
	asked := 0
	le.PutUint64(m.mem[testRegs+regsPC:], va)
	le.PutUint64(m.mem[testCPU+cpuBudget:], 100)
	ev := m.cpu.Run(m.mem, testCPU, testRegs, func() uint32 {
		asked++
		le.PutUint64(m.mem[testRegs+regsPC:], va+4)
		le.PutUint64(m.mem[testRegs+16:], 0x77)
		b := le.Uint64(m.mem[testCPU+cpuBudget:])
		le.PutUint64(m.mem[testCPU+cpuBudget:], b-1)
		return evBudget
	}, func() {})
	if asked != 1 || m.cpu.features != ISALSE {
		t.Fatalf("kwemu asked %d times, event %d, features %#x; want once and LSE", asked, ev, m.cpu.features)
	}
	// Now the whole block is translated, the LDADD too.
	m.hot(va)
	if ev := m.run(va); ev != evSyscall || m.reg(2) != 0 || le.Uint64(m.mem[dp:]) != 5 {
		t.Fatalf("event %d, x2 %#x, memory %#x; want a system call, 0, 5", ev, m.reg(2), le.Uint64(m.mem[dp:]))
	}
}

// An instruction a store of the same stretch wrote is not one kwemu was
// seen to run: its feature stays unknown.
func TestFeaturesNotLearnedFromAWrittenWord(t *testing.T) {
	withLSE(t)
	m := newMachine(t)
	m.cpu.features = 0
	const va = 0x400000
	p := m.page()
	m.put(p, 0xd503201f, 0xd503201f, 0xd4000001) // nop; nop; svc #0
	m.mapPage(va, p, pteR|pteW|pteX)
	le := binary.LittleEndian
	le.PutUint64(m.mem[testRegs+regsPC:], va)
	le.PutUint64(m.mem[testCPU+cpuBudget:], 100)
	m.cpu.Run(m.mem, testCPU, testRegs, func() uint32 {
		// Stand-in: the first instruction stores an LDADD over the second,
		// then both retire.
		le.PutUint32(m.mem[p+4:], 0xf8210062)
		le.PutUint64(m.mem[testRegs+regsPC:], va+8)
		b := le.Uint64(m.mem[testCPU+cpuBudget:])
		le.PutUint64(m.mem[testCPU+cpuBudget:], b-2)
		return evBudget
	}, func() {})
	if m.cpu.features != 0 {
		t.Fatalf("features %#x; want none", m.cpu.features)
	}
}

// Each optional feature's instructions are its own: FJCVTZS of JSCVT,
// SDOT and UDOT (vector and by element) of DOTPROD, and LDAPR, which
// kwemu runs as LDAR, of none.
func TestFeaturesOfInstructions(t *testing.T) {
	for _, c := range []struct {
		name string
		w    uint32
		want uint64
	}{
		{"fjcvtzs w0, d1", 0x1e7e0020, ISAJSCVT},
		{"sdot v0.4s, v1.16b, v2.16b", 0x4e829420, ISADOTPROD},
		{"udot v0.2s, v1.8b, v2.8b", 0x2e829420, ISADOTPROD},
		{"sdot v0.4s, v1.16b, v31.4b[3]", 0x4fbfe820, ISADOTPROD},
		{"udot v0.2s, v1.8b, v2.4b[0]", 0x2f82e020, ISADOTPROD},
		{"ldapr x0, [x1]", 0xf8bfc020, 0},
		{"ldaprb w0, [x1]", 0x38bfc020, 0},
	} {
		i := decode(c.w)
		if i.op == opFallback {
			if hostISA&c.want != c.want {
				continue // an arm64 host without the feature
			}
			t.Errorf("%s: not decoded", c.name)
			continue
		}
		if got := needs(i); got != c.want {
			t.Errorf("%s: of features %#x, want %#x", c.name, got, c.want)
		}
	}
	// Neighbours kwemu refuses: FJCVTZS's (a reserved encoding), SDOT of
	// halfwords, SDOT by element of 8-bit lanes (size 01), scalar by
	// element, LDAPR with Rs not 11111.
	for _, w := range []uint32{0x1e7f0020, 0x4e429420, 0x4f42e820, 0x5f82e020, 0xf8bec020} {
		if i := decode(w); i.op != opFallback {
			t.Errorf("%#08x: decoded (op %d); kwemu refuses it", w, i.op)
		}
	}
}
