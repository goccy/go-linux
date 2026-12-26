package translate

import (
	"bytes"
	"math/rand/v2"
	"slices"
	"testing"
)

// Every block the amd64 translator makes of real code, and of random
// code, passes x86Verify.
func TestX86TranslationsVerify(t *testing.T) {
	code := guestCode(t)
	blocks := 0
	check := func(pc uint64, words []uint32) {
		t.Helper()
		n := min(int((pageSize-pc&0xfff)/4), maxBlock, len(words))
		tr := x86TranslateUpTo(pc, words[:n], ISAKwemu, false, nil)
		if tr.n == 0 {
			return
		}
		blocks++
		if err := x86Verify(pc, tr, len(tr.links), false); err != nil {
			t.Fatalf("block %#08x: %v", words[:tr.n], err)
		}
		mt := x86TranslateMetered(pc, words[:tr.n], ISAKwemu, false)
		if mt.n != tr.n {
			t.Fatalf("metered block %#08x: %d instructions, want %d", words[:tr.n], mt.n, tr.n)
		}
		if err := x86Verify(pc, mt, len(mt.links), true); err != nil {
			t.Fatalf("metered block %#08x: %v", words[:tr.n], err)
		}
	}
	for k := range code {
		check(uint64(0x401000+4*k), code[k:])
	}
	t.Logf("%d blocks of the test program", blocks)
	rng := rand.New(rand.NewPCG(3, 4))
	before := blocks
	for range 20000 {
		words := make([]uint32, maxBlock)
		for j := range words {
			words[j] = randomWord(rng)
		}
		check(rng.Uint64N(1<<36)&^3, words)
	}
	t.Logf("%d random blocks", blocks-before)
}

// TestX86VerifyRefuses: x86Verify refuses blocks that break each of its
// promises. Each case makes one change to a block the translator made.
func TestX86VerifyRefuses(t *testing.T) {
	// ldr x24, [x2, #8]; str x3, [x4, #16]; udiv x5, x6, x7; sdiv x8, x9, x10;
	// add x16, x17, x0; cbz x24, .+8
	guestWords := []uint32{0xf9400458, 0xf9000883, 0x9ac708c5, 0x9aca0d28, 0x8b000230, 0xb4000058}
	const pc = 0x401000
	base := x86TranslateUpTo(pc, guestWords, ISAKwemu, false, nil)
	if base.n != len(guestWords) {
		t.Fatalf("translated %d of %d instructions", base.n, len(guestWords))
	}
	if err := x86Verify(pc, base, len(base.links), false); err != nil {
		t.Fatalf("the unchanged block: %v", err)
	}
	// find returns the position of the nth instruction (from 0) that
	// matches.
	find := func(tr translation, nth int, match func(i xinsn) bool) (int, xinsn) {
		for p := 0; p < len(tr.code); {
			i, ok := decodeX86(tr.code, p)
			if !ok {
				t.Fatalf("undecodable at %d", p)
			}
			if match(i) {
				if nth == 0 {
					return p, i
				}
				nth--
			}
			p += i.len
		}
		t.Fatal("no such instruction")
		return 0, xinsn{}
	}
	enc := func(f func(a *xasm)) []byte {
		var a xasm
		f(&a)
		return a.b
	}
	put := func(tr *translation, p int, b []byte) { copy(tr.code[p:], b) }
	isTag := func(i xinsn) bool { return i.op == xALU && i.isMem }
	isAccess := func(i xinsn) bool {
		return (i.op == xLoad || i.op == xStore) && i.isMem && i.m.base == rdi
	}
	for _, c := range []struct {
		name   string
		change func(tr *translation)
	}{
		{"a tag of the write half with a page of the read half", func(tr *translation) {
			p, i := find(*tr, 0, isTag)
			m := i.m
			m.disp += 16
			put(tr, p, enc(func(a *xasm) { a.aluRM(true, aluCmp, rdx, m) }))
		}},
		{"a store through the read half", func(tr *translation) {
			p, i := find(*tr, 1, isTag)
			m := i.m
			m.disp -= 16
			put(tr, p, enc(func(a *xasm) { a.aluRM(true, aluCmp, rdx, m) }))
		}},
		{"an access on the tag's mismatch", func(tr *translation) {
			p, _ := find(*tr, 0, func(i xinsn) bool { return i.op == xJcc && i.cc == ccNE })
			tr.code[p+1] = 0x80 + byte(ccE)
		}},
		{"an access past the checked bytes", func(tr *translation) {
			p, i := find(*tr, 0, isAccess)
			m := i.m
			m.disp = 4
			put(tr, p, enc(func(a *xasm) { a.load(true, i.reg, m) }))
		}},
		{"an access at another value's offset", func(tr *translation) {
			p, _ := find(*tr, 0, func(i xinsn) bool { return i.op == xMovRR && !i.w && i.rm == r8 })
			put(tr, p, enc(func(a *xasm) { a.movRR(false, r8, rdx) })) // the last byte's, not the address's
		}},
		{"no charge of the budget", func(tr *translation) {
			put(tr, 0, enc(func(a *xasm) { a.aluRI(true, aluSub, xBudget, 1) }))
		}},
		{"a budget test that exits on a positive budget", func(tr *translation) {
			p, _ := find(*tr, 0, func(i xinsn) bool { return i.op == xJcc && i.cc == ccS })
			tr.code[p+1] = 0x80 + byte(ccNS)
		}},
		{"the state pointer into a guest register", func(tr *translation) {
			p, i := find(*tr, 0, func(i xinsn) bool { return i.op == xStore && guestSlot(i.m) })
			put(tr, p, enc(func(a *xasm) { a.store(true, i.m, xS) }))
		}},
		{"a write of the budget register", func(tr *translation) {
			p, i := find(*tr, 0, func(i xinsn) bool { return i.op == xLoad && guestSlot(i.m) && i.reg == rax })
			put(tr, p, enc(func(a *xasm) { a.load(true, xBudget, i.m) }))
		}},
		{"a branch out of the block", func(tr *translation) {
			p, _ := find(*tr, 0, func(i xinsn) bool { return i.op == xJcc })
			put(tr, p+2, []byte{0, 0, 1, 0})
		}},
		{"a link through no slot", func(tr *translation) {
			p, _ := find(*tr, 0, func(i xinsn) bool { return i.op == xMovImm && i.reg == rcx && i.imm >= int64(linkIndex(0)) })
			put(tr, p+1, []byte{0xff, 0xff, 0xff, 0x7f})
		}},
		{"an unsigned division without its divisor's test", func(tr *translation) {
			p, _ := find(*tr, 0, func(i xinsn) bool { return i.op == xTest && i.rm == rcx })
			put(tr, p, enc(func(a *xasm) { a.testRR(true, rax, rax) }))
		}},
		{"a signed division that may overflow", func(tr *translation) {
			p, _ := find(*tr, 0, func(i xinsn) bool { return i.op == xALUImm && aluOp(i.sub) == aluCmp && i.imm == -1 })
			put(tr, p, enc(func(a *xasm) { a.aluRI(true, aluCmp, rcx, -2) }))
		}},
		{"a signed division of a dividend without its sign", func(tr *translation) {
			p, _ := find(*tr, 0, func(i xinsn) bool { return i.op == xCqo })
			tr.code[p+1] = 0x90 // CQO -> REX.W NOP: an undecodable pair at least
			tr.code[p], tr.code[p+1] = 0x48, 0x99
			// CDQ (no REX.W) for a 64-bit IDIV.
			tr.code[p] = 0x40
		}},
		{"a TLB miss's exit at no site", func(tr *translation) {
			p, i := find(*tr, 1, func(i xinsn) bool { return i.op == xLea && i.rip && i.reg == rcx })
			_ = i
			b := enc(func(a *xasm) { a.leaRIP(rcx, 1) })
			put(tr, p, b)
		}},
		{"bytes that are no instruction", func(tr *translation) {
			p, _ := find(*tr, 0, isAccess)
			tr.code[p] = 0x90
		}},
	} {
		tr := base
		tr.code = append([]byte(nil), base.code...)
		c.change(&tr)
		if err := x86Verify(pc, tr, len(base.links), false); err == nil {
			t.Errorf("%s: accepted", c.name)
		} else {
			t.Logf("%s: %v", c.name, err)
		}
	}
	// An exit through stubExit with another reason than a system call's.
	svc := x86TranslateUpTo(pc, []uint32{0xd4000001}, ISAKwemu, false, nil)
	if err := x86Verify(pc, svc, 0, false); err != nil {
		t.Fatalf("the SVC block: %v", err)
	}
	p, _ := find(svc, 0, func(i xinsn) bool { return i.op == xMovImm && i.reg == rax && i.imm == exitSyscall })
	svc.code = append([]byte(nil), svc.code...)
	svc.code[p+1] = exitLookup
	if err := x86Verify(pc, svc, 0, false); err == nil {
		t.Error("an exit with another reason: accepted")
	} else {
		t.Logf("an exit with another reason: %v", err)
	}
}

// amd64ISA writes a link's index into its MOV ECX's imm32, which the
// verifier then reads as the link's slot.
func TestX86PatchLink(t *testing.T) {
	tr := x86TranslateUpTo(0x401000, []uint32{0x14000400}, ISAKwemu, false, nil) // b .+0x1000: another page
	if len(tr.links) != 1 {
		t.Fatalf("%d links; want 1", len(tr.links))
	}
	tr.copyCode()
	amd64ISA.patchLink(&tr, tr.links[0].at, linkIndex(7))
	if err := x86Verify(0x401000, tr, 7, false); err == nil {
		t.Error("slot 7 of 7 accepted")
	}
	if err := x86Verify(0x401000, tr, 8, false); err != nil {
		t.Errorf("slot 7 of 8: %v", err)
	}
}

// The stubs are of the decoder's instructions, but for their LDMXCSR and
// STMXCSR of the state and cas16's LOCK CMPXCHG16B (which blocks never
// have), and each stub's offset starts one of them.
func TestX86StubsDecode(t *testing.T) {
	code, entries, offs := x86StubCode()
	var cx xasm
	cx.lockCmpxchg16b(memIdx(rdi, r8, 0))
	cas := bytes.Index(code[offs[stubCAS16]:], cx.b)
	if cas < 0 {
		t.Fatal("no LOCK CMPXCHG16B in cas16")
	}
	cas += offs[stubCAS16]
	starts := map[int]bool{}
	for p := 0; p < len(code); {
		n := 0
		if i, ok := decodeX86(code, p); ok {
			n = i.len
		} else if m, ok := mxcsrAccess(code, p); ok {
			n = m
		} else if p == cas {
			n = len(cx.b)
		} else {
			t.Fatalf("undecodable stub code at %d", p)
		}
		starts[p] = true
		p += n
	}
	for _, s := range []int{stubExit, stubDispatch, stubBudget, stubLoopIRQ, stubMiss, stubStep, stubUnlinked, stubFPLoad, stubFPSave, stubFPRoundZero, stubFPDone, stubFPFlags, stubCAS16} {
		if !starts[offs[s]] || slices.Contains(entries[:], offs[s]) {
			t.Errorf("stub %d at %d starts no instruction of its own", s, offs[s])
		}
	}
}

// mxcsrAccess gives the length of LDMXCSR or STMXCSR [r15 + disp] at
// code[p:], the stubs' (x86asm.go).
func mxcsrAccess(code []byte, p int) (int, bool) {
	c := code[p:]
	if len(c) < 5 || c[0] != 0x41 || c[1] != 0x0f || c[2] != 0xae {
		return 0, false
	}
	switch c[3] {
	case 0x57, 0x5f: // mod 01 (disp8), reg 2 or 3, rm 7 (r15)
		return 5, true
	case 0x97, 0x9f: // mod 10 (disp32)
		return 8, len(c) >= 8
	}
	return 0, false
}
