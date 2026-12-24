package translate

import "testing"

// verify takes CNTVCT_EL0's reads of the budget, and no other read of
// it into a register: an ADD, a shifted SUB, a move, a SUB from the state
// pointer, into the budget, or a store into the counter word.
func TestVerifyCounterReads(t *testing.T) {
	// mrs x0, cntvct_el0; mrs x24, cntvct_el0 (x24 lives in the state); svc #0
	guestWords := []uint32{0xd53be040, 0xd53be058, 0xd4000001}
	const pc = 0x401000
	base := translateBlock(pc, guestWords)
	if base.n != len(guestWords) {
		t.Fatalf("translated %d of %d instructions", base.n, len(guestWords))
	}
	if err := verify(pc, base, len(base.links)); err != nil {
		t.Fatalf("the unchanged block: %v", err)
	}
	var a asm
	enc := func(f func(*asm)) uint32 {
		a.w = a.w[:0]
		f(&a)
		return a.w[0]
	}
	sub := enc(func(a *asm) { a.subReg(0, 0, regBudget) }) // the first read's
	at := -1
	for i, w := range base.words {
		if w == sub {
			at = i
			break
		}
	}
	if at < 0 {
		t.Fatal("no SUB x0, x0, x26")
	}
	for _, c := range []struct {
		name string
		word uint32
		off  int // from the SUB
	}{
		{"an ADD of the budget", 0x8b1a0000, 0},        // add x0, x0, x26
		{"a shifted SUB of the budget", 0xcb1a0400, 0}, // sub x0, x0, x26, lsl #1
		{"a move of the budget", 0xaa1a03e0, 0},        // mov x0, x26
		{"a SUB of the budget from the state pointer", enc(func(a *asm) { a.subReg(0, regS, regBudget) }), 0},
		{"a SUB of the budget into the budget", enc(func(a *asm) { a.subReg(regBudget, 0, regBudget) }), 0},
		{"a SUB of the budget into x28", enc(func(a *asm) { a.subReg(28, 0, regBudget) }), 0},
		{"a SUB of the budget from XZR", 0xcb1a03e0, 0}, // neg x0, x26
		{"a store into the counter word", enc(func(a *asm) { a.strImm(3, 0, regS, 8*miscCounter) }), -1},
	} {
		tr := base
		tr.words = append([]uint32(nil), base.words...)
		tr.words[at+c.off] = c.word
		if err := verify(pc, tr, len(base.links)); err == nil {
			t.Errorf("%s: accepted", c.name)
		} else {
			t.Logf("%s: %v", c.name, err)
		}
	}
}

// x86Verify takes CNTVCT_EL0's SUB of r14, and no other operation on
// it, and its flags stay the runtime's.
func TestX86VerifyCounterReads(t *testing.T) {
	read := func(b *rb, op aluOp, sf bool, d, s xreg) {
		b.a.load(true, rax, memOf(xS, 8*miscCounter))
		b.a.aluRR(sf, op, d, s)
	}
	block := func(body func(b *rb)) translation {
		var b rb
		b.prologue(2)
		body(&b)
		b.end()
		return b.tr(2)
	}
	good := block(func(b *rb) {
		read(b, aluSub, true, rax, r14)
		b.a.aluRI(true, aluSub, rax, 2)
		b.a.store(true, gmem(3), rax)
	})
	if err := x86Verify(0x401000, good, 0, false); err != nil {
		t.Fatalf("CNTVCT_EL0's read: %v", err)
	}
	for _, c := range []struct {
		name string
		body func(b *rb)
	}{
		{"an ADD of r14", func(b *rb) {
			read(b, aluAdd, true, rax, r14)
			b.a.store(true, gmem(3), rax)
		}},
		{"a 32-bit SUB of r14", func(b *rb) {
			read(b, aluSub, false, rax, r14)
			b.a.store(true, gmem(3), rax)
		}},
		{"a SUB into r14", func(b *rb) { read(b, aluSub, true, r14, rax) }},
		{"a move of r14", func(b *rb) {
			b.a.movRR(true, rax, r14)
			b.a.store(true, gmem(3), rax)
		}},
		{"a SUB of r14 from r15", func(b *rb) {
			b.a.aluRR(true, aluSub, r15, r14)
		}},
		{"a store into the counter word", func(b *rb) {
			b.a.load(true, rax, gmem(3))
			b.a.store(true, memOf(xS, 8*miscCounter), rax)
		}},
		{"a SETcc of the SUB's flags", func(b *rb) {
			read(b, aluSub, true, rax, r14)
			b.a.movImmKeepFlags(rax, 0)
			b.a.setcc(ccS, rax)
			b.a.store(true, gmem(3), rax)
		}},
		{"a branch on the SUB's flags", func(b *rb) {
			read(b, aluSub, true, rax, r14)
			p := b.a.jcc(ccS)
			b.a.movImm(rax, 1)
			b.a.store(true, gmem(3), rax)
			b.a.patch32(p, b.a.pos())
		}},
	} {
		if err := x86Verify(0x401000, block(c.body), 0, false); err == nil {
			t.Errorf("%s: accepted", c.name)
		} else {
			t.Logf("%s: %v", c.name, err)
		}
	}
}
