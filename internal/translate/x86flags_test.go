package translate

import "testing"

// TestX86FlagsWord: the state's word of every NZCV is what LAHF and SETO
// leave of a comparison's flags, and gives NZCV back, whatever its other
// bits hold.
func TestX86FlagsWord(t *testing.T) {
	for f := range uint64(16) {
		n, z, c, v := f>>3&1, f>>2&1, f>>1&1, f&1
		want := n<<15 | z<<14 | (c^1)<<8 | v
		got := x86Flags(f<<28 | 0xfffffff)
		if got != want {
			t.Errorf("the word of NZCV %04b is %#x, want %#x", f, got, want)
		}
		for _, other := range []uint64{0, ^uint64(x86FlagBits)} {
			if back := x86NZCV(got | other); back != f<<28 {
				t.Errorf("NZCV of the word %#x is %#x, want %#x", got|other, back, f<<28)
			}
		}
	}
}

// TestX86LiveCond: each condition of the x86 flags an operation leaves is
// the guest's of the NZCV they stand for.
func TestX86LiveCond(t *testing.T) {
	x86Holds := func(cc xcond, sf, zf, cf, of bool) bool {
		r := map[xcond]bool{ccO: of, ccB: cf, ccE: zf, ccA &^ 1: cf || zf, ccS: sf, ccL: sf != of, ccLE: zf || sf != of}[cc&^1]
		return r != (cc&1 == 1)
	}
	for kind := flagsAdd; kind <= flagsLogic; kind++ {
		for c := range uint32(16) {
			if kind == flagsAdd && c>>1 == 4 {
				continue // cond makes them flagsSub's
			}
			for f := range 16 {
				sf, zf, cf, of := f&8 != 0, f&4 != 0, f&2 != 0, f&1 != 0
				carry := cf
				if kind == flagsSub {
					carry = !cf
				}
				if kind == flagsLogic && (cf || of) {
					continue // it clears them
				}
				want := [8]bool{zf, carry, sf, of, carry && !zf, sf == of, !zf && sf == of, true}[c>>1]
				if c&1 == 1 && c != 15 {
					want = !want
				}
				cc, how := liveCond(kind, c)
				got := how == liveAlways || how == liveCC && x86Holds(cc, sf, zf, cf, of)
				if got != want {
					t.Errorf("kind %d, condition %d, SF ZF CF OF %04b: %v, want %v", kind, c, f, got, want)
				}
			}
		}
	}
}

// TestX86FlagsStores: flags that nothing reads are not stored, and those
// that something outside the block may read are.
func TestX86FlagsStores(t *testing.T) {
	const (
		cmp   = 0xeb01001f // cmp x0, x1
		beq   = 0x54000100 // b.eq .+32
		mov   = 0xaa0203e4 // mov x4, x2
		add   = 0x8b020064 // add x4, x3, x2
		load  = 0xf9400044 // ldr x4, [x2]
		csel  = 0x9a820064 // csel x4, x3, x2, eq
		ccmp  = 0xfa410840 // ccmp x2, #1, #0, eq
		adcs  = 0xba020064 // adcs x4, x3, x2
		ret   = 0xd65f03c0
		nextS = 1 // the store at the way out
	)
	for _, tt := range []struct {
		name string
		code []uint32
		want int
	}{
		{"a compare", []uint32{cmp, ret}, nextS},
		{"a compare whose flags the next sets", []uint32{cmp, cmp, ret}, nextS},
		{"and an addition between them", []uint32{cmp, add, cmp, ret}, nextS},
		{"a load between them", []uint32{cmp, load, cmp, ret}, 1 + nextS},
		{"a move before what reads them", []uint32{cmp, mov, csel, ret}, nextS},
		{"a conditional compare", []uint32{cmp, ccmp, csel, ret}, nextS},
		{"an addition with carry", []uint32{cmp, adcs, ret}, nextS},
		{"a branch taken, then a compare", []uint32{cmp, beq, cmp, ret}, 1 + nextS},
	} {
		tr := x86TranslateUpTo(0x401000, tt.code, ISAKwemu, false, nil)
		if tr.n != len(tt.code) {
			t.Fatalf("%s: %d instructions translated of %d", tt.name, tr.n, len(tt.code))
		}
		if err := x86Verify(0x401000, tr, len(tr.links), false); err != nil {
			t.Errorf("%s: %v", tt.name, err)
		}
		stores := 0
		for p := 0; p < len(tr.code); {
			i, ok := decodeX86(tr.code, p)
			if !ok {
				t.Fatalf("%s: undecodable at %d", tt.name, p)
			}
			if i.op == xStore && stateField(i.m, miscNZCV) {
				stores++
			}
			p += i.len
		}
		if stores != tt.want {
			t.Errorf("%s: %d stores of the flags, want %d", tt.name, stores, tt.want)
		}
	}
}

// TestX86VerifyRefusesFlags: what LAHF and SAHF move is the guest's, and of
// a register LAHF wrote only the flags may be read.
func TestX86VerifyRefusesFlags(t *testing.T) {
	word := memOf(xS, 8*miscNZCV)
	for _, tt := range []struct {
		name string
		ok   bool
		body func(a *xasm)
	}{
		{"flags stored", true, func(a *xasm) { a.testRR(true, rbx, rbx); a.lahf(); a.setcc(ccO, rax); a.store16(word, rax) }},
		{"the flags' 16 bits read", true, func(a *xasm) {
			a.testRR(true, rbx, rbx)
			a.lahf()
			a.setcc(ccO, rax)
			a.movzx16(rax, rax)
			a.store(true, gmem(5), rax)
		}},
		{"flags loaded", true, func(a *xasm) { a.loadZX16(rax, word); a.addAL(0x7f); a.sahf(); a.cmov(true, ccE, rbx, rbx) }},
		{"the budget's flags", false, func(a *xasm) { a.lahf(); a.setcc(ccO, rax); a.store16(word, rax) }},
		{"AL not written", false, func(a *xasm) { a.testRR(true, rbx, rbx); a.lahf(); a.store16(word, rax) }},
		{"the whole register stored", false, func(a *xasm) {
			a.testRR(true, rbx, rbx)
			a.lahf()
			a.setcc(ccO, rax)
			a.store(true, word, rax)
		}},
		{"stored elsewhere", false, func(a *xasm) {
			a.testRR(true, rbx, rbx)
			a.lahf()
			a.setcc(ccO, rax)
			a.store16(gmem(5), rax)
		}},
		{"copied", false, func(a *xasm) { a.testRR(true, rbx, rbx); a.lahf(); a.setcc(ccO, rax); a.movRR(true, rcx, rax) }},
		{"32 bits read", false, func(a *xasm) {
			a.testRR(true, rbx, rbx)
			a.lahf()
			a.setcc(ccO, rax)
			a.movRR(false, rax, rax)
		}},
		{"16 bits read with AL not written", false, func(a *xasm) { a.testRR(true, rbx, rbx); a.lahf(); a.movzx16(rax, rax) }},
		{"masked", false, func(a *xasm) {
			a.testRR(true, rbx, rbx)
			a.lahf()
			a.setcc(ccO, rax)
			a.aluRI(false, aluAnd, rax, 0xffff)
		}},
		{"SAHF of the budget's OF", false, func(a *xasm) { a.loadZX16(rax, word); a.sahf() }},
		{"SAHF of the host's register", false, func(a *xasm) { a.testRR(true, rbx, rbx); a.sahf() }},
		{"ADD of the host's register", false, func(a *xasm) { a.addAL(0x7f) }},
	} {
		b := &rb{}
		b.prologue(1)
		tt.body(&b.a)
		b.end()
		if err := x86Verify(0x401000, b.tr(1), 0, false); (err == nil) != tt.ok {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}

// TestX86VerifyFollowsEachFlag: an instruction that writes some of the
// flags makes those the guest's, and leaves the rest the runtime's (here
// the budget's).
func TestX86VerifyFollowsEachFlag(t *testing.T) {
	bt := func(a *xasm) { a.btRI(rbx, 3) }
	bsr := func(a *xasm) { a.bsr(true, rbx, rbx) }
	irq := func(a *xasm) {
		a.load(true, rax, memOf(xS, 8*miscIRQ))
		a.load(false, rax, memOf(rax, 0))
		a.testRR(false, rax, rax)
	}
	set := func(cc xcond) func(a *xasm) {
		return func(a *xasm) { a.movImmKeepFlags(rcx, 0); a.setcc(cc, rcx) }
	}
	branch := func(cc xcond) func(a *xasm) {
		return func(a *xasm) { p := a.jcc(cc); a.patch32(p, a.pos()) }
	}
	for _, tt := range []struct {
		name        string
		write, read func(a *xasm)
		ok          bool
	}{
		{name: "NOT, LAHF", write: func(a *xasm) { a.unary(true, unNot, rbx) }, read: (*xasm).lahf},
		{name: "SHL by 0, LAHF", write: func(a *xasm) { a.shiftRI(true, shShl, rbx, 0) }, read: (*xasm).lahf},
		{name: "SHL by 64, LAHF", write: func(a *xasm) { a.shiftRI(true, shShl, rbx, 64) }, read: (*xasm).lahf},
		{name: "SHL of 32 bits by 32, LAHF", write: func(a *xasm) { a.shiftRI(false, shShl, rbx, 32) }, read: (*xasm).lahf},
		{name: "SHL of 64 bits by 32, LAHF", write: func(a *xasm) { a.shiftRI(true, shShl, rbx, 32) }, read: (*xasm).lahf, ok: true},
		{name: "SHRD of 32 bits by 32, LAHF", write: func(a *xasm) { a.shrdRI(false, rbx, rbx, 32) }, read: (*xasm).lahf},
		{name: "SHRD by 3, LAHF", write: func(a *xasm) { a.shrdRI(true, rbx, rbx, 3) }, read: (*xasm).lahf, ok: true},
		{name: "SHL by CL, LAHF", write: func(a *xasm) { a.movImmKeepFlags(rcx, 0); a.shiftRCL(true, shShl, rbx) }, read: (*xasm).lahf},
		{name: "SHL by 1, LAHF", write: func(a *xasm) { a.shiftRI(true, shShl, rbx, 1) }, read: (*xasm).lahf, ok: true},
		{name: "ROR, LAHF", write: func(a *xasm) { a.shiftRI(true, shRor, rbx, 1) }, read: (*xasm).lahf},
		{name: "IMUL, SETE", write: func(a *xasm) { a.imulRR(true, rbx, rbx) }, read: set(ccE)},
		{name: "BT, LAHF", write: bt, read: (*xasm).lahf},
		{name: "BT, SETE", write: bt, read: set(ccE)},
		{name: "BT, SETB", write: bt, read: set(ccB), ok: true},
		{name: "BT, JAE", write: bt, read: branch(ccAE), ok: true},
		{name: "BT, JBE", write: bt, read: branch(ccBE)},
		{name: "BT, ADC", write: bt, read: func(a *xasm) { a.aluRR(true, aluAdc, rbx, rbx) }, ok: true},
		{name: "BT, CMC, ADC", write: bt, read: func(a *xasm) { a.cmc(); a.aluRR(true, aluAdc, rbx, rbx) }, ok: true},
		{name: "BSR, CMOVE", write: bsr, read: func(a *xasm) { a.cmov(true, ccE, rbx, rbx) }, ok: true},
		{name: "BSR, CMOVB", write: bsr, read: func(a *xasm) { a.cmov(true, ccB, rbx, rbx) }},
		{name: "the interrupt word's TEST, JNE", write: irq, read: branch(ccNE), ok: true},
		{name: "the interrupt word's TEST, SETE", write: irq, read: set(ccE)},
		{name: "the interrupt word's TEST, LAHF", write: irq, read: (*xasm).lahf},
	} {
		b := &rb{}
		b.prologue(1)
		tt.write(&b.a)
		tt.read(&b.a)
		b.end()
		if err := x86Verify(0x401000, b.tr(1), 0, false); (err == nil) != tt.ok {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}
