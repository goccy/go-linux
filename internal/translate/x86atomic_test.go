package translate

import (
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// The decoder takes the atomics in the forms the assembler makes, and
// refuses their neighbours: LOCK on another instruction or without
// memory, XADD and CMPXCHG without LOCK, a register operand, operand
// sizes that do not exist.
func TestX86DecodeAtomics(t *testing.T) {
	for _, c := range []struct {
		hex  string
		op   xop
		size uint8
		reg  xreg
	}{
		{"0faef0", xMfence, 0, 0},
		{"f04a0fc11407", xXadd, 8, rdx},
		{"66f0420fc11407", xXadd, 2, rdx},
		{"f0420fc03407", xXadd, 1, rsi},
		{"f0460fc11407", xXadd, 4, r10},
		{"4a871407", xXchg, 8, rdx},
		{"42861407", xXchg, 1, rdx},
		{"6642871407", xXchg, 2, rdx},
		{"f04a0fb10c07", xCmpxchg, 8, rcx},
		{"f0420fb00c07", xCmpxchg, 1, rcx},
		{"66f0420fb10c07", xCmpxchg, 2, rcx},
	} {
		code, err := hex.DecodeString(c.hex)
		if err != nil {
			t.Fatal(err)
		}
		i, ok := decodeX86(code, 0)
		if !ok || i.len != len(code) || i.op != c.op || i.size != c.size || c.op != xMfence && (i.reg != c.reg || !i.isMem || i.m != memIdx(rdi, r8, 0)) {
			t.Errorf("%s: %+v, %v", c.hex, i, ok)
		}
	}
	for _, refused := range []string{
		"f04a871407",     // LOCK XCHG
		"4a0fc11407",     // XADD without LOCK
		"4a0fb10c07",     // CMPXCHG without LOCK
		"f048890c07",     // LOCK MOV
		"f0480fc1d0",     // LOCK XADD of registers
		"4887d0",         // XCHG of registers
		"664a0fc11407",   // 66 with REX.W
		"f0660fc11407",   // LOCK before 66
		"66f0420fc01407", // a byte form with 66
		"f00fc02407",     // a byte of AH (no REX)
		"f00fc72407",     // CMPXCHG8B
		"f04a0fc70c07",   // CMPXCHG16B: the stubs' only
		"0faef8",         // SFENCE
		"f00faef0",       // LOCK MFENCE
	} {
		code, err := hex.DecodeString(refused)
		if err != nil {
			t.Fatal(err)
		}
		if i, ok := decodeX86(code, 0); ok && i.len == len(code) {
			t.Errorf("%s decodes: %+v", refused, i)
		}
	}
}

// The verifier holds the atomics (LSE, STLR's XCHG) to a checked guest
// address through the TLB's write half, with guest values, and a call of
// stubCAS16 (CASP of X registers) the same.
func TestX86VerifyRefusesAtomics(t *testing.T) {
	withLSE(t)
	// ldaddal x1, x2, [x3]; ldsetb w4, w5, [x6]; stlr x7, [x8];
	// caspal x10, x11, x12, x13, [x9]
	guestWords := []uint32{0xf8e10062, 0x382430c5, 0xc89ffd07, 0x486afd2c}
	const pc = 0x401000
	base := x86TranslateUpTo(pc, guestWords, ISAKwemu, false, nil)
	if base.n != len(guestWords) {
		t.Fatalf("translated %d of %d instructions", base.n, len(guestWords))
	}
	if err := x86Verify(pc, base, len(base.links), false); err != nil {
		t.Fatalf("the unchanged block: %v", err)
	}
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
	op := func(o xop) func(i xinsn) bool { return func(i xinsn) bool { return i.op == o } }
	isTag := func(i xinsn) bool { return i.op == xALU && i.isMem }
	isCAS16 := func(i xinsn) bool { return i.op == xLea && i.rip && i.reg == rdx }
	for _, c := range []struct {
		name   string
		change func(tr *translation)
	}{
		{"an XADD through the read half", func(tr *translation) {
			p, i := find(*tr, 0, isTag)
			m := i.m
			m.disp -= 16
			put(tr, p, enc(func(a *xasm) { a.aluRM(true, aluCmp, rdx, m) }))
		}},
		{"an XADD at a page that is not checked", func(tr *translation) {
			p, _ := find(*tr, 0, op(xXadd))
			put(tr, p, enc(func(a *xasm) { a.lockXadd(3, memIdx(rsi, r8, 0), rdx) }))
		}},
		{"an XADD wider than its check", func(tr *translation) {
			p, _ := find(*tr, 0, op(xCmpxchg)) // LDSETB's: one byte checked
			put(tr, p, enc(func(a *xasm) { a.lockXadd(3, memIdx(rdi, r8, 0), rcx) }))
		}},
		{"an XCHG of the TLB's page", func(tr *translation) {
			p, _ := find(*tr, 0, op(xXchg))
			put(tr, p, enc(func(a *xasm) { a.xchgM(3, memIdx(rdi, r8, 0), rdi) }))
		}},
		{"a call of stubCAS16 that returns to other than an LFENCE", func(tr *translation) {
			// LEA rdx, [rip + rel32] to the block's first byte.
			p, i := find(*tr, 0, isCAS16)
			put(tr, p+i.len-4, binary.LittleEndian.AppendUint32(nil, uint32(-int32(p+i.len))))
		}},
		{"a call of stubCAS16 through the read half", func(tr *translation) {
			p, i := find(*tr, 3, isTag) // the CASP's
			m := i.m
			m.disp -= 16
			put(tr, p, enc(func(a *xasm) { a.aluRM(true, aluCmp, rdx, m) }))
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
}

// meteredFlagsAfter verifies a metered block whose site charge (flags
// of the budget's) is followed by mid, then a SETcc of the flags stored
// to a guest register: the verifier must refuse it, unless mid leaves
// flags of guest values (want accepted).
func meteredFlagsAfter(t *testing.T, name string, mid func(b *rb), setReg xreg, accepted bool) {
	t.Helper()
	var b rb
	b.prologue(1)
	b.a.load(true, rax, gmem(1))
	b.tlb(true, 16, rax, rax, rdi)
	s := b.a.pos()
	b.sites = append(b.sites, uint32(s)<<8|1)
	b.a.aluRI(true, aluSub, r14, 1)
	js := b.a.jcc(ccS)
	mid(&b)
	b.a.movImmKeepFlags(setReg, 0)
	b.a.setcc(ccE, setReg)
	b.a.store(true, gmem(3), setReg)
	b.end()
	b.a.patch32(js, b.a.pos())
	b.a.leaRIP(rcx, s)
	b.stub(stubBudget)
	tr := b.tr(2)
	tr.metered = true
	err := x86Verify(0x401000, tr, 0, true)
	switch {
	case accepted && err != nil:
		t.Errorf("%s: %v", name, err)
	case !accepted && err == nil:
		t.Errorf("%s: accepted", name)
	}
}

// callCAS16 emits a call of stubCAS16 of guest values at the checked
// address.
func callCAS16(b *rb) {
	b.a.load(true, rax, gmem(2))
	b.a.load(true, r10, gmem(4))
	b.a.load(true, r9, gmem(5))
	b.a.load(true, r11, gmem(6))
	p := b.a.leaRIP(rdx, 0)
	b.stub(stubCAS16)
	b.a.patch32(p, b.a.pos())
	b.a.lfence()
	b.a.load(true, r10, gmem(2)) // a guest register's again (x86pins.go)
}

// The runtime's flags stay unreadable through the instructions that
// write none of them (XCHG) and a refund of the budget; stubCAS16 leaves
// a guest value's (its TEST of rax).
func TestX86VerifyRuntimeFlagsStayUnreadable(t *testing.T) {
	meteredFlagsAfter(t, "nothing between", func(b *rb) {}, rax, false)
	meteredFlagsAfter(t, "an XCHG between", func(b *rb) {
		b.a.load(true, rdx, gmem(2))
		b.a.xchgM(3, memIdx(rdi, r8, 0), rdx)
	}, rax, false)
	meteredFlagsAfter(t, "a call of stubCAS16 between", callCAS16, rcx, true)
	for _, c := range []struct {
		name string
		read func(b *rb)
	}{
		{"a SETcc", func(b *rb) {
			b.a.movImmKeepFlags(rax, 0)
			b.a.setcc(ccS, rax)
			b.a.store(true, gmem(3), rax)
		}},
		{"a branch", func(b *rb) {
			p := b.a.jcc(ccS)
			b.a.movImm(rax, 1)
			b.a.store(true, gmem(3), rax)
			b.a.patch32(p, b.a.pos())
		}},
		{"a CMC and a SETcc", func(b *rb) {
			b.a.byte1(0xf5) // CMC
			b.a.movImmKeepFlags(rax, 0)
			b.a.setcc(ccB, rax)
			b.a.store(true, gmem(3), rax)
		}},
	} {
		var b rb
		b.prologue(4)
		b.a.aluRI(true, aluAdd, r14, 1) // a refund
		c.read(&b)
		b.end()
		if err := x86Verify(0x401000, b.tr(4), 0, false); err == nil {
			t.Errorf("a refund, then %s of its flags: accepted", c.name)
		}
	}
}

// Where paths join, flags that are the runtime's on one of them stay
// unreadable, whichever path that is.
func TestX86VerifyRuntimeFlagsStayUnreadableAfterAJoin(t *testing.T) {
	guests := func(b *rb) { b.a.testRR(true, rax, rax) }
	for _, runtimes := range []struct {
		name string
		set  func(b *rb)
	}{
		{"a refund's", func(b *rb) { b.a.aluRI(true, aluAdd, r14, 1) }},
		{"miscFPState's", func(b *rb) {
			b.a.load(true, rdx, memOf(xS, 8*miscFPState))
			b.a.testRR(true, rdx, rdx)
		}},
	} {
		for _, c := range []struct {
			name        string
			fall, taken func(b *rb)
			accepted    bool
		}{
			{"on the taken path", guests, runtimes.set, false},
			{"on the other path", runtimes.set, guests, false},
			{"on none", guests, guests, true},
		} {
			for _, read := range []struct {
				name string
				emit func(b *rb)
			}{
				{"SETcc", func(b *rb) { b.a.setcc(ccE, rcx) }},
				{"CMOV", func(b *rb) { b.a.cmov(true, ccE, rcx, rax) }},
				{"ADC", func(b *rb) { b.a.aluRR(true, aluAdc, rcx, rax) }},
				{"a branch", func(b *rb) {
					p := b.a.jcc(ccE)
					b.a.movImm(rcx, 1)
					b.a.patch32(p, b.a.pos())
				}},
			} {
				var b rb
				b.prologue(2)
				b.a.load(true, rax, gmem(5))
				b.a.movImm(rcx, 0)
				b.a.testRR(true, rax, rax)
				taken := b.a.jcc(ccE)
				c.fall(&b)
				join := b.a.jmp()
				b.a.patch32(taken, b.a.pos())
				c.taken(&b)
				b.a.patch32(join, b.a.pos())
				read.emit(&b)
				b.a.store(true, gmem(5), rcx)
				b.end()
				if err := x86Verify(0x401000, b.tr(2), 0, false); (err == nil) != c.accepted {
					t.Errorf("%s flags %s, then %s: %v", runtimes.name, c.name, read.name, err)
				}
			}
		}
	}
}

// After stubCAS16, rax and rdx are no one value's halves: a test of rax
// proves nothing of rdx (a division by it must not pass).
func TestX86VerifyCAS16ResultsAreOfNoOneVersion(t *testing.T) {
	var b rb
	b.prologue(1)
	b.a.load(true, rax, gmem(1))
	b.tlb(true, 16, rax, rax, rdi)
	callCAS16(&b)
	b.a.testRR(true, rax, rax)
	b.a.movRR(true, rax, rdx)
	z := b.a.jcc(ccE)
	b.a.movRR(true, r10, rax)
	b.a.movImm(rdx, 0)
	b.a.unary(true, unDiv, r10)
	b.a.store(true, gmem(3), rax)
	b.a.patch32(z, b.a.pos())
	b.end()
	if err := x86Verify(0x401000, b.tr(1), 0, false); err == nil {
		t.Error("a division by stubCAS16's rdx tested through its rax: accepted")
	}
}
