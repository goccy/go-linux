package translate

// Blocks that broke x86Verify's promises in ways its first version
// accepted: each must be refused. rb builds them by hand, as an attacker
// in control of a translation's bytes and metadata would.

import (
	"testing"
)

type rb struct {
	a     xasm
	refs  []x86Ref
	sites []uint32
	js    int
}

func (b *rb) stub(s int) {
	p := b.a.jmp()
	b.refs = append(b.refs, x86Ref{at: p, stub: s})
}

// testAligned leaves for Go unless the bits of low are 0 in g.
func (b *rb) testAligned(g xreg, low int32) {
	b.a.testRI(false, g, low)
	over := b.a.jcc(ccE)
	at := b.a.pos()
	b.sites = append(b.sites, uint32(at)<<8)
	b.a.leaRIP(rcx, at)
	b.stub(stubStep)
	b.a.patch32(over, b.a.pos())
}

// prologue: sub r14, n; js budgetExit (patched in end)
func (b *rb) prologue(n int) {
	b.a.aluRI(true, aluSub, r14, int32(n))
	b.js = b.a.jcc(ccS)
}

// end: dispatch to x0; then the budget exit.
func (b *rb) end() {
	b.a.load(true, rcx, gmem(0))
	b.stub(stubDispatch)
	b.a.patch32(b.js, b.a.pos())
	b.a.leaRIP(rcx, 0)
	b.stub(stubBudget)
}

func (b *rb) tr(n int) translation {
	return translation{code: b.a.b, x86Refs: b.refs, n: n, sites: b.sites}
}

// tlb emits the translator's TLB check of an access of total bytes at
// tagReg's address (for the tag) and setReg's (for the set and offset),
// leaving page in pageReg, offset in r8; a miss exits via stubMiss.
func (b *rb) tlb(write bool, total int32, tagSrc, setSrc, pageReg xreg) {
	b.tlbOff(write, total, tagSrc, setSrc, pageReg, r8)
}

func (b *rb) tlbOff(write bool, total int32, tagSrc, setSrc, pageReg, off xreg) {
	a := &b.a
	woff := int32(tlbOffset)
	if write {
		woff += 16
	}
	a.lea(rcx, memOf(tagSrc, total-1))
	a.shiftRI(true, shShr, rcx, 12)
	a.movRR(true, rsi, setSrc)
	a.shiftRI(true, shShr, rsi, 12)
	a.aluRI(false, aluAnd, rsi, tlbSets-1)
	a.shiftRI(false, shShl, rsi, 6)
	a.aluRM(true, aluCmp, rcx, memIdx(xS, rsi, woff))
	miss := a.jcc(ccNE)
	at := a.pos()
	a.load(true, pageReg, memIdx(xS, rsi, woff+8))
	b.sites = append(b.sites, uint32(at)<<8) // of instruction 0
	a.movRR(false, off, setSrc)
	a.aluRI(false, aluAnd, off, 0xfff)
	// the miss path, inline after a jump over it
	over := a.jmp()
	a.patch32(miss, a.pos())
	a.leaRIP(rcx, at)
	b.stub(stubMiss)
	a.patch32(over, a.pos())
}

// A: a charge with no test of the budget, looping to itself forever.
func TestHoleNoBudgetTest(t *testing.T) {
	var b rb
	b.a.aluRI(true, aluSub, r14, 1)
	p := b.a.jmp()
	b.a.patch32(p, 0)
	expectRefusedHole(t, "charge without JS, jmp 0", b.tr(1), false)

	// JS that goes back to the charge instead of the budget exit.
	var c rb
	c.a.aluRI(true, aluSub, r14, 1)
	q := c.a.jcc(ccS)
	c.a.patch32(q, 0)
	c.a.load(true, rcx, gmem(0))
	c.stub(stubDispatch)
	expectRefusedHole(t, "JS to instruction 0", c.tr(1), false)
}

// B: a budget exit after side effects and a refund.
func TestHoleBudgetExitAnywhere(t *testing.T) {
	var b rb
	b.prologue(4)
	b.a.load(true, rax, gmem(0))
	b.a.aluRI(true, aluAdd, rax, 1)
	b.a.store(true, gmem(0), rax)
	b.a.aluRI(true, aluAdd, r14, 3) // refund 3 of 4
	b.a.leaRIP(rcx, 0)
	b.stub(stubBudget)
	b.a.patch32(b.js, b.a.pos())
	b.a.leaRIP(rcx, 0)
	b.stub(stubBudget)
	expectRefusedHole(t, "budget exit after a store and a refund", b.tr(4), false)
}

// C: nonzero tested at 64 bits, -1 at 32 bits, then a 32-bit DIV.
func TestHoleDivWidth(t *testing.T) {
	var b rb
	b.prologue(1)
	b.a.load(true, rax, gmem(1))
	b.a.load(true, r9, gmem(2))
	b.a.testRR(true, r9, r9)
	z := b.a.jcc(ccE)
	b.a.aluRI(false, aluCmp, r9, -1)
	m := b.a.jcc(ccE)
	b.a.movImm(rdx, 0)
	b.a.unary(false, unDiv, r9) // div r9d: r9 = 1<<32 divides by 0
	b.a.store(true, gmem(3), rax)
	b.a.patch32(z, b.a.pos())
	b.a.patch32(m, b.a.pos())
	b.end()
	expectRefusedHole(t, "test r9,r9 (64); cmp r9d,-1 (32); div r9d", b.tr(1), false)
}

// D: MUL gives rax and rdx one version: a test of rax proves rdx nonzero.
func TestHoleMulVersion(t *testing.T) {
	var b rb
	b.prologue(1)
	b.a.load(true, rax, gmem(1))
	b.a.load(true, r9, gmem(2))
	b.a.unary(true, unMul, r9) // rdx:rax = rax * r9 (both version k)
	b.a.testRR(true, rax, rax)
	b.a.movRR(true, rax, rdx) // rax = rdx: same version as the tested rax
	z := b.a.jcc(ccE)
	b.a.movRR(true, r10, rax)
	b.a.movImm(rdx, 0) // xor edx, edx
	b.a.unary(true, unDiv, r10)
	b.a.store(true, gmem(3), rax)
	b.a.patch32(z, b.a.pos())
	b.end()
	expectRefusedHole(t, "mul; test rax; mov r10, rdx; jz; div r10", b.tr(1), false)
}

// D2: IDIV whose RDX is the sign of the other half of a MUL.
func TestHoleMulVersionIdiv(t *testing.T) {
	var b rb
	b.prologue(1)
	b.a.load(true, rax, gmem(1))
	b.a.load(true, r9, gmem(2))
	b.a.load(true, r11, gmem(4))
	b.a.testRR(true, r11, r11)
	z := b.a.jcc(ccE)
	b.a.aluRI(true, aluCmp, r11, -1)
	m := b.a.jcc(ccE)
	b.a.unary(true, unMul, r9) // rax=A, rdx=B, both version k
	b.a.movRR(true, r10, rdx)
	b.a.cqo(true)             // rdx = sign(A)
	b.a.movRR(true, rax, r10) // rax = B (version k)
	b.a.unary(true, unIdiv, r11)
	b.a.store(true, gmem(3), rax)
	b.a.patch32(z, b.a.pos())
	b.a.patch32(m, b.a.pos())
	b.end()
	expectRefusedHole(t, "mul; mov r10,rdx; cqo; mov rax,r10; idiv r11", b.tr(1), false)
}

// E: MUL's two halves: the tag from rax's address, the set and the offset
// from rdx's: an 8-byte store at offset up to 0xfff+56 of the page.
func TestHoleMulVersionTLB(t *testing.T) {
	var b rb
	b.prologue(1)
	b.a.load(true, rax, gmem(1))
	b.a.load(true, r9, gmem(2))
	b.a.unary(true, unMul, r9)
	b.a.movRR(true, r11, rdx) // keep B
	b.tlb(true, 64, rax, r11, rdi)
	b.a.load(true, r10, gmem(3))
	b.a.store(true, memIdx(rdi, r8, 56), r10)
	b.end()
	expectRefusedHole(t, "tag of A, set/offset of B, store at +56", b.tr(1), false)
}

// F: SETcc into DH (no REX) changes the checked page in rdx.
func TestHoleSetccHighByte(t *testing.T) {
	var b rb
	b.prologue(1)
	b.a.load(true, rax, gmem(1))
	b.tlb(true, 8, rax, rax, rdx) // page in rdx
	b.a.movImm(rsi, 0)            // xor esi, esi: the verifier's "rsi known 0"
	b.a.byte1(0x0f, 0x94, 0xc6)   // sete dh (verifier reads: sete sil)
	b.a.load(true, r10, gmem(3))
	b.a.store(true, memIdx(rdx, r8, 0), r10)
	b.end()
	expectRefusedHole(t, "sete dh, then a store through rdx", b.tr(1), false)
}

// G: MOVZX eax, bh (no REX): rbx's bits 8-15 into a guest register.
func TestHoleMovzxHighByte(t *testing.T) {
	var b rb
	b.prologue(1)
	b.a.load(true, rdi, gmem(1))
	b.a.byte1(0x0f, 0xb6, 0xc7) // movzx eax, bh (verifier reads: movzx eax, dil)
	b.a.store(true, gmem(3), rax)
	b.a.leaRIP(rdx, 0) // rdx = a code address
	b.a.load(true, rsi, gmem(1))
	b.a.byte1(0x0f, 0xb6, 0xc6) // movzx eax, dh (verifier: sil)
	b.a.store(true, gmem(4), rax)
	b.end()
	expectRefusedHole(t, "movzx eax, bh / dh into guest registers", b.tr(1), false)
}

// H: MOV [m], dh (no REX): a byte of a host address into guest memory.
func TestHoleStoreHighByte(t *testing.T) {
	var b rb
	b.prologue(1)
	b.a.load(true, rax, gmem(1))
	b.tlbOff(true, 1, rax, rax, rdi, rcx) // page rdi, offset rcx (tag in rcx first, then offset)
	b.a.leaRIP(rdx, 0)                    // rdx = a code address
	b.a.byte1(0x88, 0x34, 0x0f)           // mov [rdi + rcx], dh (verifier reads: sil)
	b.end()
	expectRefusedHole(t, "mov [rdi+rcx], dh", b.tr(1), false)
}

func expectRefusedHole(t *testing.T, name string, tr translation, metered bool) {
	t.Helper()
	if err := x86Verify(0x401000, tr, 0, metered); err == nil {
		t.Errorf("%s: accepted", name)
	} else {
		t.Logf("%s: %v", name, err)
	}
}

// The floating-point instructions' rules: XMM registers hold guest
// values only once written in the block, and from guest values only;
// the floating-point stubs are called with their return address, give
// back no host value, and leave flags no guest value may take; MXCSR is
// the stubs' alone.
func TestX86VerifyRefusesFP(t *testing.T) {
	callFP := func(b *rb, s int) {
		p := b.a.leaRIP(rdx, 0)
		b.stub(s)
		b.a.patch32(p, b.a.pos())
		b.a.lfence()
	}
	// block: the guest's MXCSR loaded, then body.
	block := func(body func(b *rb)) translation {
		var b rb
		b.prologue(1)
		callFP(&b, stubFPLoad)
		body(&b)
		b.end()
		return b.tr(1)
	}
	bare := func(body func(b *rb)) translation {
		var b rb
		b.prologue(1)
		body(&b)
		b.end()
		return b.tr(1)
	}
	ok := block(func(b *rb) {
		b.a.load(true, rax, gmem(1))
		b.a.movqToX(true, 0, rax)
		b.a.movqToX(true, 1, rax)
		b.a.arithS(true, sseAdd, 0, 1)
		callFP(b, stubFPFlags)
		b.a.store(true, gmem(4), rax)
		b.a.movqFromX(true, rax, 0)
		b.a.store(true, gmem(3), rax)
	})
	if err := x86Verify(0x401000, ok, 0, false); err != nil {
		t.Fatalf("the well-formed block: %v", err)
	}
	for _, c := range []struct {
		name string
		tr   translation
	}{
		{"a read of an XMM register not written in the block", block(func(b *rb) {
			b.a.movqFromX(true, rax, 3)
			b.a.store(true, gmem(3), rax)
		})},
		{"a write of part of an XMM register not written (its rest the host's)", block(func(b *rb) {
			b.a.load(true, rax, gmem(1))
			b.a.cvtsi2s(true, true, 2, rax)
			b.a.movqFromX(true, rax, 2)
			b.a.store(true, gmem(3), rax)
		})},
		{"an XMM register written on one path only", block(func(b *rb) {
			b.a.load(true, rax, gmem(1))
			b.a.testRR(true, rax, rax)
			p := b.a.jcc(ccE)
			b.a.movqToX(true, 0, rax)
			b.a.patch32(p, b.a.pos())
			b.a.movqFromX(true, rax, 0)
			b.a.store(true, gmem(3), rax)
		})},
		{"a code address into an XMM register", block(func(b *rb) {
			b.a.leaRIP(rcx, 0)
			b.a.movqToX(true, 0, rcx)
			b.a.movqFromX(true, rax, 0)
			b.a.store(true, gmem(3), rax)
		})},
		{"the state pointer converted to floating point", block(func(b *rb) {
			b.a.load(true, rax, gmem(1))
			b.a.movqToX(true, 0, rax)
			b.a.cvtsi2s(true, true, 0, xS)
			b.a.movqFromX(true, rax, 0)
			b.a.store(true, gmem(3), rax)
		})},
		{"a conversion into a register blocks do not write", block(func(b *rb) {
			b.a.load(true, rax, gmem(1))
			b.a.movqToX(true, 0, rax)
			b.a.cvtts2si(true, true, rbp, 0)
		})},
		{"a floating-point stub without its return address", block(func(b *rb) {
			b.stub(stubFPSave)
		})},
		{"a floating-point stub returning through another register", block(func(b *rb) {
			p := b.a.leaRIP(rcx, 0)
			b.stub(stubFPSave)
			b.a.patch32(p, b.a.pos())
		})},
		{"a floating-point stub returning out of the block", block(func(b *rb) {
			b.a.leaRIP(rdx, 1<<20)
			b.stub(stubFPLoad)
		})},
		{"the stub's own rax into a guest register", block(func(b *rb) {
			callFP(b, stubFPSave)
			b.a.store(true, gmem(3), rax)
		})},
		{"the stub's flags into a guest value", block(func(b *rb) {
			b.a.load(true, rax, gmem(1))
			callFP(b, stubFPDone)
			b.a.movImmKeepFlags(rax, 0)
			b.a.setcc(ccE, rax)
			b.a.store(true, gmem(3), rax)
		})},
		{"LDMXCSR in a block", block(func(b *rb) {
			b.a.ldmxcsr(memOf(xS, 8*miscMXCSRTmp))
		})},
		{"STMXCSR in a block", block(func(b *rb) {
			b.a.stmxcsr(memOf(xS, 8*miscMXCSRTmp))
		})},
		{"a write of the kept MXCSR", block(func(b *rb) {
			b.a.load(true, rax, gmem(1))
			b.a.store(true, memOf(xS, 8*miscMXCSRSave), rax)
		})},
		{"an XMM register past XMM7", block(func(b *rb) {
			b.a.load(true, rax, gmem(1))
			b.a.movqToX(true, 9, rax)
		})},
		{"SSE before the guest's MXCSR is loaded", bare(func(b *rb) {
			b.a.load(true, rax, gmem(1))
			b.a.movqToX(true, 0, rax)
			b.a.arithS(true, sseDiv, 0, 0)
		})},
		{"SSE where only one path loaded the guest's MXCSR", bare(func(b *rb) {
			b.a.load(true, rax, gmem(1))
			b.a.testRR(true, rax, rax)
			p := b.a.jcc(ccE)
			callFP(b, stubFPLoad)
			b.a.patch32(p, b.a.pos())
			b.a.movqToX(true, 0, rax)
		})},
		{"a branch to a stub's JMP past its LEA (rdx a guest value)", block(func(b *rb) {
			b.a.load(true, rdx, gmem(1))
			j := b.a.jmp()
			p := b.a.leaRIP(rdx, 0)
			b.a.patch32(j, b.a.pos())
			b.stub(stubFPFlags)
			b.a.patch32(p, b.a.pos())
			b.a.lfence()
		})},
		{"a branch to a stub's JMP past its LEA (a loop without a charge)", block(func(b *rb) {
			l := b.a.pos()
			b.a.leaRIP(rdx, l)
			j := b.a.jmp()
			p := b.a.leaRIP(rdx, 0)
			b.a.patch32(j, b.a.pos())
			b.stub(stubFPSave)
			b.a.patch32(p, b.a.pos())
			b.a.lfence()
		})},
		{"a stub's return to other than an LFENCE", block(func(b *rb) {
			p := b.a.leaRIP(rdx, 0)
			b.stub(stubFPSave)
			b.a.patch32(p, b.a.pos())
			b.a.load(true, rax, gmem(1))
		})},
		{"a host value's bits as the flags of stubFPDone", block(func(b *rb) {
			callFP(b, stubFPSave)
			b.a.load(true, rax, memOf(xS, 8*miscVRegs))
			callFP(b, stubFPDone)
			callFP(b, stubFPFlags)
			b.a.store(true, gmem(3), rax)
		})},
		{"whether the guest's MXCSR is loaded into a guest register", block(func(b *rb) {
			b.a.load(true, rax, memOf(xS, 8*miscFPState))
			b.a.store(true, gmem(3), rax)
		})},
		{"whether the guest's MXCSR is loaded as a SETcc", block(func(b *rb) {
			b.a.load(true, rax, memOf(xS, 8*miscFPState))
			b.a.testRR(true, rax, rax)
			b.a.movImmKeepFlags(rcx, 0)
			b.a.setcc(ccE, rcx)
			b.a.store(true, gmem(3), rcx)
		})},
	} {
		expectRefusedHole(t, c.name, c.tr, false)
	}
}

// Blocks with FMA (where the host has none, as under emulation) are
// made and verified too.
func TestX86FMAVerifies(t *testing.T) {
	defer func(fma, sse41 bool) { x86FMA, x86SSE41 = fma, sse41 }(x86FMA, x86SSE41)
	x86FMA, x86SSE41 = true, true
	const pc = 0x401000
	for _, w := range []uint32{0x1f420820, 0x1f428820, 0x1f620820, 0x1f628820, 0x1f020820, 0x1f228820} {
		tr := x86TranslateUpTo(pc, []uint32{w}, ISAKwemu, false, nil)
		if tr.n != 1 {
			t.Fatalf("%#08x: not translated", w)
		}
		if err := x86Verify(pc, tr, len(tr.links), false); err != nil {
			t.Errorf("%#08x: %v", w, err)
		}
	}
}

// FMA and ROUNDSD fault on hosts without them: refused there.
func TestX86VerifyRefusesMissingFeatures(t *testing.T) {
	defer func(fma, sse41, aes, pclmul bool) {
		x86FMA, x86SSE41, x86AES, x86PCLMUL = fma, sse41, aes, pclmul
	}(x86FMA, x86SSE41, x86AES, x86PCLMUL)
	for _, c := range []struct {
		name string
		emit func(a *xasm)
	}{
		{"VFMADD231SD without FMA", func(a *xasm) { a.fma231(true, fmaAdd, 0, 1, 2) }},
		{"ROUNDSD without SSE4.1", func(a *xasm) { a.rounds(true, 0, 1, 3) }},
		{"AESENCLAST without AES-NI", func(a *xasm) { a.p38(aesENCLAST, 0, 2) }},
		{"AESIMC without AES-NI", func(a *xasm) { a.p38(aesIMC, 0, 1) }},
		{"PCLMULQDQ without PCLMULQDQ", func(a *xasm) { a.pclmulqdq(0, 1, 0x11) }},
	} {
		var a xasm
		c.emit(&a)
		x86FMA, x86SSE41, x86AES, x86PCLMUL = true, true, true, true
		if _, ok := decodeX86(a.b, 0); !ok {
			t.Fatalf("%s: undecodable with the feature", c.name)
		}
		x86FMA, x86SSE41, x86AES, x86PCLMUL = false, false, false, false
		if _, ok := decodeX86(a.b, 0); ok {
			t.Errorf("%s: decoded", c.name)
		}
	}
}

// The AdvSIMD forms: 16-byte moves of XMM registers to and from the
// guest's V registers only, of written registers only; integer SSE needs
// no MXCSR of the guest's.
func TestX86VerifyRefusesAdvSIMD(t *testing.T) {
	block := func(body func(b *rb)) translation {
		var b rb
		b.prologue(1)
		b.a.load(true, r9, memOf(xS, 8*miscVRegs))
		body(&b)
		b.end()
		return b.tr(1)
	}
	ok := block(func(b *rb) {
		b.a.movdquLoad(0, vlo(1))
		b.a.movdquLoad(1, vlo(2))
		b.a.p(pADDB, 0, 1)
		b.a.pmovmskb(rax, 0)
		b.a.store(true, gmem(3), rax)
		b.a.movdquStore(vlo(3), 0)
		b.a.load(true, rax, gmem(1))
		b.testAligned(rax, 15)
		b.tlb(true, 16, rax, rax, rdi)
		b.a.movdquStore(memIdx(rdi, r8, 0), 0)
		b.a.movdqaLoad(1, memIdx(rdi, r8, 0))
		b.a.movdquStore(vlo(4), 1)
	})
	if err := x86Verify(0x401000, ok, 0, false); err != nil {
		t.Fatalf("the well-formed block: %v", err)
	}
	for _, c := range []struct {
		name string
		tr   translation
	}{
		{"a load of the state into an XMM register", block(func(b *rb) {
			b.a.movdquLoad(0, memOf(xS, 8*miscVRegs))
			b.a.movdquStore(vlo(3), 0)
		})},
		{"a store of an XMM register into the state", block(func(b *rb) {
			b.a.movdquLoad(0, vlo(1))
			b.a.movdquStore(memOf(xS, 8*miscVRegs), 0)
		})},
		{"a store of an XMM register to unchecked memory", block(func(b *rb) {
			b.a.load(true, rax, gmem(1))
			b.a.movdquLoad(0, vlo(1))
			b.a.movdquStore(memOf(rax, 0), 0)
		})},
		{"a store of an XMM register through the TLB's read half", block(func(b *rb) {
			b.a.load(true, rax, gmem(1))
			b.a.movdquLoad(0, vlo(1))
			b.testAligned(rax, 15)
			b.tlb(false, 16, rax, rax, rdi)
			b.a.movdqaStore(memIdx(rdi, r8, 0), 0)
		})},
		{"a load of 16 bytes into an XMM register of a page looked at for 8", block(func(b *rb) {
			b.a.load(true, rax, gmem(1))
			b.testAligned(rax, 15)
			b.tlb(true, 8, rax, rax, rdi)
			b.a.movdqaLoad(0, memIdx(rdi, r8, 0))
			b.a.movdquStore(vlo(3), 0)
		})},
		{"MOVDQA of an address not tested aligned", block(func(b *rb) {
			b.a.load(true, rax, gmem(1))
			b.tlb(true, 16, rax, rax, rdi)
			b.a.movdqaLoad(0, memIdx(rdi, r8, 0))
			b.a.movdquStore(vlo(3), 0)
		})},
		{"MOVDQA of the V registers", block(func(b *rb) {
			b.a.movdqaLoad(0, vlo(1))
			b.a.movdquStore(vlo(3), 0)
		})},
		{"MOVDQA of an address tested for 8 bytes", block(func(b *rb) {
			b.a.load(true, rax, gmem(1))
			b.testAligned(rax, 7)
			b.tlb(true, 16, rax, rax, rdi)
			b.a.movdqaLoad(0, memIdx(rdi, r8, 0))
			b.a.movdquStore(vlo(3), 0)
		})},
		{"MOVDQA of another address than the one tested", block(func(b *rb) {
			b.a.load(true, rax, gmem(2))
			b.testAligned(rax, 15)
			b.a.load(true, rax, gmem(1))
			b.tlb(true, 16, rax, rax, rdi)
			b.a.movdqaLoad(0, memIdx(rdi, r8, 0))
			b.a.movdquStore(vlo(3), 0)
		})},
		{"a load past the V registers", block(func(b *rb) {
			b.a.movdquLoad(0, memOf(r9, 512))
			b.a.movdquStore(vlo(3), 0)
		})},
		{"a store of an XMM register not written", block(func(b *rb) {
			b.a.movdquStore(vlo(3), 5)
		})},
		{"a copy of an XMM register not written", block(func(b *rb) {
			b.a.movdqa(0, 6)
			b.a.movdquStore(vlo(3), 0)
		})},
		{"PMOVMSKB into a register blocks do not write", block(func(b *rb) {
			b.a.movdquLoad(0, vlo(1))
			b.a.pmovmskb(rbp, 0)
		})},
	} {
		expectRefusedHole(t, c.name, c.tr, false)
	}
}

// I: a displacement near 2^31, whose end wrapped negative in 32-bit
// arithmetic: an access far past the checked page, or the V registers.
func TestHoleDisplacementWrap(t *testing.T) {
	var b rb
	b.prologue(1)
	b.a.load(true, rax, gmem(1))
	b.tlb(true, 8, rax, rax, rdx)
	b.a.load(true, r10, gmem(3))
	b.a.store(true, memIdx(rdx, r8, 0x7ffffffc), r10)
	b.end()
	expectRefusedHole(t, "a store at [page + offset + 0x7ffffffc] after an 8-byte check", b.tr(1), false)

	for _, store := range []bool{false, true} {
		var b rb
		b.prologue(1)
		b.a.load(true, r9, memOf(xS, 8*miscVRegs))
		b.a.movdquLoad(0, vlo(1))
		if store {
			b.a.movdquStore(memOf(r9, 0x7ffffff8), 0)
		} else {
			b.a.movdquLoad(1, memOf(r9, 0x7ffffff8))
			b.a.movdquStore(vlo(2), 1)
		}
		b.end()
		expectRefusedHole(t, "a 16-byte access at [V registers + 0x7ffffff8]", b.tr(1), false)
		var c rb
		c.prologue(1)
		c.a.load(true, r9, memOf(xS, 8*miscVRegs))
		c.a.load(true, rax, gmem(1))
		c.a.store(true, memOf(r9, 0x7ffffffc), rax)
		c.end()
		expectRefusedHole(t, "an 8-byte store at [V registers + 0x7ffffffc]", c.tr(1), false)
	}
}

// PCLMULQDQ: of the low or high halves only (immediates 0x00, 0x11), on
// XMM registers, and no MXCSR of the guest's.
func TestX86DecodePCLMULQDQ(t *testing.T) {
	defer func(v bool) { x86PCLMUL = v }(x86PCLMUL)
	x86PCLMUL = true
	for imm, want := range map[byte]bool{0x00: true, 0x11: true, 0x01: false, 0x10: false, 0x0b: false} {
		var a xasm
		a.pclmulqdq(0, 1, imm)
		i, ok := decodeX86(a.b, 0)
		if ok != want {
			t.Errorf("PCLMULQDQ imm %#x: decoded %v", imm, ok)
		}
		if ok && (i.mxcsr || i.xwrite != 1 || i.xread != 3) {
			t.Errorf("PCLMULQDQ imm %#x: %+v", imm, i)
		}
	}
}
