package translate

// The amd64 translator's floating-point operations that SSE has no form
// of, as kwemu computes them (its fparith.zig): the fused reciprocal
// steps (FRECPS, FRSQRTS, on FMA), the estimates (FRECPE, FRSQRTE) and
// FRECPX in general registers, FCVTXN (rounding to odd: toward zero, the
// lowest bit set where inexact), and the conversions to and from half
// precision in general registers, exactly (every rounding of FPCR, FZ,
// DN and AHP). Each takes its operands' bits in r10 (r11), FPCR in rsi,
// and leaves its result in rax.

// The flags of FPSR, and of MXCSR's.
const (
	fpsrDZC = 1 << 1
	fpsrOFC = 1 << 2
	fpsrUFC = 1 << 3
	mxPEUE  = mxPE | mxUE
)

// halfFormat is half precision's fpFormat.
var halfFormat = fpFormat{false, 1 << 15, 0x7c00 << 1, 0x0400 << 1, 9, 0x7e00, 0x3c00, 0x3800 << 1}

// Fields of a format: fraction bits, exponent bias, the exponent field's
// largest value.
func (f fpFormat) mb() uint8 {
	switch {
	case f.double:
		return 52
	case f.sign == 1<<15:
		return 10
	}
	return 23
}
func (f fpFormat) bias() int64   { return int64(1)<<(f.signBit()-f.mb()-1) - 1 }
func (f fpFormat) emaxf() uint64 { return uint64(1)<<(f.signBit()-f.mb()) - 1 }

// processNaN puts FPProcessNaN of NaN r in rax: IOC for a signalling
// one. Uses rcx, rdx.
func (b *xbuilder) processNaN(f fpFormat, r xreg) {
	a := &b.a
	a.btRI(r, f.qbit)
	quiet := a.jcc(ccB)
	b.fpOrFPSR(fpsrIOC)
	a.patch32(quiet, a.pos())
	b.nanOf(f, []xreg{r})
}

// isNaN jumps (the returned jump) where r is a NaN. Uses rax, rcx.
func (b *xbuilder) jNaN(f fpFormat, r xreg) int {
	b.mag2(f, rax, r)
	b.cmpConst(f, rax, f.inf2, rcx)
	return b.a.jcc(ccA)
}

// fpStep computes FRECPS (2 - ab) or, rsqrt, FRSQRTS ((3 - ab) / 2) of
// r10 and r11, fused: infinity times zero is 2 (1.5) with no flag.
func (b *xbuilder) fpStep(f fpFormat, rsqrt bool) {
	a := &b.a
	b.negate(f, r10, rcx)
	var start int
	b.fzTest(func(b *xbuilder) {
		b.flushIn(f, r10)
		b.flushIn(f, r11)
		b.jmpTo(start)
	})
	start = a.pos()
	one := f.one
	unit := uint64(1) << f.mb()
	two, oneHalf := one+unit, one|uint64(1)<<f.qbit
	three := two | uint64(1)<<f.qbit
	addend := two
	if rsqrt {
		addend = oneHalf
	}
	var done, nan []int
	nan = append(nan, b.jNaN(f, r10), b.jNaN(f, r11))
	// Infinity times zero; infinity (FRSQRTS, whose halving would not
	// keep it).
	var special []int
	for _, p := range [][2]xreg{{r10, r11}, {r11, r10}} {
		b.mag2(f, rax, p[0])
		b.cmpConst(f, rax, f.inf2, rcx)
		next := a.jcc(ccNE)
		b.mag2(f, rax, p[1])
		special = append(special, a.jcc(ccE))
		if rsqrt {
			a.movRR(true, rax, r10)
			a.aluRR(true, aluXor, rax, r11)
			b.signOnly(f, rax)
			a.movImm(rcx, f.inf2>>1)
			a.aluRR(true, aluOr, rax, rcx)
			done = append(done, a.jmp())
		}
		a.patch32(next, a.pos())
	}
	var bothTiny int
	if rsqrt {
		// 1.5 + x (y / 2), halving an operand with an exponent field of 2
		// or more (exact); of two below that, (3 + xy) / 2, the product far
		// below 1.
		var halved []int
		for _, r := range []xreg{r11, r10} {
			a.movRR(true, rax, r)
			a.shiftRI(true, shShr, rax, f.mb())
			a.movImm(rcx, f.emaxf())
			a.aluRR(true, aluAnd, rax, rcx)
			a.aluRI(true, aluCmp, rax, 2)
			low := a.jcc(ccB)
			a.movImm(rcx, unit)
			a.aluRR(true, aluSub, r, rcx)
			halved = append(halved, a.jmp())
			a.patch32(low, a.pos())
		}
		a.movImm(r8, three)
		bothTiny = a.jmp()
		for _, p := range halved {
			a.patch32(p, a.pos())
		}
	}
	for _, p := range nan {
		a.patch32(p, a.pos())
	}
	a.movImm(r8, addend)
	if rsqrt {
		a.patch32(bothTiny, a.pos())
	}
	b.fpRounded(fpSem{op: fpMulAdd, double: f.double})
	if rsqrt {
		// Of 3 + xy (in [2, 4)): halved.
		a.movImm(rcx, three)
		a.aluRR(true, aluCmp, r8, rcx)
		whole := a.jcc(ccNE)
		a.movImm(rcx, unit)
		a.aluRR(true, aluSub, rax, rcx)
		a.patch32(whole, a.pos())
	}
	done = append(done, a.jmp())
	for _, p := range special {
		a.patch32(p, a.pos())
	}
	a.movImm(rax, addend)
	for _, p := range done {
		a.patch32(p, a.pos())
	}
}

// roundUp adds one to q (r8) where the rounding of FPCR (rsi) takes the
// value of sign r11 with remainder rem (r10) of half (rax) away from it:
// kwemu's roundUp. Uses rcx.
func (b *xbuilder) roundUp() {
	a := &b.a
	a.movRR(false, rcx, rsi)
	a.shiftRI(false, shShr, rcx, 22)
	a.aluRI(false, aluAnd, rcx, 3)
	var up, no []int
	notRN := a.jcc(ccNE)
	a.aluRR(true, aluCmp, r10, rax)
	up = append(up, a.jcc(ccA))
	no = append(no, a.jcc(ccNE))
	a.btRI(r8, 0)
	up = append(up, a.jcc(ccB))
	no = append(no, a.jmp())
	a.patch32(notRN, a.pos())
	// RP: a positive value; RM: a negative one; RZ: none.
	a.aluRI(false, aluCmp, rcx, 3)
	no = append(no, a.jcc(ccE))
	a.aluRI(false, aluCmp, rcx, 1)
	rm := a.jcc(ccNE)
	a.testRR(true, r11, r11)
	no = append(no, a.jcc(ccNE))
	anyRem := a.jmp()
	a.patch32(rm, a.pos())
	a.testRR(true, r11, r11)
	no = append(no, a.jcc(ccE))
	a.patch32(anyRem, a.pos())
	a.testRR(true, r10, r10)
	no = append(no, a.jcc(ccE))
	for _, p := range up {
		a.patch32(p, a.pos())
	}
	a.aluRI(true, aluAdd, r8, 1)
	for _, p := range no {
		a.patch32(p, a.pos())
	}
}

// orFPSR ORs the flags in r (FPSR's bits) into FPSR. Uses rcx.
func (b *xbuilder) orFPSR(r xreg) {
	a := &b.a
	a.load(false, rcx, fpsrMem())
	a.aluRR(false, aluOr, rcx, r)
	a.store(false, fpsrMem(), rcx)
}

// toHalf converts r10, of format from, to half precision in rax
// (kwemu's convert to u16: FPCR's rounding, AHP's alternative format,
// DN; the operand flushed under FZ, the result never). Uses rcx, rdx,
// rdi, r8, r10, r11.
func (b *xbuilder) toHalf(from fpFormat) {
	a := &b.a
	var start int
	b.fzTest(func(b *xbuilder) {
		b.flushIn(from, r10)
		b.jmpTo(start)
	})
	start = a.pos()
	mbF := from.mb()
	a.movImm(rdx, 0) // FPSR's flags
	a.movRR(true, r11, r10)
	a.shiftRI(true, shShr, r11, from.signBit())
	a.shiftRI(true, shShl, r11, 15)
	b.mag2(from, rax, r10)
	b.cmpConst(from, rax, from.inf2, rcx)
	nan := a.jcc(ccA)
	inf := a.jcc(ccE)
	a.testRR(true, rax, rax)
	zero := a.jcc(ccE)
	var done []int
	// m: the value's bits normalized to [2^62, 2^63) (r8); rdi: its
	// exponent, biased for half.
	a.movRR(true, rdi, r10)
	a.shiftRI(true, shShr, rdi, mbF)
	a.movImm(rcx, from.emaxf())
	a.aluRR(true, aluAnd, rdi, rcx)
	a.movImm(rcx, ones(uint32(mbF)))
	a.movRR(true, r8, r10)
	a.aluRR(true, aluAnd, r8, rcx)
	a.testRR(true, rdi, rdi)
	normal := a.jcc(ccNE)
	// Denormal: e = p + 1 - bias - mb, m = frac << (62 - p).
	a.movImm(rcx, 0)
	a.bsr(true, rcx, r8)
	a.lea(rdi, mem{base: rcx, index: rsp, scale: 1, disp: int32(1 - from.bias() - int64(mbF) + 15)})
	a.movImm(rax, 62)
	a.aluRR(true, aluSub, rax, rcx)
	a.movRR(true, rcx, rax)
	a.shiftRCL(true, shShl, r8)
	unpacked := a.jmp()
	a.patch32(normal, a.pos())
	a.movImm(rcx, uint64(1)<<mbF)
	a.aluRR(true, aluOr, r8, rcx)
	a.shiftRI(true, shShl, r8, 62-mbF)
	a.aluRI(true, aluAdd, rdi, int32(15-from.bias()))
	a.patch32(unpacked, a.pos())
	const rmask, rhalf = 1<<52 - 1, 1 << 51
	a.aluRI(true, aluCmp, rdi, 1)
	tiny := a.jcc(ccL)
	// q = m >> 52 (11 bits), rounded; a carry out moves the exponent.
	a.movImm(rcx, rmask)
	a.movRR(true, r10, r8)
	a.aluRR(true, aluAnd, r10, rcx)
	a.shiftRI(true, shShr, r8, 52)
	a.movImm(rax, rhalf)
	b.roundUp()
	a.btRI(r8, 11)
	noCarry := a.jcc(ccAE)
	a.shiftRI(true, shShr, r8, 1)
	a.aluRI(true, aluAdd, rdi, 1)
	a.patch32(noCarry, a.pos())
	a.btRI(rsi, 26) // AHP
	ieee := a.jcc(ccAE)
	a.aluRI(true, aluCmp, rdi, 31)
	inRange := a.jcc(ccLE)
	a.aluRI(false, aluOr, rdx, fpsrIOC)
	a.movRR(true, rax, r11)
	a.aluRI(false, aluOr, rax, 0x7fff)
	done = append(done, a.jmp())
	a.patch32(ieee, a.pos())
	a.aluRI(true, aluCmp, rdi, 31)
	inRange2 := a.jcc(ccL)
	// Overflow: infinity, or the largest number where the rounding goes
	// toward zero from it.
	a.aluRI(false, aluOr, rdx, fpsrOFC|fpsrIXC)
	b.overflowTo(halfFormat, r11)
	done = append(done, a.jmp())
	a.patch32(inRange, a.pos())
	a.patch32(inRange2, a.pos())
	a.testRR(true, r10, r10)
	exact := a.jcc(ccE)
	a.aluRI(false, aluOr, rdx, fpsrIXC)
	a.patch32(exact, a.pos())
	a.movRR(true, rax, rdi)
	a.shiftRI(true, shShl, rax, 10)
	a.aluRI(true, aluAnd, r8, 0x3ff)
	a.aluRR(true, aluOr, rax, r8)
	a.aluRR(true, aluOr, rax, r11)
	done = append(done, a.jmp())
	// Below the normals: m shifted right by 1 - e, its lost bits sticky.
	a.patch32(tiny, a.pos())
	a.movImm(rcx, 1)
	a.aluRR(true, aluSub, rcx, rdi)
	a.aluRI(true, aluCmp, rcx, 64)
	far := a.jcc(ccAE)
	a.movRR(true, rax, r8)
	a.shiftRCL(true, shShr, r8)
	a.unary(true, unNeg, rcx)
	a.aluRI(true, aluAdd, rcx, 64)
	a.shiftRCL(true, shShl, rax)
	a.testRR(true, rax, rax)
	jammed := a.jcc(ccE)
	a.aluRI(true, aluOr, r8, 1)
	a.patch32(jammed, a.pos())
	nearDone := a.jmp()
	a.patch32(far, a.pos())
	a.movImm(r8, 1)
	a.patch32(nearDone, a.pos())
	a.movImm(rcx, rmask)
	a.movRR(true, r10, r8)
	a.aluRR(true, aluAnd, r10, rcx)
	a.shiftRI(true, shShr, r8, 52)
	a.testRR(true, r10, r10)
	exact2 := a.jcc(ccE)
	a.aluRI(false, aluOr, rdx, fpsrUFC|fpsrIXC)
	a.patch32(exact2, a.pos())
	a.movImm(rax, rhalf)
	b.roundUp()
	a.movRR(true, rax, r8)
	a.aluRR(true, aluOr, rax, r11)
	done = append(done, a.jmp())
	// A NaN: under AHP a zero (IOC); else quieted (IOC if signalling), its
	// fraction's top, or the default NaN.
	a.patch32(nan, a.pos())
	a.btRI(rsi, 26)
	notAHP := a.jcc(ccAE)
	a.aluRI(false, aluOr, rdx, fpsrIOC)
	a.movRR(true, rax, r11)
	done = append(done, a.jmp())
	a.patch32(notAHP, a.pos())
	a.btRI(r10, from.qbit)
	quiet := a.jcc(ccB)
	a.aluRI(false, aluOr, rdx, fpsrIOC)
	a.patch32(quiet, a.pos())
	a.movImm(rax, 0x7e00)
	a.btRI(rsi, fpcrDN)
	done = append(done, a.jcc(ccB))
	a.movImm(rcx, uint64(1)<<from.qbit-1)
	a.movRR(true, rax, r10)
	a.aluRR(true, aluAnd, rax, rcx)
	a.shiftRI(true, shShr, rax, mbF-10)
	a.aluRI(false, aluOr, rax, 0x7e00)
	a.aluRR(true, aluOr, rax, r11)
	done = append(done, a.jmp())
	// Infinity: under AHP the largest (IOC).
	a.patch32(inf, a.pos())
	a.movRR(true, rax, r11)
	a.aluRI(false, aluOr, rax, 0x7c00)
	a.btRI(rsi, 26)
	done = append(done, a.jcc(ccAE))
	a.aluRI(false, aluOr, rdx, fpsrIOC)
	a.aluRI(false, aluOr, rax, 0x7fff)
	done = append(done, a.jmp())
	a.patch32(zero, a.pos())
	a.movRR(true, rax, r11)
	for _, p := range done {
		a.patch32(p, a.pos())
	}
	a.testRR(true, rdx, rdx)
	noFlags := a.jcc(ccE)
	b.orFPSR(rdx)
	a.patch32(noFlags, a.pos())
}

// overflowTo puts in rax the result of an overflow of sign r (the
// format's sign bit or 0) in format f: infinity, or the largest number
// where FPCR's rounding (rsi) goes toward zero from it. Uses rcx.
func (b *xbuilder) overflowTo(f fpFormat, r xreg) {
	a := &b.a
	inf := f.inf2 >> 1
	a.movImm(rax, inf-1)
	a.movRR(false, rcx, rsi)
	a.shiftRI(false, shShr, rcx, 22)
	a.aluRI(false, aluAnd, rcx, 3)
	var toInf, keep []int
	toInf = append(toInf, a.jcc(ccE)) // RN
	a.aluRI(false, aluCmp, rcx, 3)
	keep = append(keep, a.jcc(ccE)) // RZ
	a.aluRI(false, aluCmp, rcx, 1)
	rm := a.jcc(ccNE)
	a.testRR(true, r, r) // RP: positive
	toInf = append(toInf, a.jcc(ccE))
	keep = append(keep, a.jmp())
	a.patch32(rm, a.pos())
	a.testRR(true, r, r) // RM: negative
	toInf = append(toInf, a.jcc(ccNE))
	keep = append(keep, a.jmp())
	for _, p := range toInf {
		a.patch32(p, a.pos())
	}
	a.movImm(rax, inf)
	for _, p := range keep {
		a.patch32(p, a.pos())
	}
	a.aluRR(true, aluOr, rax, r)
}

// fromHalf converts half-precision r10 to format to in rax, exactly
// (kwemu's convert from u16: under AHP exponent 31 is a number's; a NaN
// quieted, IOC if signalling, or the default NaN under DN). Uses rcx,
// rdi, r8, r11.
func (b *xbuilder) fromHalf(to fpFormat) {
	a := &b.a
	mb := to.mb()
	a.movRR(true, r11, r10)
	a.shiftRI(true, shShr, r11, 15)
	a.shiftRI(true, shShl, r11, to.signBit())
	a.movRR(true, rdi, r10)
	a.shiftRI(true, shShr, rdi, 10)
	a.aluRI(true, aluAnd, rdi, 31)
	a.movRR(true, r8, r10)
	a.aluRI(true, aluAnd, r8, 0x3ff)
	var done []int
	a.btRI(rsi, 26) // AHP: no infinity or NaN
	numbers := a.jcc(ccB)
	a.aluRI(true, aluCmp, rdi, 31)
	notSpecial := a.jcc(ccNE)
	a.movImm(rax, to.inf2>>1)
	a.aluRR(true, aluOr, rax, r11)
	a.testRR(true, r8, r8)
	done = append(done, a.jcc(ccE)) // infinity
	a.btRI(r8, 9)
	quiet := a.jcc(ccB)
	b.fpOrFPSR(fpsrIOC)
	a.patch32(quiet, a.pos())
	a.movImm(rax, to.defaultNaN)
	a.btRI(rsi, fpcrDN)
	done = append(done, a.jcc(ccB))
	a.aluRI(true, aluAnd, r8, 0x1ff)
	a.shiftRI(true, shShl, r8, mb-10)
	a.aluRR(true, aluOr, rax, r8)
	a.aluRR(true, aluOr, rax, r11)
	done = append(done, a.jmp())
	a.patch32(numbers, a.pos())
	a.patch32(notSpecial, a.pos())
	a.testRR(true, rdi, rdi)
	normal := a.jcc(ccNE)
	a.movRR(true, rax, r11)
	a.testRR(true, r8, r8)
	done = append(done, a.jcc(ccE)) // zero
	// Denormal: 2^(p-24) times 1.f, p the top bit's place.
	a.movImm(rcx, 0)
	a.bsr(true, rcx, r8)
	a.lea(rdi, mem{base: rcx, index: rsp, scale: 1, disp: int32(to.bias() - 24)})
	a.movImm(rax, uint64(mb))
	a.aluRR(true, aluSub, rax, rcx)
	a.movRR(true, rcx, rax)
	a.shiftRCL(true, shShl, r8)
	a.movImm(rcx, ones(uint32(mb)))
	a.aluRR(true, aluAnd, r8, rcx)
	packed := a.jmp()
	a.patch32(normal, a.pos())
	a.aluRI(true, aluAdd, rdi, int32(to.bias()-15))
	a.shiftRI(true, shShl, r8, mb-10)
	a.patch32(packed, a.pos())
	a.movRR(true, rax, rdi)
	a.shiftRI(true, shShl, rax, mb)
	a.aluRR(true, aluOr, rax, r8)
	a.aluRR(true, aluOr, rax, r11)
	for _, p := range done {
		a.patch32(p, a.pos())
	}
}

// cvtxn converts double r10 to a single in rax rounding to odd (FCVTXN):
// toward zero, the lowest bit set where inexact; a result below the
// normals under FZ a zero of its sign, with UFC alone.
func (b *xbuilder) cvtxn() {
	a := &b.a
	d, sg := formatOf(true), formatOf(false)
	var start int
	b.fzTest(func(b *xbuilder) {
		b.flushIn(d, r10)
		b.jmpTo(start)
	})
	start = a.pos()
	nan := b.jNaN(d, r10)
	b.callFP(stubFPSave)
	b.callFP(stubFPRoundZero)
	b.toX(d, 0, r10)
	a.arithS(true, sseCvt, 0, 0)
	b.callFP(stubFPFlags)
	a.movRR(false, rdi, rax)
	b.fromX(sg, r11, 0)
	// Tiny (below the normals, not 0 unless inexact), under FZ.
	a.btRI(rsi, fpcrFZ)
	noFZ := a.jcc(ccAE)
	b.mag2(sg, rax, r11)
	b.cmpConst(sg, rax, sg.min2, rcx)
	notTiny := a.jcc(ccAE)
	a.testRR(true, rax, rax)
	nonzero := a.jcc(ccNE)
	a.testRI(false, rdi, mxPE)
	notTiny2 := a.jcc(ccE)
	a.patch32(nonzero, a.pos())
	b.signOnly(sg, r11)
	a.movImm(rdi, mxUE)
	flagsDone := a.jmp()
	a.patch32(noFZ, a.pos())
	a.patch32(notTiny, a.pos())
	a.patch32(notTiny2, a.pos())
	a.testRI(false, rdi, mxPE)
	exact := a.jcc(ccE)
	a.aluRI(false, aluOr, r11, 1)
	a.patch32(exact, a.pos())
	a.patch32(flagsDone, a.pos())
	a.movRR(false, rax, rdi)
	b.callFP(stubFPDone)
	a.movRR(true, rax, r11)
	done := a.jmp()
	a.patch32(nan, a.pos())
	a.btRI(r10, d.qbit)
	quiet := a.jcc(ccB)
	b.fpOrFPSR(fpsrIOC)
	a.patch32(quiet, a.pos())
	b.fpRoundedNaN(fpSem{op: fpCvt, double: true})
	a.patch32(done, a.pos())
}

// recipEstimate computes FRECPE of r10 (kwemu's recipEstimate) into rax.
// Uses rcx, rdx, rdi, r8, r11.
func (b *xbuilder) recipEstimate(f fpFormat) {
	a := &b.a
	var start int
	b.fzTest(func(b *xbuilder) {
		b.flushIn(f, r10)
		b.jmpTo(start)
	})
	start = a.pos()
	mb := f.mb()
	bias := f.bias()
	var done []int
	a.movRR(true, r11, r10)
	b.signOnly(f, r11)
	nan := b.jNaN(f, r10)
	b.mag2(f, rax, r10)
	b.cmpConst(f, rax, f.inf2, rcx)
	inf := a.jcc(ccE)
	a.testRR(true, rax, rax)
	zero := a.jcc(ccE)
	// rdi = the exponent field, r8 = the fraction of 52 bits.
	a.movRR(true, rdi, r10)
	a.shiftRI(true, shShr, rdi, mb)
	a.movImm(rcx, f.emaxf())
	a.aluRR(true, aluAnd, rdi, rcx)
	a.movRR(true, r8, r10)
	a.movImm(rcx, ones(uint32(mb)))
	a.aluRR(true, aluAnd, r8, rcx)
	a.shiftRI(true, shShl, r8, 52-mb)
	// Below 2^(emin-2): overflows.
	a.testRR(true, rdi, rdi)
	notTiny := a.jcc(ccNE)
	a.btRI(r8, 51)
	notTiny2 := a.jcc(ccB)
	a.btRI(r8, 50)
	notTiny3 := a.jcc(ccB)
	b.fpOrFPSR(fpsrOFC | fpsrIXC)
	b.overflowTo(f, r11)
	done = append(done, a.jmp())
	a.patch32(notTiny, a.pos())
	a.patch32(notTiny2, a.pos())
	a.patch32(notTiny3, a.pos())
	// Under FZ, a result that would be denormal is a zero (UFC).
	a.btRI(rsi, fpcrFZ)
	noFZ := a.jcc(ccAE)
	a.aluRI(true, aluCmp, rdi, int32(2*bias-1))
	noFZ2 := a.jcc(ccL)
	b.fpOrFPSR(fpsrUFC)
	a.movRR(true, rax, r11)
	done = append(done, a.jmp())
	a.patch32(noFZ, a.pos())
	a.patch32(noFZ2, a.pos())
	const fmask = 1<<52 - 1
	a.testRR(true, rdi, rdi)
	normal := a.jcc(ccNE)
	a.btRI(r8, 51)
	one := a.jcc(ccB)
	a.movImm(rdi, ^uint64(0)) // -1
	a.shiftRI(true, shShl, r8, 2)
	masked := a.jmp()
	a.patch32(one, a.pos())
	a.shiftRI(true, shShl, r8, 1)
	a.patch32(masked, a.pos())
	a.movImm(rcx, fmask)
	a.aluRR(true, aluAnd, r8, rcx)
	a.patch32(normal, a.pos())
	a.movRR(true, rax, r8)
	a.shiftRI(true, shShr, rax, 44)
	a.aluRI(false, aluOr, rax, 256)
	b.recipEstimateInt()
	// rexp = 2 bias - 1 - ex (rdi); rf = est<7:0> << 44 (r8).
	a.movRR(true, r8, rax)
	a.aluRI(true, aluAnd, r8, 0xff)
	a.shiftRI(true, shShl, r8, 44)
	a.movImm(rax, uint64(2*bias-1))
	a.aluRR(true, aluSub, rax, rdi)
	a.movRR(true, rdi, rax)
	a.aluRI(true, aluCmp, rdi, 0)
	pos := a.jcc(ccG)
	zeroExp := a.jcc(ccE)
	// rexp -1: 1 << 50 | rf >> 2, rexp 0.
	a.shiftRI(true, shShr, r8, 2)
	a.movImm(rcx, 1<<50)
	a.aluRR(true, aluOr, r8, rcx)
	a.movImm(rdi, 0)
	packed := a.jmp()
	a.patch32(zeroExp, a.pos())
	a.shiftRI(true, shShr, r8, 1)
	a.movImm(rcx, 1<<51)
	a.aluRR(true, aluOr, r8, rcx)
	a.patch32(pos, a.pos())
	a.patch32(packed, a.pos())
	a.shiftRI(true, shShr, r8, 52-mb)
	a.movRR(true, rax, rdi)
	a.shiftRI(true, shShl, rax, mb)
	a.aluRR(true, aluOr, rax, r8)
	a.aluRR(true, aluOr, rax, r11)
	done = append(done, a.jmp())
	a.patch32(inf, a.pos())
	a.movRR(true, rax, r11)
	done = append(done, a.jmp())
	a.patch32(zero, a.pos())
	b.fpOrFPSR(fpsrDZC)
	a.movImm(rax, f.inf2>>1)
	a.aluRR(true, aluOr, rax, r11)
	done = append(done, a.jmp())
	a.patch32(nan, a.pos())
	b.processNaN(f, r10)
	for _, p := range done {
		a.patch32(p, a.pos())
	}
}

// rsqrtEstimate computes FRSQRTE of r10 (kwemu's rsqrtEstimate) into
// rax. Uses rcx, rdx, rsi (FPCR's: read first), rdi, r8, r11.
func (b *xbuilder) rsqrtEstimate(f fpFormat) {
	a := &b.a
	var start int
	b.fzTest(func(b *xbuilder) {
		b.flushIn(f, r10)
		b.jmpTo(start)
	})
	start = a.pos()
	mb := f.mb()
	bias := f.bias()
	var done []int
	nan := b.jNaN(f, r10)
	b.mag2(f, rax, r10)
	a.testRR(true, rax, rax)
	zero := a.jcc(ccE)
	a.btRI(r10, f.signBit())
	negative := a.jcc(ccB)
	b.cmpConst(f, rax, f.inf2, rcx)
	inf := a.jcc(ccE)
	a.movRR(true, r8, r10)
	a.shiftRI(true, shShr, r8, mb)
	a.movImm(rcx, f.emaxf())
	a.aluRR(true, aluAnd, r8, rcx) // ex
	a.movRR(true, r11, r10)
	a.movImm(rcx, ones(uint32(mb)))
	a.aluRR(true, aluAnd, r11, rcx)
	a.shiftRI(true, shShl, r11, 52-mb) // frac
	a.testRR(true, r8, r8)
	normal := a.jcc(ccNE)
	// Denormal: normalized (ex less the shift), its top bit dropped.
	a.movImm(rcx, 0)
	a.bsr(true, rcx, r11)
	a.unary(true, unNeg, rcx)
	a.aluRI(true, aluAdd, rcx, 51)
	a.shiftRCL(true, shShl, r11)
	a.aluRR(true, aluSub, r8, rcx)
	a.shiftRI(true, shShl, r11, 1)
	a.movImm(rcx, 1<<52-1)
	a.aluRR(true, aluAnd, r11, rcx)
	a.patch32(normal, a.pos())
	// rdi = rexp: (3 bias - 1 - ex) / 2.
	a.movImm(rdi, uint64(3*bias-1))
	a.aluRR(true, aluSub, rdi, r8)
	a.shiftRI(true, shSar, rdi, 1)
	// scaled: even ex 256 | frac >> 44, odd 128 | frac >> 45.
	a.movRR(true, rax, r11)
	a.btRI(r8, 0)
	odd := a.jcc(ccB)
	a.shiftRI(true, shShr, rax, 44)
	a.aluRI(false, aluOr, rax, 256)
	scaled := a.jmp()
	a.patch32(odd, a.pos())
	a.shiftRI(true, shShr, rax, 45)
	a.aluRI(false, aluOr, rax, 128)
	a.patch32(scaled, a.pos())
	a.movRR(true, r11, rdi) // rsqrtEstimateInt uses rdi
	b.rsqrtEstimateInt()
	a.aluRI(true, aluAnd, rax, 0xff)
	a.shiftRI(true, shShl, rax, mb-8)
	a.shiftRI(true, shShl, r11, mb)
	a.aluRR(true, aluOr, rax, r11)
	done = append(done, a.jmp())
	a.patch32(inf, a.pos())
	a.movImm(rax, 0)
	done = append(done, a.jmp())
	a.patch32(zero, a.pos())
	b.fpOrFPSR(fpsrDZC)
	a.movRR(true, rax, r10)
	b.signOnly(f, rax)
	a.movImm(rcx, f.inf2>>1)
	a.aluRR(true, aluOr, rax, rcx)
	done = append(done, a.jmp())
	a.patch32(negative, a.pos())
	b.fpOrFPSR(fpsrIOC)
	a.movImm(rax, f.defaultNaN)
	done = append(done, a.jmp())
	a.patch32(nan, a.pos())
	b.processNaN(f, r10)
	for _, p := range done {
		a.patch32(p, a.pos())
	}
}

// recpx computes FRECPX of r10 into rax: the exponent field inverted
// (zero and denormals give the largest finite exponent), the fraction
// zero, the sign kept; of the operand as it is, IDC where FZ flushes it.
func (b *xbuilder) recpx(f fpFormat) {
	a := &b.a
	var start int
	b.fzTest(func(b *xbuilder) {
		a.movRR(true, r11, r10)
		b.flushIn(f, r11)
		b.jmpTo(start)
	})
	start = a.pos()
	nan := b.jNaN(f, r10)
	mb := f.mb()
	a.movRR(true, rax, r10)
	a.shiftRI(true, shShr, rax, mb)
	a.movImm(rcx, f.emaxf())
	a.aluRR(true, aluAnd, rax, rcx)
	zero := a.jcc(ccE)
	a.unary(true, unNot, rax)
	a.aluRR(true, aluAnd, rax, rcx)
	packed := a.jmp()
	a.patch32(zero, a.pos())
	a.movImm(rax, f.emaxf()-1)
	a.patch32(packed, a.pos())
	a.shiftRI(true, shShl, rax, mb)
	a.movRR(true, rcx, r10)
	b.signOnly(f, rcx)
	a.aluRR(true, aluOr, rax, rcx)
	done := a.jmp()
	a.patch32(nan, a.pos())
	b.processNaN(f, r10)
	a.patch32(done, a.pos())
}

// fpJS emits FJCVTZS Wd, Dn (s.rd, s.rn; FEAT_JSCVT) as kwemu's
// toFixedJS (fparith.zig): Dn truncated toward zero, modulo 2^32, into
// Wd; Z alone of NZCV is set where the result is exact (an int32, not
// -0); FPSR takes IOC past int32 (NaNs and infinities among them), IXC
// for a fraction dropped, and IDC instead for a denormal under FPCR.FZ
// (rsi). In rax, rcx, rdx, rdi, r8, r10 and r11.
func (b *xbuilder) fpJS(s fpSem) {
	a := &b.a
	a.load(true, r10, vlo(s.rn))
	a.movImm(rax, 0)          // the result
	a.movImm(r8, x86Flags(0)) // the flags
	a.movImm(rdi, 0)          // FPSR's flags
	a.movRR(true, rdx, r10)
	a.shiftRI(true, shShl, rdx, 1)
	a.shiftRI(true, shShr, rdx, 1) // the magnitude
	var done []int
	toDone := func() { done = append(done, a.jmp()) }
	flag := func(v int32) { a.aluRI(false, aluOr, rdi, v) }
	a.testRR(true, rdx, rdx)
	nonzero := a.jcc(ccNE)
	// A zero: exact unless negative.
	a.testRR(true, r10, r10)
	done = append(done, a.jcc(ccNE))
	a.movImm(r8, x86Flags(1<<nzcvZ))
	toDone()
	a.patch32(nonzero, a.pos())
	a.movRR(true, rcx, rdx)
	a.shiftRI(true, shShr, rcx, 52) // the biased exponent
	a.aluRI(true, aluCmp, rcx, 1023)
	whole := a.jcc(ccAE)
	// Below 1: zero, inexact, or a denormal flushed under FZ.
	a.testRR(true, rcx, rcx)
	inexact := a.jcc(ccNE)
	a.btRI(rsi, fpcrFZ)
	inexact2 := a.jcc(ccAE)
	flag(fpsrIDC)
	toDone()
	a.patch32(inexact, a.pos())
	a.patch32(inexact2, a.pos())
	flag(fpsrIXC)
	toDone()
	a.patch32(whole, a.pos())
	a.aluRI(true, aluCmp, rcx, 1023+84)
	small := a.jcc(ccB)
	// At 2^84 even an ulp is a multiple of 2^32 (and NaNs, infinities):
	// zero, invalid.
	flag(fpsrIOC)
	toDone()
	a.patch32(small, a.pos())
	// The significand in rdx, the exponent in r11, the integer in rax
	// and whether a fraction was dropped in rcx.
	a.movImm(r11, 1<<52-1)
	a.aluRR(true, aluAnd, rdx, r11)
	a.movImm(r11, 1<<52)
	a.aluRR(true, aluOr, rdx, r11)
	a.aluRI(true, aluSub, rcx, 1023)
	a.movRR(true, r11, rcx)
	a.movRR(true, rax, rdx)
	a.aluRI(true, aluCmp, rcx, 52)
	left := a.jcc(ccAE)
	a.movImm(rcx, 52)
	a.aluRR(true, aluSub, rcx, r11)
	a.shiftRCL(true, shShr, rax)
	a.movRR(true, r8, rax)
	a.shiftRCL(true, shShl, r8)
	a.movImm(rcx, 0)
	a.aluRR(true, aluCmp, r8, rdx)
	a.setcc(ccNE, rcx)
	a.movImm(r8, x86Flags(0))
	shifted := a.jmp()
	a.patch32(left, a.pos())
	a.aluRI(true, aluSub, rcx, 52)
	a.shiftRCL(true, shShl, rax)
	a.movImm(rcx, 0)
	a.patch32(shifted, a.pos())
	// Past int32 (2^31 for a negative one): invalid; else inexact if a
	// fraction was dropped, exact if not.
	a.aluRI(true, aluCmp, r11, 31)
	over := a.jcc(ccA)
	a.movRR(true, rdx, r10)
	a.shiftRI(true, shShr, rdx, 63)
	a.aluRI(true, aluAdd, rdx, 0x7fffffff)
	a.aluRR(true, aluCmp, rax, rdx)
	over2 := a.jcc(ccA)
	a.testRR(false, rcx, rcx)
	exact := a.jcc(ccE)
	flag(fpsrIXC)
	value := a.jmp()
	a.patch32(exact, a.pos())
	a.movImm(r8, x86Flags(1<<nzcvZ))
	value2 := a.jmp()
	a.patch32(over, a.pos())
	a.patch32(over2, a.pos())
	flag(fpsrIOC)
	a.patch32(value, a.pos())
	a.patch32(value2, a.pos())
	// The low word, negated for a negative operand.
	a.movRR(false, rax, rax)
	a.testRR(true, r10, r10)
	positive := a.jcc(ccNS)
	a.unary(false, unNeg, rax)
	a.patch32(positive, a.pos())
	for _, p := range done {
		a.patch32(p, a.pos())
	}
	a.load(false, rdx, fpsrMem())
	a.aluRR(false, aluOr, rdx, rdi)
	a.store(false, fpsrMem(), rdx)
	a.store16(memOf(xS, 8*miscNZCV), r8)
	b.set(s.rd, false, false, rax)
}
