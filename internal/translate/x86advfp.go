package translate

// The amd64 translator's AdvSIMD floating point (advfp.go), element by
// element: each element is computed as the scalar instruction of its
// kind computes it (x86fp.go: SSE under the guest's MXCSR, with Arm's
// NaNs, tininess and FPCR.FZ), of operands loaded from struct kw_regs's
// V registers (r9) into r10, r11 and r8, and gathered into XMM7, which
// is stored once all are computed, so that the result may overwrite an
// operand. The flags of every element gather in MXCSR and FPSR as
// kwemu's do. XMM5 is the gathering's scratch.

// x86AdvFPOK says whether the amd64 translator computes instruction s.
func x86AdvFPOK(s afSem) bool {
	switch s.op {
	case afMla, afMls:
		return x86FMA // fused
	case afRint:
		return x86SSE41 // ROUNDSS, ROUNDSD
	case afToInt:
		return s.rnd == rndZero || x86SSE41
	case afRecps, afRsqrts:
		return x86FMA // fused
	}
	return true
}

// afInsn emits instruction s.
func (b *xbuilder) afInsn(s afSem) {
	a := &b.a
	a.load(true, r9, memOf(xS, 8*miscVRegs))
	f := formatOf(s.double)
	// The result elements' bytes, and their number.
	size, n := 4, s.lanes()
	if s.double {
		size = 8
	}
	switch s.op {
	case afCvtn, afCvtxn:
		size = 4
		if s.half {
			size, n = 2, 4
		} else if !s.scalar {
			n = 2
		}
	case afCvtl:
		size, n = 8, 2
		if s.half {
			size, n = 4, 4
		}
	}
	if s.across {
		n = 2 // op(e0, e1), op(e2, e3); then of the two
	}
	for k := range n {
		b.afElem(s, f, uint32(k))
		b.gather(size, k)
	}
	if s.across {
		// The two halves' results, then of the two.
		a.movqFromX(true, r10, 7)
		a.movRR(true, r11, r10)
		a.shiftRI(true, shShr, r11, 32)
		a.movRR(false, r10, r10)
		b.afOp(s, f)
		b.gather(size, 0)
	}
	bytes := n * size
	switch {
	case s.part && (s.op == afCvtn || s.op == afCvtxn):
		// Into the upper half, the lower kept.
		a.movqFromX(true, rax, 7)
		a.store(true, vhi(s.rd), rax)
	case bytes == 16 && !s.across:
		a.movdquStore(vlo(s.rd), 7)
	default:
		a.movqFromX(true, rax, 7)
		if s.across {
			a.movRR(false, rax, rax)
		}
		a.store(true, vlo(s.rd), rax)
		a.movImm(rcx, 0)
		a.store(true, vhi(s.rd), rcx)
	}
}

// gather puts value rax (of size bytes, zero-extended) as element k of
// XMM7.
func (b *xbuilder) gather(size, k int) {
	a := &b.a
	a.movqToX(size == 8, 5, rax) // the rest of XMM5 cleared
	if k == 0 {
		a.movdqa(7, 5)
		return
	}
	a.pShift(0x73, 7, 5, uint8(size*k)) // PSLLDQ
	a.p(pOR, 7, 5)
}

// afLane loads element k of V register v (of format f) into r.
func (b *xbuilder) afLane(r xreg, v uint32, f fpFormat, k uint32) {
	if f.double {
		b.a.load(true, r, memOf(r9, int32(16*v+8*k)))
		return
	}
	b.a.load(false, r, memOf(r9, int32(16*v+4*k)))
}

// afElem computes result element k of s into rax: its operands into
// r10, r11 (r8: Vd's for FMLA, FMLS), then afOp.
func (b *xbuilder) afElem(s afSem, f fpFormat, k uint32) {
	nl := uint32(s.lanes())
	switch {
	case s.across:
		b.afLane(r10, s.rn, f, 2*k)
		b.afLane(r11, s.rn, f, 2*k+1)
	case s.pair && s.scalar:
		b.afLane(r10, s.rn, f, 0)
		b.afLane(r11, s.rn, f, 1)
	case s.pair:
		reg, j := s.rn, 2*k
		if k >= nl/2 {
			reg, j = s.rm, 2*(k-nl/2)
		}
		b.afLane(r10, reg, f, j)
		b.afLane(r11, reg, f, j+1)
	case s.op == afCvtl:
		j := k
		if s.part {
			j += uint32(s.lanes())
		}
		if s.half {
			b.a.loadZX16(r10, memOf(r9, int32(16*s.rn+2*j)))
		} else {
			b.afLane(r10, s.rn, formatOf(false), j)
		}
	case s.op == afCvtn || s.op == afCvtxn || s.op == afRecpe || s.op == afRsqrte || s.op == afRecpx:
		b.afLane(r10, s.rn, f, k)
	default:
		b.afLane(r10, s.rn, f, k)
		j := k
		if s.byElem {
			j = s.index
		}
		b.afLane(r11, s.rm, f, j)
		if s.op == afMla || s.op == afMls {
			b.afLane(r8, s.rd, f, k)
		}
	}
	b.afOp(s, f)
}

// afOp computes s of r10, r11 (and r8) into rax.
func (b *xbuilder) afOp(s afSem, f fpFormat) {
	a := &b.a
	a.load(false, rsi, fpcrMem()) // FPCR: the scalar code's (which may change rsi)
	sem := fpSem{double: s.double}
	switch s.op {
	case afAdd, afSub, afMul, afDiv:
		sem.op, sem.arith = fpArith, map[afOp]uint32{afMul: 0, afDiv: 1, afAdd: 2, afSub: 3}[s.op]
		b.fpRounded(sem)
	case afAbd:
		sem.op, sem.arith = fpArith, 3
		b.fpRounded(sem)
		b.clearSign(f, rax)
	case afMulx:
		b.mulx(f)
	case afMax, afMin, afMaxnm, afMinnm:
		sem.op, sem.arith = fpMinMax, map[afOp]uint32{afMax: 4, afMin: 5, afMaxnm: 6, afMinnm: 7}[s.op]
		b.fpMinMax(sem, f)
	case afSqrt:
		sem.op = fpSqrt
		b.fpRounded(sem)
	case afMla, afMls:
		sem.op, sem.o0 = fpMulAdd, s.op == afMls
		b.fpRounded(sem)
	case afRint:
		sem.op, sem.rnd, sem.exact = fpRound, s.rnd, s.exact
		b.fpRoundInt(sem, f)
	case afToInt:
		sem.op, sem.rnd, sem.unsigned, sem.sf, sem.fbits = fpToInt, s.rnd, s.unsigned, s.double, s.fbits
		b.fpToInt(sem, f)
	case afFromInt:
		sem.op, sem.unsigned, sem.sf, sem.fbits = fpFromInt, s.unsigned, s.double, s.fbits
		a.movRR(true, rax, r10)
		b.fpFromInt(sem)
	case afCvtn:
		if s.half {
			b.toHalf(f)
			break
		}
		sem.op, sem.double = fpCvt, true
		b.fpRounded(sem)
	case afCvtxn:
		b.cvtxn()
	case afCvtl:
		if s.half {
			b.fromHalf(formatOf(false))
			break
		}
		sem.op, sem.double = fpCvt, false
		b.fpRounded(sem)
	case afRecps, afRsqrts:
		b.fpStep(f, s.op == afRsqrts)
	case afRecpe:
		b.recipEstimate(f)
	case afRsqrte:
		b.rsqrtEstimate(f)
	case afRecpx:
		b.recpx(f)
	case afAbs:
		a.movRR(true, rax, r10)
		b.clearSign(f, rax)
	case afNeg:
		a.movRR(true, rax, r10)
		b.negate(f, rax, rcx)
	case afCmeq, afCmge, afCmgt, afAcge, afAcgt, afCmgt0, afCmge0, afCmeq0, afCmle0, afCmlt0:
		b.afCompare(s, f)
	}
}

// clearSign clears value r's sign bit (a NaN's too). Uses rcx for a
// double's.
func (b *xbuilder) clearSign(f fpFormat, r xreg) {
	if !f.double {
		b.a.aluRI(false, aluAnd, r, 0x7fffffff)
		return
	}
	b.a.movImm(rcx, 1<<63-1)
	b.a.aluRR(true, aluAnd, r, rcx)
}

// mulx computes FMULX of r10 and r11 into rax: FMUL, but infinity times
// zero (of operands flushed under FPCR.FZ) is 2 of the signs' product,
// with no flag.
func (b *xbuilder) mulx(f fpFormat) {
	a := &b.a
	var start int
	b.fzTest(func(b *xbuilder) {
		b.flushIn(f, r10)
		b.flushIn(f, r11)
		b.jmpTo(start)
	})
	start = a.pos()
	var special []int
	for _, p := range [][2]xreg{{r10, r11}, {r11, r10}} {
		b.mag2(f, rax, p[0])
		b.cmpConst(f, rax, f.inf2, rcx)
		next := a.jcc(ccNE)
		b.mag2(f, rax, p[1])
		special = append(special, a.jcc(ccE))
		a.patch32(next, a.pos())
	}
	b.fpRounded(fpSem{op: fpArith, double: f.double, arith: 0})
	done := a.jmp()
	for _, p := range special {
		a.patch32(p, a.pos())
	}
	a.movRR(true, rax, r10)
	a.aluRR(true, aluXor, rax, r11)
	b.signOnly(f, rax)
	two := uint64(0x40000000)
	if f.double {
		two = 0x4000000000000000
	}
	a.movImm(rcx, two)
	a.aluRR(true, aluOr, rax, rcx)
	a.patch32(done, a.pos())
}

// afCompare computes FCMEQ ... FCMLT (zero) of r10 and r11 (zero for the
// comparisons with it) into rax: all ones where it holds, else 0. FCMEQ
// raises IOC for a signalling NaN, the others for any NaN (UCOMIS and
// COMIS).
func (b *xbuilder) afCompare(s afSem, f fpFormat) {
	a := &b.a
	x, y := r10, r11
	switch s.op {
	case afCmgt0, afCmge0, afCmeq0:
		a.movImm(r11, 0)
	case afCmle0, afCmlt0:
		a.movImm(r11, 0)
		x, y = r11, r10 // 0 >= a, 0 > a
	}
	var start int
	b.fzTest(func(b *xbuilder) {
		b.flushIn(f, r10)
		b.flushIn(f, r11)
		b.jmpTo(start)
	})
	start = a.pos()
	if s.op == afAcge || s.op == afAcgt {
		b.clearSign(f, r10)
		b.clearSign(f, r11)
	}
	b.toX(f, 0, x)
	b.toX(f, 1, y)
	eq := s.op == afCmeq || s.op == afCmeq0
	a.ucomis(f.double, !eq, 0, 1)
	a.movImmKeepFlags(rax, 0)
	switch {
	case eq:
		// ZF and not PF (unordered sets both).
		a.movImmKeepFlags(rcx, 0)
		a.setcc(ccE, rax)
		a.setcc(ccNP, rcx)
		a.aluRR(false, aluAnd, rax, rcx)
	case s.op == afCmge || s.op == afAcge || s.op == afCmge0 || s.op == afCmle0:
		a.setcc(ccAE, rax)
	default:
		a.setcc(ccA, rax)
	}
	a.unary(true, unNeg, rax)
}
