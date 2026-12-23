package translate

// The amd64 translator's AdvSIMD integer instructions that run element
// by element in general registers (x86adv.go has those of SSE): each
// result element is computed in rax of its operands' elements, loaded
// from struct kw_regs's V registers (r9) extended to 64 bits, and
// gathered into r10 (the result's bytes 0-7) and r11 (bytes 8-15), which
// are stored once all are computed, so that a result may overwrite an
// operand. r8 gathers whether one saturated (FPSR.QC); rcx, rdx, rsi and
// rdi are the elements' scratch. Each gives kwemu's result (its
// simd_int.zig, simd_arith.zig, simd_shift.zig, simd_long.zig and
// simd_move.zig).

// narrows says whether s's result elements are half its operands' size.
func (s advSem) narrows() bool {
	switch s.op {
	case advXtn, advSqxtn, advSqxtun, advShrn, advSqshrun, advSqshrn, advAddhn, advSubhn:
		return true
	}
	return false
}

// widens says whether s's result elements are twice its (narrow)
// operands' size.
func (s advSem) widens() bool {
	switch s.op {
	case advShll, advShllImm, advAddl, advAddw, advSubl, advSubw, advAbal, advAbdl, advMlal, advMlsl, advMull,
		advSqdmlal, advSqdmlsl, advSqdmull, advPmull, advAddlp:
		return true
	}
	return false
}

// advLayout is where an instruction's result elements go.
type advLayout struct {
	size  uint8 // log2 of a result element's bytes
	n     int   // result elements
	first int   // Vd's element of the first: the upper half's for the "2" narrowing forms, which keep the lower
}

func (s advSem) layout() advLayout {
	half := 8 >> s.size // the narrow elements of 64 bits
	if s.scalar {
		half = 1
	}
	switch {
	case s.narrows():
		l := advLayout{size: s.size, n: half}
		if s.part {
			l.first = half
		}
		return l
	case s.op == advAddlp:
		return advLayout{size: s.size + 1, n: s.lanes() / 2}
	case s.widens():
		return advLayout{size: s.size + 1, n: half}
	}
	return advLayout{size: s.size, n: s.lanes()}
}

// advGen emits instruction s element by element.
func (b *xbuilder) advGen(s advSem) {
	a := &b.a
	l := s.layout()
	a.movImm(r10, 0)
	a.movImm(r11, 0)
	if s.saturates() {
		a.movImm(r8, 0)
	}
	switch s.op {
	case advCnt, advNot, advRbit, advPmul:
		b.advHalves(s)
	case advExt:
		b.advExt(s)
	default:
		for k := range l.n {
			b.advElem(s, uint32(k))
			b.place(l.size, l.first+k)
		}
	}
	if s.saturates() {
		a.testRR(true, r8, r8)
		none := a.jcc(ccE)
		b.fpOrFPSR(1 << 27) // QC
		a.patch32(none, a.pos())
	}
	if l.first > 0 {
		a.store(true, vhi(s.rd), r11)
		return
	}
	a.store(true, vlo(s.rd), r10)
	a.store(true, vhi(s.rd), r11)
}

// place puts rax's low 8 << size bits as result element k.
func (b *xbuilder) place(size uint8, k int) {
	a := &b.a
	off := k << size
	dst := r10
	if off >= 8 {
		dst, off = r11, off-8
	}
	switch size {
	case 3:
		a.movRR(true, dst, rax)
		return
	case 2:
		a.movRR(false, rax, rax)
	case 1:
		a.movzx16(rax, rax)
	default:
		a.movzx8(rax, rax)
	}
	if off > 0 {
		a.shiftRI(true, shShl, rax, uint8(8*off))
	}
	a.aluRR(true, aluOr, dst, rax)
}

// qc records a saturation.
func (b *xbuilder) qc() { b.a.aluRI(false, aluOr, r8, 1) }

// cmpConst64 compares r with v (64 bits). Uses rsi where v is no
// sign-extended 32-bit immediate.
func (b *xbuilder) cmpConst64(r xreg, v int64) {
	if v >= -1<<31 && v < 1<<31 {
		b.a.aluRI(true, aluCmp, r, int32(v))
		return
	}
	b.a.movImm(rsi, uint64(v))
	b.a.aluRR(true, aluCmp, r, rsi)
}

// clamp makes r, a value of 64 bits (signed, or unsigned for an unsigned
// compare), lo where below lo and hi where above hi, recording a
// saturation. Uses rsi.
func (b *xbuilder) clamp(r xreg, lo, hi int64, unsigned bool) {
	a := &b.a
	above, below := ccG, ccL
	if unsigned {
		above, below = ccA, ccB
	}
	b.cmpConst64(r, hi)
	over := a.jcc(above)
	var under int
	if !unsigned || lo != 0 {
		b.cmpConst64(r, lo)
		under = a.jcc(below)
	}
	done := a.jmp()
	a.patch32(over, a.pos())
	a.movImm(r, uint64(hi))
	b.qc()
	var done2 int
	if !unsigned || lo != 0 {
		done2 = a.jmp()
		a.patch32(under, a.pos())
		a.movImm(r, uint64(lo))
		b.qc()
		a.patch32(done2, a.pos())
	}
	a.patch32(done, a.pos())
}

// satTo saturates r, an exact value of 64 bits (signed), to e bits,
// signed or unsigned (e < 64).
func (b *xbuilder) satTo(r xreg, e uint8, signed bool) {
	if signed {
		b.clamp(r, -1<<(e-1), 1<<(e-1)-1, false)
	} else {
		b.clamp(r, 0, 1<<e-1, false)
	}
}

// shrRound puts in r element value x (extended to 64 bits) shifted right
// by k (1-64), arithmetically or logically, plus bit k-1 of x if round
// (kwemu's shr). Uses rdi.
func (b *xbuilder) shrRound(r, x xreg, k uint32, signed, round bool) {
	a := &b.a
	op := shShr
	if signed {
		op = shSar
	}
	if round {
		a.movRR(true, rdi, x)
		a.shiftRI(true, op, rdi, uint8(k-1))
		a.aluRI(false, aluAnd, rdi, 1)
	}
	a.movRR(true, r, x)
	if k == 64 {
		if signed {
			a.shiftRI(true, shSar, r, 63)
		} else {
			a.movImm(r, 0)
		}
	} else {
		a.shiftRI(true, op, r, uint8(k))
	}
	if round {
		a.aluRR(true, aluAdd, r, rdi)
	}
}

// shlSat puts in rax element value rax (of e bits, extended to 64)
// shifted left by k (constant), saturated, signed or unsigned (kwemu's
// shl with saturate). Uses rcx, rdx, rsi.
func (b *xbuilder) shlSat(e uint8, k uint32, signed bool) {
	a := &b.a
	if k == 0 {
		return
	}
	if k >= uint32(e) {
		// Only zero stays.
		a.testRR(true, rax, rax)
		zero := a.jcc(ccE)
		b.shlOverflow(e, signed)
		a.patch32(zero, a.pos())
		return
	}
	if e < 64 {
		// Exact in 64 bits: |x| < 2^(e-1) (2^e unsigned), k < e <= 32.
		a.shiftRI(true, shShl, rax, uint8(k))
		b.satTo(rax, e, signed)
		return
	}
	// 64 bits: overflow where shifting back does not give x.
	op := shShr
	if signed {
		op = shSar
	}
	a.movRR(true, rdx, rax)
	a.shiftRI(true, shShl, rdx, uint8(k))
	a.movRR(true, rcx, rdx)
	a.shiftRI(true, op, rcx, uint8(k))
	a.aluRR(true, aluCmp, rcx, rax)
	over := a.jcc(ccNE)
	a.movRR(true, rax, rdx)
	done := a.jmp()
	a.patch32(over, a.pos())
	b.shlOverflow(e, signed)
	a.patch32(done, a.pos())
}

// shlOverflow sets rax, a nonzero value that overflows a left shift, to
// the bound of its sign (unsigned: the largest), recording it.
func (b *xbuilder) shlOverflow(e uint8, signed bool) {
	a := &b.a
	b.qc()
	if !signed {
		a.movImm(rax, ones(uint32(e)))
		return
	}
	// x < 0: the least; else the largest.
	a.shiftRI(true, shSar, rax, 63)
	a.movImm(rsi, uint64(1)<<(e-1)-1)
	a.aluRR(true, aluXor, rax, rsi)
}

// shlReg puts in rax element value rax (of e bits, extended to 64)
// shifted by the signed low byte of rcx: left (saturated if sat), or
// right (rounding if round) for a negative amount (kwemu's shlReg). Uses
// rdx, rsi, rdi.
func (b *xbuilder) shlReg(e uint8, signed, round, sat bool) {
	a := &b.a
	op := shShr
	if signed {
		op = shSar
	}
	a.movsx8(true, rcx, rcx)
	a.testRR(true, rcx, rcx)
	right := a.jcc(ccS)
	var done []int
	// Left by rcx, 0-127.
	if !sat {
		a.aluRI(true, aluCmp, rcx, int32(e))
		big := a.jcc(ccAE)
		a.shiftRCL(true, shShl, rax)
		done = append(done, a.jmp())
		a.patch32(big, a.pos())
		a.movImm(rax, 0)
		done = append(done, a.jmp())
	} else {
		a.testRR(true, rax, rax)
		done = append(done, a.jcc(ccE))
		a.testRR(true, rcx, rcx)
		done = append(done, a.jcc(ccE))
		a.aluRI(true, aluCmp, rcx, int32(e))
		over := a.jcc(ccAE)
		if e < 64 {
			a.shiftRCL(true, shShl, rax)
			b.satTo(rax, e, signed)
			done = append(done, a.jmp())
		} else {
			a.movRR(true, rdx, rax)
			a.shiftRCL(true, shShl, rdx)
			a.movRR(true, rsi, rdx)
			a.shiftRCL(true, op, rsi)
			a.aluRR(true, aluCmp, rsi, rax)
			over2 := a.jcc(ccNE)
			a.movRR(true, rax, rdx)
			done = append(done, a.jmp())
			a.patch32(over2, a.pos())
		}
		a.patch32(over, a.pos())
		b.shlOverflow(e, signed)
		done = append(done, a.jmp())
	}
	// Right by -rcx, 1-128: of the value extended to 64 bits, an amount
	// of 64 or more leaves its sign (signed) or 0, and the rounding bit
	// k-1 past 63 is its sign (signed) or none.
	a.patch32(right, a.pos())
	a.unary(true, unNeg, rcx)
	if round {
		// rdi = bit k-1.
		a.movRR(true, rdi, rax)
		a.aluRI(true, aluCmp, rcx, 65)
		far := a.jcc(ccAE)
		a.aluRI(true, aluSub, rcx, 1)
		a.shiftRCL(true, op, rdi)
		a.aluRI(true, aluAdd, rcx, 1)
		near := a.jmp()
		a.patch32(far, a.pos())
		if signed {
			a.shiftRI(true, shShr, rdi, 63)
		} else {
			a.movImm(rdi, 0)
		}
		a.patch32(near, a.pos())
		a.aluRI(false, aluAnd, rdi, 1)
	}
	a.aluRI(true, aluCmp, rcx, 64)
	far := a.jcc(ccAE)
	a.shiftRCL(true, op, rax)
	shifted := a.jmp()
	a.patch32(far, a.pos())
	if signed {
		a.shiftRI(true, shSar, rax, 63)
	} else {
		a.movImm(rax, 0)
	}
	a.patch32(shifted, a.pos())
	if round {
		a.aluRR(true, aluAdd, rax, rdi)
	}
	for _, p := range done {
		a.patch32(p, a.pos())
	}
}

// addSat128 puts in rax the saturated sum of rax and rcx of 64 bits, of
// the signedness each has (xs, ys), into the result's (rs): the sum is
// had at 128 bits (rdx the high half). Uses rdx, rsi.
func (b *xbuilder) addSat128(xs, ys, rs bool) {
	a := &b.a
	// rdx = the high halves: the signs of the signed operands.
	a.movImm(rdx, 0)
	for _, op := range []struct {
		r      xreg
		signed bool
	}{{rax, xs}, {rcx, ys}} {
		if op.signed {
			a.movRR(true, rsi, op.r)
			a.shiftRI(true, shSar, rsi, 63)
			a.aluRR(true, aluAdd, rdx, rsi)
		}
	}
	a.movImm(rsi, 0)
	a.aluRR(true, aluAdd, rax, rcx)
	a.aluRR(true, aluAdc, rdx, rsi)
	// In range: rdx is rax's sign (signed) or 0.
	if rs {
		a.movRR(true, rsi, rax)
		a.shiftRI(true, shSar, rsi, 63)
	} else {
		a.movImm(rsi, 0)
	}
	a.aluRR(true, aluCmp, rdx, rsi)
	ok := a.jcc(ccE)
	b.qc()
	// Out of range: the bound of the true sum's sign (rdx's).
	if rs {
		a.shiftRI(true, shSar, rdx, 63)
		a.movImm(rax, 1<<63-1)
		a.aluRR(true, aluXor, rax, rdx)
	} else {
		a.shiftRI(true, shSar, rdx, 63)
		a.unary(true, unNot, rdx)
		a.movRR(true, rax, rdx)
	}
	a.patch32(ok, a.pos())
}

// cmpZero sets rax to all ones where rax (signed) has condition c with 0,
// else 0.
func (b *xbuilder) cmpZero(c xcond) {
	a := &b.a
	a.aluRI(true, aluCmp, rax, 0)
	a.movImmKeepFlags(rax, 0)
	a.setcc(c, rax)
	a.unary(true, unNeg, rax)
}

// clmul puts in rax the carry-less product of rax and rcx (bytes). Uses
// rdx, rsi, rdi.
func (b *xbuilder) clmul() {
	a := &b.a
	a.movImm(rdx, 0)
	a.movImm(rsi, 0) // SBB reads it
	for i := range uint8(8) {
		a.btRI(rcx, i)
		a.aluRR(true, aluSbb, rsi, rsi)
		a.movRR(true, rdi, rax)
		a.shiftRI(true, shShl, rdi, i)
		a.aluRR(true, aluAnd, rdi, rsi)
		a.aluRR(true, aluXor, rdx, rdi)
	}
	a.movRR(true, rax, rdx)
}

// advElem computes result element k of s into rax.
func (b *xbuilder) advElem(s advSem, k uint32) {
	a := &b.a
	sz := s.size
	e := uint8(8) << sz
	signed := !s.unsigned
	// The narrow operands' element of a widening instruction's half.
	nk := k
	if s.part && s.widens() {
		nk += 8 >> sz
	}
	elemM := func(r xreg, j uint32, signed bool) {
		if s.byElem {
			j = s.index
		}
		b.loadLane(r, s.rm, sz, j, signed)
	}
	switch s.op {
	case advDot:
		// Lane k of Vd plus the products of Vn's bytes of lane k and Vm's
		// (by element: of its lane index), signed or unsigned, wrapping at
		// 32 bits (place keeps the low ones).
		b.loadLane(rax, s.rd, 2, k, false)
		for j := range uint32(4) {
			m := 4*k + j
			if s.byElem {
				m = 4*s.index + j
			}
			b.loadLane(rcx, s.rn, 0, 4*k+j, signed)
			b.loadLane(rdx, s.rm, 0, m, signed)
			a.imulRR(true, rcx, rdx)
			a.aluRR(true, aluAdd, rax, rcx)
		}
	// ---- of one size
	case advMul, advMla, advMls:
		b.loadLane(rax, s.rn, sz, k, false)
		elemM(rcx, k, false)
		a.imulRR(true, rax, rcx)
		if s.op != advMul {
			b.loadLane(rdx, s.rd, sz, k, false)
			if s.op == advMla {
				a.aluRR(true, aluAdd, rax, rdx)
			} else {
				a.aluRR(true, aluSub, rdx, rax)
				a.movRR(true, rax, rdx)
			}
		}
	case advSqdmulh, advSqrdmulh:
		b.loadLane(rax, s.rn, sz, k, true)
		elemM(rcx, k, true)
		a.imulRR(true, rax, rcx)
		if s.op == advSqrdmulh {
			a.aluRI(true, aluAdd, rax, int32(1)<<(e-2))
		}
		a.shiftRI(true, shSar, rax, e-1)
		b.satTo(rax, e, true)
	case advSshl, advUshl, advSqshl, advUqshl, advSrshl, advUrshl, advSqrshl, advUqrshl:
		sg := s.op == advSshl || s.op == advSqshl || s.op == advSrshl || s.op == advSqrshl
		round := s.op == advSrshl || s.op == advUrshl || s.op == advSqrshl || s.op == advUqrshl
		sat := s.op == advSqshl || s.op == advUqshl || s.op == advSqrshl || s.op == advUqrshl
		b.loadLane(rax, s.rn, sz, k, sg)
		b.loadLane(rcx, s.rm, sz, k, false)
		b.shlReg(e, sg, round, sat)
	case advCls, advClz:
		b.loadLane(rax, s.rn, sz, k, s.op == advCls)
		if s.op == advCls {
			a.movRR(true, rcx, rax)
			a.shiftRI(true, shSar, rcx, 1)
			a.aluRR(true, aluXor, rax, rcx)
		}
		// e - bsr(x << 1 | 1): the leading zeros of x's e bits (CLS: of
		// the bits that differ from the sign, one fewer).
		a.shiftRI(true, shShl, rax, 1)
		a.aluRI(true, aluOr, rax, 1)
		a.movImm(rcx, 0) // BSR's destination is read (of a source of 0)
		a.bsr(true, rcx, rax)
		n := int32(e)
		if s.op == advCls {
			n--
		}
		a.movImm(rax, uint64(n))
		a.aluRR(true, aluSub, rax, rcx)
	case advSqabs, advSqneg, advAbs, advNeg:
		b.loadLane(rax, s.rn, sz, k, true)
		neg := s.op == advSqneg || s.op == advNeg
		var skip int
		if !neg {
			a.testRR(true, rax, rax)
			skip = a.jcc(ccNS)
		}
		a.unary(true, unNeg, rax)
		if s.op == advSqabs || s.op == advSqneg {
			if e == 64 {
				ok := a.jcc(ccNO)
				b.qc()
				a.movImm(rax, 1<<63-1)
				a.patch32(ok, a.pos())
			} else {
				b.satTo(rax, e, true)
			}
		}
		if !neg {
			a.patch32(skip, a.pos())
		}
	case advCmgt0, advCmge0, advCmeq0, advCmle0, advCmlt0:
		b.loadLane(rax, s.rn, sz, k, true)
		b.cmpZero(map[advOp]xcond{advCmgt0: ccG, advCmge0: ccGE, advCmeq0: ccE, advCmle0: ccLE, advCmlt0: ccL}[s.op])
	case advSuqadd, advUsqadd:
		// SUQADD: Vn's unsigned element plus Vd's signed, saturated
		// signed; USQADD the other way.
		suq := s.op == advSuqadd
		b.loadLane(rax, s.rn, sz, k, !suq)
		b.loadLane(rcx, s.rd, sz, k, suq)
		if e == 64 {
			b.addSat128(!suq, suq, suq)
		} else {
			a.aluRR(true, aluAdd, rax, rcx)
			b.satTo(rax, e, suq)
		}
	case advUrecpe:
		b.loadLane(rax, s.rn, 2, k, false)
		a.btRI(rax, 31)
		low := a.jcc(ccAE)
		// recipEstimateInt of a<31:23>, in bits 31-23.
		a.shiftRI(false, shShr, rax, 23)
		b.recipEstimateInt()
		a.shiftRI(true, shShl, rax, 23)
		done := a.jmp()
		a.patch32(low, a.pos())
		a.movImm(rax, 0xffffffff)
		a.patch32(done, a.pos())
	case advUrsqrte:
		b.ursqrte(k, s.rn)
	case advRev:
		per := uint32(1) << (s.shift - uint32(sz))
		b.loadLane(rax, s.rn, sz, k^(per-1), false)
	// ---- widening
	case advShll:
		b.loadLane(rax, s.rn, sz, nk, false)
		a.shiftRI(true, shShl, rax, e)
	case advShllImm:
		b.loadLane(rax, s.rn, sz, nk, signed)
		if s.shift > 0 {
			a.shiftRI(true, shShl, rax, uint8(s.shift))
		}
	case advAddl, advSubl, advAddw, advSubw:
		if s.op == advAddw || s.op == advSubw {
			b.loadLane(rax, s.rn, sz+1, k, signed)
		} else {
			b.loadLane(rax, s.rn, sz, nk, signed)
		}
		b.loadLane(rcx, s.rm, sz, nk, signed)
		if s.op == advAddl || s.op == advAddw {
			a.aluRR(true, aluAdd, rax, rcx)
		} else {
			a.aluRR(true, aluSub, rax, rcx)
		}
	case advAbal, advAbdl:
		b.loadLane(rax, s.rn, sz, nk, signed)
		b.loadLane(rcx, s.rm, sz, nk, signed)
		a.aluRR(true, aluSub, rax, rcx)
		pos := a.jcc(ccNS)
		a.unary(true, unNeg, rax)
		a.patch32(pos, a.pos())
		if s.op == advAbal {
			b.loadLane(rdx, s.rd, sz+1, k, false)
			a.aluRR(true, aluAdd, rax, rdx)
		}
	case advMlal, advMlsl, advMull:
		b.loadLane(rax, s.rn, sz, nk, signed)
		elemM(rcx, nk, signed)
		a.imulRR(true, rax, rcx)
		if s.op != advMull {
			b.loadLane(rdx, s.rd, sz+1, k, false)
			if s.op == advMlal {
				a.aluRR(true, aluAdd, rax, rdx)
			} else {
				a.aluRR(true, aluSub, rdx, rax)
				a.movRR(true, rax, rdx)
			}
		}
	case advSqdmull, advSqdmlal, advSqdmlsl:
		b.loadLane(rax, s.rn, sz, nk, true)
		elemM(rcx, nk, true)
		a.imulRR(true, rax, rcx)
		// 2ab, saturated: only the least squared overflows.
		w := 2 * e
		if w == 64 {
			a.aluRR(true, aluAdd, rax, rax)
			ok := a.jcc(ccNO)
			b.qc()
			a.movImm(rax, 1<<63-1)
			a.patch32(ok, a.pos())
		} else {
			a.aluRR(true, aluAdd, rax, rax)
			b.satTo(rax, w, true)
		}
		if s.op == advSqdmull {
			break
		}
		a.movRR(true, rcx, rax)
		b.loadLane(rax, s.rd, sz+1, k, true)
		op := aluAdd
		if s.op == advSqdmlsl {
			op = aluSub
		}
		a.aluRR(true, op, rax, rcx)
		if w == 64 {
			ok := a.jcc(ccNO)
			b.qc()
			// The bound of the true result's sign: the product's for an
			// add, its opposite's for a subtract.
			a.shiftRI(true, shSar, rcx, 63)
			bound := uint64(1<<63 - 1)
			if op == aluSub {
				bound = 1 << 63
			}
			a.movImm(rax, bound)
			a.aluRR(true, aluXor, rax, rcx)
			a.patch32(ok, a.pos())
		} else {
			b.satTo(rax, w, true)
		}
	case advPmull:
		b.loadLane(rax, s.rn, 0, nk, false)
		b.loadLane(rcx, s.rm, 0, nk, false)
		b.clmul()
	case advAddlp:
		b.loadLane(rax, s.rn, sz, 2*k, signed)
		b.loadLane(rcx, s.rn, sz, 2*k+1, signed)
		a.aluRR(true, aluAdd, rax, rcx)
		if s.acc {
			b.loadLane(rdx, s.rd, sz+1, k, false)
			a.aluRR(true, aluAdd, rax, rdx)
		}
	// ---- narrowing
	case advXtn:
		b.loadLane(rax, s.rn, sz+1, k, false)
	case advSqxtn:
		b.loadLane(rax, s.rn, sz+1, k, signed)
		if signed {
			b.satTo(rax, e, true)
		} else {
			b.clamp(rax, 0, int64(ones(uint32(e))), true)
		}
	case advSqxtun:
		b.loadLane(rax, s.rn, sz+1, k, true)
		b.satTo(rax, e, false)
	case advShrn, advSqshrun, advSqshrn:
		src := s.op == advSqshrun || s.op == advSqshrn && signed
		b.loadLane(rcx, s.rn, sz+1, k, src)
		b.shrRound(rax, rcx, s.shift, src, s.round)
		switch {
		case s.op == advShrn:
		case s.op == advSqshrun:
			b.satTo(rax, e, false)
		case signed:
			b.satTo(rax, e, true)
		default:
			b.clamp(rax, 0, int64(ones(uint32(e))), true)
		}
	case advAddhn, advSubhn:
		b.loadLane(rax, s.rn, sz+1, k, false)
		b.loadLane(rcx, s.rm, sz+1, k, false)
		if s.op == advAddhn {
			a.aluRR(true, aluAdd, rax, rcx)
		} else {
			a.aluRR(true, aluSub, rax, rcx)
		}
		if s.round {
			a.movImm(rcx, 1<<(e-1))
			a.aluRR(true, aluAdd, rax, rcx)
		}
		a.shiftRI(true, shShr, rax, e)
	// ---- shift by immediate, of one size
	case advSshr, advUshr, advSsra, advUsra, advSrshr, advUrshr, advSrsra, advUrsra:
		sg := s.op == advSshr || s.op == advSsra || s.op == advSrshr || s.op == advSrsra
		round := s.op == advSrshr || s.op == advUrshr || s.op == advSrsra || s.op == advUrsra
		b.loadLane(rcx, s.rn, sz, k, sg)
		b.shrRound(rax, rcx, s.shift, sg, round)
		if s.op == advSsra || s.op == advUsra || s.op == advSrsra || s.op == advUrsra {
			b.loadLane(rdx, s.rd, sz, k, false)
			a.aluRR(true, aluAdd, rax, rdx)
		}
	case advSri, advSli:
		// Vd's bits outside the shifted value's kept.
		var mk uint64
		if s.op == advSri {
			if s.shift < uint32(e) {
				mk = ones(uint32(e)) >> s.shift
			}
		} else {
			mk = ones(uint32(e)) << s.shift & ones(uint32(e))
		}
		b.loadLane(rax, s.rn, sz, k, false)
		if s.op == advSri {
			if s.shift == 64 {
				a.movImm(rax, 0)
			} else {
				a.shiftRI(true, shShr, rax, uint8(s.shift))
			}
		} else if s.shift > 0 {
			a.shiftRI(true, shShl, rax, uint8(s.shift))
		}
		a.movImm(rcx, mk)
		a.aluRR(true, aluAnd, rax, rcx)
		b.loadLane(rdx, s.rd, sz, k, false)
		a.unary(true, unNot, rcx)
		a.aluRR(true, aluAnd, rdx, rcx)
		a.aluRR(true, aluOr, rax, rdx)
	case advShl:
		b.loadLane(rax, s.rn, sz, k, false)
		if s.shift > 0 {
			a.shiftRI(true, shShl, rax, uint8(s.shift))
		}
	case advSqshlu:
		b.loadLane(rax, s.rn, sz, k, true)
		a.testRR(true, rax, rax)
		pos := a.jcc(ccNS)
		b.qc()
		a.movImm(rax, 0)
		done := a.jmp()
		a.patch32(pos, a.pos())
		b.shlSat(e, s.shift, false)
		a.patch32(done, a.pos())
	case advSqshlImm, advUqshlImm:
		sg := s.op == advSqshlImm
		b.loadLane(rax, s.rn, sz, k, sg)
		b.shlSat(e, s.shift, sg)
	// ---- permute
	case advUzp, advTrn, advZip:
		elems := uint32(s.lanes())
		half := elems / 2
		part := uint32(0)
		if s.part {
			part = 1
		}
		var reg, j uint32
		switch s.op {
		case advUzp:
			j, reg = 2*k+part, s.rn
			if j >= elems {
				j, reg = j-elems, s.rm
			}
		case advTrn:
			j, reg = k&^1+part, s.rn
			if k&1 == 1 {
				reg = s.rm
			}
		default:
			j, reg = part*half+k/2, s.rn
			if k&1 == 1 {
				reg = s.rm
			}
		}
		b.loadLane(rax, reg, sz, j, false)
	}
}

// ursqrte computes URSQRTE of element k of Vn (kwemu's ursqrte) into
// rax. Uses rcx, rdx, rsi, rdi.
func (b *xbuilder) ursqrte(k, rn uint32) {
	a := &b.a
	b.loadLane(rax, rn, 2, k, false)
	a.movRR(false, rcx, rax)
	a.shiftRI(false, shShr, rcx, 30)
	low := a.jcc(ccE)
	a.shiftRI(false, shShr, rax, 23)
	b.rsqrtEstimateInt()
	a.shiftRI(true, shShl, rax, 23)
	done := a.jmp()
	a.patch32(low, a.pos())
	a.movImm(rax, 0xffffffff)
	a.patch32(done, a.pos())
}

// rsqrtEstimateInt computes kwemu's rsqrtEstimateInt of rax (128-511)
// into rax: of x (below 256, 2a + 1; else ((a >> 1) << 1 + 1) * 2), the
// least b+1 of 513-1024 with x (b+1)^2 >= 2^28, by halving [513, 1024]
// ten times; (b + 1) / 2. Uses rcx, rdx, rsi, rdi.
func (b *xbuilder) rsqrtEstimateInt() {
	a := &b.a
	a.aluRI(false, aluCmp, rax, 256)
	big := a.jcc(ccAE)
	a.aluRR(false, aluAdd, rax, rax)
	a.aluRI(false, aluOr, rax, 1)
	xdone := a.jmp()
	a.patch32(big, a.pos())
	a.aluRI(false, aluOr, rax, 1)
	a.aluRR(false, aluAdd, rax, rax)
	a.patch32(xdone, a.pos())
	// rsi = lo, rdi = hi: the least c in [lo, hi] with x c^2 >= 2^28.
	a.movImm(rsi, 513)
	a.movImm(rdi, 1024)
	for range 10 {
		a.movRR(true, rcx, rsi)
		a.aluRR(true, aluAdd, rcx, rdi)
		a.shiftRI(true, shShr, rcx, 1)
		a.movRR(true, rdx, rcx)
		a.imulRR(true, rdx, rcx)
		a.imulRR(true, rdx, rax)
		a.aluRI(true, aluCmp, rdx, 1<<28)
		less := a.jcc(ccB)
		a.movRR(true, rdi, rcx)
		next := a.jmp()
		a.patch32(less, a.pos())
		a.lea(rsi, mem{base: rcx, index: rsp, scale: 1, disp: 1})
		a.patch32(next, a.pos())
	}
	a.movRR(true, rax, rdi)
	a.shiftRI(true, shShr, rax, 1)
}

// recipEstimateInt computes kwemu's recipEstimateInt of rax (256-511)
// into rax: (2^19 / (2a + 1) + 1) / 2. Uses rcx, rdx.
func (b *xbuilder) recipEstimateInt() {
	a := &b.a
	a.aluRR(false, aluAdd, rax, rax)
	a.aluRI(false, aluOr, rax, 1)
	a.movRR(true, rcx, rax)
	a.movImm(rax, 1<<19)
	a.testRR(true, rcx, rcx)
	zero := a.jcc(ccE) // never: the divisor is at least 513
	a.movImm(rdx, 0)
	a.unary(true, unDiv, rcx)
	a.patch32(zero, a.pos())
	a.aluRI(true, aluAdd, rax, 1)
	a.shiftRI(true, shShr, rax, 1)
}

// advHalves emits CNT, NOT, RBIT and PMUL, of bytes, on each 64 bits at
// once.
func (b *xbuilder) advHalves(s advSem) {
	a := &b.a
	halves := []xreg{r10}
	if s.q {
		halves = append(halves, r11)
	}
	const m55, m33, m0f, m01 = 0x5555555555555555, 0x3333333333333333, 0x0f0f0f0f0f0f0f0f, 0x0101010101010101
	// swap exchanges the bits of x masked by m with those n above them.
	swap := func(x xreg, m uint64, n uint8) {
		a.movImm(rsi, m)
		a.movRR(true, rcx, x)
		a.shiftRI(true, shShr, rcx, n)
		a.aluRR(true, aluAnd, rcx, rsi)
		a.aluRR(true, aluAnd, x, rsi)
		a.shiftRI(true, shShl, x, n)
		a.aluRR(true, aluOr, x, rcx)
	}
	for h, d := range halves {
		a.load(true, d, memOf(r9, int32(16*s.rn+8*uint32(h))))
		switch s.op {
		case advNot:
			a.unary(true, unNot, d)
		case advRbit:
			swap(d, m55, 1)
			swap(d, m33, 2)
			swap(d, m0f, 4)
		case advCnt:
			// x - (x >> 1 & 0x55..), then pairs, then nibbles.
			a.movImm(rsi, m55)
			a.movRR(true, rcx, d)
			a.shiftRI(true, shShr, rcx, 1)
			a.aluRR(true, aluAnd, rcx, rsi)
			a.aluRR(true, aluSub, d, rcx)
			a.movImm(rsi, m33)
			a.movRR(true, rcx, d)
			a.shiftRI(true, shShr, rcx, 2)
			a.aluRR(true, aluAnd, rcx, rsi)
			a.aluRR(true, aluAnd, d, rsi)
			a.aluRR(true, aluAdd, d, rcx)
			a.movRR(true, rcx, d)
			a.shiftRI(true, shShr, rcx, 4)
			a.aluRR(true, aluAdd, d, rcx)
			a.movImm(rsi, m0f)
			a.aluRR(true, aluAnd, d, rsi)
		case advPmul:
			// Of each bit i of m's bytes: n's bytes shifted left by i
			// within each byte, where the bit is set.
			a.load(true, rdx, memOf(r9, int32(16*s.rm+8*uint32(h))))
			a.movRR(true, rdi, d)
			a.movImm(d, 0)
			for i := range uint8(8) {
				// rax = the bytes of m with bit i set, all ones.
				a.movRR(true, rax, rdx)
				a.shiftRI(true, shShr, rax, i)
				a.movImm(rsi, m01)
				a.aluRR(true, aluAnd, rax, rsi)
				a.movImm(rsi, 0xff)
				a.imulRR(true, rax, rsi)
				// rcx = n's bytes, each shifted left by i.
				a.movImm(rsi, splat(0, 0xff>>i))
				a.movRR(true, rcx, rdi)
				a.aluRR(true, aluAnd, rcx, rsi)
				if i > 0 {
					a.shiftRI(true, shShl, rcx, i)
				}
				a.aluRR(true, aluAnd, rcx, rax)
				a.aluRR(true, aluXor, d, rcx)
			}
		}
	}
}

// advExt emits EXT: bytes index on of Vm:Vn (of their low halves for 64
// bits), by double-precision shifts of the four (two) 64-bit words.
func (b *xbuilder) advExt(s advSem) {
	a := &b.a
	words := []mem{vlo(s.rn), vhi(s.rn), vlo(s.rm), vhi(s.rm)}
	if !s.q {
		words = []mem{vlo(s.rn), vlo(s.rm)}
	}
	j, sh := s.index/8, uint8(8*(s.index%8))
	outs := []xreg{r10}
	if s.q {
		outs = append(outs, r11)
	}
	for h, d := range outs {
		a.load(true, d, words[int(j)+h])
		if sh > 0 {
			a.load(true, rax, words[int(j)+h+1])
			a.shrdRI(true, d, rax, sh)
		}
	}
}

// advTbl emits TBL and TBX on SSSE3: for each table register r, PSHUFB
// of it by the indexes less 16 r, in range of it or made to give zero.
func (b *xbuilder) advTbl(s advSem) {
	a := &b.a
	a.movdquLoad(0, vlo(s.rm)) // the indexes
	a.movdqa(1, 0)
	a.p(pXOR, 1, 1) // the result
	b.xconst(5, 6, splat(0, 0x0f), splat(0, 0x0f))
	b.xconst(4, 6, splat(0, 0x10), splat(0, 0x10))
	for r := range s.shift {
		// XMM2 = the indexes less 16 r; XMM3 = all ones where in range.
		a.movdqa(2, 0)
		for range r {
			a.p(pSUBB, 2, 4)
		}
		a.movdqa(3, 2)
		a.p(pMINUB, 3, 5)
		a.p(pCMPEQB, 3, 2)
		// Out of range: bit 7 set, which PSHUFB makes zero.
		a.p(pANDN, 3, 4)        // 0x10 where out of range
		a.pShift(0x71, 6, 3, 3) // 0x80 (words shifted: no bit crosses a byte)
		a.p(pOR, 2, 3)
		a.movdquLoad(3, vlo((s.rn+r)%32))
		a.p38(pSHUFB, 3, 2)
		a.p(pOR, 1, 3)
	}
	if s.acc {
		// TBX: Vd's bytes where the index is out of every register.
		b.xconst(5, 6, splat(0, uint64(16*s.shift-1)), splat(0, uint64(16*s.shift-1)))
		a.movdqa(3, 0)
		a.p(pMINUB, 3, 5)
		a.p(pCMPEQB, 3, 0) // in range
		a.movdquLoad(2, vlo(s.rd))
		a.p(pANDN, 3, 2)
		a.p(pOR, 1, 3)
	}
	if s.q {
		a.movdquStore(vlo(s.rd), 1)
		return
	}
	a.movqFromX(true, rax, 1)
	a.store(true, vlo(s.rd), rax)
	a.movImm(rcx, 0)
	a.store(true, vhi(s.rd), rcx)
}
