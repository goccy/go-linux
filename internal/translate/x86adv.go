package translate

// The amd64 translator's AdvSIMD integer instructions (advsimd.go): the
// three same class on SSE (128 bits at a time in XMM0-7, the V
// registers loaded and stored whole), but for the 32- and 64-bit
// saturating operations and the 64-bit compares, which run element by
// element in general registers; the copy and across-lanes classes in
// general registers. Each gives kwemu's elements and FPSR.QC.

// SSE2 integer opcodes (66 0F op).
const (
	pADDB, pADDW, pADDD, pADDQ     = 0xfc, 0xfd, 0xfe, 0xd4
	pSUBB, pSUBW, pSUBD, pSUBQ     = 0xf8, 0xf9, 0xfa, 0xfb
	pADDUSB, pADDUSW               = 0xdc, 0xdd
	pSUBUSB, pSUBUSW               = 0xd8, 0xd9
	pADDSB, pADDSW                 = 0xec, 0xed
	pSUBSB, pSUBSW                 = 0xe8, 0xe9
	pCMPEQB, pCMPEQW, pCMPEQD      = 0x74, 0x75, 0x76
	pCMPGTB, pCMPGTW, pCMPGTD      = 0x64, 0x65, 0x66
	pAND, pANDN, pOR, pXOR         = 0xdb, 0xdf, 0xeb, 0xef
	pMAXUB, pMINUB, pMAXSW, pMINSW = 0xde, 0xda, 0xee, 0xea
	pMULLW, pAVGB, pAVGW           = 0xd5, 0xe0, 0xe3
	pUNPCKLQDQ, pUNPCKHQDQ         = 0x6c, 0x6d
	pUNPCKLDQ                      = 0x62
)

// 66 0F 38 op: PSHUFB (SSSE3); the rest SSE4.1.
const (
	pSHUFB                         = 0x00
	pMAXSB, pMAXUW, pMAXSD, pMAXUD = 0x3c, 0x3e, 0x3d, 0x3f
	pMINSB, pMINUW, pMINSD, pMINUD = 0x38, 0x3a, 0x39, 0x3b
	pMULLD                         = 0x40
)

// p emits d = d op s (66 0F op).
func (a *xasm) p(op byte, d, s xreg) { a.xmmOp(0x66, false, []byte{op}, d, s) }

// p38 emits d = d op s (66 0F 38 op).
func (a *xasm) p38(op byte, d, s xreg) { a.xmmOp(0x66, false, []byte{0x38, op}, d, s) }

// pShift emits a shift of x by n: op 71 (words), 72 (dwords), 73
// (qwords, and the whole register's bytes), ext /2 right, /4 right
// arithmetic, /6 left, /3 and /7 the register's bytes right and left.
func (a *xasm) pShift(op byte, ext, x xreg, n uint8) {
	a.byte1(0x66)
	a.byte1(0x0f, op)
	a.modrmReg(ext, x)
	a.byte1(n)
}

// movdquLoad / movdquStore: x = the 16 bytes at m, or the other way.
func (a *xasm) movdquLoad(x xreg, m mem)  { a.xmmMem(0xf3, false, []byte{0x6f}, x, m) }
func (a *xasm) movdquStore(m mem, x xreg) { a.xmmMem(0xf3, false, []byte{0x7f}, x, m) }

// movdqaLoad / movdqaStore: the same of an m aligned to 16 bytes, which is
// one access to the other processors.
func (a *xasm) movdqaLoad(x xreg, m mem)  { a.xmmMem(0x66, false, []byte{0x6f}, x, m) }
func (a *xasm) movdqaStore(m mem, x xreg) { a.xmmMem(0x66, false, []byte{0x7f}, x, m) }

// pmovmskb: r = the top bit of each of x's bytes.
func (a *xasm) pmovmskb(r, x xreg) { a.xmmOp(0x66, false, []byte{0xd7}, r, x) }

// x86AdvOK says whether the amd64 translator computes instruction s:
// all but where the host lacks what the SSE forms need.
func x86AdvOK(s advSem) bool {
	switch {
	case s.op == advTbl:
		return x86SSSE3
	case advSSEForm(s):
		switch s.op {
		case advSmax, advUmax, advSmin, advUmin, advSabd, advUabd, advSaba, advUaba, advMul, advMla, advMls:
			// SSE4.1's PMAXSB, PMAXUW, PMULLD ... (the rest have no 8- or
			// 32-bit forms before it).
			if !x86SSE41 {
				return false
			}
		}
		return !s.pair || x86SSSE3
	}
	return true
}

// advSSEForm says whether s runs on SSE (advSSE, or advLanes for some
// of 32 and 64 bits): the three same operations but the shifts by
// register, PMUL and the doubling multiplies. The rest run in general
// registers (x86advgen.go).
func advSSEForm(s advSem) bool {
	if s.byElem {
		return false
	}
	switch s.op {
	case advAdd, advSub, advSqadd, advUqadd, advSqsub, advUqsub, advCmgt, advCmhi, advCmge, advCmhs, advCmeq, advCmtst,
		advShadd, advUhadd, advSrhadd, advUrhadd, advShsub, advUhsub,
		advSmax, advUmax, advSmin, advUmin, advSabd, advUabd, advSaba, advUaba, advMul, advMla, advMls:
		return true
	}
	return false
}

// xconst puts the 128-bit value hi:lo in XMM x. Uses rax and XMM t.
func (b *xbuilder) xconst(x, t xreg, lo, hi uint64) {
	a := &b.a
	a.movImm(rax, lo)
	a.movqToX(true, x, rax)
	a.movImm(rax, hi)
	a.movqToX(true, t, rax)
	a.p(pUNPCKLQDQ, x, t)
}

// splat is v's low 8 << size bits in every element of 64 bits.
func splat(size uint8, v uint64) uint64 {
	w := uint(8) << size
	if w == 64 {
		return v
	}
	v &= 1<<w - 1
	r := uint64(0)
	for s := uint(0); s < 64; s += w {
		r |= v << s
	}
	return r
}

// advInsn emits instruction s.
func (b *xbuilder) advInsn(s advSem) {
	b.a.load(true, r9, memOf(xS, 8*miscVRegs))
	switch s.op {
	case advDupElem, advInsElem, advInsGen, advUmov, advSmov:
		b.advCopy(s)
	case advAddv, advAddlv, advMaxv, advMinv:
		b.advAcross(s)
	case advTbl:
		b.advTbl(s)
	default:
		if !advSSEForm(s) {
			b.advGen(s)
			return
		}
		if s.size >= 2 && s.saturates() || s.size == 3 && s.op != advAdd && s.op != advSub {
			b.advLanes(s)
			return
		}
		b.advSSE(s)
	}
}

// laneMem is element k (of 1 << size bytes) of V register v.
func laneMem(v uint32, size uint8, k uint32) mem {
	return memOf(r9, int32(16*v+k<<size))
}

// loadLane loads element k of v into r: zero- or sign-extended (signed)
// to 64 bits.
func (b *xbuilder) loadLane(r xreg, v uint32, size uint8, k uint32, signed bool) {
	a := &b.a
	m := laneMem(v, size, k)
	switch {
	case size == 3:
		a.load(true, r, m)
	case size == 2 && signed:
		a.loadSX32(r, m)
	case size == 2:
		a.load(false, r, m)
	case size == 1 && signed:
		a.loadSX16(true, r, m)
	case size == 1:
		a.loadZX16(r, m)
	case signed:
		a.loadSX8(true, r, m)
	default:
		a.loadZX8(r, m)
	}
}

// storeLane stores r's low 1 << size bytes as element k of v.
func (b *xbuilder) storeLane(v uint32, size uint8, k uint32, r xreg) {
	a := &b.a
	m := laneMem(v, size, k)
	switch size {
	case 3:
		a.store(true, m, r)
	case 2:
		a.store(false, m, r)
	case 1:
		a.store16(m, r)
	default:
		a.store8(m, r)
	}
}

// advCopy emits DUP (element), INS, UMOV, SMOV.
func (b *xbuilder) advCopy(s advSem) {
	a := &b.a
	switch s.op {
	case advDupElem:
		b.loadLane(rax, s.rn, s.size, s.index, false)
		if s.scalar {
			a.store(true, vlo(s.rd), rax)
			a.movImm(rcx, 0)
			a.store(true, vhi(s.rd), rcx)
			return
		}
		if s.size < 3 {
			a.movImm(rcx, splat(s.size, 1))
			a.imulRR(true, rax, rcx)
		}
		a.store(true, vlo(s.rd), rax)
		if !s.q {
			a.movImm(rax, 0)
		}
		a.store(true, vhi(s.rd), rax)
	case advInsElem:
		b.loadLane(rax, s.rn, s.size, s.index2, false)
		b.storeLane(s.rd, s.size, s.index, rax)
	case advInsGen:
		b.get(rax, s.rn, false)
		b.storeLane(s.rd, s.size, s.index, rax)
	case advUmov:
		b.loadLane(rax, s.rn, s.size, s.index, false)
		b.set(s.rd, false, true, rax)
	case advSmov:
		b.loadLane(rax, s.rn, s.size, s.index, true)
		b.set(s.rd, false, s.q, rax)
	}
}

// advAcross emits ADDV, SADDLV, UADDLV, [SU]MAXV, [SU]MINV: element by
// element into rax, the result in Vd's low element (of twice the size
// for ADDLV), the rest cleared.
func (b *xbuilder) advAcross(s advSem) {
	a := &b.a
	signed := !s.unsigned && s.op != advAddv
	n := uint32(s.lanes())
	b.loadLane(rax, s.rn, s.size, 0, signed)
	for k := uint32(1); k < n; k++ {
		b.loadLane(rcx, s.rn, s.size, k, signed)
		switch s.op {
		case advAddv, advAddlv:
			a.aluRR(true, aluAdd, rax, rcx)
		default:
			a.aluRR(true, aluCmp, rax, rcx)
			c := map[bool]xcond{true: ccL, false: ccB}[signed] // rax < rcx
			if s.op == advMinv {
				c ^= 1 // rax >= rcx: take rcx
			}
			a.cmov(true, c, rax, rcx)
		}
	}
	size := s.size
	if s.op == advAddlv {
		size++
	}
	if size < 3 {
		// The element's bits only.
		a.movImm(rcx, ones(uint32(8)<<size))
		a.aluRR(true, aluAnd, rax, rcx)
	}
	a.store(true, vlo(s.rd), rax)
	a.movImm(rcx, 0)
	a.store(true, vhi(s.rd), rcx)
}

// advLanes emits a three same operation of 32- or 64-bit elements in
// general registers, element by element (each depends on its own
// operands only, so a result may be stored before the next is loaded):
// the saturating ones, and the 64-bit compares. QC gathers in r10.
func (b *xbuilder) advLanes(s advSem) {
	a := &b.a
	n := uint32(s.lanes())
	w := s.size == 3
	a.movImm(r10, 0)
	signed := false
	switch s.op {
	case advSqadd, advSqsub, advCmgt, advCmge:
		signed = true
	}
	for k := uint32(0); k < n; k++ {
		b.loadLane(rax, s.rn, s.size, k, signed && !w)
		b.loadLane(rcx, s.rm, s.size, k, signed && !w)
		switch s.op {
		case advCmgt, advCmhi, advCmge, advCmhs, advCmeq:
			c := map[advOp]xcond{advCmgt: ccG, advCmhi: ccA, advCmge: ccGE, advCmhs: ccAE, advCmeq: ccE}[s.op]
			a.aluRR(true, aluCmp, rax, rcx)
			a.movImmKeepFlags(rax, 0)
			a.setcc(c, rax)
			a.unary(true, unNeg, rax)
		case advCmtst:
			a.testRR(true, rax, rcx)
			a.movImmKeepFlags(rax, 0)
			a.setcc(ccNE, rax)
			a.unary(true, unNeg, rax)
		case advSqadd, advSqsub, advUqadd, advUqsub:
			b.satLane(s, rax, rcx)
		}
		b.storeLane(s.rd, s.size, k, rax)
	}
	if s.saturates() {
		a.testRR(true, r10, r10)
		none := a.jcc(ccE)
		b.fpOrFPSR(1 << 27) // QC
		a.patch32(none, a.pos())
	}
	b.advClearRest(s)
}

// satLane computes rax = rax op rcx saturated (32-bit elements: of
// their values extended to 64 bits), r10 nonzero where it saturated.
// Uses rdx.
func (b *xbuilder) satLane(s advSem, x, y xreg) {
	a := &b.a
	add := s.op == advSqadd || s.op == advUqadd
	signed := s.op == advSqadd || s.op == advSqsub
	op := aluSub
	if add {
		op = aluAdd
	}
	if s.size == 3 {
		// 64 bits: the flags tell; the bound is had of the operand's sign.
		a.aluRR(true, op, x, y)
		var c xcond
		switch {
		case signed:
			c = ccO
		default:
			c = ccB // carry (add), borrow (sub)
		}
		ok := a.jcc(c ^ 1)
		a.aluRI(false, aluOr, r10, 1)
		switch {
		case signed:
			// Overflow: the sign of the true result is y's for add, its
			// opposite for subtract: the bound of that sign.
			a.movRR(true, x, y)
			a.shiftRI(true, shSar, x, 63)
			if !add {
				a.unary(true, unNot, x)
			}
			a.movImm(rdx, 1<<63-1)
			a.aluRR(true, aluXor, x, rdx)
		case add:
			a.movImm(x, ^uint64(0))
		default:
			a.movImm(x, 0)
		}
		a.patch32(ok, a.pos())
		return
	}
	// 32 bits, extended (signed: sign-, else zero-) to 64: exact.
	a.aluRR(true, op, x, y)
	lo, hi := uint64(0), uint64(1<<32-1)
	if signed {
		lo, hi = uint64(1<<64-1<<31), 1<<31-1
	}
	a.movImm(rdx, hi)
	a.aluRR(true, aluCmp, x, rdx)
	over := a.jcc(ccG)
	a.movImm(rdx, lo)
	a.aluRR(true, aluCmp, x, rdx)
	under := a.jcc(ccL)
	done := a.jmp()
	a.patch32(over, a.pos())
	a.movImm(x, hi)
	a.aluRI(false, aluOr, r10, 1)
	d2 := a.jmp()
	a.patch32(under, a.pos())
	a.movImm(x, lo)
	a.aluRI(false, aluOr, r10, 1)
	a.patch32(done, a.pos())
	a.patch32(d2, a.pos())
}

// advClearRest clears what a 64-bit or scalar result leaves of Vd. Uses
// rax, rcx.
func (b *xbuilder) advClearRest(s advSem) {
	a := &b.a
	bytes := s.lanes() << s.size
	if bytes == 16 {
		return
	}
	if bytes < 8 {
		a.load(true, rax, vlo(s.rd))
		a.movImm(rcx, 1<<(8*bytes)-1)
		a.aluRR(true, aluAnd, rax, rcx)
		a.store(true, vlo(s.rd), rax)
	}
	a.movImm(rcx, 0)
	a.store(true, vhi(s.rd), rcx)
}

// movdqa: d = s.
func (a *xasm) movdqa(d, s xreg) { a.xmmOp(0x66, false, []byte{0x6f}, d, s) }

// pairMask is PSHUFB's selector that puts the even elements (of 1 <<
// size bytes) of a register's low 16 (q) or 8 bytes first and the odd
// ones after them, each group 8 (q) or 4 bytes; zeros after.
func pairMask(size uint8, q bool) (lo, hi uint64) {
	n := 8
	if q {
		n = 16
	}
	e := 1 << size
	var sel [16]byte
	for k := range sel {
		sel[k] = 0x80
	}
	p := 0
	for parity := range 2 {
		for el := parity; el*e < n; el += 2 {
			for k := range e {
				sel[p] = byte(el*e + k)
				p++
			}
		}
	}
	for k := range 8 {
		lo |= uint64(sel[k]) << (8 * k)
		hi |= uint64(sel[8+k]) << (8 * k)
	}
	return lo, hi
}

// advPairs leaves in XMM0 the first elements of each pair of Vn's then
// Vm's elements (loaded in XMM0, XMM1), in XMM1 the second: ADDP, MAXP,
// MINP are then of the two.
func (b *xbuilder) advPairs(s advSem) {
	a := &b.a
	if s.size == 3 {
		a.movdqa(2, 0)
		a.p(pUNPCKLQDQ, 0, 1)
		a.p(pUNPCKHQDQ, 2, 1)
		a.movdqa(1, 2)
		return
	}
	lo, hi := pairMask(s.size, s.q)
	b.xconst(3, 4, lo, hi)
	a.p38(pSHUFB, 0, 3)
	a.p38(pSHUFB, 1, 3)
	if s.q {
		a.movdqa(2, 0)
		a.p(pUNPCKLQDQ, 0, 1)
		a.p(pUNPCKHQDQ, 2, 1)
		a.movdqa(1, 2)
		return
	}
	a.p(pUNPCKLDQ, 0, 1)
	a.movdqa(1, 0)
	a.pShift(0x73, 3, 1, 8) // PSRLDQ: the odd ones down
}

// bySize picks an opcode by element size.
func bySize(size uint8, ops ...byte) byte { return ops[size] }

// shr1 shifts every element of x right by one, logically. Uses XMM t
// (for bytes).
func (b *xbuilder) shr1(size uint8, x, t xreg) {
	a := &b.a
	switch size {
	case 0:
		a.pShift(0x71, 2, x, 1)
		b.xconst(t, 7, splat(0, 0x7f), splat(0, 0x7f))
		a.p(pAND, x, t)
	case 1:
		a.pShift(0x71, 2, x, 1)
	case 2:
		a.pShift(0x72, 2, x, 1)
	}
}

// advSSE emits a three same operation on SSE: Vn in XMM0, Vm in XMM1,
// the result stored from the register advSSEOp leaves it in.
func (b *xbuilder) advSSE(s advSem) {
	a := &b.a
	a.movdquLoad(0, vlo(s.rn))
	a.movdquLoad(1, vlo(s.rm))
	if s.pair {
		b.advPairs(s)
	}
	res := b.advSSEOp(s)
	if s.q && !s.scalar {
		a.movdquStore(vlo(s.rd), res)
		return
	}
	a.movqFromX(true, rax, res)
	if bytes := s.lanes() << s.size; bytes < 8 {
		a.movImm(rcx, 1<<(8*bytes)-1)
		a.aluRR(true, aluAnd, rax, rcx)
	}
	a.store(true, vlo(s.rd), rax)
	a.movImm(rcx, 0)
	a.store(true, vhi(s.rd), rcx)
}

// advSSEOp computes s of XMM0 and XMM1 (and Vd), saying where the result
// is. Uses XMM2-7, rax, rcx.
func (b *xbuilder) advSSEOp(s advSem) xreg {
	a := &b.a
	sz := s.size
	// ones puts all ones in XMM x.
	ones := func(x xreg) {
		a.movdqa(x, 0)
		a.p(pCMPEQB, x, x)
	}
	// bias: the elements' sign bits, in XMM x.
	bias := func(x xreg) {
		v := splat(sz, 1<<((8<<sz)-1))
		b.xconst(x, 7, v, v)
	}
	switch s.op {
	case advAdd:
		a.p(bySize(sz, pADDB, pADDW, pADDD, pADDQ), 0, 1)
	case advSub:
		a.p(bySize(sz, pSUBB, pSUBW, pSUBD, pSUBQ), 0, 1)
	case advSqadd, advUqadd, advSqsub, advUqsub:
		// 8 and 16 bits: QC where the saturated result is not the wrapped.
		var sat, wrap byte
		switch s.op {
		case advSqadd:
			sat, wrap = bySize(sz, pADDSB, pADDSW), bySize(sz, pADDB, pADDW)
		case advUqadd:
			sat, wrap = bySize(sz, pADDUSB, pADDUSW), bySize(sz, pADDB, pADDW)
		case advSqsub:
			sat, wrap = bySize(sz, pSUBSB, pSUBSW), bySize(sz, pSUBB, pSUBW)
		default:
			sat, wrap = bySize(sz, pSUBUSB, pSUBUSW), bySize(sz, pSUBB, pSUBW)
		}
		a.movdqa(2, 0)
		a.p(wrap, 2, 1)
		a.p(sat, 0, 1)
		a.p(pCMPEQB, 2, 0)
		a.pmovmskb(rax, 2)
		a.unary(false, unNot, rax)
		a.aluRI(false, aluAnd, rax, int32(1<<(s.lanes()<<sz)-1))
		none := a.jcc(ccE)
		b.fpOrFPSR(1 << 27) // QC
		a.patch32(none, a.pos())
	case advCmeq:
		a.p(bySize(sz, pCMPEQB, pCMPEQW, pCMPEQD), 0, 1)
	case advCmgt, advCmhi:
		if s.op == advCmhi {
			bias(3)
			a.p(pXOR, 0, 3)
			a.p(pXOR, 1, 3)
		}
		a.p(bySize(sz, pCMPGTB, pCMPGTW, pCMPGTD), 0, 1)
	case advCmge, advCmhs:
		// n >= m: not m > n.
		if s.op == advCmhs {
			bias(3)
			a.p(pXOR, 0, 3)
			a.p(pXOR, 1, 3)
		}
		a.p(bySize(sz, pCMPGTB, pCMPGTW, pCMPGTD), 1, 0)
		ones(2)
		a.p(pXOR, 1, 2)
		return 1
	case advCmtst:
		a.p(pAND, 0, 1)
		a.p(pXOR, 1, 1)
		a.p(bySize(sz, pCMPEQB, pCMPEQW, pCMPEQD), 0, 1)
		ones(2)
		a.p(pXOR, 0, 2)
	case advSmax, advUmax, advSmin, advUmin:
		b.minMax(s.op, sz, 0, 1)
	case advSabd, advUabd, advSaba, advUaba:
		signed := s.op == advSabd || s.op == advSaba
		mx, mn := advUmax, advUmin
		if signed {
			mx, mn = advSmax, advSmin
		}
		a.movdqa(2, 0)
		b.minMax(mx, sz, 0, 1)
		b.minMax(mn, sz, 2, 1)
		a.p(bySize(sz, pSUBB, pSUBW, pSUBD), 0, 2)
		if s.op == advSaba || s.op == advUaba {
			a.movdquLoad(2, vlo(s.rd))
			a.p(bySize(sz, pADDB, pADDW, pADDD), 0, 2)
		}
	case advMul, advMla, advMls:
		switch sz {
		case 0:
			// Bytes: of the words' products, the low byte is the even
			// bytes'; the odd bytes' of the words shifted down.
			a.movdqa(2, 0)
			a.movdqa(3, 1)
			a.p(pMULLW, 0, 1)
			a.pShift(0x71, 2, 2, 8)
			a.pShift(0x71, 2, 3, 8)
			a.p(pMULLW, 2, 3)
			a.pShift(0x71, 6, 2, 8)
			b.xconst(3, 4, splat(1, 0xff), splat(1, 0xff))
			a.p(pAND, 0, 3)
			a.p(pOR, 0, 2)
		case 1:
			a.p(pMULLW, 0, 1)
		default:
			a.p38(pMULLD, 0, 1)
		}
		if s.op != advMul {
			a.movdquLoad(2, vlo(s.rd))
			if s.op == advMla {
				a.p(bySize(sz, pADDB, pADDW, pADDD), 0, 2)
			} else {
				a.p(bySize(sz, pSUBB, pSUBW, pSUBD), 2, 0)
				return 2
			}
		}
	case advUhadd, advShadd, advUrhadd, advSrhadd, advUhsub, advShsub:
		signed := s.op == advShadd || s.op == advSrhadd || s.op == advShsub
		if signed {
			// Of the values biased to unsigned (the sum's and the
			// difference's halves are the same, the sum's bias undone).
			bias(5)
			a.p(pXOR, 0, 5)
			a.p(pXOR, 1, 5)
		}
		switch s.op {
		case advUhadd, advShadd:
			// (n & m) + ((n ^ m) >> 1)
			a.movdqa(2, 0)
			a.p(pXOR, 2, 1)
			b.shr1(sz, 2, 3)
			a.p(pAND, 0, 1)
			a.p(bySize(sz, pADDB, pADDW, pADDD), 0, 2)
		case advUrhadd, advSrhadd:
			if sz < 2 {
				a.p(bySize(sz, pAVGB, pAVGW), 0, 1)
				break
			}
			// (n | m) - ((n ^ m) >> 1)
			a.movdqa(2, 0)
			a.p(pXOR, 2, 1)
			b.shr1(sz, 2, 3)
			a.p(pOR, 0, 1)
			a.p(pSUBD, 0, 2)
		default:
			// ((n ^ m) >> 1) - (~n & m)
			a.movdqa(2, 0)
			a.p(pXOR, 2, 1)
			b.shr1(sz, 2, 3)
			a.p(pANDN, 0, 1) // ~n & m
			a.p(bySize(sz, pSUBB, pSUBW, pSUBD), 2, 0)
			return 2
		}
		if signed {
			a.p(pXOR, 0, 5)
		}
	}
	return 0
}

// minMax emits d = max or min (op) of d and s, elements of size.
func (b *xbuilder) minMax(op advOp, size uint8, d, s xreg) {
	a := &b.a
	type form struct {
		sse2 bool
		op   byte
	}
	t := map[advOp][3]form{
		advUmax: {{true, pMAXUB}, {false, pMAXUW}, {false, pMAXUD}},
		advUmin: {{true, pMINUB}, {false, pMINUW}, {false, pMINUD}},
		advSmax: {{false, pMAXSB}, {true, pMAXSW}, {false, pMAXSD}},
		advSmin: {{false, pMINSB}, {true, pMINSW}, {false, pMINSD}},
	}[op][size]
	if t.sse2 {
		a.p(t.op, d, s)
	} else {
		a.p38(t.op, d, s)
	}
}
