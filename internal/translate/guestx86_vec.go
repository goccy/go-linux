package translate

// The SSE and AVX instructions of an x86-64 guest, by way of the
// translators' AdvSIMD and floating-point instructions.
//
// V0-V15 hold the low halves of YMM0-YMM15 (XMM0-XMM15). The high halves
// stay in the state (state.upper), from which an instruction of 256 bits
// takes them (opUpper): it does the work of its low half, then that of its
// high one. V16-V31 are scratch within an instruction.
//
// # Floating point
//
// Arithmetic runs under the guest's MXCSR (its rounding in FPCR, and
// FPSR's flags, which Go adds to MXCSR's: loadRegsX86, storeRegsX86).
// Where the two architectures differ kwemu runs the instruction:
//
//   - all of it under an MXCSR that unmasks an exception, or that takes or
//     makes denormals zero (gxFPM is not 0 then);
//   - one with a NaN among its results: x86 takes the first operand's, arm64 a
//     signalling one's first, and their default NaNs differ in the sign;
//   - a conversion to an integer that does not fit.
//
// Two flags of MXCSR's may differ from an x86 processor's: DE (an operand
// was denormal) is not set, for arm64 has none of its meaning, and UE is
// set also for an inexact result that only its rounding made normal.

const (
	vM0, vM1 = 16, 17 // the operand in memory
	vD0, vD1 = 18, 19 // results that are not known good yet
	vUA, vUB = 20, 21 // high halves
	// vT0-vT5 are the lane functions' own.
	vT0, vT1, vT2, vT3, vT4, vT5 = 22, 23, 24, 25, 26, 27
)

// gxFPM is the register that is 0 if translated code may run the guest's
// floating-point arithmetic.
const gxFPM = 27

// laneFunc emits d = a op b of 128 bits. It writes d only with its last
// instruction, so that d may be a or b. A function of one operand takes b.
type laneFunc func(l *gxLower, d, a, b uint32)

// gxVec is how a vector instruction is lowered.
type gxVec struct {
	fp  bool // it depends on MXCSR
	nan bool // it is kwemu's if a result is a NaN (steps)
	// steps: it may leave for kwemu for another reason.
	steps bool
	// sets: it sets the arithmetic flags.
	sets  bool
	lower func(l *gxLower, i *gxInsn)
}

// prefix is the mandatory prefix: 0 none, 1 66, 2 F3, 3 F2.
func (i *gxInsn) prefix() byte {
	switch {
	case i.vex:
		return i.pp
	case i.repne:
		return 3
	case i.rep:
		return 2
	case i.size16:
		return 1
	}
	return 0
}

// ---- the translators' instructions -------------------------------------------

func vmov(l *gxLower, d, n uint32) {
	if d != n {
		l.v3(0x4ea01c00, d, n, n)
	}
}

// v3 appends w with registers d, n and m.
func (l *gxLower) v3(w, d, n, m uint32) { l.word(w | m<<16 | n<<5 | d) }

func (l *gxLower) v2(w, d, n uint32) { l.word(w | n<<5 | d) }

// same is the instruction w of three registers, and flip the same with
// the operands exchanged.
func same(w uint32) laneFunc { return func(l *gxLower, d, a, b uint32) { l.v3(w, d, a, b) } }
func flip(w uint32) laneFunc { return func(l *gxLower, d, a, b uint32) { l.v3(w, d, b, a) } }
func one(w uint32) laneFunc  { return func(l *gxLower, d, _, b uint32) { l.v2(w, d, b) } }

// By element size (log2 of the bytes).
func sz(size uint32) uint32 { return size << 22 }

const (
	vADD   = 0x4e208400
	vSUB   = 0x6e208400
	vCMEQ  = 0x6e208c00
	vCMGT  = 0x4e203400
	vCMHI  = 0x6e203400
	vSMAX  = 0x4e206400
	vUMAX  = 0x6e206400
	vSMIN  = 0x4e206c00
	vUMIN  = 0x6e206c00
	vUMAXP = 0x6e20a400
	vMUL   = 0x4e209c00
	vADDP  = 0x4e20bc00
	vSQADD = 0x4e200c00
	vUQADD = 0x6e200c00
	vSQSUB = 0x4e202c00
	vUQSUB = 0x6e202c00
	vURHAD = 0x6e201400
	vUABD  = 0x6e207400
	vSSHL  = 0x4e204400
	vUSHL  = 0x6e204400
	vAND   = 0x4e201c00
	vBIC   = 0x4e601c00
	vORR   = 0x4ea01c00
	vEOR   = 0x6e201c00
	vBSL   = 0x6e601c00
	vZIP1  = 0x4e003800
	vZIP2  = 0x4e007800
	vUZP1  = 0x4e001800
	vUZP2  = 0x4e005800
	vEXT   = 0x6e000000
	vTBL   = 0x4e000000
	vNEG   = 0x6e20b800
	vABS   = 0x4e20b800
	vCMLT0 = 0x4e20a800
	vCMEQ0 = 0x4e209800
	vXTN   = 0x0e212800
	vSMULL = 0x0e20c000 // | 1<<30: SMULL2; | 1<<29: UMULL
	vUADLP = 0x6e202800
	vADDV  = 0x4e31b800
	vCNT   = 0x0e205800
	vREV64 = 0x4e200800
	upper2 = 1 << 30 // the form on the high half (SMULL2 ...)
	unsign = 1 << 29 // the unsigned one

	fADD  = 0x4e20d400
	fSUB  = 0x4ea0d400
	fMUL  = 0x6e20dc00
	fDIV  = 0x6e20fc00
	fSQRT = 0x6ea1f800
	fADDP = 0x6e20d400
	fCMEQ = 0x4e20e400
	fCMGE = 0x6e20e400
	fCMGT = 0x6ea0e400
	fMLA  = 0x4e20cc00
	fMLS  = 0x4ea0cc00
	fNEG  = 0x6ea0f800

	fCMEQs = 0x5e20e400 // of scalars
	fCMGEs = 0x7e20e400
	fCMGTs = 0x7ea0e400
)

// dbl is the sz (or scalar type) bit of double precision.
func dbl(double bool) uint32 { return bit(double) << 22 }

// zeroV is d = 0; ones is all bits 1.
func (l *gxLower) zeroV(d uint32) { l.word(0x6f00e400 | d) }
func (l *gxLower) onesV(d uint32) { l.word(0x6f07e7e0 | d) }

// bytesV is d = v in every byte.
func (l *gxLower) bytesV(d uint32, v byte) {
	l.word(0x4f00e400 | uint32(v)>>5<<16 | uint32(v)&31<<5 | d)
}

func (l *gxLower) not(d, n uint32) { l.v2(0x6e205800, d, n) }

// shlV, ushrV, sshrV shift elements of 1 << size bytes by n < their bits
// (right shifts: n > 0, up to them).
func (l *gxLower) shlV(size, d, n, by uint32) { l.v2(0x4f005400|(8<<size+by)<<16, d, n) }
func (l *gxLower) ushrV(size, d, n, by uint32) {
	l.v2(0x6f000400|(16<<size-by)<<16, d, n)
}
func (l *gxLower) sshrV(size, d, n, by uint32) {
	l.v2(0x4f000400|(16<<size-by)<<16, d, n)
}

// widen is d = the low (or high) half of n's elements of 1 << size bytes,
// extended to twice that.
func (l *gxLower) widen(size uint32, signed, high bool, d, n uint32) {
	l.v2(0x0f00a400|bit(high)<<30|bit(!signed)<<29|8<<size<<16, d, n)
}

// elem is imm5 of element k of 1 << size bytes.
func elem(size, k uint32) uint32 { return (2*k + 1) << size << 16 }

// insElem is d[dk] = n[nk].
func (l *gxLower) insElem(size, d, dk, n, nk uint32) {
	l.v2(0x6e000400|elem(size, dk)|nk<<size<<11, d, n)
}

func (l *gxLower) dupElem(size, d, n, k uint32) { l.v2(0x4e000400|elem(size, k), d, n) }

// insGen is d[k] = the general register r; getElem r = n[k], zero-extended.
func (l *gxLower) insGen(size, d, k, r uint32) { l.v2(0x4e001c00|elem(size, k), d, r) }
func (l *gxLower) getElem(size, r, n, k uint32) {
	l.v2(0x0e003c00|bit(size == 3)<<30|elem(size, k), r, n)
}

// ext is d = the 16 bytes from byte k of n:m (n the low ones).
func (l *gxLower) ext(d, n, m, k uint32) { l.v3(vEXT|k<<11, d, n, m) }

// constV is d = the 16 bytes lo, hi. It uses gxG0.
func (l *gxLower) constV(d uint32, lo, hi uint64) {
	l.constant(gxG0, lo)
	l.v2(0x4e080c00, d, gxG0) // DUP Vd.2D, Xn
	if hi != lo {
		l.constant(gxG0, hi)
		l.insGen(3, d, 1, gxG0)
	}
}

// ---- operands -------------------------------------------------------------

func (l *gxLower) loadUpper(v, ymm uint32)  { l.op(insn{op: opUpper, load: true, rt: v, rn: ymm}) }
func (l *gxLower) storeUpper(ymm, v uint32) { l.op(insn{op: opUpper, rt: v, rn: ymm}) }
func (l *gxLower) zeroUpper(ymm uint32)     { l.op(insn{op: opUpperZero, rn: ymm}) }

// vecAccess is the access of 1 << size bytes of V register t at a.
func (a gxAddr) vecAccess(load bool, size, t uint32) insn {
	i := a.access(load, 64, t)
	i.simd, i.size = true, size
	i.form = size<<30 | 1<<26 | bit(load)<<22
	if size == 4 {
		i.form = 1<<26 | 2<<22 | bit(load)<<22
	}
	return i
}

func (l *gxLower) loadV(size, t uint32, a gxAddr)  { l.op(a.vecAccess(true, size, t)) }
func (l *gxLower) storeV(size, t uint32, a gxAddr) { l.op(a.vecAccess(false, size, t)) }

// pairV loads or stores the 32 bytes at a.
func (l *gxLower) pairV(load bool, lo, hi uint32, a gxAddr) {
	i := a.vecAccess(load, 4, lo)
	i.pair, i.rt2, i.form = true, hi, 2<<30|1<<26|bit(load)<<22
	l.op(i)
}

// src returns the V register of i's r/m operand of 1 << size bytes, and
// for a size of 5 that of its high half (hi, a memory operand's only).
func (l *gxLower) src(i *gxInsn, size uint32) (lo, hi uint32) {
	if !i.isMem {
		return i.rm, 0
	}
	a := l.addr(i)
	if size == 5 {
		l.pairV(true, vM0, vM1, a)
		return vM0, vM1
	}
	m := a.vecAccess(true, size, vM0)
	m.aligned = size == 4 && !i.vex // of SSE it must be: kwemu raises #GP
	l.op(m)
	return vM0, 0
}

// vecBytes is log2 of the bytes i works on.
func (i *gxInsn) vecBytes() uint32 {
	if i.vex && i.l256 {
		return 5
	}
	return 4
}

// first is the first source: the destination of an SSE instruction.
func (i *gxInsn) first() uint32 {
	if i.vex {
		return i.vvvv
	}
	return i.reg
}

// kept clears the high half of register d where i does: with VEX.
func (l *gxLower) kept(i *gxInsn, d uint32) {
	if i.vex {
		l.zeroUpper(d)
	}
}

// notNaN leaves for kwemu if an element of the results in lo (and hi, if
// not 0) is a NaN.
func (l *gxLower) notNaN(double bool, lo, hi uint32) {
	l.v3(fCMEQ|dbl(double), vT0, lo, lo)
	if hi != 0 {
		l.v3(fCMEQ|dbl(double), vT1, hi, hi)
		l.v3(vAND, vT0, vT0, vT1)
	}
	l.allOnes(vT0)
}

// scalarNotNaN is notNaN of the low element of n.
func (l *gxLower) scalarNotNaN(double bool, n uint32) {
	l.v3(fCMEQs|dbl(double), vT0, n, n)
	l.v2(0x1e260000, gxG0, vT0)
	l.stepIf(true, gxG0)
}

// fusedOperands are the operands of x*y + z of an FMA instruction of order
// 132, 213 or 231, whose registers are r1, r2 and r3. A NaN for z is found
// before the operation: with a product of 0 and infinity it raises IE on
// arm64 alone.
func fusedOperands(order int, r1, r2, r3 uint32) (x, y, z uint32) {
	switch order {
	case 213:
		return r2, r1, r3
	case 231:
		return r2, r3, r1
	}
	return r1, r3, r2
}

// allOnes leaves for kwemu if an element of n, each all ones or 0 of 32
// bits or more, is 0.
func (l *gxLower) allOnes(n uint32) {
	l.v2(0x6eb1a800, vT0, n) // UMINV S, V.4S
	l.v2(0x1e260000, gxG0, vT0)
	l.stepIf(true, gxG0)
}

// ---- forms ------------------------------------------------------------------

// vecBinary is reg = first op r/m, each half by f.
func vecBinary(f laneFunc) gxVec {
	return byHalf(f, f)
}

// byHalf is vecBinary whose high half's work is another function's.
func byHalf(lo, hi laneFunc) gxVec {
	return gxVec{lower: func(l *gxLower, i *gxInsn) { l.halves(i, i.first(), lo, hi) }}
}

// vecByCount is reg = first op r/m, whose operand is of 128 bits and the
// same for both halves.
func vecByCount(f laneFunc) gxVec {
	return gxVec{lower: func(l *gxLower, i *gxInsn) {
		a := i.first()
		b, _ := l.src(i, 4)
		if i.vecBytes() == 5 {
			l.loadUpper(vUA, a)
			f(l, vUA, vUA, b)
			f(l, i.reg, a, b)
			l.storeUpper(i.reg, vUA)
			return
		}
		f(l, i.reg, a, b)
		l.kept(i, i.reg)
	}}
}

// vecUnary is reg = op r/m.
func vecUnary(f laneFunc) gxVec { return vecBinary(f) }

// toFirst is vecUnary whose result is register vvvv (the shifts by an
// immediate), or r/m itself without VEX.
func toFirst(f laneFunc) gxVec {
	return gxVec{lower: func(l *gxLower, i *gxInsn) {
		j := *i
		j.reg = i.rm
		if i.vex {
			j.reg = i.vvvv
		}
		l.halves(&j, i.rm, f, f)
	}}
}

// halves is reg = a op r/m, 128 or 256 bits.
func (l *gxLower) halves(i *gxInsn, a uint32, f, fHigh laneFunc) {
	size := i.vecBytes()
	b, hi := l.src(i, size)
	if size == 5 {
		l.loadUpper(vUA, a)
		if hi == 0 {
			hi = vUB
			l.loadUpper(vUB, b)
		}
		fHigh(l, vUA, vUA, hi)
		f(l, i.reg, a, b)
		l.storeUpper(i.reg, vUA)
		return
	}
	f(l, i.reg, a, b)
	l.kept(i, i.reg)
}

// packed is vecBinary of floating-point elements whose results are kwemu's if
// they have a NaN.
func packed(double bool, f laneFunc) gxVec {
	return gxVec{fp: true, nan: true, lower: func(l *gxLower, i *gxInsn) {
		a, size := i.first(), i.vecBytes()
		b, hi := l.src(i, size)
		up := uint32(0)
		if size == 5 {
			l.loadUpper(vUA, a)
			if hi == 0 {
				hi = vUB
				l.loadUpper(vUB, b)
			}
			up = vD1
			f(l, vD1, vUA, hi)
		}
		f(l, vD0, a, b)
		l.notNaN(double, vD0, up)
		vmov(l, i.reg, vD0)
		if up != 0 {
			l.storeUpper(i.reg, up)
		} else {
			l.kept(i, i.reg)
		}
	}}
}

// inexact is vecBinary of floating-point elements whose NaNs are x86's too.
func inexact(f laneFunc) gxVec {
	v := vecBinary(f)
	v.fp = true
	return v
}

// scalar is the low element of reg = first op r/m, the rest of first: f on
// scalars, into a register of its own.
func scalar(double, nan bool, f laneFunc) gxVec {
	return gxVec{fp: true, nan: nan, lower: func(l *gxLower, i *gxInsn) {
		size := 2 + bit(double)
		b, _ := l.src(i, size)
		f(l, vD0, i.first(), b)
		if nan {
			l.scalarNotNaN(double, vD0)
		}
		l.lowElement(i, size, vD0)
	}}
}

// lowElement is reg = first, with element 0 that of n.
func (l *gxLower) lowElement(i *gxInsn, size, n uint32) {
	vmov(l, i.reg, i.first())
	l.insElem(size, i.reg, 0, n, 0)
	l.kept(i, i.reg)
}

// scalarOp is a scalar instruction of the data-processing class (two
// sources).
func scalarOp(double bool, opcode uint32) laneFunc {
	return same(0x1e200800 | dbl(double) | opcode<<12)
}

// minMax is a < b ? a : b (or >): the second operand if they are equal or
// one is a NaN, which raises IE, as FCMGT does.
func minMax(double, scalarForm, less bool) laneFunc {
	w := uint32(fCMGT)
	if scalarForm {
		w = fCMGTs
	}
	return func(l *gxLower, d, a, b uint32) {
		if less {
			l.v3(w|dbl(double), vT0, b, a)
		} else {
			l.v3(w|dbl(double), vT0, a, b)
		}
		l.v3(vBSL, vT0, a, b)
		vmov(l, d, vT0)
	}
}

// compareFP is CMPPS and its kind of predicate p; ok is false for those
// kwemu runs.
func compareFP(double, scalarForm bool, p int64) (laneFunc, bool) {
	eq, ge, gt := uint32(fCMEQ), uint32(fCMGE), uint32(fCMGT)
	if scalarForm {
		eq, ge, gt = fCMEQs, fCMGEs, fCMGTs
	}
	sz := dbl(double)
	invert := func(f laneFunc) laneFunc {
		return func(l *gxLower, d, a, b uint32) {
			f(l, vT0, a, b)
			l.not(d, vT0)
		}
	}
	ordered := func(l *gxLower, d, a, b uint32) {
		l.v3(eq|sz, vT0, a, a)
		l.v3(eq|sz, vT1, b, b)
		l.v3(vAND, d, vT0, vT1)
	}
	switch p {
	case 0:
		return same(eq | sz), true
	case 1:
		return flip(gt | sz), true
	case 2:
		return flip(ge | sz), true
	case 3:
		return invert(ordered), true
	case 4:
		return invert(same(eq | sz)), true
	case 5:
		return invert(flip(gt | sz)), true
	case 6:
		return invert(flip(ge | sz)), true
	case 7:
		return ordered, true
	case 9:
		return invert(same(ge | sz)), true
	case 10:
		return invert(same(gt | sz)), true
	case 13:
		return same(ge | sz), true
	case 14:
		return same(gt | sz), true
	}
	return nil, false
}

// ---- integers -----------------------------------------------------------------

// pack narrows a and b, a into the low half, by the narrowing w.
func pack(w uint32) laneFunc {
	return func(l *gxLower, d, a, b uint32) {
		l.v2(w, vT0, a)
		l.v2(w|upper2, vT0, b)
		vmov(l, d, vT0)
	}
}

// multiplyHigh is the high halves of the products of 16-bit elements.
func multiplyHigh(u uint32) laneFunc {
	return func(l *gxLower, d, a, b uint32) {
		l.v3(vSMULL|u|sz(1), vT0, a, b)
		l.v3(vSMULL|u|upper2|sz(1), vT1, a, b)
		l.v3(vUZP2|sz(1), d, vT0, vT1)
	}
}

func multiplyRounded(l *gxLower, d, a, b uint32) { // PMULHRSW
	l.v3(vSMULL|sz(1), vT0, a, b)
	l.v3(vSMULL|upper2|sz(1), vT1, a, b)
	l.v2(0x0f118c00, vT0, vT0)        // RSHRN .4H, .4S, #15
	l.v2(0x0f118c00|upper2, vT0, vT1) // RSHRN2
	vmov(l, d, vT0)
}

func multiplyAdd(l *gxLower, d, a, b uint32) { // PMADDWD
	l.v3(vSMULL|sz(1), vT0, a, b)
	l.v3(vSMULL|upper2|sz(1), vT1, a, b)
	l.v3(vADDP|sz(2), d, vT0, vT1)
}

func multiplyAddBytes(l *gxLower, d, a, b uint32) { // PMADDUBSW: a unsigned, b signed
	l.widen(0, false, false, vT0, a)
	l.widen(0, true, false, vT1, b)
	l.v3(vMUL|sz(1), vT0, vT0, vT1)
	l.widen(0, false, true, vT1, a)
	l.widen(0, true, true, vT2, b)
	l.v3(vMUL|sz(1), vT1, vT1, vT2)
	l.v3(vUZP1|sz(1), vT2, vT0, vT1)
	l.v3(vUZP2|sz(1), vT3, vT0, vT1)
	l.v3(vSQADD|sz(1), d, vT2, vT3)
}

// multiplyEven is the products of the even 32-bit elements.
func multiplyEven(u uint32) laneFunc {
	return func(l *gxLower, d, a, b uint32) {
		l.v2(vXTN|sz(2), vT0, a)
		l.v2(vXTN|sz(2), vT1, b)
		l.v3(vSMULL|u|sz(2), d, vT0, vT1)
	}
}

func sumDifferences(l *gxLower, d, a, b uint32) { // PSADBW
	l.v3(vUABD, vT0, a, b)
	l.v2(vUADLP, vT0, vT0)
	l.v2(vUADLP|sz(1), vT0, vT0)
	l.v2(vUADLP|sz(2), d, vT0)
}

// horizontal is op of the pairs of adjacent elements of a, then of b.
func horizontal(op, size uint32) laneFunc {
	return func(l *gxLower, d, a, b uint32) {
		l.v3(vUZP1|sz(size), vT0, a, b)
		l.v3(vUZP2|sz(size), vT1, a, b)
		l.v3(op, d, vT0, vT1)
	}
}

func signs(size uint32) laneFunc { // PSIGN
	return func(l *gxLower, d, a, b uint32) {
		l.v2(vCMLT0|sz(size), vT0, b)
		l.v2(vNEG|sz(size), vT1, a)
		l.v3(vBSL, vT0, vT1, a)
		l.v2(vCMEQ0|sz(size), vT1, b)
		l.v3(vBIC, d, vT0, vT1)
	}
}

func shuffleBytes(l *gxLower, d, a, b uint32) { // PSHUFB
	l.bytesV(vT0, 0x8f)
	l.v3(vAND, vT0, vT0, b)
	l.v3(vTBL, d, a, vT0)
}

// shiftBy is the shift w (vUSHL or vSSHL) of a's elements by the count in
// b's low 64 bits, to the right unless left.
func shiftBy(w, size uint32, left bool) laneFunc {
	return func(l *gxLower, d, a, b uint32) {
		// The count, at most 127, in every byte: the shifts take each
		// element's low one, signed.
		l.v2(0x2ea14800, vT0, b)   // UQXTN .2S, .2D
		l.v2(0x2e614800, vT0, vT0) // .4H, .4S
		l.v2(0x2e214800, vT0, vT0) // .8B, .8H
		l.dupElem(0, vT0, vT0, 0)
		l.bytesV(vT1, 127)
		l.v3(vUMIN, vT0, vT0, vT1)
		if !left {
			l.v2(vNEG, vT0, vT0)
		}
		l.v3(w|sz(size), d, a, vT0)
	}
}

// shiftEach is the shift of each element of a by that of b.
func shiftEach(w, size uint32, left bool) laneFunc {
	return func(l *gxLower, d, a, b uint32) {
		// The count, at most 127.
		l.ushrV(size, vT0, b, 7)
		l.v2(vCMEQ0|sz(size), vT0, vT0) // where it is less than 128
		l.bytesV(vT1, 127)
		l.v3(vBSL, vT0, b, vT1)
		if !left {
			l.v2(vNEG, vT0, vT0)
		}
		l.v3(w|sz(size), d, a, vT0)
	}
}

// shuffled is d with element k of 1 << size bytes from from(k): a's or
// b's.
func shuffled(size uint32, from func(k uint32) (b bool, e uint32)) laneFunc {
	return func(l *gxLower, d, a, b uint32) {
		pick := func(k uint32) (uint32, uint32) {
			second, e := from(k)
			if second {
				return b, e
			}
			return a, e
		}
		r0, e0 := pick(0)
		l.dupElem(size, vT0, r0, e0)
		for k := uint32(1); k < 16>>size; k++ {
			if r, e := pick(k); r != r0 || e != e0 {
				l.insElem(size, vT0, k, r, e)
			}
		}
		vmov(l, d, vT0)
	}
}

// blended is a, with the elements mask says from b.
func blended(size uint32, mask uint32) laneFunc {
	return func(l *gxLower, d, a, b uint32) {
		vmov(l, vT0, a)
		for k := uint32(0); k < 16>>size; k++ {
			if mask>>k&1 != 0 {
				l.insElem(size, vT0, k, b, k)
			}
		}
		vmov(l, d, vT0)
	}
}

// words is PSHUFLW, PSHUFHW: four 16-bit elements from base on, moved.
func words(imm int64, base uint32) laneFunc {
	return func(l *gxLower, d, _, b uint32) {
		vmov(l, vT0, b)
		for k := range uint32(4) {
			if e := uint32(imm) >> (2 * k) & 3; e != k {
				l.insElem(1, vT0, base+k, b, base+e)
			}
		}
		vmov(l, d, vT0)
	}
}

// alignRight is PALIGNR.
func alignRight(n uint32) laneFunc {
	return func(l *gxLower, d, a, b uint32) {
		switch {
		case n < 16:
			l.ext(d, b, a, n)
		case n < 32:
			l.zeroV(vT0)
			l.ext(d, a, vT0, n-16)
		default:
			l.zeroV(d)
		}
	}
}

// shiftImm is a shift of the elements of b by n.
func shiftImm(kind, size, n uint32) laneFunc {
	bits := uint32(8) << size
	return func(l *gxLower, d, _, b uint32) {
		switch {
		case n == 0:
			vmov(l, d, b)
		case kind == 4:
			l.sshrV(size, d, b, min(n, bits))
		case n >= bits:
			l.zeroV(d)
		case kind == 2:
			l.ushrV(size, d, b, n)
		default:
			l.shlV(size, d, b, n)
		}
	}
}

// shiftBytes is PSRLDQ, PSLLDQ.
func shiftBytes(n uint32, left bool) laneFunc {
	return func(l *gxLower, d, _, b uint32) {
		switch {
		case n > 15:
			l.zeroV(d)
		case n == 0:
			vmov(l, d, b)
		case left:
			l.zeroV(vT0)
			l.ext(d, vT0, b, 16-n)
		default:
			l.zeroV(vT0)
			l.ext(d, b, vT0, n)
		}
	}
}

// selected is b where the sign of the element of register mask is set, else
// a; high: of the high halves.
func selected(size, mask uint32, high bool) laneFunc {
	return func(l *gxLower, d, a, b uint32) {
		m := mask
		if high {
			m = vT1
			l.loadUpper(m, mask)
		}
		l.v2(vCMLT0|sz(size), vT0, m)
		l.v3(vBSL, vT0, b, a)
		vmov(l, d, vT0)
	}
}

// widenedFP is CVTDQ2PD and CVTPS2PD: f on the low or the high half of the
// source, which is half as long as the result.
func widenedFP(f func(l *gxLower, d, b uint32, high bool)) gxVec {
	return gxVec{fp: true, lower: func(l *gxLower, i *gxInsn) {
		size := i.vecBytes()
		b, _ := l.src(i, size-1)
		if size == 5 {
			f(l, vUA, b, true)
			f(l, i.reg, b, false)
			l.storeUpper(i.reg, vUA)
			return
		}
		f(l, i.reg, b, false)
		l.kept(i, i.reg)
	}}
}

// narrowedFP is CVTPD2PS.
var narrowedFP = gxVec{fp: true, lower: func(l *gxLower, i *gxInsn) {
	size := i.vecBytes()
	b, hi := l.src(i, size)
	l.v2(0x0e616800, vD0, b) // FCVTN
	if size == 5 {
		if hi == 0 {
			hi = vUB
			l.loadUpper(vUB, b)
		}
		l.v2(0x4e616800, vD0, hi)
	}
	vmov(l, i.reg, vD0)
	l.kept(i, i.reg)
}}

// ---- floating point -------------------------------------------------------------

// rounding is ROUNDPS and its kind: the rounding imm says.
func rounding(imm int64, scalarForm, double bool) (laneFunc, bool) {
	k := 0 // N, M, P, Z, X, I
	switch {
	case imm&4 != 0 && imm&8 != 0:
		k = 5
	case imm&4 != 0:
		k = 4
	case imm&8 != 0:
		k = int(imm & 3)
	default:
		return nil, false // an inexact result raises PE, which no FRINT but X does
	}
	if scalarForm {
		return one([]uint32{0x1e244000, 0x1e254000, 0x1e24c000, 0x1e25c000, 0x1e274000, 0x1e27c000}[k] | dbl(double)), true
	}
	return one([]uint32{0x4e218800, 0x4e219800, 0x4ea18800, 0x4ea19800, 0x6e219800, 0x6ea19800}[k] | dbl(double)), true
}

const (
	fRINTI  = 0x6ea19800
	fRINTX  = 0x6e219800
	fRINTZ  = 0x4ea19800
	fCVTZSv = 0x4ea1b800
	sCVTFv  = 0x4e21d800
)

// toInts is CVTPS2DQ (nearest: by MXCSR's rounding) and CVTTPS2DQ: d = the
// integers of b; ok (a register) all ones where they are good.
func toInts(l *gxLower, d, b, ok uint32, nearest bool) {
	from := b
	if nearest {
		l.v2(fRINTI, vT1, b)
		from = vT1
	}
	l.v2(fCVTZSv, d, from)
	// No good are NaNs, which give 0, and what is above the range, which
	// gives 1<<31 - 1.
	l.v3(fCMEQ, ok, b, b)
	l.onesV(vT2)
	l.ushrV(2, vT2, vT2, 1)
	l.v3(vCMEQ|sz(2), vT2, vT2, d)
	l.v3(vBIC, ok, ok, vT2)
}

func packedToInts(nearest bool) gxVec {
	return gxVec{fp: true, steps: true, lower: func(l *gxLower, i *gxInsn) {
		size := i.vecBytes()
		b, hi := l.src(i, size)
		toInts(l, vD0, b, vT3, nearest)
		if size == 5 {
			if hi == 0 {
				hi = vUB
				l.loadUpper(vUB, b)
			}
			toInts(l, vD1, hi, vT4, nearest)
			l.v3(vAND, vT3, vT3, vT4)
		}
		l.allOnes(vT3)
		if nearest { // for PE
			l.v2(fRINTX, vT1, b)
			if size == 5 {
				l.v2(fRINTX, vT1, hi)
			}
		}
		vmov(l, i.reg, vD0)
		if size == 5 {
			l.storeUpper(i.reg, vD1)
		} else {
			l.kept(i, i.reg)
		}
	}}
}

// doublesToInts is CVTPD2DQ (nearest) and CVTTPD2DQ, of 128 bits.
func doublesToInts(nearest bool) gxVec {
	return gxVec{fp: true, steps: true, lower: func(l *gxLower, i *gxInsn) {
		b, _ := l.src(i, 4)
		round := uint32(fRINTZ)
		if nearest {
			round = fRINTI
		}
		l.v2(round|dbl(true), vT1, b)
		l.v2(fCVTZSv|dbl(true), vT2, vT1)
		// Good are those the narrowing keeps, and no NaN.
		l.v2(vXTN|sz(2), vD0, vT2)
		l.widen(2, true, false, vT3, vD0)
		l.v3(vCMEQ|sz(3), vT3, vT3, vT2)
		l.v3(fCMEQ|dbl(true), vT4, b, b)
		l.v3(vAND, vT3, vT3, vT4)
		l.allOnes(vT3)
		l.v2(fRINTX|dbl(true), vT1, b) // PE
		vmov(l, i.reg, vD0)
		l.kept(i, i.reg)
	}}
}

// scalarToInt is CVTSD2SI and its kind.
func scalarToInt(double, nearest bool) gxVec {
	return gxVec{fp: true, steps: true, lower: func(l *gxLower, i *gxInsn) {
		size := 32 + 32*bit(i.w())
		b, _ := l.src(i, 2+bit(double))
		from := b
		if nearest {
			l.v2(0x1e27c000|dbl(double), vT1, b) // FRINTI
			from = vT1
		}
		l.v2(sf(size)|0x1e380000|dbl(double), gxT0, from) // FCVTZS
		r := uint32(gxT0)
		if nearest {
			// The end below the range too, for which FRINTX could raise PE.
			r = gxT1
			l.word(sf(size) | 0x4a800000 | gxT0<<16 | (size-1)<<10 | gxT0<<5 | r) // EOR T1, T0, T0, ASR #size-1
		}
		l.logicConst(64, a64Eor, gxT1, r, ^uint64(0)>>(65-size), gxG1)
		l.stepIf(true, gxT1) // above the range
		l.v3(fCMEQs|dbl(double), vT0, b, b)
		l.v2(0x1e260000, gxG0, vT0)
		l.stepIf(true, gxG0) // a NaN
		if nearest {
			l.v2(0x1e274000|dbl(double), vT1, b) // FRINTX: PE
		}
		l.move(size, i.reg, gxT0)
	}}
}

// intToScalar is CVTSI2SD and CVTSI2SS.
func intToScalar(double bool) gxVec {
	return gxVec{fp: true, lower: func(l *gxLower, i *gxInsn) {
		size := 32 + 32*bit(i.w())
		r := l.readRM(i, size, gxT0)
		l.v2(sf(size)|0x1e220000|dbl(double), vD0, r)
		l.lowElement(i, 2+bit(double), vD0)
	}}
}

// orderedCompare is UCOMISS, COMISS (signal) and those of doubles.
func orderedCompare(double, signal bool) gxVec {
	return gxVec{fp: true, sets: true, lower: func(l *gxLower, i *gxInsn) {
		b, _ := l.src(i, 2+bit(double))
		l.word(0x1e202000 | dbl(double) | bit(signal)<<4 | b<<16 | i.reg<<5)
		l.csetCF(gxT0, condLT)                                    // as the word of flags has it
		l.cset(gxRes, condVC)                                     // PF's
		l.cset(gxT2, condEQ)                                      // ZF: equal, or
		l.word(0x9a800400 | 31<<16 | condVC<<12 | gxT2<<5 | gxT2) // unordered
		l.lsl(64, gxT0, gxT0, host.word.c)
		l.logic(64, a64Orr, false, gxT0, gxT0, gxT2, host.word.z)
		l.writeFlags(gxT0)
		l.move(64, gxArg, gxRes)
		l.flags = gxFlags{}
	}}
}

// fused is the FMA instructions: r = ±x*y ± z, of registers reg (1), vvvv
// (2) and r/m (3), order their numbers as x*y+z.
func fused(double, scalarForm bool, order int, negProduct, negSum bool) gxVec {
	return gxVec{fp: true, nan: true, lower: func(l *gxLower, i *gxInsn) {
		size := i.vecBytes()
		if scalarForm {
			size = 2 + bit(double)
		}
		b, hi := l.src(i, size)
		half := func(d, r1, r2, r3 uint32) {
			x, y, z := fusedOperands(order, r1, r2, r3)
			if scalarForm {
				// FMADD z + x*y, FMSUB z - x*y, FNMADD -z - x*y, FNMSUB -z + x*y
				w := uint32(0x1f000000) | bit(negSum)<<21 | bit(negProduct != negSum)<<15
				l.word(w | dbl(double) | y<<16 | z<<10 | x<<5 | d)
				return
			}
			if negSum {
				l.v2(fNEG|dbl(double), d, z)
			} else {
				vmov(l, d, z)
			}
			w := uint32(fMLA)
			if negProduct {
				w = fMLS
			}
			l.v3(w|dbl(double), d, x, y)
		}
		if scalarForm {
			_, _, z := fusedOperands(order, i.reg, i.vvvv, b)
			l.scalarNotNaN(double, z)
			half(vD0, i.reg, i.vvvv, b)
			l.scalarNotNaN(double, vD0)
			l.insElem(size, i.reg, 0, vD0, 0)
			l.zeroUpper(i.reg)
			return
		}
		up, zHigh := uint32(0), uint32(0)
		if size == 5 {
			l.loadUpper(vUA, i.reg)
			l.loadUpper(vT2, i.vvvv)
			if hi == 0 {
				hi = vUB
				l.loadUpper(vUB, b)
			}
			up = vD1
			_, _, zHigh = fusedOperands(order, vUA, vT2, hi)
		}
		_, _, z := fusedOperands(order, i.reg, i.vvvv, b)
		l.notNaN(double, z, zHigh)
		if up != 0 {
			half(vD1, vUA, vT2, hi)
		}
		half(vD0, i.reg, i.vvvv, b)
		l.notNaN(double, vD0, up)
		vmov(l, i.reg, vD0)
		if up != 0 {
			l.storeUpper(i.reg, up)
		} else {
			l.zeroUpper(i.reg)
		}
	}}
}

// ---- moves ------------------------------------------------------------------------

// moveLoad is reg = r/m, whole (aligned: of memory it must be).
func moveLoad(aligned bool) gxVec {
	return gxVec{steps: aligned, lower: func(l *gxLower, i *gxInsn) {
		if !i.isMem {
			l.copyReg(i, i.reg, i.rm)
			return
		}
		a := l.addr(i)
		if i.vecBytes() == 5 {
			l.alignedTo(aligned, 32, a)
			l.pairV(true, i.reg, vM1, a)
			l.storeUpper(i.reg, vM1)
			return
		}
		m := a.vecAccess(true, 4, i.reg)
		m.aligned = aligned
		l.op(m)
		l.kept(i, i.reg)
	}}
}

func moveStore(aligned bool) gxVec {
	return gxVec{steps: aligned, lower: func(l *gxLower, i *gxInsn) {
		if !i.isMem {
			l.copyReg(i, i.rm, i.reg)
			return
		}
		a := l.addr(i)
		if i.vecBytes() == 5 {
			l.alignedTo(aligned, 32, a)
			l.loadUpper(vUA, i.reg)
			l.pairV(false, i.reg, vUA, a)
			return
		}
		m := a.vecAccess(false, 4, i.reg)
		m.aligned = aligned
		l.op(m)
	}}
}

// alignedTo leaves for kwemu if aligned is asked of a, which is not a
// multiple of n.
func (l *gxLower) alignedTo(aligned bool, n uint64, a gxAddr) {
	if !aligned {
		return
	}
	switch a.mode {
	case modeLiteral:
		l.constant(gxT0, uint64(a.off)+l.pc)
	case modeReg:
		l.addSub(64, false, false, gxT0, a.rn, a.rm, a.amount)
	default:
		l.addSubConst(64, false, false, gxT0, a.rn, a.imm, gxG0)
	}
	l.logicConst(64, a64And, gxT0, gxT0, n-1, 0)
	l.stepIf(false, gxT0)
}

// copyReg is register d = n.
func (l *gxLower) copyReg(i *gxInsn, d, n uint32) {
	vmov(l, d, n)
	if i.vecBytes() == 5 {
		if d != n {
			l.loadUpper(vUA, n)
			l.storeUpper(d, vUA)
		}
		return
	}
	l.kept(i, d)
}

// moveScalar is MOVSS and MOVSD (size 2, 3), store or load.
func moveScalar(size uint32, store bool) gxVec {
	return gxVec{lower: func(l *gxLower, i *gxInsn) {
		switch {
		case i.isMem && store:
			l.storeV(size, i.reg, l.addr(i))
		case i.isMem:
			l.loadV(size, i.reg, l.addr(i))
			l.kept(i, i.reg)
		default:
			d, n := i.reg, i.rm
			if store {
				d, n = n, d
			}
			if i.vex {
				vmov(l, vT0, i.vvvv)
				l.insElem(size, vT0, 0, n, 0)
				vmov(l, d, vT0)
				l.zeroUpper(d)
				return
			}
			l.insElem(size, d, 0, n, 0)
		}
	}}
}

// moveHalf is MOVLPS, MOVHPS (high) and, of registers, MOVHLPS, MOVLHPS.
func moveHalf(high, store bool) gxVec {
	k := bit(high)
	return gxVec{lower: func(l *gxLower, i *gxInsn) {
		if store {
			r := i.reg
			if high {
				l.dupElem(3, vT0, r, 1)
				r = vT0
			}
			l.storeV(3, r, l.addr(i))
			return
		}
		n, e := i.rm, 1-k
		if i.isMem {
			n, _ = l.src(i, 3)
			e = 0
		}
		vmov(l, vT0, i.first())
		l.insElem(3, vT0, k, n, e)
		vmov(l, i.reg, vT0)
		l.kept(i, i.reg)
	}}
}

// toVector is MOVD, MOVQ xmm, r/m; fromVector the other way.
var toVector = gxVec{lower: func(l *gxLower, i *gxInsn) {
	size := 2 + bit(i.w())
	if i.isMem {
		l.loadV(size, i.reg, l.addr(i))
	} else if i.w() {
		l.v2(0x9e670000, i.reg, i.rm)
	} else {
		l.v2(0x1e270000, i.reg, i.rm)
	}
	l.kept(i, i.reg)
}}

var fromVector = gxVec{lower: func(l *gxLower, i *gxInsn) {
	size := 2 + bit(i.w())
	if i.isMem {
		l.storeV(size, i.reg, l.addr(i))
	} else {
		l.getElem(size, i.rm, i.reg, 0)
	}
}}

// moveQuad is MOVQ between xmm and xmm or memory.
func moveQuad(store bool) gxVec {
	return gxVec{lower: func(l *gxLower, i *gxInsn) {
		d, n := i.reg, i.rm
		if store {
			d, n = n, d
		}
		switch {
		case i.isMem && store:
			l.storeV(3, i.reg, l.addr(i))
			return
		case i.isMem:
			l.loadV(3, d, l.addr(i))
		default:
			l.v2(0x1e604000, d, n) // FMOV Dd, Dn
		}
		l.kept(i, d)
	}}
}

// extended is PMOVSX, PMOVZX: elements of 1 << from bytes made 1 << to.
func extended(signed bool, from, to uint32) gxVec {
	return gxVec{lower: func(l *gxLower, i *gxInsn) {
		size := i.vecBytes()
		b, _ := l.src(i, size-(to-from))
		wide := func(d uint32, high bool) {
			// The high result's elements are those of the source's bytes
			// from 8 >> (to-from-1) on.
			n := b
			if high && to-from > 1 {
				l.ext(vT1, b, b, 16>>(to-from))
				n, high = vT1, false
			}
			for s := from; s < to; s++ {
				l.widen(s, signed, high, vT0, n)
				n, high = vT0, false
			}
			vmov(l, d, vT0)
		}
		if size == 5 {
			wide(vUA, true)
			wide(i.reg, false)
			l.storeUpper(i.reg, vUA)
			return
		}
		wide(i.reg, false)
		l.kept(i, i.reg)
	}}
}

// broadcast is VPBROADCAST and VBROADCASTSS, SD of 1 << size bytes; of 16
// VBROADCASTI128.
func broadcast(size uint32) gxVec {
	return gxVec{lower: func(l *gxLower, i *gxInsn) {
		var b uint32
		if i.isMem {
			b = vM0
			l.loadV(size, b, l.addr(i))
		} else {
			b = i.rm
		}
		if size == 4 {
			vmov(l, i.reg, b)
		} else {
			l.dupElem(size, i.reg, b, 0)
		}
		if i.l256 {
			l.storeUpper(i.reg, i.reg)
		} else {
			l.zeroUpper(i.reg)
		}
	}}
}

// signMask is MOVMSKPS (size 2), MOVMSKPD (3) and PMOVMSKB (0).
func signMask(size uint32) gxVec {
	return gxVec{lower: func(l *gxLower, i *gxInsn) {
		half := func(d, n uint32) {
			switch size {
			case 0:
				// Each byte's sign at the bit of its place in its eight.
				l.v2(vCMLT0, vT0, n)
				l.constV(vT1, 0x8040201008040201, 0x8040201008040201)
				l.v3(vAND, vT0, vT0, vT1)
				l.v3(vADDP, vT0, vT0, vT0)
				l.v3(vADDP, vT0, vT0, vT0)
				l.v3(vADDP, vT0, vT0, vT0)
				l.getElem(1, d, vT0, 0)
			case 2:
				// The signs at bits 0 and 32 of each half, then together.
				l.ushrV(2, vT0, n, 31)
				l.v2(0x6f001400|(128-31)<<16, vT0, vT0) // USRA .2D, #31: bit 32 at bit 1 too
				l.getElem(3, d, vT0, 0)
				l.getElem(3, gxT3, vT0, 1)
				l.logicConst(64, a64And, d, d, 3, 0)
				l.logicConst(64, a64And, gxT3, gxT3, 3, 0)
				l.logic(64, a64Orr, false, d, d, gxT3, 2)
			default:
				l.ushrV(3, vT0, n, 63)
				l.getElem(3, d, vT0, 0)
				l.getElem(3, gxT3, vT0, 1)
				l.logic(64, a64Orr, false, d, d, gxT3, 1)
			}
		}
		if i.vecBytes() == 5 {
			l.loadUpper(vUB, i.rm)
			half(gxT0, i.rm)
			half(gxT1, vUB)
			l.logic(64, a64Orr, false, i.reg, gxT0, gxT1, 16>>size)
			return
		}
		half(i.reg, i.rm)
	}}
}

// test is PTEST.
var test = gxVec{sets: true, lower: func(l *gxLower, i *gxInsn) {
	size := i.vecBytes()
	b, hi := l.src(i, size)
	l.v3(vAND, vT0, i.reg, b)
	l.v3(vBIC, vT1, b, i.reg)
	if size == 5 {
		l.loadUpper(vUA, i.reg)
		if hi == 0 {
			hi = vUB
			l.loadUpper(vUB, b)
		}
		l.v3(vAND, vT2, vUA, hi)
		l.v3(vORR, vT0, vT0, vT2)
		l.v3(vBIC, vT2, hi, vUA)
		l.v3(vORR, vT1, vT1, vT2)
	}
	for k, r := range []uint32{gxT0, gxT1} {
		v := uint32(vT0 + k)
		l.v3(vUMAXP, v, v, v) // a zero of 128 bits is one of 64
		l.v2(0x9e660000, r, v)
	}
	l.addSubConst(64, true, true, a64ZR, gxT1, 0, 0)
	l.csetCF(gxT1, condEQ)
	l.addSubConst(64, true, true, a64ZR, gxT0, 0, 0)
	l.cset(gxT0, condEQ)
	l.lsl(64, gxT0, gxT0, host.word.z)
	l.logic(64, a64Orr, false, gxT0, gxT0, gxT1, host.word.c)
	l.constant(gxRes, 1)
	l.move(64, gxArg, gxRes)
	l.writeFlags(gxT0)
	l.flags = gxFlags{}
}}

// extractElem is PEXTR of elements of 1 << size bytes, to r/m.
func extractElem(size uint32) gxVec {
	return gxVec{lower: func(l *gxLower, i *gxInsn) {
		k := uint32(i.imm) & (16>>size - 1)
		if i.isMem {
			l.dupElem(size, vT0, i.reg, k)
			l.storeV(size, vT0, l.addr(i))
			return
		}
		l.getElem(size, i.rm, i.reg, k)
	}}
}

// insertElem is PINSR.
func insertElem(size uint32) gxVec {
	return gxVec{lower: func(l *gxLower, i *gxInsn) {
		k := uint32(i.imm) & (16>>size - 1)
		r := i.rm
		if i.isMem {
			r = gxT0
			l.load(8<<size, r, l.addr(i))
		}
		vmov(l, vT0, i.first())
		l.insGen(size, vT0, k, r)
		vmov(l, i.reg, vT0)
		l.kept(i, i.reg)
	}}
}

// insertSingle is INSERTPS.
var insertSingle = gxVec{lower: func(l *gxLower, i *gxInsn) {
	from, imm := uint32(i.imm)>>6&3, uint32(i.imm)
	b, _ := l.src(i, 2)
	if !i.isMem {
		vmov(l, vT1, b)
		b = vT1
	} else {
		from = 0
	}
	vmov(l, vT0, i.first())
	l.insElem(2, vT0, imm>>4&3, b, from)
	for k := range uint32(4) {
		if imm>>k&1 != 0 {
			l.insGen(2, vT0, k, a64ZR)
		}
	}
	vmov(l, i.reg, vT0)
	l.kept(i, i.reg)
}}

// ---- 128-bit halves -----------------------------------------------------------------

// insertHalf is VINSERTF128, VINSERTI128.
var insertHalf = gxVec{lower: func(l *gxLower, i *gxInsn) {
	b, _ := l.src(i, 4)
	if i.imm&1 != 0 {
		vmov(l, vT0, b)
		vmov(l, i.reg, i.vvvv)
		l.storeUpper(i.reg, vT0)
		return
	}
	l.loadUpper(vUA, i.vvvv)
	vmov(l, i.reg, b)
	l.storeUpper(i.reg, vUA)
}}

// extractHalf is VEXTRACTF128, VEXTRACTI128.
var extractHalf = gxVec{lower: func(l *gxLower, i *gxInsn) {
	r := i.reg
	if i.imm&1 != 0 {
		r = vUA
		l.loadUpper(r, i.reg)
	}
	if i.isMem {
		l.storeV(4, r, l.addr(i))
		return
	}
	vmov(l, i.rm, r)
	l.zeroUpper(i.rm)
}}

// permuteHalves is VPERM2F128, VPERM2I128.
var permuteHalves = gxVec{lower: func(l *gxLower, i *gxInsn) {
	b, hi := l.src(i, 5)
	pick := func(d uint32, c int64) {
		switch {
		case c&8 != 0:
			l.zeroV(d)
		case c&3 == 0:
			vmov(l, d, i.vvvv)
		case c&3 == 1:
			l.loadUpper(d, i.vvvv)
		case c&3 == 2:
			vmov(l, d, b)
		case hi != 0:
			vmov(l, d, hi)
		default:
			l.loadUpper(d, b)
		}
	}
	pick(vD1, i.imm>>4)
	pick(vD0, i.imm)
	vmov(l, i.reg, vD0)
	l.storeUpper(i.reg, vD1)
}}

// permuteQuads is VPERMQ, VPERMPD.
var permuteQuads = gxVec{lower: func(l *gxLower, i *gxInsn) {
	b, hi := l.src(i, 5)
	if hi == 0 {
		hi = vUB
		l.loadUpper(vUB, b)
	}
	f := func(d uint32, imm int64) {
		for k := range uint32(2) {
			e := uint32(imm) >> (2 * k) & 3
			l.insElem(3, d, k, []uint32{b, hi}[e>>1], e&1)
		}
	}
	f(vD0, i.imm)
	f(vD1, i.imm>>4)
	vmov(l, i.reg, vD0)
	l.storeUpper(i.reg, vD1)
}}

// permuteDwords is VPERMD, VPERMPS: r/m's elements by the numbers in vvvv.
var permuteDwords = gxVec{lower: func(l *gxLower, i *gxInsn) {
	b, hi := l.src(i, 5)
	// The table is two registers in a row.
	if !i.isMem {
		vmov(l, vM0, b)
		l.loadUpper(vM1, b)
	}
	_ = hi
	l.loadUpper(vUA, i.vvvv)
	l.bytesV(vT0, 7)
	l.constV(vT1, 0x0302010003020100, 0x0302010003020100)
	f := func(d, n uint32) {
		// Byte j of element k: 4 * the number + j.
		l.v3(vAND, vT2, n, vT0)
		l.dupBytes(vT2, vT2)
		l.shlV(0, vT2, vT2, 2)
		l.v3(vORR, vT2, vT2, vT1)
		l.v3(vTBL|1<<13, d, vM0, vT2)
	}
	f(vD1, vUA)
	f(i.reg, i.vvvv)
	l.storeUpper(i.reg, vD1)
}}

// dupBytes is d = the low byte of each 32-bit element of n in its four. It
// uses vT3.
func (l *gxLower) dupBytes(d, n uint32) {
	l.v3(0x4e002800, d, n, n)       // TRN1 .16B: bytes 0, 0, 2, 2
	l.v3(0x4e002800|sz(1), d, d, d) // TRN1 .8H: halves 0, 0
}

// clearUpper is VZEROUPPER (or VZEROALL).
var clearUpper = gxVec{lower: func(l *gxLower, i *gxInsn) {
	for r := range uint32(16) {
		if i.l256 {
			l.zeroV(r)
		}
		l.zeroUpper(r)
	}
}}

// ---- cryptography ---------------------------------------------------------------------

// aesRound is AESENC, AESENCLAST, AESDEC, AESDECLAST: AESE and AESD add
// the key first, 0 here, and leave the columns to be mixed.
func aesRound(w, mix uint32) laneFunc {
	return func(l *gxLower, d, a, b uint32) {
		vmov(l, vT0, a)
		l.zeroV(vT1)
		l.v2(w, vT0, vT1)
		if mix != 0 {
			l.v2(mix, vT0, vT0)
		}
		l.v3(vEOR, d, vT0, b)
	}
}

const (
	aESE   = 0x4e284800
	aESD   = 0x4e285800
	aESMC  = 0x4e286800
	aESIMC = 0x4e287800
)

// aesKey is AESKEYGENASSIST.
func aesKey(rcon uint64) laneFunc {
	return func(l *gxLower, d, _, b uint32) {
		// SubBytes of the words 1, 1, 3, 3: AESE shifts the rows too,
		// which the table undoes, with the rotation of the odd words.
		vmov(l, vT0, b)
		l.zeroV(vT1)
		l.v2(aESE, vT0, vT1)
		// Byte r + 4c of the shifted state is byte r + 4((c + r) mod 4)
		// of the one before.
		at := func(n uint64) uint64 { r, c := n&3, n>>2; return r + 4*((c-r)&3) }
		var t [2]uint64
		for k := range uint64(16) {
			w := k>>2 | 1
			n := 4*w + k&3
			if k>>2&1 == 1 {
				n = 4*w + (k+1)&3
			}
			t[k>>3] |= at(n) << (8 * (k & 7))
		}
		l.constV(vT1, t[0], t[1])
		l.v3(vTBL, vT0, vT0, vT1)
		l.constV(vT1, rcon<<32, rcon<<32)
		l.v3(vEOR, d, vT0, vT1)
	}
}

// carryless is PCLMULQDQ.
func carryless(imm int64) laneFunc {
	return func(l *gxLower, d, a, b uint32) {
		const pmull = 0x0ee0e000
		x, y := uint32(imm)&1, uint32(imm)>>4&1
		if x == y {
			l.v3(pmull|x<<30, d, a, b)
			return
		}
		l.dupElem(3, vT0, a, x)
		l.v3(pmull|y<<30, d, vT0, b)
	}
}

// extractElemTo is extractElem to a register named by reg (PEXTRW).
func extractElemTo(size uint32) gxVec {
	return gxVec{lower: func(l *gxLower, i *gxInsn) {
		l.getElem(size, i.reg, i.rm, uint32(i.imm)&(16>>size-1))
	}}
}

// scalarConversion is CVTSS2SD, or CVTSD2SS (fromDouble).
func scalarConversion(fromDouble bool) gxVec {
	return gxVec{fp: true, lower: func(l *gxLower, i *gxInsn) {
		b, _ := l.src(i, 2+bit(fromDouble))
		w := uint32(0x1e22c000)
		if fromDouble {
			w = 0x1e624000
		}
		l.v2(w, vD0, b)
		l.lowElement(i, 3-bit(fromDouble), vD0)
	}}
}

// fusedAlternating is VFMADDSUB (subEven: the even elements subtract z) and
// VFMSUBADD.
func fusedAlternating(double bool, order int, subEven bool) gxVec {
	return gxVec{fp: true, nan: true, lower: func(l *gxLower, i *gxInsn) {
		size := i.vecBytes()
		b, hi := l.src(i, size)
		sign, other := uint64(1<<31), uint64(1<<63)
		if double {
			sign, other = 1<<63, 0
		}
		half := func(d, r1, r2, r3 uint32) {
			x, y, z := fusedOperands(order, r1, r2, r3)
			switch {
			case double && subEven:
				l.constV(vT0, sign, 0)
			case double:
				l.constV(vT0, 0, sign)
			case subEven:
				l.constV(vT0, sign, sign)
			default:
				l.constV(vT0, other, other)
			}
			l.v3(vEOR, d, z, vT0)
			l.v3(fMLA|dbl(double), d, x, y)
		}
		up, zHigh := uint32(0), uint32(0)
		if size == 5 {
			l.loadUpper(vUA, i.reg)
			l.loadUpper(vT2, i.vvvv)
			if hi == 0 {
				hi = vUB
				l.loadUpper(vUB, b)
			}
			up = vD1
			_, _, zHigh = fusedOperands(order, vUA, vT2, hi)
		}
		_, _, z := fusedOperands(order, i.reg, i.vvvv, b)
		l.notNaN(double, z, zHigh)
		if up != 0 {
			half(vD1, vUA, vT2, hi)
		}
		half(vD0, i.reg, i.vvvv, b)
		l.notNaN(double, vD0, up)
		vmov(l, i.reg, vD0)
		if up != 0 {
			l.storeUpper(i.reg, up)
		} else {
			l.zeroUpper(i.reg)
		}
	}}
}

// access is operandAccess of i, whose code v makes: what that accesses.
func (v gxVec) access(i *gxInsn) (size uint32, read, write bool) {
	var l gxLower
	v.lower(&l, i)
	for _, o := range l.g.ops {
		if o.op == opLoadStore {
			size = 8 << o.size
			if o.pair {
				size *= 2
			}
			return size, o.load, !o.load
		}
	}
	return 0, false, false
}
