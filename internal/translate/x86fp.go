package translate

import "math"

// The amd64 translator's scalar floating point (ARMv8.0, single and
// double precision): arithmetic, square root, fused multiply-add,
// minimum and maximum, comparisons, conversions between the two formats
// and to and from integers, and rounding to integral. Each gives what
// kwemu gives (its fparith.zig: the Arm pseudocode with FPCR.AH = 0):
//
//   - The common case runs on SSE under the guest's MXCSR (stubFPLoad):
//     its FPCR's rounding, and flags that gather what the guest's FPSR
//     gains (the exit stub folds them in). Where x86 agrees with Arm that
//     is all: a result that is a number above the smallest normal, with
//     FPCR.FZ clear.
//   - A NaN result goes to code that picks the NaN as Arm does: the first
//     signalling operand, else the first NaN operand, quieted, else the
//     default NaN (x86's is negative); the default NaN under FPCR.DN.
//   - A result of the smallest normal magnitude may have been rounded up
//     from below it: tiny before rounding for Arm (UFC), not for x86,
//     which looks after rounding. It is computed again rounding toward
//     zero to tell.
//   - Under FPCR.FZ an instruction takes an exact path: a denormal
//     operand reads as a zero of its sign (IDC), and a result tiny before
//     rounding is a zero of its sign with UFC alone, for which the
//     instruction's own flags are had (stubFPSave, stubFPFlags,
//     stubFPDone).
//
// Operands come from struct kw_regs's V registers (miscVRegs, in r9)
// into general registers (r10, r11, r8 in the order of their names) and
// XMM0-2; results go back the same way, clearing the rest of the V
// register. rsi holds FPCR.

// fpOp is such an instruction.
type fpOp uint8

const (
	fpNone     fpOp = iota
	fpArith         // FMUL, FDIV, FADD, FSUB, FNMUL (arith: 0, 1, 2, 3, 8)
	fpMinMax        // FMAX, FMIN, FMAXNM, FMINNM (arith: 4, 5, 6, 7)
	fpSqrt          // FSQRT
	fpMulAdd        // FMADD, FMSUB, FNMADD, FNMSUB (o1, o0)
	fpCmp           // FCMP, FCMPE (signal; zero: with #0.0)
	fpCCmp          // FCCMP, FCCMPE (signal, cond, nzcv)
	fpCvt           // FCVT between single and double (double: the source's)
	fpRound         // FRINTN, P, M, Z, A, X, I (rnd; exact: FRINTX)
	fpToInt         // FCVT{N,P,M,Z,A}{S,U} to a general register (rnd, unsigned, sf, fbits)
	fpFromInt       // SCVTF, UCVTF from a general register (unsigned, sf, fbits)
	fpToHalf        // FCVT Hd, Sn or Dn (double: of Dn)
	fpFromHalf      // FCVT Sd or Dd, Hn (double: to Dd)
	fpJSCVT         // FJCVTZS Wd, Dn (x86fpext.go, fpJS)
)

// Roundings of fpRound and fpToInt.
const (
	rndTieEven = iota
	rndPosInf
	rndNegInf
	rndZero
	rndTieAway
	rndFPCR // FPCR's (FRINTX, FRINTI)
)

type fpSem struct {
	op             fpOp
	double         bool // the operands are doubles (fpCvt: the source)
	rd, rn, rm, ra uint32
	arith          uint32
	o1, o0         bool
	signal, zero   bool
	cond, nzcv     uint32
	rnd            int
	exact          bool
	unsigned, sf   bool
	fbits          uint32 // fpToInt, fpFromInt: the fixed-point fraction bits
}

// decodeFPSem returns the meaning of w if it is an instruction of this
// file. decodeFP accepted it (decode's opCopy), so that its form is
// ARMv8.0's with ftype single or double.
func decodeFPSem(w uint32) (fpSem, bool) {
	s := fpSem{double: bits(w, 23, 22) == 1, rd: bits(w, 4, 0), rn: bits(w, 9, 5), rm: bits(w, 20, 16), ra: bits(w, 14, 10)}
	switch {
	case w&0x7f200000 == 0x1e000000: // conversion between FP and fixed point
		s.sf, s.unsigned, s.fbits = bits(w, 31, 31) == 1, bits(w, 16, 16) == 1, 64-bits(w, 15, 10)
		s.op = fpFromInt
		if bits(w, 20, 19) == 3 {
			s.op, s.rnd = fpToInt, rndZero
		}
		return s, true
	case w&0xff3e7c00 == 0x1e224000: // FCVT
		switch ftype, opc := bits(w, 23, 22), bits(w, 16, 15); {
		case ftype == 3:
			s.op, s.double = fpFromHalf, opc == 1
		case opc == 3:
			s.op = fpToHalf
		default:
			s.op = fpCvt
		}
		return s, true
	case isFJCVTZS(w):
		s.op = fpJSCVT
		return s, true
	case w&0x7f20fc00 == 0x1e200000: // conversion between FP and integer
		if bits(w, 23, 22) > 1 {
			return fpSem{}, false
		}
		rmode, opcode := bits(w, 20, 19), bits(w, 18, 16)
		s.sf = bits(w, 31, 31) == 1
		s.unsigned = opcode&1 == 1
		switch {
		case opcode <= 1:
			s.op, s.rnd = fpToInt, []int{rndTieEven, rndPosInf, rndNegInf, rndZero}[rmode]
		case opcode <= 3 && rmode == 0:
			s.op = fpFromInt
		case opcode <= 5 && rmode == 0:
			s.op, s.rnd = fpToInt, rndTieAway
		default:
			return fpSem{}, false // FMOV: decodeVec's
		}
		if s.op == fpToInt && s.rnd != rndZero && !x86SSE41 {
			return fpSem{}, false
		}
		return s, true
	case bits(w, 23, 22) > 1:
		return fpSem{}, false
	case w&0xff20fc07 == 0x1e202000: // FCMP, FCMPE
		s.op, s.signal, s.zero = fpCmp, bits(w, 4, 4) == 1, bits(w, 3, 3) == 1
		return s, true
	case w&0xff207c00 == 0x1e204000: // one source
		switch opcode := bits(w, 20, 15); {
		case opcode == 3:
			s.op = fpSqrt
		case opcode >= 8 && opcode <= 15 && opcode != 13:
			if !x86SSE41 {
				return fpSem{}, false
			}
			s.op = fpRound
			s.rnd = []int{rndTieEven, rndPosInf, rndNegInf, rndZero, rndTieAway, 0, rndFPCR, rndFPCR}[opcode-8]
			s.exact = opcode == 14
		default:
			return fpSem{}, false // FMOV, FABS, FNEG: decodeVec's
		}
		return s, true
	case w&0xff200c00 == 0x1e200800: // two sources
		s.arith = bits(w, 15, 12)
		switch {
		case s.arith > 8:
			return fpSem{}, false
		case s.arith >= 4 && s.arith <= 7:
			s.op = fpMinMax
		default:
			s.op = fpArith
		}
		return s, true
	case w&0xff000000 == 0x1f000000: // FMADD, FMSUB, FNMADD, FNMSUB
		if !x86FMA {
			return fpSem{}, false
		}
		s.op, s.o1, s.o0 = fpMulAdd, bits(w, 21, 21) == 1, bits(w, 15, 15) == 1
		return s, true
	case w&0xff200c00 == 0x1e200400: // FCCMP, FCCMPE
		s.op, s.signal, s.cond, s.nzcv = fpCCmp, bits(w, 4, 4) == 1, bits(w, 15, 12), bits(w, 3, 0)
		return s, true
	}
	return fpSem{}, false
}

// The format's constants: the sign bit, twice the infinity and the
// smallest normal (a magnitude shifted left by one, the sign gone), the
// quiet bit and the default NaN.
type fpFormat struct {
	double                bool
	sign, inf2, min2      uint64
	qbit                  uint8
	defaultNaN, one, half uint64
}

// signBit is the sign's bit number.
func (f fpFormat) signBit() uint8 {
	n := uint8(0)
	for f.sign>>n != 1 {
		n++
	}
	return n
}

func formatOf(double bool) fpFormat {
	if double {
		return fpFormat{true, 1 << 63, 0x7ff0000000000000 << 1, 0x0010000000000000 << 1, 51, 0x7ff8000000000000, 0x3ff0000000000000, 0x3fe0000000000000 << 1}
	}
	return fpFormat{false, 1 << 31, 0x7f800000 << 1, 0x00800000 << 1, 22, 0x7fc00000, 0x3f800000, 0x3f000000 << 1}
}

// Bits of FPCR and FPSR.
const (
	fpcrFZ  = 24
	fpcrDN  = 25
	fpsrIOC = 1
	fpsrIXC = 1 << 4
	fpsrIDC = 1 << 7
	// MXCSR's flags.
	mxIE = 1
	mxUE = 1 << 4
	mxPE = 1 << 5
)

func fpcrMem() mem { return memOf(r9, regsFPCR-regsV) }
func fpsrMem() mem { return memOf(r9, regsFPSR-regsV) }

// callFP calls floating-point stub s (x86stubs.go): it returns right
// after the JMP, to an LFENCE (x86verify.go), with rax, rcx, rdx and the
// flags its own.
func (b *xbuilder) callFP(s int) {
	p := b.a.leaRIP(rdx, 0)
	b.toStub(s)
	b.a.patch32(p, b.a.pos())
	b.a.lfence()
}

// fpLoad has the guest's MXCSR loaded from here on: a block runs an
// instruction that depends on it (fpEnvWord) only after this.
func (b *xbuilder) fpLoad() {
	a := &b.a
	a.load(true, rax, memOf(xS, 8*miscFPState))
	a.testRR(true, rax, rax)
	a.jcc(ccE)
	back := a.pos()
	b.later(func(b *xbuilder) {
		b.callFP(stubFPLoad)
		b.jmpTo(back)
	})
}

// fpOrFPSR sets FPSR bits v in struct kw_regs (r9). Uses rax.
func (b *xbuilder) fpOrFPSR(v int32) {
	a := &b.a
	a.load(false, rax, fpsrMem())
	a.aluRI(false, aluOr, rax, v)
	a.store(false, fpsrMem(), rax)
}

// cmpConst compares r with v at the format's width (tmp for a double's).
func (b *xbuilder) cmpConst(f fpFormat, r xreg, v uint64, tmp xreg) {
	if !f.double {
		b.a.aluRI(false, aluCmp, r, int32(uint32(v)))
		return
	}
	b.a.movImm(tmp, v)
	b.a.aluRR(true, aluCmp, r, tmp)
}

// mag2 puts the magnitude of value r, shifted left by one, in d (ZF:
// zero).
func (b *xbuilder) mag2(f fpFormat, d, r xreg) {
	b.a.movRR(f.double, d, r)
	b.a.shiftRI(f.double, shShl, d, 1)
}

// signOnly leaves r's sign alone: the zero of its sign.
func (b *xbuilder) signOnly(f fpFormat, r xreg) {
	n := f.signBit()
	b.a.shiftRI(f.double, shShr, r, n)
	b.a.shiftRI(f.double, shShl, r, n)
}

// negate flips the sign of value r. Uses tmp for a double's.
func (b *xbuilder) negate(f fpFormat, r, tmp xreg) {
	if !f.double {
		b.a.aluRI(false, aluXor, r, -1<<31)
		return
	}
	b.a.movImm(tmp, f.sign)
	b.a.aluRR(true, aluXor, r, tmp)
}

// flushIn makes value r a zero of its sign if it is denormal, setting
// IDC (FPCR.FZ's operands). Uses rax, rcx.
func (b *xbuilder) flushIn(f fpFormat, r xreg) {
	a := &b.a
	b.mag2(f, rax, r)
	zero := a.jcc(ccE)
	b.cmpConst(f, rax, f.min2, rcx)
	normal := a.jcc(ccAE)
	b.signOnly(f, r)
	b.fpOrFPSR(fpsrIDC)
	a.patch32(zero, a.pos())
	a.patch32(normal, a.pos())
}

// nanOf puts in rax the NaN Arm's FPProcessNaNs gives of the operands
// (registers, in its order), one of which is a NaN or whose operation
// was invalid: the first signalling one quieted, else the first NaN,
// else the default NaN; the default NaN under FPCR.DN (rsi). Uses rcx,
// rdx.
func (b *xbuilder) nanOf(f fpFormat, ops []xreg) {
	a := &b.a
	a.movImm(rcx, f.inf2)
	var done []int
	for pass := range 2 {
		for _, r := range ops {
			b.mag2(f, rax, r)
			a.aluRR(f.double, aluCmp, rax, rcx)
			var skips []int
			skips = append(skips, a.jcc(ccBE)) // a number
			if pass == 0 {
				a.btRI(r, f.qbit)
				skips = append(skips, a.jcc(ccB)) // quiet
			}
			a.movRR(f.double, rax, r)
			a.movImm(rdx, 1<<f.qbit)
			a.aluRR(f.double, aluOr, rax, rdx)
			done = append(done, a.jmp())
			for _, p := range skips {
				a.patch32(p, a.pos())
			}
		}
	}
	a.movImm(rax, f.defaultNaN)
	for _, p := range done {
		a.patch32(p, a.pos())
	}
	a.btRI(rsi, fpcrDN)
	keep := a.jcc(ccAE)
	a.movImm(rax, f.defaultNaN)
	a.patch32(keep, a.pos())
}

// toX puts value r in XMM x, the rest of it cleared.
func (b *xbuilder) toX(f fpFormat, x, r xreg) { b.a.movqToX(f.double, x, r) }

// fromX puts XMM x's low value in r (a single zero-extended).
func (b *xbuilder) fromX(f fpFormat, r, x xreg) { b.a.movqFromX(f.double, r, x) }

// fpStore writes value r to Vd, the rest of it cleared. Uses rcx.
func (b *xbuilder) fpStore(rd uint32, r xreg) {
	b.a.store(true, vlo(rd), r)
	b.a.movImm(rcx, 0)
	b.a.store(true, vhi(rd), rcx)
}

// fzTest branches to code emitted by cold when FPCR.FZ (rsi) is set.
func (b *xbuilder) fzTest(cold func(b *xbuilder)) {
	b.a.btRI(rsi, fpcrFZ)
	b.a.jcc(ccB)
	b.later(cold)
}

// fpInsn emits instruction s.
func (b *xbuilder) fpInsn(s fpSem) {
	a := &b.a
	a.load(true, r9, memOf(xS, 8*miscVRegs))
	a.load(false, rsi, fpcrMem())
	f := formatOf(s.double)
	load := func(r xreg, v uint32) { a.load(s.double, r, vlo(v)) }
	switch s.op {
	case fpArith, fpSqrt, fpMulAdd, fpCvt:
		load(r10, s.rn)
		if s.op == fpArith {
			load(r11, s.rm)
		}
		if s.op == fpMulAdd {
			load(r11, s.rm)
			load(r8, s.ra)
		}
		b.fpRounded(s)
		b.fpStore(s.rd, rax)
	case fpMinMax:
		load(r10, s.rn)
		load(r11, s.rm)
		b.fpMinMax(s, f)
		b.fpStore(s.rd, rax)
	case fpCmp, fpCCmp:
		b.fpCompare(s, f)
	case fpRound:
		load(r10, s.rn)
		b.fpRoundInt(s, f)
		b.fpStore(s.rd, rax)
	case fpToInt:
		load(r10, s.rn)
		b.fpToInt(s, f)
		b.set(s.rd, false, s.sf, rax)
	case fpFromInt:
		b.get(rax, s.rn, false)
		b.fpFromInt(s)
		b.fpStore(s.rd, rax)
	case fpToHalf:
		load(r10, s.rn)
		b.toHalf(f)
		b.fpStore(s.rd, rax)
	case fpFromHalf:
		a.loadZX16(r10, vlo(s.rn))
		b.fromHalf(f)
		b.fpStore(s.rd, rax)
	case fpJSCVT:
		b.fpJS(s)
	}
}

// ---- rounded results ----------------------------------------------------

// The operands of fpRounded's instructions, in FPProcessNaNs's order
// (FPMulAdd: the addend first).
func fpOperands(s fpSem) []xreg {
	switch s.op {
	case fpArith:
		return []xreg{r10, r11}
	case fpMulAdd:
		return []xreg{r8, r10, r11}
	}
	return []xreg{r10}
}

// tinyResult says whether instruction s rounds a result that may be tiny
// with operands that are not (add and subtract: only exactly).
func tinyResult(s fpSem) bool {
	switch s.op {
	case fpArith:
		return s.arith != 2 && s.arith != 3
	case fpMulAdd:
		return true
	case fpCvt:
		return s.double // to single
	}
	return false
}

// fpCompute computes instruction s of the operands' bits (fpOperands)
// into XMM0.
func (b *xbuilder) fpCompute(s fpSem) {
	a := &b.a
	f := formatOf(s.double)
	b.toX(f, 0, r10)
	switch s.op {
	case fpArith:
		b.toX(f, 1, r11)
		op := []byte{sseMul, sseDiv, sseAdd, sseSub, 0, 0, 0, 0, sseMul}[s.arith]
		a.arithS(s.double, op, 0, 1)
	case fpSqrt:
		a.arithS(s.double, sseSqrt, 0, 0)
	case fpCvt:
		a.arithS(s.double, sseCvt, 0, 0) // F2: double to single; F3: single to double
	case fpMulAdd:
		// a + n*m (FMADD), a - n*m (FMSUB), -a - n*m (FNMADD), -a + n*m
		// (FNMSUB): each one rounding, as Arm's of negated operands.
		b.toX(f, 0, r8)
		b.toX(f, 1, r10)
		b.toX(f, 2, r11)
		op := byte(fmaAdd)
		switch {
		case !s.o1 && s.o0:
			op = fmaNAdd
		case s.o1 && !s.o0:
			op = fmaNSub
		case s.o1 && s.o0:
			op = fmaSub
		}
		a.fma231(s.double, op, 0, 1, 2)
	}
}

// fpRoundedNaN puts in rax the NaN result of instruction s, of its
// operands' bits. Uses rcx, rdx; r8, r10 for FPMulAdd's negations.
func (b *xbuilder) fpRoundedNaN(s fpSem) {
	a := &b.a
	f := formatOf(s.double)
	switch s.op {
	case fpCvt:
		// FPConvertNaN: sign kept, quieted, the fraction's top bits.
		to := formatOf(!s.double)
		a.movRR(true, rax, r10)
		if s.double {
			a.shiftRI(true, shShr, rax, 29)
			a.aluRI(false, aluAnd, rax, 0x3fffff)
		} else {
			a.aluRI(false, aluAnd, rax, 0x3fffff)
			a.shiftRI(true, shShl, rax, 29)
		}
		a.movImm(rcx, to.defaultNaN)
		a.aluRR(true, aluOr, rax, rcx)
		a.movRR(true, rcx, r10)
		a.shiftRI(f.double, shShr, rcx, f.signBit())
		a.shiftRI(true, shShl, rcx, to.signBit())
		a.aluRR(true, aluOr, rax, rcx)
		a.btRI(rsi, fpcrDN)
		keep := a.jcc(ccAE)
		a.movImm(rax, to.defaultNaN)
		a.patch32(keep, a.pos())
		return
	case fpMulAdd:
		// Arm negates the operands first (FPMulAdd of -a, -n): a NaN's
		// sign flips too.
		if s.o1 {
			b.negate(f, r8, rax)
		}
		if s.o0 != s.o1 {
			b.negate(f, r10, rax)
		}
		// A quiet NaN addend of an infinity times zero is the default NaN,
		// and invalid.
		b.mag2(f, rax, r8)
		b.cmpConst(f, rax, f.inf2, rcx)
		notQuiet := a.jcc(ccBE)
		a.btRI(r8, f.qbit)
		signalling := a.jcc(ccAE)
		var no []int
		for _, p := range [][2]xreg{{r10, r11}, {r11, r10}} {
			b.mag2(f, rax, p[0])
			b.cmpConst(f, rax, f.inf2, rcx)
			next := a.jcc(ccNE)
			b.mag2(f, rax, p[1])
			special := a.jcc(ccE)
			a.patch32(next, a.pos())
			no = append(no, special)
		}
		general := a.jmp()
		for _, p := range no {
			a.patch32(p, a.pos())
		}
		b.fpOrFPSR(fpsrIOC)
		a.movImm(rax, f.defaultNaN)
		done := a.jmp()
		a.patch32(notQuiet, a.pos())
		a.patch32(signalling, a.pos())
		a.patch32(general, a.pos())
		b.nanOf(f, fpOperands(s))
		a.patch32(done, a.pos())
		return
	}
	b.nanOf(f, fpOperands(s))
}

// fpRounded computes an instruction whose result is rounded into rax:
// FADD ... FNMUL, FSQRT, FMADD ..., FCVT. Its operands' bits are in r10,
// r11, r8; rsi holds FPCR.
func (b *xbuilder) fpRounded(s fpSem) {
	a := &b.a
	in := formatOf(s.double)
	out := in
	if s.op == fpCvt {
		out = formatOf(!s.double)
	}
	var back int // where the result in XMM0 is stored
	b.fzTest(func(b *xbuilder) { b.fpRoundedFZ(s, in, out, back) })
	b.fpCompute(s)
	a.ucomis(out.double, false, 0, 0)
	a.jcc(ccP)
	b.later(func(b *xbuilder) { b.fpRoundedFix(s, out, false, back) })
	if tinyResult(s) {
		b.fromX(out, rax, 0)
		a.shiftRI(out.double, shShl, rax, 1)
		b.cmpConst(out, rax, out.min2, rcx)
		a.jcc(ccE)
		b.later(func(b *xbuilder) { b.fpRoundedFix(s, out, true, back) })
	}
	back = a.pos()
	b.fromX(out, rax, 0)
	if s.op == fpArith && s.arith == 8 { // FNMUL: the product negated, a NaN too
		b.negate(out, rax, rcx)
	}
}

// jmpTo branches to position p.
func (b *xbuilder) jmpTo(p int) { b.a.patch32(b.a.jmp(), p) }

// fpRoundedFix is fpRounded's out-of-line code for a NaN result, or
// (minNormal) one of the smallest normal magnitude, with FPCR.FZ clear.
// The instruction's flags are right but for UFC, which a result rounded
// up to the smallest normal from below it lacks.
func (b *xbuilder) fpRoundedFix(s fpSem, out fpFormat, minNormal bool, back int) {
	a := &b.a
	if minNormal {
		a.movqFromX(out.double, rdi, 0)
		b.callFP(stubFPSave)
		b.callFP(stubFPRoundZero)
		b.fpCompute(s)
		b.fromX(out, rcx, 0)
		a.shiftRI(out.double, shShl, rcx, 1)
		b.cmpConst(out, rcx, out.min2, rdx)
		a.movImmKeepFlags(rax, 0)
		a.setcc(ccB, rax)
		a.shiftRI(false, shShl, rax, 4) // UE
		b.callFP(stubFPDone)
		a.movqToX(out.double, 0, rdi)
	} else {
		b.fpRoundedNaN(s)
		b.toX(out, 0, rax)
	}
	b.jmpTo(back)
}

// fpRoundedFZ is fpRounded's exact path under FPCR.FZ: denormal operands
// read as zeros (IDC), and a result tiny before rounding is a zero of its
// sign with UFC alone; it has the instruction's own flags to know.
func (b *xbuilder) fpRoundedFZ(s fpSem, in, out fpFormat, back int) {
	a := &b.a
	for _, r := range fpOperands(s) {
		b.flushIn(in, r)
	}
	b.callFP(stubFPSave)
	b.fpCompute(s)
	b.callFP(stubFPFlags)
	a.movRR(false, rdi, rax)
	a.ucomis(out.double, false, 0, 0)
	nan := a.jcc(ccP)
	b.fromX(out, rax, 0)
	var done []int
	if s.op != fpSqrt && !(s.op == fpCvt && !s.double) {
		// rcx = the magnitude, shifted left by one.
		b.mag2(out, rcx, rax)
		b.cmpConst(out, rcx, out.min2, rdx)
		done = append(done, a.jcc(ccA))
		below := a.jcc(ccB)
		// The smallest normal: tiny if inexact and less rounding toward
		// zero.
		a.testRI(false, rdi, mxPE)
		done = append(done, a.jcc(ccE))
		a.movRR(true, rsi, rax)
		b.callFP(stubFPRoundZero)
		b.fpCompute(s)
		b.fromX(out, rcx, 0)
		a.shiftRI(out.double, shShl, rcx, 1)
		b.cmpConst(out, rcx, out.min2, rdx)
		a.movRR(true, rax, rsi)
		tinyRZ := a.jcc(ccB)
		done = append(done, a.jmp())
		// Below it: tiny if not zero, or zero but inexact.
		a.patch32(below, a.pos())
		a.testRR(out.double, rcx, rcx)
		tinyNZ := a.jcc(ccNE)
		a.testRI(false, rdi, mxPE)
		done = append(done, a.jcc(ccE))
		a.patch32(tinyNZ, a.pos())
		a.patch32(tinyRZ, a.pos())
		b.signOnly(out, rax)
		a.movImm(rdi, mxUE)
	}
	for _, p := range done {
		a.patch32(p, a.pos())
	}
	b.toX(out, 0, rax)
	flags := a.pos()
	a.movRR(false, rax, rdi)
	b.callFP(stubFPDone)
	b.jmpTo(back)
	a.patch32(nan, a.pos())
	b.fpRoundedNaN(s)
	b.toX(out, 0, rax)
	b.jmpTo(flags)
}

// ---- minimum and maximum ------------------------------------------------

// fpSelect leaves in rdx the larger (max) or smaller of r10 and r11,
// which are numbers, with XMM0 and XMM1 theirs: of equal ones, the bits
// both have (max: +0 of zeros) or either has (min: -0).
func (b *xbuilder) fpSelect(s fpSem, f fpFormat) {
	a := &b.a
	isMax := s.arith == 4 || s.arith == 6
	a.movRR(true, rdx, r10)
	if isMax {
		a.aluRR(true, aluAnd, rdx, r11)
	} else {
		a.aluRR(true, aluOr, rdx, r11)
	}
	a.ucomis(f.double, false, 0, 1)
	if isMax {
		a.cmov(true, ccA, rdx, r10)
		a.cmov(true, ccB, rdx, r11)
	} else {
		a.cmov(true, ccA, rdx, r11)
		a.cmov(true, ccB, rdx, r10)
	}
}

// fpMinMax computes FMAX, FMIN, FMAXNM, FMINNM of r10 and r11 into rax.
func (b *xbuilder) fpMinMax(s fpSem, f fpFormat) {
	a := &b.a
	var start, done int
	b.fzTest(func(b *xbuilder) {
		b.flushIn(f, r10)
		b.flushIn(f, r11)
		b.jmpTo(start)
	})
	start = a.pos()
	b.toX(f, 0, r10)
	b.toX(f, 1, r11)
	// A NaN: FMAX and FMIN give FPProcessNaNs's; FMAXNM and FMINNM take
	// the number of a quiet NaN and a number (the NaN as -Inf for max,
	// +Inf for min).
	a.ucomis(f.double, false, 0, 1)
	a.jcc(ccP)
	b.later(func(b *xbuilder) {
		a := &b.a
		var nan []int
		if s.arith >= 6 {
			inf := f.inf2 >> 1
			if s.arith == 6 {
				inf |= f.sign
			}
			// rdi bit 0: r10 is a quiet NaN; bit 1: r11 is.
			a.movImm(rdi, 0)
			for k, r := range []xreg{r10, r11} {
				b.mag2(f, rax, r)
				b.cmpConst(f, rax, f.inf2, rcx)
				no := a.jcc(ccBE)
				a.btRI(r, f.qbit)
				no2 := a.jcc(ccAE)
				a.aluRI(false, aluOr, rdi, int32(1<<k))
				a.patch32(no, a.pos())
				a.patch32(no2, a.pos())
			}
			for k, r := range []xreg{r10, r11} {
				a.aluRI(false, aluCmp, rdi, int32(1<<k))
				no := a.jcc(ccNE)
				a.movImm(r, inf)
				a.patch32(no, a.pos())
			}
			// A NaN left: FPProcessNaNs's.
			a.movImm(rcx, f.inf2)
			for _, r := range []xreg{r10, r11} {
				b.mag2(f, rax, r)
				a.aluRR(f.double, aluCmp, rax, rcx)
				nan = append(nan, a.jcc(ccA))
			}
			b.toX(f, 0, r10)
			b.toX(f, 1, r11)
			b.fpSelect(s, f)
			b.jmpTo(done)
		}
		for _, p := range nan {
			a.patch32(p, a.pos())
		}
		b.nanOf(f, []xreg{r10, r11})
		a.movRR(true, rdx, rax)
		b.jmpTo(done)
	})
	b.fpSelect(s, f)
	done = a.pos()
	a.movRR(true, rax, rdx)
}

// ---- comparisons --------------------------------------------------------

// fpNZCV is NZCV (in its nibble) of a compare's x86 flags, indexed by
// ZF*4 + PF*2 + CF: greater 0010, less 1000, equal 0110, unordered 0011.
const fpNZCV = 0x3<<(4*7) | 0x6<<(4*4) | 0x8<<(4*1) | 0x2<<(4*0)

// fpCompare emits FCMP, FCMPE, FCCMP, FCCMPE: NZCV into the state.
func (b *xbuilder) fpCompare(s fpSem, f fpFormat) {
	a := &b.a
	var skip int
	if s.op == fpCCmp {
		// The condition fails: NZCV = nzcv.
		b.condCF(s.cond)
		holds := a.jcc(ccB)
		a.movImm(rax, uint64(s.nzcv)<<28)
		a.store(true, memOf(xS, 8*miscNZCV), rax)
		skip = a.jmp()
		a.patch32(holds, a.pos())
	}
	a.load(s.double, r10, vlo(s.rn))
	if s.zero {
		a.movImm(r11, 0)
	} else {
		a.load(s.double, r11, vlo(s.rm))
	}
	var start int
	b.fzTest(func(b *xbuilder) {
		b.flushIn(f, r10)
		b.flushIn(f, r11)
		b.jmpTo(start)
	})
	start = a.pos()
	b.toX(f, 0, r10)
	b.toX(f, 1, r11)
	// UCOMIS raises IE for a signalling NaN, COMIS for any: FCMP's and
	// FCMPE's IOC.
	a.ucomis(f.double, s.signal, 0, 1)
	for _, r := range []xreg{rax, rcx, rdx} {
		a.movImmKeepFlags(r, 0)
	}
	a.setcc(ccE, rax)
	a.setcc(ccP, rcx)
	a.setcc(ccB, rdx)
	a.shiftRI(false, shShl, rax, 2)
	a.aluRR(false, aluAdd, rcx, rcx)
	a.aluRR(false, aluOr, rax, rcx)
	a.aluRR(false, aluOr, rax, rdx)
	a.shiftRI(false, shShl, rax, 2)
	a.movRR(false, rcx, rax)
	a.movImm(rax, fpNZCV)
	a.shiftRCL(false, shShr, rax)
	a.aluRI(false, aluAnd, rax, 0xf)
	a.shiftRI(false, shShl, rax, 28)
	a.store(true, memOf(xS, 8*miscNZCV), rax)
	if s.op == fpCCmp {
		a.patch32(skip, a.pos())
	}
}

// ---- rounding to integral -----------------------------------------------

// roundsMode is ROUNDSD's immediate of rounding rnd: precision exception
// suppressed (8) unless exact.
func roundsMode(rnd int, exact bool) uint8 {
	m := []uint8{0, 2, 1, 3, 0, 4}[rnd]
	if !exact {
		m |= 8
	}
	return m
}

// tieAway rounds XMM src (value bits in r, a number or not) to integral
// in XMM d, ties away from zero, with no flags: truncated, plus one away
// from zero where it was at least a half from it. Uses rax, rcx, XMM2.
func (b *xbuilder) tieAway(f fpFormat, d, src, r xreg) {
	a := &b.a
	a.rounds(f.double, d, src, roundsMode(rndZero, false))
	// Integral, infinite or a NaN already: d == src, or unordered.
	a.ucomis(f.double, false, d, src)
	done := a.jcc(ccE)
	b.toX(f, 2, r)
	a.arithS(f.double, sseSub, 2, d) // exact
	b.fromX(f, rax, 2)
	a.shiftRI(f.double, shShl, rax, 1)
	b.cmpConst(f, rax, f.half, rcx)
	small := a.jcc(ccB)
	a.movRR(true, rax, r)
	b.signOnly(f, rax)
	a.movImm(rcx, f.one)
	a.aluRR(true, aluOr, rax, rcx)
	b.toX(f, 2, rax)
	a.arithS(f.double, sseAdd, d, 2) // exact
	a.patch32(done, a.pos())
	a.patch32(small, a.pos())
}

// fpRoundInt computes FRINTN, P, M, Z, A, X, I of r10 into rax.
func (b *xbuilder) fpRoundInt(s fpSem, f fpFormat) {
	a := &b.a
	var start, back int
	b.fzTest(func(b *xbuilder) {
		b.flushIn(f, r10)
		b.jmpTo(start)
	})
	start = a.pos()
	b.toX(f, 0, r10)
	if s.rnd == rndTieAway {
		b.toX(f, 1, r10)
		b.tieAway(f, 0, 1, r10)
	} else {
		a.rounds(f.double, 0, 0, roundsMode(s.rnd, s.exact))
	}
	a.ucomis(f.double, false, 0, 0)
	a.jcc(ccP)
	b.later(func(b *xbuilder) {
		b.nanOf(f, []xreg{r10})
		b.toX(f, 0, rax)
		b.jmpTo(back)
	})
	back = a.pos()
	b.fromX(f, rax, 0)
}

// ---- conversions to and from integers -----------------------------------

// fpToInt computes FCVT{N,P,M,Z,A}{S,U} of r10 into rax: the value as
// a double in XMM0 (times 2^fbits for a fixed-point one), rounded to
// integral in XMM1 (but toward zero, which CVTTSD2SI does), and out of
// range (or a NaN) saturated with IOC alone; in range, IXC if inexact.
func (b *xbuilder) fpToInt(s fpSem, f fpFormat) {
	a := &b.a
	d := formatOf(true)
	var start, back int
	b.fzTest(func(b *xbuilder) {
		b.flushIn(f, r10)
		b.jmpTo(start)
	})
	start = a.pos()
	b.toX(f, 0, r10)
	if !s.double {
		a.arithS(false, sseCvt, 0, 0) // exact
	}
	if s.fbits > 0 {
		// Times 2^fbits, exactly: not of a magnitude of 2^960 or more (out
		// of range anyway), which the product could overflow.
		b.fromX(d, rax, 0)
		a.shiftRI(true, shShl, rax, 1)
		b.cmpConst(d, rax, scale(d, 960)<<1, rcx)
		big := a.jcc(ccAE)
		a.movImm(rax, scale(d, int(s.fbits)))
		b.toX(d, 1, rax)
		a.arithS(true, sseMul, 0, 1)
		a.patch32(big, a.pos())
	}
	// XMM1 = the value rounded (XMM0's for rounding toward zero).
	b.fromX(d, rdi, 0) // the double's bits
	b.toX(d, 1, rdi)
	switch s.rnd {
	case rndZero:
	case rndTieAway:
		b.tieAway(d, 1, 0, rdi)
	default:
		a.rounds(true, 1, 1, roundsMode(s.rnd, false))
	}
	// Range: lo < XMM1 (or lo <= for a 64-bit signed one) and XMM1 < hi.
	n := 32
	if s.sf {
		n = 64
	}
	var lo, hi float64
	loIn := false
	switch {
	case s.unsigned:
		lo, hi = -1, float64(uint64(1)<<(n-1))*2
	case n == 64:
		lo, hi, loIn = -0x1p63, 0x1p63, true
	default:
		lo, hi = -0x1p31-1, 0x1p31
	}
	a.movImm(rax, f64bits(hi))
	b.toX(d, 2, rax)
	a.ucomis(true, false, 2, 1)
	a.jcc(ccBE) // hi <= value, or unordered
	b.later(func(b *xbuilder) { b.fpSaturate(s, n, back) })
	a.movImm(rax, f64bits(lo))
	b.toX(d, 2, rax)
	a.ucomis(true, false, 1, 2)
	if loIn {
		a.jcc(ccB)
	} else {
		a.jcc(ccBE)
	}
	b.later(func(b *xbuilder) { b.fpSaturate(s, n, back) })
	if s.rnd != rndZero {
		// Inexact: rounded to another value.
		a.ucomis(true, false, 0, 1)
		same := a.jcc(ccE)
		b.fpOrFPSR(fpsrIXC)
		a.patch32(same, a.pos())
	}
	// CVTTSD2SI of the value, signed 64-bit: XMM1 less 2^63 (exact) for
	// a 64-bit unsigned one of 2^63 or more.
	if s.unsigned && n == 64 {
		a.movImm(rax, f64bits(0x1p63))
		b.toX(d, 2, rax)
		a.ucomis(true, false, 1, 2)
		small := a.jcc(ccB)
		a.arithS(true, sseSub, 1, 2)
		a.cvtts2si(true, true, rax, 1)
		a.movImm(rcx, 1<<63)
		a.aluRR(true, aluXor, rax, rcx)
		big := a.jmp()
		a.patch32(small, a.pos())
		a.cvtts2si(true, true, rax, 1)
		a.patch32(big, a.pos())
	} else {
		a.cvtts2si(true, true, rax, 1)
	}
	back = a.pos()
}

// fpSaturate is fpToInt's out-of-line code for a value out of range or
// a NaN (XMM0): IOC, and 0 for a NaN, else the bound on its side.
func (b *xbuilder) fpSaturate(s fpSem, n int, back int) {
	a := &b.a
	b.fpOrFPSR(fpsrIOC)
	a.movImm(rax, 0)
	a.ucomis(true, false, 0, 0)
	nan := a.jcc(ccP)
	b.fromX(formatOf(true), rcx, 0)
	a.btRI(rcx, 63)
	neg := a.jcc(ccB)
	switch {
	case s.unsigned:
		a.movImm(rax, ones(uint32(n)))
	default:
		a.movImm(rax, ones(uint32(n-1)))
	}
	done := a.jmp()
	a.patch32(neg, a.pos())
	if !s.unsigned {
		a.movImm(rax, uint64(1)<<(n-1))
		if n == 32 {
			a.movImm(rax, 0x80000000)
		}
	}
	a.patch32(done, a.pos())
	a.patch32(nan, a.pos())
	b.jmpTo(back)
}

// fpFromInt computes SCVTF, UCVTF of rax (a 64-bit or, !sf, 32-bit
// integer) into rax, rounded as FPCR says (MXCSR), divided by 2^fbits for
// a fixed-point one.
func (b *xbuilder) fpFromInt(s fpSem) {
	a := &b.a
	f := formatOf(s.double)
	switch {
	case !s.sf && s.unsigned:
		a.movRR(false, rax, rax)
	case !s.sf:
		a.movsx32(rax, rax)
	}
	b.toX(formatOf(true), 0, rax) // XMM0 written before CVTSI2S merges into it
	if s.sf && s.unsigned {
		// 2^63 or more: half of it, its lowest bit kept (sticky), doubled
		// after the one rounding.
		a.testRR(true, rax, rax)
		small := a.jcc(ccNS)
		a.movRR(true, rcx, rax)
		a.shiftRI(true, shShr, rcx, 1)
		a.aluRI(true, aluAnd, rax, 1)
		a.aluRR(true, aluOr, rcx, rax)
		a.cvtsi2s(s.double, true, 0, rcx)
		a.arithS(s.double, sseAdd, 0, 0)
		big := a.jmp()
		a.patch32(small, a.pos())
		a.cvtsi2s(s.double, true, 0, rax)
		a.patch32(big, a.pos())
	} else {
		a.cvtsi2s(s.double, true, 0, rax)
	}
	if s.fbits > 0 {
		// Exact: the result is normal (at least 2^-64 in magnitude), or 0.
		a.movImm(rax, scale(f, -int(s.fbits)))
		b.toX(f, 1, rax)
		a.arithS(s.double, sseMul, 0, 1)
	}
	b.fromX(f, rax, 0)
}

// scale is the bits of 2^n in format f (a normal number).
func scale(f fpFormat, n int) uint64 {
	if f.double {
		return uint64(1023+n) << 52
	}
	return uint64(127+n) << 23
}

func f64bits(v float64) uint64 { return math.Float64bits(v) }
