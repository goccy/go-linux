package translate

// AdvSIMD floating point, vector and scalar, single and double precision,
// as kwemu has it (its simd_fp.zig, which simd_arith.zig, simd_shift.zig
// and simd_long.zig hand the floating-point part of each class): three
// same, two-register miscellaneous, across lanes, scalar pairwise, the
// fixed-point conversions of shift by immediate, and by element.
// decodeAdvFP accepts exactly the encodings kwemu runs (ARMv8.0's: no
// half-precision arithmetic, FRINT32/64, FMLAL, FCMLA, FCADD, BFCVTN). An
// arm64 host copies them (decodeSIMD); the amd64 translator computes them
// (x86advfp.go).

// afOp is an operation.
type afOp uint8

const (
	// Of two operands (Vd's element too for FMLA, FMLS).
	afAdd afOp = iota + 1
	afSub
	afMul
	afDiv
	afMulx
	afAbd
	afMax
	afMin
	afMaxnm
	afMinnm
	afCmeq
	afCmge
	afCmgt
	afAcge
	afAcgt
	afRecps
	afRsqrts
	afMla
	afMls

	// Of one.
	afAbs
	afNeg
	afSqrt
	afRint    // FRINTN ... (rnd; exact: FRINTX)
	afToInt   // FCVTNS ... (rnd, unsigned, fbits)
	afFromInt // SCVTF, UCVTF (unsigned, fbits)
	afRecpe
	afRsqrte
	afRecpx
	afCmgt0
	afCmge0
	afCmeq0
	afCmle0
	afCmlt0
	afCvtn  // FCVTN: double to single (half: single to half), into a half (part)
	afCvtxn // FCVTXN: double to single, rounding to odd
	afCvtl  // FCVTL: single to double (half: half to single), of a half (part)
)

// afSem is an AdvSIMD floating-point instruction decodeAdvFP accepts.
type afSem struct {
	op     afOp
	q      bool // 128 bits (else 64, the upper half cleared)
	scalar bool // one element, the rest cleared
	double bool // the elements are doubles (FCVTN, FCVTXN, FCVTL: the wide ones)
	half   bool // FCVTN, FCVTL: of half precision and single
	pair   bool // FADDP ...: of adjacent pairs of n then m (scalar: of n's two)
	across bool // FMAXV ...: of all four singles
	part   bool // FCVTN2, FCVTXN2, FCVTL2: the upper half
	byElem bool // by element: Vm is element index of rm
	index  uint32
	rd     uint32
	rn, rm uint32
	// The rounding (rndTieEven ...) of afRint, afToInt, afFromInt, afCvtn
	// and afCvtl; afRint: exact (FRINTX).
	rnd      int
	exact    bool
	unsigned bool   // afToInt, afFromInt
	fbits    uint32 // afToInt, afFromInt: the fixed-point fraction bits
}

// lanes is the number of elements of the instruction's vector (one for
// a scalar instruction).
func (s afSem) lanes() int {
	if s.scalar {
		return 1
	}
	n := 2
	if !s.double {
		n = 4
	}
	if !s.q {
		n /= 2
	}
	return n
}

type afThreeSame struct {
	op     afOp
	pair   bool
	scalar bool // it has a scalar form
}

// afThreeSameOf is kwemu's tsFp: three same by U, size<1> (a) and
// opcode (bits 15-11, 11000-11111).
func afThreeSameOf(u, a bool, opcode uint32) (afThreeSame, bool) {
	k := opcode
	if a {
		k |= 1 << 5
	}
	if u {
		k |= 1 << 6
	}
	t, ok := map[uint32]afThreeSame{
		0b0_0_11000: {afMaxnm, false, false},
		0b0_0_11001: {afMla, false, false},
		0b0_0_11010: {afAdd, false, false},
		0b0_0_11011: {afMulx, false, true},
		0b0_0_11100: {afCmeq, false, true},
		0b0_0_11110: {afMax, false, false},
		0b0_0_11111: {afRecps, false, true},
		0b0_1_11000: {afMinnm, false, false},
		0b0_1_11001: {afMls, false, false},
		0b0_1_11010: {afSub, false, false},
		0b0_1_11110: {afMin, false, false},
		0b0_1_11111: {afRsqrts, false, true},
		0b1_0_11000: {afMaxnm, true, false},
		0b1_0_11010: {afAdd, true, false},
		0b1_0_11011: {afMul, false, false},
		0b1_0_11100: {afCmge, false, true},
		0b1_0_11101: {afAcge, false, true},
		0b1_0_11110: {afMax, true, false},
		0b1_0_11111: {afDiv, false, false},
		0b1_1_11000: {afMinnm, true, false},
		0b1_1_11010: {afAbd, false, true},
		0b1_1_11100: {afCmgt, false, true},
		0b1_1_11101: {afAcgt, false, true},
		0b1_1_11110: {afMin, true, false},
	}[k]
	return t, ok
}

// Where a two-register miscellaneous operation exists.
const (
	afBoth = iota
	afVector
	afScalar
)

type afMisc struct {
	op       afOp
	rnd      int
	exact    bool
	unsigned bool
	where    int
}

// afMiscOf is kwemu's miscFp: the floating-point two-register
// miscellaneous operations of one size by U, size<1> (a) and opcode
// (bits 16-12).
func afMiscOf(u, a bool, opcode uint32) (afMisc, bool) {
	k := opcode
	if a {
		k |= 1 << 5
	}
	if u {
		k |= 1 << 6
	}
	m, ok := map[uint32]afMisc{
		0b0_0_11000: {op: afRint, rnd: rndTieEven, where: afVector},           // FRINTN
		0b0_0_11001: {op: afRint, rnd: rndNegInf, where: afVector},            // FRINTM
		0b0_0_11010: {op: afToInt, rnd: rndTieEven},                           // FCVTNS
		0b0_0_11011: {op: afToInt, rnd: rndNegInf},                            // FCVTMS
		0b0_0_11100: {op: afToInt, rnd: rndTieAway},                           // FCVTAS
		0b0_0_11101: {op: afFromInt},                                          // SCVTF
		0b0_1_01100: {op: afCmgt0},                                            // FCMGT (zero)
		0b0_1_01101: {op: afCmeq0},                                            // FCMEQ (zero)
		0b0_1_01110: {op: afCmlt0},                                            // FCMLT (zero)
		0b0_1_01111: {op: afAbs, where: afVector},                             // FABS
		0b0_1_11000: {op: afRint, rnd: rndPosInf, where: afVector},            // FRINTP
		0b0_1_11001: {op: afRint, rnd: rndZero, where: afVector},              // FRINTZ
		0b0_1_11010: {op: afToInt, rnd: rndPosInf},                            // FCVTPS
		0b0_1_11011: {op: afToInt, rnd: rndZero},                              // FCVTZS
		0b0_1_11101: {op: afRecpe},                                            // FRECPE
		0b0_1_11111: {op: afRecpx, where: afScalar},                           // FRECPX
		0b1_0_11000: {op: afRint, rnd: rndTieAway, where: afVector},           // FRINTA
		0b1_0_11001: {op: afRint, rnd: rndFPCR, exact: true, where: afVector}, // FRINTX
		0b1_0_11010: {op: afToInt, rnd: rndTieEven, unsigned: true},           // FCVTNU
		0b1_0_11011: {op: afToInt, rnd: rndNegInf, unsigned: true},            // FCVTMU
		0b1_0_11100: {op: afToInt, rnd: rndTieAway, unsigned: true},           // FCVTAU
		0b1_0_11101: {op: afFromInt, unsigned: true},                          // UCVTF
		0b1_1_01100: {op: afCmge0},                                            // FCMGE (zero)
		0b1_1_01101: {op: afCmle0},                                            // FCMLE (zero)
		0b1_1_01111: {op: afNeg, where: afVector},                             // FNEG
		0b1_1_11001: {op: afRint, rnd: rndFPCR, where: afVector},              // FRINTI
		0b1_1_11010: {op: afToInt, rnd: rndPosInf, unsigned: true},            // FCVTPU
		0b1_1_11011: {op: afToInt, rnd: rndZero, unsigned: true},              // FCVTZU
		0b1_1_11101: {op: afRsqrte},                                           // FRSQRTE
		0b1_1_11111: {op: afSqrt, where: afVector},                            // FSQRT
	}[k]
	return m, ok
}

// decodeAdvFP returns the meaning of w if it is an instruction of this
// file.
func decodeAdvFP(w uint32) (afSem, bool) {
	s := afSem{q: bits(w, 30, 30) == 1, double: bits(w, 22, 22) == 1, rd: bits(w, 4, 0), rn: bits(w, 9, 5), rm: bits(w, 20, 16)}
	u, a := bits(w, 29, 29) == 1, bits(w, 23, 23) == 1
	s.scalar = bits(w, 28, 28) == 1
	var ok bool
	switch {
	case w&0x9f200400 == 0x0e200400, w&0xdf200400 == 0x5e200400: // three same
		ok = s.threeSame(w, u, a)
	case w&0x9f3e0c00 == 0x0e300800: // across lanes: FMAXNMV, FMINNMV, FMAXV, FMINV
		opcode := bits(w, 16, 12)
		if opcode != 0b01100 && opcode != 0b01111 || !u || !s.q || s.double {
			return afSem{}, false
		}
		s.op = map[[2]bool]afOp{{false, false}: afMaxnm, {false, true}: afMinnm, {true, false}: afMax, {true, true}: afMin}[[2]bool{opcode == 0b01111, a}]
		s.across = true
		ok = true
	case w&0xdf3e0c00 == 0x5e300800: // scalar pairwise: FMAXNMP, FMINNMP, FADDP, FMAXP, FMINP
		if !u {
			return afSem{}, false
		}
		switch bits(w, 16, 12) {
		case 0b01100:
			s.op = afMaxnm
			if a {
				s.op = afMinnm
			}
		case 0b01101:
			if a {
				return afSem{}, false
			}
			s.op = afAdd
		case 0b01111:
			s.op = afMax
			if a {
				s.op = afMin
			}
		default:
			return afSem{}, false
		}
		s.pair = true
		ok = true
	case w&0x9f3e0c00 == 0x0e200800, w&0xdf3e0c00 == 0x5e200800: // two-register miscellaneous
		ok = s.twoRegMisc(w, u, a)
	case w&0x9f800400 == 0x0f000400, w&0xdf800400 == 0x5f000400: // shift by immediate: fixed point
		opcode := bits(w, 15, 11)
		immh := bits(w, 22, 19)
		if opcode != 0b11100 && opcode != 0b11111 || immh == 0 {
			return afSem{}, false
		}
		s.double = immh&8 != 0
		if !s.double && immh&4 == 0 || s.double && !s.scalar && !s.q {
			return afSem{}, false
		}
		s.fbits = 64 - bits(w, 22, 16)
		if s.double {
			s.fbits = 128 - bits(w, 22, 16)
		}
		s.unsigned = u
		s.op, s.rnd = afFromInt, rndFPCR
		if opcode == 0b11111 {
			s.op, s.rnd = afToInt, rndZero
		}
		ok = true
	case w&0x9f000400 == 0x0f000000, w&0xdf000400 == 0x5f000000: // by element
		switch bits(w, 15, 12) {
		case 0b0001:
			s.op = afMla
		case 0b0101:
			s.op = afMls
		case 0b1001:
			s.op = afMul
			if u {
				s.op = afMulx
			}
		default:
			return afSem{}, false
		}
		h, l := bits(w, 11, 11), bits(w, 21, 21)
		if u && s.op != afMulx || !a || s.double && (l != 0 || !s.scalar && !s.q) {
			return afSem{}, false
		}
		s.byElem = true
		s.index = h<<1 | l
		if s.double {
			s.index = h
		}
		ok = true
	}
	if !ok {
		return afSem{}, false
	}
	return s, true
}

// threeSame decodes three same, opcode 11000-11111.
func (s *afSem) threeSame(w uint32, u, a bool) bool {
	opcode := bits(w, 15, 11)
	if opcode < 0b11000 {
		return false
	}
	t, ok := afThreeSameOf(u, a, opcode)
	if !ok || s.scalar && !t.scalar || !s.scalar && s.double && !s.q {
		return false
	}
	s.op, s.pair = t.op, t.pair
	return true
}

// twoRegMisc decodes the floating-point two-register miscellaneous
// operations, vector and scalar.
func (s *afSem) twoRegMisc(w uint32, u, a bool) bool {
	opcode := bits(w, 16, 12)
	switch {
	case opcode >= 0b01100 && opcode <= 0b01111, opcode >= 0b10110:
	default:
		return false // integer, unallocated
	}
	if !s.scalar && opcode == 0b11100 && a {
		return false // URECPE, URSQRTE: integer
	}
	if !a && (opcode == 0b10110 || opcode == 0b10111) {
		switch {
		case s.scalar:
			// FCVTXN (scalar): Sd from Dn.
			if !u || opcode != 0b10110 || !s.double {
				return false
			}
			s.op = afCvtxn
		case opcode == 0b10111: // FCVTL, FCVTL2
			if u {
				return false
			}
			s.op = afCvtl
		case u: // FCVTXN, FCVTXN2
			if !s.double {
				return false
			}
			s.op = afCvtxn
		default: // FCVTN, FCVTN2
			s.op = afCvtn
		}
		s.half = !s.double
		s.part = s.q && !s.scalar
		s.rnd = rndFPCR // FCVTXN: to odd (its op)
		return true
	}
	m, ok := afMiscOf(u, a, opcode)
	if !ok {
		return false
	}
	if s.scalar {
		if m.where == afVector {
			return false
		}
	} else if m.where == afScalar || s.double && !s.q {
		return false
	}
	s.op, s.rnd, s.exact, s.unsigned = m.op, m.rnd, m.exact, m.unsigned
	if s.op == afFromInt {
		s.rnd = rndFPCR
	}
	return true
}

// envDependent says whether the instruction depends on FPCR or sets
// FPSR's flags (all but FABS and FNEG).
func (s afSem) envDependent() bool { return s.op != afAbs && s.op != afNeg }
