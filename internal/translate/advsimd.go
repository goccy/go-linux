package translate

// AdvSIMD integer data processing, as kwemu has it (its simd_arith.zig,
// simd_move.zig, simd_shift.zig, simd_long.zig and simd_int.zig): three
// same, vector and scalar; three different; two-register miscellaneous;
// across lanes; scalar pairwise; shift by immediate; by element; copy
// (DUP, INS, UMOV, SMOV, scalar DUP); permute, extract and table lookup;
// and the dot products. decodeAdv accepts exactly the encodings kwemu
// runs (ARMv8.0's, without the PMULL of 64-bit elements, a crypto
// feature, and with SDOT and UDOT where the host has them), so that a translated
// one never runs where kwemu would raise an illegal instruction. The
// floating-point parts of these classes are advfp.go's. An arm64 host
// copies them (decodeSIMD); the amd64 translator computes them
// (x86adv.go).

// advOp is an operation.
type advOp uint8

const (
	advNone advOp = iota

	// Of operands and result of one size (kwemu's Op2): three same, and by
	// element (byElem).
	advAdd
	advSub
	advMul
	advMla
	advMls
	advPmul
	advShadd
	advUhadd
	advSrhadd
	advUrhadd
	advShsub
	advUhsub
	advSqadd
	advUqadd
	advSqsub
	advUqsub
	advCmgt
	advCmhi
	advCmge
	advCmhs
	advCmeq
	advCmtst
	advSshl
	advUshl
	advSqshl
	advUqshl
	advSrshl
	advUrshl
	advSqrshl
	advUqrshl
	advSmax
	advUmax
	advSmin
	advUmin
	advSabd
	advUabd
	advSaba
	advUaba
	advSqdmulh
	advSqrdmulh

	// The copy class.
	advDupElem // DUP Vd.T, Vn.Ts[index] (scalar: DUP Vd, Vn.Ts[index])
	advInsElem // INS Vd.Ts[index], Vn.Ts[index2]
	advInsGen  // INS Vd.Ts[index], Rn
	advUmov    // UMOV Rd, Vn.Ts[index]
	advSmov    // SMOV Rd, Vn.Ts[index]

	// Across lanes.
	advAddv  // ADDV
	advAddlv // SADDLV, UADDLV (unsigned)
	advMaxv  // SMAXV, UMAXV
	advMinv  // SMINV, UMINV

	// Two-register miscellaneous, of one size (kwemu's Op1).
	advCls
	advClz
	advCnt
	advNot
	advRbit
	advSqabs
	advSqneg
	advAbs
	advNeg
	advCmgt0
	advCmge0
	advCmeq0
	advCmle0
	advCmlt0
	advSuqadd
	advUsqadd
	advUrecpe
	advUrsqrte
	// The rest of two-register miscellaneous.
	advRev   // REV16, REV32, REV64: the elements of each 1 << shift bytes reversed
	advAddlp // [SU]ADDLP, [SU]ADALP (acc): adjacent pairs added at twice the size
	advXtn   // XTN: narrowed (part: into the upper half)
	advSqxtn // SQXTN, UQXTN (unsigned): narrowed, saturated
	advSqxtun
	advShll // SHLL: widened, shifted left by the size

	// Shift by immediate (shift: the amount), of one size.
	advSshr
	advUshr
	advSsra
	advUsra
	advSrshr
	advUrshr
	advSrsra
	advUrsra
	advSri
	advShl
	advSli
	advSqshlu
	advSqshlImm
	advUqshlImm
	// Narrowing (round: RSHRN ...) and widening.
	advShrn    // SHRN, RSHRN
	advSqshrun // SQSHRUN, SQRSHRUN
	advSqshrn  // SQSHRN, UQSHRN (unsigned), SQRSHRN, UQRSHRN
	advShllImm // SSHLL, USHLL (unsigned)

	// Three different (unsigned: the U forms), and by element (byElem).
	advAddl
	advAddw
	advSubl
	advSubw
	advAbal
	advAbdl
	advMlal
	advMlsl
	advMull
	advSqdmlal
	advSqdmlsl
	advSqdmull
	advPmull // of bytes
	advAddhn // ADDHN, RADDHN (round)
	advSubhn // SUBHN, RSUBHN (round)

	// SDOT, UDOT (unsigned), vector and by element (a feature:
	// ISADOTPROD): each 32-bit lane plus the four products of its bytes.
	advDot

	// Permute (part: the "2" forms), extract, table lookup.
	advUzp
	advTrn
	advZip
	advExt // index: the first byte
	advTbl // shift: the table's registers; acc: TBX
)

// advSem is an AdvSIMD instruction decodeAdv accepts.
type advSem struct {
	op     advOp
	q      bool  // 128 bits (else 64, the upper half cleared)
	scalar bool  // the scalar form: one element, the rest cleared
	pair   bool  // ADDP, [SU]MAXP, [SU]MINP: of adjacent pairs of n then m
	size   uint8 // log2 of the element's bytes (narrowing and widening: the narrow one's)
	// unsigned: the U forms of across lanes, ADDLP, SQXTN, SSHLL, SQSHRN
	// and three different.
	unsigned bool
	round    bool // the rounding forms of the narrowing shifts, ADDHN and SUBHN
	acc      bool // ADALP, TBX
	part     bool // the "2" forms: of (or into) the upper half
	byElem   bool // by element: Vm is element index of rm, in every lane
	rd       uint32
	rn, rm   uint32
	index    uint32 // the copy class: the element (of Vd for INS); EXT: the byte; by element
	index2   uint32 // INS (element): Vn's
	shift    uint32 // shift by immediate: the amount; REV: log2 of the container's bytes; TBL: registers
}

// lanes is the number of elements of 8 << size bits in the instruction's
// vector: of its result for an instruction of one size (layout has a
// narrowing or widening one's).
func (s advSem) lanes() int {
	if s.scalar {
		return 1
	}
	n := 8 >> s.size
	if s.q {
		n *= 2
	}
	return n
}

// saturates says whether the instruction may set FPSR.QC.
func (s advSem) saturates() bool {
	switch s.op {
	case advSqadd, advUqadd, advSqsub, advUqsub, advSqshl, advUqshl, advSqrshl, advUqrshl, advSqdmulh, advSqrdmulh,
		advSqabs, advSqneg, advSuqadd, advUsqadd, advSqxtn, advSqxtun,
		advSqshlu, advSqshlImm, advUqshlImm, advSqshrun, advSqshrn,
		advSqdmlal, advSqdmlsl, advSqdmull:
		return true
	}
	return false
}

// Element sizes (bit i: size i) a three same operation has.
const (
	szAll  = 0b1111
	szNoD  = 0b0111
	szHS   = 0b0110
	szB    = 0b0001
	szD    = 0b1000
	szNone = 0
)

type tsInfo struct {
	op        advOp
	vec, scal uint8
	pair      bool
}

// threeSameInfo is kwemu's tsInfo: integer three same by opcode
// (bits 15-11) and U, with the sizes of its vector and scalar forms.
func threeSameInfo(u bool, opcode uint32) (tsInfo, bool) {
	pick := func(su, uu advOp) advOp {
		if u {
			return uu
		}
		return su
	}
	switch opcode {
	case 0b00000:
		return tsInfo{pick(advShadd, advUhadd), szNoD, szNone, false}, true
	case 0b00001:
		return tsInfo{pick(advSqadd, advUqadd), szAll, szAll, false}, true
	case 0b00010:
		return tsInfo{pick(advSrhadd, advUrhadd), szNoD, szNone, false}, true
	case 0b00100:
		return tsInfo{pick(advShsub, advUhsub), szNoD, szNone, false}, true
	case 0b00101:
		return tsInfo{pick(advSqsub, advUqsub), szAll, szAll, false}, true
	case 0b00110:
		return tsInfo{pick(advCmgt, advCmhi), szAll, szD, false}, true
	case 0b00111:
		return tsInfo{pick(advCmge, advCmhs), szAll, szD, false}, true
	case 0b01000:
		return tsInfo{pick(advSshl, advUshl), szAll, szD, false}, true
	case 0b01001:
		return tsInfo{pick(advSqshl, advUqshl), szAll, szAll, false}, true
	case 0b01010:
		return tsInfo{pick(advSrshl, advUrshl), szAll, szD, false}, true
	case 0b01011:
		return tsInfo{pick(advSqrshl, advUqrshl), szAll, szAll, false}, true
	case 0b01100:
		return tsInfo{pick(advSmax, advUmax), szNoD, szNone, false}, true
	case 0b01101:
		return tsInfo{pick(advSmin, advUmin), szNoD, szNone, false}, true
	case 0b01110:
		return tsInfo{pick(advSabd, advUabd), szNoD, szNone, false}, true
	case 0b01111:
		return tsInfo{pick(advSaba, advUaba), szNoD, szNone, false}, true
	case 0b10000:
		return tsInfo{pick(advAdd, advSub), szAll, szD, false}, true
	case 0b10001:
		return tsInfo{pick(advCmtst, advCmeq), szAll, szD, false}, true
	case 0b10010:
		return tsInfo{pick(advMla, advMls), szNoD, szNone, false}, true
	case 0b10011:
		if u {
			return tsInfo{advPmul, szB, szNone, false}, true
		}
		return tsInfo{advMul, szNoD, szNone, false}, true
	case 0b10100:
		return tsInfo{pick(advSmax, advUmax), szNoD, szNone, true}, true
	case 0b10101:
		return tsInfo{pick(advSmin, advUmin), szNoD, szNone, true}, true
	case 0b10110:
		return tsInfo{pick(advSqdmulh, advSqrdmulh), szHS, szHS, false}, true
	case 0b10111:
		if u {
			return tsInfo{}, false
		}
		return tsInfo{advAdd, szAll, szNone, true}, true
	}
	return tsInfo{}, false
}

// decodeAdv returns the meaning of w if it is an instruction of this
// file.
func decodeAdv(w uint32) (advSem, bool) {
	s := advSem{q: bits(w, 30, 30) == 1, size: uint8(bits(w, 23, 22)), rd: bits(w, 4, 0), rn: bits(w, 9, 5), rm: bits(w, 20, 16)}
	u := bits(w, 29, 29) == 1
	var ok bool
	switch {
	case w&0x9f200400 == 0x0e200400, w&0xdf200400 == 0x5e200400:
		ok = s.threeSame(w, u)
	case w&0xdfe08400 == 0x5e000400: // scalar copy: DUP (element)
		size, index, valid := sizeIndex(bits(w, 20, 16))
		if u || bits(w, 14, 11) != 0 || !valid {
			return advSem{}, false
		}
		s.op, s.scalar, s.size, s.index = advDupElem, true, size, index
		ok = true
	case w&0x9fe08400 == 0x0e000400:
		ok = s.copyClass(w, u)
	case w&0x9f3e0c00 == 0x0e300800:
		ok = s.acrossLanes(w, u)
	case w&0xdf3e0c00 == 0x5e300800: // scalar pairwise: ADDP (scalar)
		if bits(w, 16, 12) != 0b11011 || u || s.size != 3 {
			return advSem{}, false
		}
		s.op, s.scalar, s.pair = advAdd, true, true
		ok = true
	case w&0x9f3e0c00 == 0x0e200800, w&0xdf3e0c00 == 0x5e200800:
		ok = s.twoRegMisc(w, u)
	case w&0x9f200c00 == 0x0e200000, w&0xdf200c00 == 0x5e200000:
		ok = s.threeDifferent(w, u)
	case w&0x9f800400 == 0x0f000400, w&0xdf800400 == 0x5f000400:
		ok = s.shiftImm(w, u)
	case w&0x9f000400 == 0x0f000000, w&0xdf000400 == 0x5f000000:
		ok = s.byElement(w, u)
	case w&0x9fe0fc00 == 0x0e809400: // three same extra: SDOT, UDOT (size 10, opcode 0010)
		if hostISA&ISADOTPROD == 0 {
			return advSem{}, false
		}
		s.op, s.unsigned = advDot, u
		ok = true
	case w&0xbf208c00 == 0x0e000000: // TBL, TBX
		if s.size != 0 {
			return advSem{}, false
		}
		s.op, s.shift, s.acc = advTbl, bits(w, 14, 13)+1, bits(w, 12, 12) == 1
		ok = true
	case w&0xbf208c00 == 0x0e000800: // UZP1, TRN1, ZIP1, UZP2, TRN2, ZIP2
		opcode := bits(w, 14, 12)
		if opcode&3 == 0 || s.size == 3 && !s.q {
			return advSem{}, false
		}
		s.op, s.part = []advOp{advNone, advUzp, advTrn, advZip}[opcode&3], opcode>>2 == 1
		ok = true
	case w&0xbf208400 == 0x2e000000: // EXT
		s.index = bits(w, 14, 11)
		if s.size != 0 || !s.q && s.index >= 8 {
			return advSem{}, false
		}
		s.op = advExt
		ok = true
	}
	if !ok {
		return advSem{}, false
	}
	return s, true
}

// threeSame decodes three same, vector (0 Q U 01110 size 1 Rm opcode 1 Rn
// Rd) and scalar (01 U 11110 size 1 Rm opcode 1 Rn Rd).
func (s *advSem) threeSame(w uint32, u bool) bool {
	s.scalar = bits(w, 28, 28) == 1
	opcode := bits(w, 15, 11)
	if opcode >= 0b11000 {
		return false // floating point
	}
	info, ok := threeSameInfo(u, opcode)
	if !ok {
		return false
	}
	allowed := info.vec
	if s.scalar {
		allowed = info.scal
	}
	if allowed>>s.size&1 == 0 || !s.scalar && s.size == 3 && !s.q {
		return false
	}
	s.op, s.pair = info.op, info.pair
	return true
}

// copyClass decodes DUP (element), INS, SMOV and UMOV (0 Q op 01110000
// imm5 0 imm4 1 Rn Rd); DUP (general) is decodeVec's.
func (s *advSem) copyClass(w uint32, u bool) bool {
	size, index, ok := sizeIndex(bits(w, 20, 16))
	if !ok {
		return false
	}
	s.size, s.index = size, index
	imm4 := bits(w, 14, 11)
	if u { // INS (element)
		if !s.q {
			return false
		}
		s.op, s.index2 = advInsElem, imm4>>size
		return true
	}
	switch imm4 {
	case 0b0000: // DUP (element)
		if size == 3 && !s.q {
			return false
		}
		s.op = advDupElem
	case 0b0011: // INS (general)
		if !s.q {
			return false
		}
		s.op = advInsGen
	case 0b0101: // SMOV
		if size == 3 || size == 2 && !s.q {
			return false
		}
		s.op = advSmov
	case 0b0111: // UMOV
		if s.q != (size == 3) {
			return false
		}
		s.op = advUmov
	default:
		return false
	}
	return true
}

// acrossLanes decodes ADDV, SADDLV, UADDLV, [SU]MAXV, [SU]MINV (0 Q U
// 01110 size 11000 opcode 10 Rn Rd).
func (s *advSem) acrossLanes(w uint32, u bool) bool {
	switch bits(w, 16, 12) {
	case 0b00011:
		s.op = advAddlv
	case 0b11011:
		if u {
			return false
		}
		s.op = advAddv
	case 0b01010:
		s.op = advMaxv
	case 0b11010:
		s.op = advMinv
	default:
		return false // floating point, unallocated
	}
	if s.size == 3 || s.size == 2 && !s.q {
		return false
	}
	s.unsigned = u
	return true
}

// miscAll is kwemu's miscAll: the two-register miscellaneous operations
// of one size that have all four.
func miscAll(u bool, opcode uint32) advOp {
	pick := func(su, uu advOp) advOp {
		if u {
			return uu
		}
		return su
	}
	switch opcode {
	case 0b00011:
		return pick(advSuqadd, advUsqadd)
	case 0b00111:
		return pick(advSqabs, advSqneg)
	case 0b01000:
		return pick(advCmgt0, advCmge0)
	case 0b01001:
		return pick(advCmeq0, advCmle0)
	case 0b01010:
		return pick(advCmlt0, advNone)
	case 0b01011:
		return pick(advAbs, advNeg)
	}
	return advNone
}

// twoRegMisc decodes two-register miscellaneous, vector (0 Q U 01110 size
// 10000 opcode 10 Rn Rd) and scalar (01 U 11110 size 10000 opcode 10 Rn
// Rd).
func (s *advSem) twoRegMisc(w uint32, u bool) bool {
	s.scalar = bits(w, 28, 28) == 1
	opcode := bits(w, 16, 12)
	if op := miscAll(u, opcode); op != advNone {
		s.op = op
		if s.scalar {
			// SUQADD, USQADD, SQABS, SQNEG: B, H, S, D; the others D only.
			return opcode == 0b00011 || opcode == 0b00111 || s.size == 3
		}
		return s.size != 3 || s.q
	}
	switch opcode {
	case 0b10010, 0b10100: // XTN, SQXTUN (U = 1); SQXTN, UQXTN
		if s.size == 3 {
			return false
		}
		switch {
		case opcode == 0b10100:
			s.op, s.unsigned = advSqxtn, u
		case u:
			s.op = advSqxtun
		case s.scalar:
			return false
		default:
			s.op = advXtn
		}
		s.part = s.q && !s.scalar
		return true
	}
	if s.scalar {
		return false // floating point, unallocated
	}
	switch opcode {
	case 0b00000, 0b00001: // REV64, REV32 (U = 1), REV16
		if opcode == 1 && u {
			return false
		}
		cont := uint32(3)
		switch {
		case opcode == 1:
			cont = 1
		case u:
			cont = 2
		}
		if uint32(s.size) >= cont {
			return false
		}
		s.op, s.shift = advRev, cont
	case 0b00010, 0b00110: // [SU]ADDLP, [SU]ADALP
		if s.size == 3 {
			return false
		}
		s.op, s.unsigned, s.acc = advAddlp, u, opcode == 0b00110
	case 0b00100: // CLS, CLZ
		if s.size == 3 {
			return false
		}
		s.op = advCls
		if u {
			s.op = advClz
		}
	case 0b00101: // CNT; NOT, RBIT (U = 1)
		switch {
		case !u && s.size == 0:
			s.op = advCnt
		case u && s.size == 0:
			s.op = advNot
		case u && s.size == 1:
			s.op = advRbit
		default:
			return false
		}
		s.size = 0
	case 0b10011: // SHLL, SHLL2
		if !u || s.size == 3 {
			return false
		}
		s.op, s.part = advShll, s.q
	case 0b11100: // URECPE, URSQRTE (size 10); FCVTAS, FCVTAU (size 0x)
		if s.size != 2 {
			return false
		}
		s.op = advUrecpe
		if u {
			s.op = advUrsqrte
		}
	default:
		return false
	}
	return true
}

// threeDifferent decodes three different, vector (0 Q U 01110 size 1 Rm
// opcode 00 Rn Rd) and scalar (01 U 11110 size 1 Rm opcode 00 Rn Rd).
func (s *advSem) threeDifferent(w uint32, u bool) bool {
	s.scalar = bits(w, 28, 28) == 1
	s.unsigned = u
	s.part = s.q && !s.scalar
	switch opcode := bits(w, 15, 12); opcode {
	case 0b0100, 0b0110: // ADDHN, RADDHN, SUBHN, RSUBHN
		if s.scalar || s.size == 3 {
			return false
		}
		s.op, s.round = advAddhn, u
		if opcode == 0b0110 {
			s.op = advSubhn
		}
		return true
	case 0b1001, 0b1011, 0b1101: // SQDMLAL, SQDMLSL, SQDMULL
		if u || s.size == 0 || s.size == 3 {
			return false
		}
		s.op = map[uint32]advOp{0b1001: advSqdmlal, 0b1011: advSqdmlsl, 0b1101: advSqdmull}[opcode]
		return true
	case 0b1110: // PMULL (64-bit elements: the crypto PMULL feature)
		if u || s.scalar || s.size != 0 {
			return false
		}
		s.op = advPmull
		return true
	case 0b0000, 0b0001, 0b0010, 0b0011, 0b0101, 0b0111, 0b1000, 0b1010, 0b1100:
		if s.scalar || s.size == 3 {
			return false
		}
		s.op = map[uint32]advOp{0b0000: advAddl, 0b0001: advAddw, 0b0010: advSubl, 0b0011: advSubw, 0b0101: advAbal,
			0b0111: advAbdl, 0b1000: advMlal, 0b1010: advMlsl, 0b1100: advMull}[opcode]
		return true
	}
	return false
}

// shiftImm decodes shift by immediate, vector (0 Q U 011110 immh immb
// opcode 1 Rn Rd, immh not 0) and scalar (01 U 111110 immh immb opcode 1
// Rn Rd).
func (s *advSem) shiftImm(w uint32, u bool) bool {
	s.scalar = bits(w, 28, 28) == 1
	immh := bits(w, 22, 19)
	opcode := bits(w, 15, 11)
	if immh == 0 || opcode == 0b11100 || opcode == 0b11111 { // FCVTZS ... (fixed point): floating point
		return false
	}
	size := 3
	for immh>>uint(size)&1 == 0 {
		size--
	}
	s.size = uint8(size)
	esize := uint32(8) << size
	immhb := bits(w, 22, 16)
	right, left := 2*esize-immhb, immhb-esize
	pick := func(su, uu advOp) advOp {
		if u {
			return uu
		}
		return su
	}
	var op advOp
	switch opcode {
	case 0b00000:
		op = pick(advSshr, advUshr)
	case 0b00010:
		op = pick(advSsra, advUsra)
	case 0b00100:
		op = pick(advSrshr, advUrshr)
	case 0b00110:
		op = pick(advSrsra, advUrsra)
	case 0b01000:
		op = pick(advNone, advSri)
	case 0b01010:
		op = pick(advShl, advSli)
	case 0b01100:
		op = pick(advNone, advSqshlu)
	case 0b01110:
		op = pick(advSqshlImm, advUqshlImm)
	}
	if op != advNone {
		if s.scalar {
			// The saturating left shifts have B, H, S, D; the rest D only.
			if opcode < 0b01100 && size != 3 {
				return false
			}
		} else if size == 3 && !s.q {
			return false
		}
		s.op, s.shift = op, right
		if opcode >= 0b01010 {
			s.shift = left
		}
		return true
	}
	switch opcode {
	case 0b10000, 0b10001, 0b10010, 0b10011: // SHRN, RSHRN, SQSHRUN, SQRSHRUN, [SU]QSHRN, [SU]QRSHRN
		if size == 3 {
			return false
		}
		s.round, s.shift = opcode&1 == 1, right
		switch {
		case opcode>>1 == 0b1001:
			s.op, s.unsigned = advSqshrn, u
		case u:
			s.op = advSqshrun
		case s.scalar:
			return false
		default:
			s.op = advShrn
		}
		s.part = s.q && !s.scalar
		return true
	case 0b10100: // SSHLL, USHLL
		if s.scalar || size == 3 {
			return false
		}
		s.op, s.unsigned, s.shift, s.part = advShllImm, u, left, s.q
		return true
	}
	return false
}

// byElement decodes the integer operations of by element, vector (0 Q U
// 01111 size L M Rm opcode H 0 Rn Rd) and scalar (01 U 11111 size L M Rm
// opcode H 0 Rn Rd).
func (s *advSem) byElement(w uint32, u bool) bool {
	s.scalar = bits(w, 28, 28) == 1
	s.byElem = true
	s.unsigned = u
	type form struct {
		op     advOp
		scalar bool // it has a scalar form
	}
	f, ok := map[uint32]form{
		0b0000: {advMla, false},
		0b0100: {advMls, false},
		0b1000: {advMul, false},
		0b0010: {advMlal, false},
		0b0110: {advMlsl, false},
		0b1010: {advMull, false},
		0b0011: {advSqdmlal, true},
		0b0111: {advSqdmlsl, true},
		0b1011: {advSqdmull, true},
		0b1100: {advSqdmulh, true},
		0b1101: {advSqrdmulh, true},
		0b1110: {advDot, false},
	}[bits(w, 15, 12)]
	switch {
	case !ok, s.scalar && !f.scalar:
		return false
	case f.op == advDot:
		// Both signednesses, of 32-bit lanes (H:L the index, Vm any of
		// V0-V31).
		if s.size != 2 || hostISA&ISADOTPROD == 0 {
			return false
		}
	case f.op == advMla || f.op == advMls:
		if !u {
			return false
		}
	case f.op == advMlal || f.op == advMlsl || f.op == advMull:
		// Both signednesses.
	case u:
		return false
	}
	h, l, m := bits(w, 11, 11), bits(w, 21, 21), bits(w, 20, 20)
	switch s.size {
	case 1:
		s.index, s.rm = h<<2|l<<1|m, bits(w, 19, 16)
	case 2:
		s.index = h<<1 | l
	default:
		return false
	}
	s.op = f.op
	s.part = s.q && !s.scalar && s.widens()
	return true
}

// sizeIndex is the element size (log2 bytes) and index of imm5, which
// has none where its low four bits are zero.
func sizeIndex(imm5 uint32) (uint8, uint32, bool) {
	if imm5&15 == 0 {
		return 0, 0, false
	}
	size := uint8(trailingZeros(imm5))
	return size, imm5 >> (size + 1), true
}
