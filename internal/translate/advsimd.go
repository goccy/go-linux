package translate

// AdvSIMD data processing, as kwemu has it (its simd_arith.zig,
// simd_move.zig and simd_int.zig): the integer three same class, vector
// and scalar; the copy class (DUP, INS, UMOV, SMOV, scalar DUP); and the
// integer across-lanes class. decodeAdv accepts exactly the encodings
// kwemu runs (ARMv8.0's), so that a translated one never runs where
// kwemu would raise an illegal instruction. An arm64 host copies them
// (decodeSIMD); the amd64 translator computes them (x86adv.go).

// advOp is an operation of the integer three same class (kwemu's Op2),
// or of another class (advDup ...).
type advOp uint8

const (
	advNone advOp = iota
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
)

// advSem is an AdvSIMD instruction decodeAdv accepts.
type advSem struct {
	op         advOp
	q          bool  // 128 bits (else 64, the upper half cleared)
	scalar     bool  // the scalar form: one element, the rest cleared
	pair       bool  // ADDP, [SU]MAXP, [SU]MINP: of adjacent pairs of n then m
	size       uint8 // log2 of the element's bytes
	unsigned   bool  // across lanes
	rd, rn, rm uint32
	index      uint32 // the copy class: the element (of Vd for INS)
	index2     uint32 // INS (element): Vn's
}

// lanes is the number of elements the instruction computes.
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
	case advSqadd, advUqadd, advSqsub, advUqsub, advSqshl, advUqshl, advSqrshl, advUqrshl, advSqdmulh, advSqrdmulh:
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
	switch {
	case w&0x9f200400 == 0x0e200400, w&0xdf200400 == 0x5e200400: // three same
		s.scalar = bits(w, 28, 28) == 1
		opcode := bits(w, 15, 11)
		if opcode >= 0b11000 {
			return advSem{}, false // floating point
		}
		info, ok := threeSameInfo(u, opcode)
		if !ok {
			return advSem{}, false
		}
		allowed := info.vec
		if s.scalar {
			allowed = info.scal
		}
		if allowed>>s.size&1 == 0 || !s.scalar && s.size == 3 && !s.q {
			return advSem{}, false
		}
		s.op, s.pair = info.op, info.pair
		return s, true
	case w&0xdfe08400 == 0x5e000400: // scalar copy: DUP (element)
		size, index, ok := sizeIndex(bits(w, 20, 16))
		if u || bits(w, 14, 11) != 0 || !ok {
			return advSem{}, false
		}
		s.op, s.scalar, s.size, s.index = advDupElem, true, size, index
		return s, true
	case w&0x9fe08400 == 0x0e000400: // copy
		size, index, ok := sizeIndex(bits(w, 20, 16))
		if !ok {
			return advSem{}, false
		}
		s.size, s.index = size, index
		imm4 := bits(w, 14, 11)
		if u { // INS (element)
			if !s.q {
				return advSem{}, false
			}
			s.op, s.index2 = advInsElem, imm4>>size
			return s, true
		}
		switch imm4 {
		case 0b0000: // DUP (element)
			if size == 3 && !s.q {
				return advSem{}, false
			}
			s.op = advDupElem
		case 0b0011: // INS (general)
			if !s.q {
				return advSem{}, false
			}
			s.op = advInsGen
		case 0b0101: // SMOV
			if size == 3 || size == 2 && !s.q {
				return advSem{}, false
			}
			s.op = advSmov
		case 0b0111: // UMOV
			if s.q != (size == 3) {
				return advSem{}, false
			}
			s.op = advUmov
		default: // DUP (general): decodeVec's
			return advSem{}, false
		}
		return s, true
	case w&0x9f3e0c00 == 0x0e300800: // across lanes
		switch bits(w, 16, 12) {
		case 0b00011:
			s.op = advAddlv
		case 0b11011:
			if u {
				return advSem{}, false
			}
			s.op = advAddv
		case 0b01010:
			s.op = advMaxv
		case 0b11010:
			s.op = advMinv
		default:
			return advSem{}, false // floating point, unallocated
		}
		if s.size == 3 || s.size == 2 && !s.q {
			return advSem{}, false
		}
		s.unsigned = u
		return s, true
	}
	return advSem{}, false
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
