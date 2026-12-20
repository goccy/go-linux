package translate

// The meaning of the A64 integer data-processing instructions, for a
// translator that cannot copy them (x86translate.go): what each computes
// from which registers. decodeSem accepts the ARMv8.0 forms of the base
// instruction set that kwemu runs and refuses the encodings the
// architecture leaves reserved or unallocated, which kwemu raises as
// illegal: a refused word stays kwemu's.

// semOp is the operation of an integer data-processing instruction.
type semOp uint8

const (
	semNone     semOp = iota
	semAddSub         // rd = rn + op2 or rn - op2 (sub); flags if setFlags
	semLogic          // rd = rn logic op2 (op2 inverted if not); flags (ANDS, BICS) if setFlags
	semMovWide        // MOVN, MOVZ, MOVK: wideOp, hw, imm
	semBitfield       // SBFM, BFM, UBFM: bfOp, immr, imms
	semExtr           // EXTR: rd = (rn:rm) >> imms
	semAdcSbc         // rd = rn + rm + C or rn + ^rm + C (sub); flags if setFlags
	semCondCmp        // CCMN, CCMP (sub): flags of rn op op2 if cond, else nzcv
	semCondSel        // CSEL, CSINC, CSINV, CSNEG (csOp): rd = cond ? rn : f(rm)
	semDP1            // RBIT, REV16, REV32, REV, CLZ, CLS (dp1)
	semDP2            // UDIV, SDIV, LSLV, LSRV, ASRV, RORV, CRC32 (dp2)
	semDP3            // MADD, MSUB, SMADDL, SMSUBL, UMADDL, UMSUBL, SMULH, UMULH (dp3)
)

// The second operand of semAddSub, semLogic and semCondCmp.
type operandKind uint8

const (
	opndImm     operandKind = iota // imm
	opndShifted                    // rm shifted by shift, amount
	opndExtend                     // rm extended by extend, shifted left by amount
)

// Shift types of a shifted register (its encoding).
const (
	shiftLSL = 0
	shiftLSR = 1
	shiftASR = 2
	shiftROR = 3
)

// Logic operations (opc of the logical instructions).
const (
	logicAnd  = 0
	logicOrr  = 1
	logicEor  = 2
	logicAnds = 3
)

type sem struct {
	op       semOp
	sf       bool // 64-bit
	setFlags bool
	sub      bool
	rd, rn   uint32
	rm, ra   uint32
	// spD, spN: rd and rn are SP when 31 (else XZR).
	spD, spN bool

	opnd   operandKind
	imm    uint64
	shift  uint32 // opndShifted: shift type
	extend uint32 // opndExtend: option (UXTB ... SXTX)
	amount uint32

	logic uint32 // semLogic: logicAnd, logicOrr, logicEor, logicAnds
	not   bool   // semLogic: op2 inverted (BIC, ORN, EON, BICS)

	wideOp uint32 // semMovWide: 0 MOVN, 2 MOVZ, 3 MOVK
	hw     uint32

	bfOp       uint32 // semBitfield: 0 SBFM, 1 BFM, 2 UBFM
	immr, imms uint32

	cond uint32 // semCondCmp, semCondSel
	nzcv uint32 // semCondCmp: the flags when cond fails
	csOp uint32 // semCondSel: 0 CSEL, 1 CSINC, 2 CSINV, 3 CSNEG

	dp1 uint32 // 0 RBIT, 1 REV16, 2 REV32 (64-bit) or REV (32-bit), 3 REV (64-bit), 4 CLZ, 5 CLS
	dp2 uint32 // 2 UDIV, 3 SDIV, 8 LSLV, 9 LSRV, 10 ASRV, 11 RORV, 16-23 CRC32 (C: bit 2, size: bits 1-0)
	dp3 uint32 // 0 MADD, 1 MSUB, 2 SMADDL, 3 SMSUBL, 4 SMULH, 10 UMADDL, 11 UMSUBL, 12 UMULH
}

// decodeSem returns the meaning of w if it is an integer
// data-processing instruction decodeSem knows.
func decodeSem(w uint32) (sem, bool) {
	switch {
	case w&0x1c000000 == 0x10000000: // data processing, immediate
		return decodeSemImm(w)
	case w&0x0e000000 == 0x0a000000: // data processing, register
		return decodeSemReg(w)
	}
	return sem{}, false
}

func decodeSemImm(w uint32) (sem, bool) {
	s := sem{sf: bits(w, 31, 31) == 1, rd: bits(w, 4, 0), rn: bits(w, 9, 5)}
	switch bits(w, 25, 23) {
	case 2: // add/sub (immediate): sf op S 100010 sh imm12 Rn Rd
		s.op = semAddSub
		s.sub = bits(w, 30, 30) == 1
		s.setFlags = bits(w, 29, 29) == 1
		s.opnd = opndImm
		s.imm = uint64(bits(w, 21, 10)) << (12 * bits(w, 22, 22))
		s.spN = true
		s.spD = !s.setFlags
		return s, true
	case 4: // logical (immediate): sf opc 100100 N immr imms Rn Rd
		n := bits(w, 22, 22)
		if !s.sf && n == 1 {
			return sem{}, false
		}
		imm, ok := decodeBitMask(n, bits(w, 15, 10), bits(w, 21, 16), s.sf)
		if !ok {
			return sem{}, false
		}
		s.op = semLogic
		s.logic = bits(w, 30, 29)
		s.setFlags = s.logic == logicAnds
		s.opnd = opndImm
		s.imm = imm
		s.spD = !s.setFlags
		return s, true
	case 5: // move wide: sf opc 100101 hw imm16 Rd
		op := bits(w, 30, 29)
		hw := bits(w, 22, 21)
		if op == 1 || !s.sf && hw >= 2 {
			return sem{}, false
		}
		s.op = semMovWide
		s.wideOp = op
		s.hw = hw
		s.imm = uint64(bits(w, 20, 5))
		return s, true
	case 6: // bitfield: sf opc 100110 N immr imms Rn Rd
		opc := bits(w, 30, 29)
		n := bits(w, 22, 22)
		immr, imms := bits(w, 21, 16), bits(w, 15, 10)
		if opc == 3 || (s.sf != (n == 1)) || !s.sf && (immr >= 32 || imms >= 32) {
			return sem{}, false
		}
		s.op = semBitfield
		s.bfOp = opc
		s.immr, s.imms = immr, imms
		return s, true
	case 7: // extract: sf op21 100111 N o0 Rm imms Rn Rd
		n := bits(w, 22, 22)
		imms := bits(w, 15, 10)
		if bits(w, 30, 29) != 0 || bits(w, 21, 21) != 0 || s.sf != (n == 1) || !s.sf && imms >= 32 {
			return sem{}, false
		}
		s.op = semExtr
		s.rm = bits(w, 20, 16)
		s.imms = imms
		return s, true
	}
	return sem{}, false
}

// decodeBitMask is the architecture's DecodeBitMasks for the wmask of a
// logical immediate; false for the reserved encodings.
func decodeBitMask(n, imms, immr uint32, is64 bool) (uint64, bool) {
	if !validBitMask(n, imms, is64) {
		return 0, false
	}
	combined := n<<6 | ^imms&0x3f
	length := 0
	for l := 6; l >= 0; l-- {
		if combined>>uint(l)&1 == 1 {
			length = l
			break
		}
	}
	esize := uint32(1) << uint(length)
	levels := esize - 1
	s, r := imms&levels, immr&levels
	welem := uint64(1)<<(s+1) - 1
	if s+1 == 64 {
		welem = ^uint64(0)
	}
	// Rotate right by r within esize bits.
	emask := uint64(1)<<esize - 1
	if esize == 64 {
		emask = ^uint64(0)
	}
	welem &= emask
	if r != 0 {
		welem = (welem>>r | welem<<(esize-r)) & emask
	}
	v := uint64(0)
	for i := uint32(0); i < 64; i += esize {
		v |= welem << i
	}
	if !is64 {
		v &= 0xffffffff
	}
	return v, true
}

func decodeSemReg(w uint32) (sem, bool) {
	s := sem{sf: bits(w, 31, 31) == 1, rd: bits(w, 4, 0), rn: bits(w, 9, 5), rm: bits(w, 20, 16)}
	op1 := bits(w, 28, 28)
	op2 := bits(w, 24, 21)
	switch {
	case op1 == 0 && op2&8 == 0: // logical (shifted register): sf opc 01010 shift N Rm imm6 Rn Rd
		amount := bits(w, 15, 10)
		if !s.sf && amount >= 32 {
			return sem{}, false
		}
		s.op = semLogic
		s.logic = bits(w, 30, 29)
		s.not = bits(w, 21, 21) == 1
		s.setFlags = s.logic == logicAnds
		s.opnd = opndShifted
		s.shift = bits(w, 23, 22)
		s.amount = amount
		return s, true
	case op1 == 0 && op2&9 == 8: // add/sub (shifted register): sf op S 01011 shift 0 Rm imm6 Rn Rd
		amount := bits(w, 15, 10)
		shift := bits(w, 23, 22)
		if shift == shiftROR || !s.sf && amount >= 32 {
			return sem{}, false
		}
		s.op = semAddSub
		s.sub = bits(w, 30, 30) == 1
		s.setFlags = bits(w, 29, 29) == 1
		s.opnd = opndShifted
		s.shift = shift
		s.amount = amount
		return s, true
	case op1 == 0 && op2&9 == 9: // add/sub (extended register): sf op S 01011 opt 1 Rm option imm3 Rn Rd
		amount := bits(w, 12, 10)
		if bits(w, 23, 22) != 0 || amount > 4 {
			return sem{}, false
		}
		s.op = semAddSub
		s.sub = bits(w, 30, 30) == 1
		s.setFlags = bits(w, 29, 29) == 1
		s.opnd = opndExtend
		s.extend = bits(w, 15, 13)
		s.amount = amount
		s.spN = true
		s.spD = !s.setFlags
		return s, true
	case op1 == 1 && op2 == 0 && bits(w, 15, 10) == 0: // add/sub with carry: sf op S 11010000 Rm 000000 Rn Rd
		s.op = semAdcSbc
		s.sub = bits(w, 30, 30) == 1
		s.setFlags = bits(w, 29, 29) == 1
		return s, true
	case op1 == 1 && op2 == 2: // conditional compare: sf op 1 11010010 Rm|imm5 cond 1 o2 Rn o3 nzcv
		if bits(w, 29, 29) != 1 || bits(w, 10, 10) != 0 || bits(w, 4, 4) != 0 {
			return sem{}, false
		}
		s.op = semCondCmp
		s.sub = bits(w, 30, 30) == 1
		s.cond = bits(w, 15, 12)
		s.nzcv = bits(w, 3, 0)
		if bits(w, 11, 11) == 1 {
			s.opnd = opndImm
			s.imm = uint64(bits(w, 20, 16))
		} else {
			s.opnd = opndShifted
			s.shift, s.amount = shiftLSL, 0
		}
		return s, true
	case op1 == 1 && op2 == 4: // conditional select: sf op S 11010100 Rm cond op2 Rn Rd
		o2 := bits(w, 11, 10)
		if bits(w, 29, 29) != 0 || o2 >= 2 {
			return sem{}, false
		}
		s.op = semCondSel
		s.cond = bits(w, 15, 12)
		s.csOp = bits(w, 30, 30)<<1 | o2
		return s, true
	case op1 == 1 && op2 == 6 && bits(w, 30, 30) == 1: // data processing (1 source): sf 1 S 11010110 opcode2 opcode Rn Rd
		opcode := bits(w, 15, 10)
		if bits(w, 29, 29) != 0 || bits(w, 20, 16) != 0 || opcode > 5 {
			return sem{}, false
		}
		if opcode == 3 && !s.sf { // REV of a W is opcode 2
			return sem{}, false
		}
		s.op = semDP1
		s.dp1 = opcode
		return s, true
	case op1 == 1 && op2 == 6: // data processing (2 source): sf 0 S 11010110 Rm opcode Rn Rd
		opcode := bits(w, 15, 10)
		if bits(w, 29, 29) != 0 {
			return sem{}, false
		}
		switch {
		case opcode == 2, opcode == 3, opcode >= 8 && opcode <= 11:
		case opcode >= 16 && opcode <= 23: // CRC32B ... CRC32CX: sf for the X forms alone
			if s.sf != (opcode&3 == 3) {
				return sem{}, false
			}
		default:
			return sem{}, false // later instructions are kwemu's
		}
		s.op = semDP2
		s.dp2 = opcode
		return s, true
	case op1 == 1 && op2&8 == 8: // data processing (3 source): sf op54 11011 op31 Rm o0 Ra Rn Rd
		op31 := bits(w, 23, 21)
		o0 := bits(w, 15, 15)
		if bits(w, 30, 29) != 0 {
			return sem{}, false
		}
		code := op31<<1 | o0
		switch {
		case code <= 1: // MADD, MSUB
		case !s.sf:
			return sem{}, false
		case code == 2, code == 3, code == 4, code == 10, code == 11, code == 12:
			if code == 4 || code == 12 {
				if bits(w, 14, 10) != 31 { // SMULH, UMULH: Ra 11111
					return sem{}, false
				}
			}
		default:
			return sem{}, false
		}
		s.op = semDP3
		s.dp3 = code
		s.ra = bits(w, 14, 10)
		return s, true
	}
	return sem{}, false
}
