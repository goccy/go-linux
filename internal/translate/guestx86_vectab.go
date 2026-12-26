package translate

// vector returns how SSE or AVX instruction i is lowered; ok is false for
// those kwemu runs: MMX, x86's approximations (RCPPS, RSQRTPS), DPPS,
// MPSADBW, PCMPxSTRx, masked moves, gathers, F16C, and forms that are
// none.
func (i *gxInsn) vector() (v gxVec, ok bool) {
	switch i.m {
	case gxOF:
		v, ok = i.vector0F()
	case gxOF38:
		v, ok = i.vector38()
	case gxOF3A:
		v, ok = i.vector3A()
	}
	return v, ok && v.lower != nil && !i.reservedVEX()
}

// reservedVEX says whether a field of VEX instruction i, one vector takes,
// has a value the architecture reserves for it: vvvv where there is no
// second source, W, or a length of 256 bits.
func (i *gxInsn) reservedVEX() bool {
	if !i.vex {
		return false
	}
	oneSource, w0, w1, l0 := false, false, false, false
	op := i.op
	switch i.m {
	case gxOF:
		switch op {
		case 0x10, 0x11:
			oneSource = i.pp <= 1 || i.isMem
		case 0x12, 0x16:
			oneSource = i.pp >= 2
		case 0x51, 0x5a:
			oneSource = i.pp <= 1
		case 0x13, 0x17, 0x28, 0x29, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x50, 0x5b, 0x6e, 0x6f,
			0x70, 0x77, 0x7e, 0x7f, 0xc5, 0xd6, 0xd7, 0xe6, 0xe7, 0xf0:
			oneSource = true
		}
	case gxOF38:
		switch op {
		case 0x16, 0x36, 0x46:
			w0 = true
		case 0x18, 0x19, 0x1a, 0x58, 0x59, 0x5a, 0x78, 0x79:
			oneSource, w0 = true, true
		case 0x17, 0x1c, 0x1d, 0x1e, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x2a,
			0x30, 0x31, 0x32, 0x33, 0x34, 0x35:
			oneSource = true
		case 0xdb:
			oneSource, l0 = true, true
		case 0xdc, 0xdd, 0xde, 0xdf: // of 256 bits: VAES, which kwemu lacks
			l0 = true
		}
	case gxOF3A:
		switch op {
		case 0x00, 0x01:
			oneSource, w1 = true, true
		case 0x04, 0x05, 0x19, 0x39:
			oneSource, w0 = true, true
		case 0x02, 0x06, 0x18, 0x38, 0x46, 0x4a, 0x4b, 0x4c:
			w0 = true
		case 0x08, 0x09, 0x14, 0x15, 0x16, 0x17:
			oneSource = true
		case 0x44: // of 256 bits: VPCLMULQDQ, which kwemu lacks
			l0 = true
		case 0xdf:
			oneSource, l0 = true, true
		}
	}
	return oneSource && i.vvvv != 0 || w0 && i.w() || w1 && !i.w() || l0 && i.l256
}

// Shifts 66 0F op (and VEX) by the count in the low half of an XMM register
// or of 16 bytes of memory, whatever the size of what they shift.
var vecShifts = map[byte]laneFunc{
	0xd1: shiftBy(vUSHL, 1, false), 0xd2: shiftBy(vUSHL, 2, false), 0xd3: shiftBy(vUSHL, 3, false),
	0xe1: shiftBy(vSSHL, 1, false), 0xe2: shiftBy(vSSHL, 2, false),
	0xf1: shiftBy(vUSHL, 1, true), 0xf2: shiftBy(vUSHL, 2, true), 0xf3: shiftBy(vUSHL, 3, true),
}

// Integer instructions 66 0F op (and VEX), by op.
var vecInts = map[byte]laneFunc{
	0x60: same(vZIP1), 0x61: same(vZIP1 | sz(1)), 0x62: same(vZIP1 | sz(2)), 0x6c: same(vZIP1 | sz(3)),
	0x68: same(vZIP2), 0x69: same(vZIP2 | sz(1)), 0x6a: same(vZIP2 | sz(2)), 0x6d: same(vZIP2 | sz(3)),
	0x63: pack(0x0e214800), 0x67: pack(0x2e212800), 0x6b: pack(0x0e214800 | sz(1)), // SQXTN, SQXTUN
	0x64: same(vCMGT), 0x65: same(vCMGT | sz(1)), 0x66: same(vCMGT | sz(2)),
	0x74: same(vCMEQ), 0x75: same(vCMEQ | sz(1)), 0x76: same(vCMEQ | sz(2)),
	0xd4: same(vADD | sz(3)), 0xfc: same(vADD), 0xfd: same(vADD | sz(1)), 0xfe: same(vADD | sz(2)),
	0xf8: same(vSUB), 0xf9: same(vSUB | sz(1)), 0xfa: same(vSUB | sz(2)), 0xfb: same(vSUB | sz(3)),
	0xec: same(vSQADD), 0xed: same(vSQADD | sz(1)), 0xdc: same(vUQADD), 0xdd: same(vUQADD | sz(1)),
	0xe8: same(vSQSUB), 0xe9: same(vSQSUB | sz(1)), 0xd8: same(vUQSUB), 0xd9: same(vUQSUB | sz(1)),
	0xda: same(vUMIN), 0xde: same(vUMAX), 0xea: same(vSMIN | sz(1)), 0xee: same(vSMAX | sz(1)),
	0xe0: same(vURHAD), 0xe3: same(vURHAD | sz(1)),
	0xd5: same(vMUL | sz(1)), 0xe4: multiplyHigh(unsign), 0xe5: multiplyHigh(0),
	0xf4: multiplyEven(unsign), 0xf5: multiplyAdd, 0xf6: sumDifferences,
	0xdb: same(vAND), 0xdf: flip(vBIC), 0xeb: same(vORR), 0xef: same(vEOR),
}

func (i *gxInsn) vector0F() (gxVec, bool) {
	none := gxVec{}
	op, pp := i.op, i.prefix()
	imm := i.imm
	// Of the instructions on PS (0), PD (1), SS (2) and SD (3).
	double, scalarForm := pp&1 == 1, pp >= 2
	arith := func(vector, opcode uint32) (gxVec, bool) {
		if scalarForm {
			return scalar(double, true, scalarOp(double, opcode)), true
		}
		return packed(double, same(vector|dbl(double))), true
	}
	if pp == 1 {
		if f, ok := vecInts[op]; ok {
			return vecBinary(f), true
		}
		if f, ok := vecShifts[op]; ok {
			return vecByCount(f), true
		}
	}
	switch op {
	case 0x10, 0x11:
		if scalarForm {
			return moveScalar(2+bit(double), op == 0x11), true
		}
		if op == 0x11 {
			return moveStore(false), true
		}
		return moveLoad(false), true
	case 0x12, 0x13, 0x16, 0x17:
		high := op >= 0x16
		switch {
		case pp <= 1 && op&1 == 1:
			return moveHalf(high, true), i.isMem && !i.l256
		case pp <= 1:
			return moveHalf(high, false), (i.isMem || pp == 0) && !i.l256
		case pp == 2 && op&1 == 0: // MOVSLDUP, MOVSHDUP
			return vecUnary(func(l *gxLower, d, _, b uint32) { l.v3(0x4e802800|bit(high)<<14, d, b, b) }), true // TRN1, TRN2
		case pp == 3 && op == 0x12 && !i.l256: // MOVDDUP
			return gxVec{lower: func(l *gxLower, i *gxInsn) {
				b, _ := l.src(i, 3)
				l.dupElem(3, i.reg, b, 0)
				l.kept(i, i.reg)
			}}, true
		case pp == 3 && op == 0x12:
			return vecUnary(func(l *gxLower, d, _, b uint32) { l.dupElem(3, d, b, 0) }), true
		}
	case 0x14, 0x15:
		w := uint32(vZIP1)
		if op == 0x15 {
			w = vZIP2
		}
		return vecBinary(same(w | sz(2+bit(double)))), pp <= 1
	case 0x28, 0x6f:
		switch {
		case op == 0x28 && pp <= 1, op == 0x6f && pp == 1:
			return moveLoad(true), true
		case op == 0x6f && pp == 2:
			return moveLoad(false), true
		}
	case 0x29, 0x2b, 0x7f, 0xe7:
		switch {
		case op < 0x30 && pp <= 1, op == 0x7f && pp == 1, op == 0xe7 && pp == 1 && i.isMem:
			return moveStore(true), op != 0x2b || i.isMem
		case op == 0x7f && pp == 2:
			return moveStore(false), true
		}
	case 0xf0: // LDDQU
		return moveLoad(false), pp == 3 && i.isMem
	case 0x2a:
		return intToScalar(double), scalarForm
	case 0x2c, 0x2d:
		return scalarToInt(double, op == 0x2d), scalarForm
	case 0x2e, 0x2f:
		return orderedCompare(double, op == 0x2f), pp <= 1
	case 0x50:
		return signMask(2 + bit(double)), pp <= 1 && !i.isMem
	case 0xd7:
		return signMask(0), pp == 1 && !i.isMem
	case 0x51:
		if scalarForm {
			return scalar(double, true, one(0x1e21c000|dbl(double))), true
		}
		return packed(double, one(fSQRT|dbl(double))), true
	case 0x54:
		return vecBinary(same(vAND)), pp <= 1
	case 0x55:
		return vecBinary(flip(vBIC)), pp <= 1
	case 0x56:
		return vecBinary(same(vORR)), pp <= 1
	case 0x57:
		return vecBinary(same(vEOR)), pp <= 1
	case 0x58:
		return arith(fADD, 2)
	case 0x59:
		return arith(fMUL, 0)
	case 0x5c:
		return arith(fSUB, 3)
	case 0x5e:
		return arith(fDIV, 1)
	case 0x5d, 0x5f:
		f := minMax(double, scalarForm, op == 0x5d)
		if scalarForm {
			return scalar(double, false, f), true
		}
		return inexact(f), true
	case 0x5a:
		switch pp {
		case 0:
			return widenedFP(func(l *gxLower, d, b uint32, high bool) { l.v2(0x0e617800|bit(high)<<30, d, b) }), true // FCVTL
		case 1:
			return narrowedFP, true
		case 2:
			return scalarConversion(false), true
		}
		return scalarConversion(true), true
	case 0x5b:
		switch pp {
		case 0:
			return inexact(one(sCVTFv)), true
		case 1:
			return packedToInts(true), true
		case 2:
			return packedToInts(false), true
		}
	case 0xe6:
		switch pp {
		case 1, 3:
			return doublesToInts(pp == 3), !i.l256
		case 2:
			return widenedFP(func(l *gxLower, d, b uint32, high bool) {
				l.widen(2, true, high, vT0, b)
				l.v2(sCVTFv|dbl(true), d, vT0)
			}), true
		}
	case 0xc2:
		f, ok := compareFP(double, scalarForm, imm&0x1f)
		if !ok || !i.vex && imm&0xff > 7 {
			return none, false
		}
		if scalarForm {
			return scalar(double, false, f), true
		}
		return inexact(f), true
	case 0x7c, 0xd0:
		if pp != 1 && pp != 3 {
			return none, false
		}
		double = pp == 1
		if op == 0x7c { // HADDPD, HADDPS
			return packed(double, same(fADDP|dbl(double))), true
		}
		return packed(double, func(l *gxLower, d, a, b uint32) { // ADDSUB: the even elements subtracted
			if double {
				l.constV(vT0, 1<<63, 0)
			} else {
				l.constV(vT0, 1<<31, 1<<31)
			}
			l.v3(vEOR, vT0, vT0, b)
			l.v3(fADD|dbl(double), d, a, vT0)
		}), true
	case 0x7d:
		if pp != 1 && pp != 3 {
			return none, false
		}
		double = pp == 1
		return packed(double, horizontal(fSUB|dbl(double), 2+bit(double))), true
	case 0x6e:
		return toVector, pp == 1 && !i.l256
	case 0x7e:
		if pp == 2 {
			return moveQuad(false), !i.l256
		}
		return fromVector, pp == 1 && !i.l256
	case 0xd6:
		return moveQuad(true), pp == 1 && !i.l256
	case 0x70:
		switch pp {
		case 1:
			return vecUnary(shuffled(2, func(k uint32) (bool, uint32) { return true, uint32(imm) >> (2 * k) & 3 })), true
		case 2:
			return vecUnary(words(imm, 4)), true
		case 3:
			return vecUnary(words(imm, 0)), true
		}
	case 0xc6:
		if pp == 0 {
			return vecBinary(shuffled(2, func(k uint32) (bool, uint32) { return k >= 2, uint32(imm) >> (2 * k) & 3 })), true
		}
		f := func(imm int64) laneFunc {
			return shuffled(3, func(k uint32) (bool, uint32) { return k == 1, uint32(imm) >> k & 1 })
		}
		return byHalf(f(imm), f(imm>>2)), pp == 1
	case 0xc4:
		return insertElem(1), pp == 1 && !i.l256
	case 0xc5:
		return extractElemTo(1), pp == 1 && !i.isMem && !i.l256
	case 0x71, 0x72, 0x73:
		if pp != 1 || i.isMem {
			return none, false
		}
		size, n := uint32(op-0x70), uint32(imm)&0xff
		switch k := i.ext(); {
		case k == 2, k == 6, k == 4 && size < 3:
			return toFirst(shiftImm(k, size, n)), true
		case size == 3 && (k == 3 || k == 7):
			return toFirst(shiftBytes(n, k == 7)), true
		}
	case 0x77:
		return clearUpper, i.vex && pp == 0
	}
	return none, false
}

func (i *gxInsn) vector38() (gxVec, bool) {
	none := gxVec{}
	op := i.op
	if i.prefix() != 1 {
		if i.prefix() == 0 && !i.vex && op >= 0xc8 && op <= 0xcd {
			f := [6]laneFunc{sha1Next, sha1Schedule1, sha1Schedule2, sha256Rounds, sha256Schedule1, sha256Schedule2}[op-0xc8]
			feature := uint64(ISASHA1)
			if op >= 0xcb {
				feature = ISASHA2
			}
			return vecBinary(f), hostISA&feature != 0
		}
		return none, false
	}
	size := uint32(op & 3)
	if i.vex && op >= 0x96 && op <= 0xbf && op&15 >= 6 {
		order := map[byte]int{0x90: 132, 0xa0: 213, 0xb0: 231}[op&0xf0]
		double := i.w()
		switch k := op & 15; k {
		case 6, 7:
			return fusedAlternating(double, order, k == 6), true
		default:
			return fused(double, k&1 == 1, order, k >= 12, k&2 != 0), true
		}
	}
	switch op {
	case 0x00:
		return vecBinary(shuffleBytes), true
	case 0x01:
		return vecBinary(same(vADDP | sz(1))), true
	case 0x02:
		return vecBinary(same(vADDP | sz(2))), true
	case 0x03:
		return vecBinary(horizontal(vSQADD|sz(1), 1)), true
	case 0x05:
		return vecBinary(horizontal(vSUB|sz(1), 1)), true
	case 0x06:
		return vecBinary(horizontal(vSUB|sz(2), 2)), true
	case 0x07:
		return vecBinary(horizontal(vSQSUB|sz(1), 1)), true
	case 0x04:
		return vecBinary(multiplyAddBytes), true
	case 0x08, 0x09, 0x0a:
		return vecBinary(signs(size)), true
	case 0x0b:
		return vecBinary(multiplyRounded), true
	case 0x10, 0x14, 0x15:
		if i.vex {
			return none, false
		}
		k := map[byte]uint32{0x10: 0, 0x14: 2, 0x15: 3}[op]
		return vecBinary(selected(k, 0, false)), true
	case 0x17:
		return test, true
	case 0x18, 0x58:
		return broadcast(2), i.vex
	case 0x19, 0x59:
		return broadcast(3), i.vex && (i.l256 || op == 0x59)
	case 0x1a, 0x5a:
		return broadcast(4), i.vex && i.l256 && i.isMem
	case 0x78:
		return broadcast(0), i.vex
	case 0x79:
		return broadcast(1), i.vex
	case 0x1c, 0x1d, 0x1e:
		return vecUnary(one(vABS | sz(size))), true
	case 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35:
		k := [6][2]uint32{{0, 1}, {0, 2}, {0, 3}, {1, 2}, {1, 3}, {2, 3}}[op&7]
		return extended(op < 0x30, k[0], k[1]), true
	case 0x28:
		return vecBinary(multiplyEven(0)), true
	case 0x29:
		return vecBinary(same(vCMEQ | sz(3))), true
	case 0x37:
		return vecBinary(same(vCMGT | sz(3))), true
	case 0x2a:
		return moveLoad(true), i.isMem
	case 0x2b:
		return vecBinary(pack(0x2e212800 | sz(1))), true
	case 0x38:
		return vecBinary(same(vSMIN)), true
	case 0x39:
		return vecBinary(same(vSMIN | sz(2))), true
	case 0x3a:
		return vecBinary(same(vUMIN | sz(1))), true
	case 0x3b:
		return vecBinary(same(vUMIN | sz(2))), true
	case 0x3c:
		return vecBinary(same(vSMAX)), true
	case 0x3d:
		return vecBinary(same(vSMAX | sz(2))), true
	case 0x3e:
		return vecBinary(same(vUMAX | sz(1))), true
	case 0x3f:
		return vecBinary(same(vUMAX | sz(2))), true
	case 0x40:
		return vecBinary(same(vMUL | sz(2))), true
	case 0x36, 0x16:
		return permuteDwords, i.vex && i.l256
	case 0x45, 0x47:
		return vecBinary(shiftEach(vUSHL, 2+bit(i.w()), op == 0x47)), i.vex
	case 0x46:
		return vecBinary(shiftEach(vSSHL, 2, false)), i.vex && !i.w()
	case 0xdb:
		return vecUnary(one(aESIMC)), hostISA&ISAAES != 0
	case 0xdc:
		return vecBinary(aesRound(aESE, aESMC)), hostISA&ISAAES != 0
	case 0xdd:
		return vecBinary(aesRound(aESE, 0)), hostISA&ISAAES != 0
	case 0xde:
		return vecBinary(aesRound(aESD, aESIMC)), hostISA&ISAAES != 0
	case 0xdf:
		return vecBinary(aesRound(aESD, 0)), hostISA&ISAAES != 0
	}
	return none, false
}

func (i *gxInsn) vector3A() (gxVec, bool) {
	none := gxVec{}
	op, imm := i.op, i.imm
	if op == 0xcc && i.prefix() == 0 && !i.vex {
		return vecBinary(sha1Rounds(imm)), hostISA&ISASHA1 != 0
	}
	if i.prefix() != 1 {
		return none, false
	}
	blend := func(size uint32) (gxVec, bool) {
		return byHalf(blended(size, uint32(imm)&(1<<(16>>size)-1)), blended(size, uint32(imm)>>(16>>size)&(1<<(16>>size)-1))), true
	}
	switch op {
	case 0x00, 0x01:
		return permuteQuads, i.vex && i.l256
	case 0x02:
		if !i.vex {
			return none, false
		}
		return blend(2)
	case 0x04:
		return vecUnary(shuffled(2, func(k uint32) (bool, uint32) { return true, uint32(imm) >> (2 * k) & 3 })), i.vex
	case 0x05:
		f := func(imm int64) laneFunc {
			return shuffled(3, func(k uint32) (bool, uint32) { return true, uint32(imm) >> k & 1 })
		}
		return byHalf(f(imm), f(imm>>2)), i.vex
	case 0x06, 0x46:
		return permuteHalves, i.vex && i.l256
	case 0x08, 0x09, 0x0a, 0x0b:
		f, ok := rounding(imm, op >= 0x0a, op&1 == 1)
		if !ok {
			return none, false
		}
		if op >= 0x0a {
			return scalar(op&1 == 1, false, f), true
		}
		return inexact(f), true
	case 0x0c:
		return blend(2)
	case 0x0d:
		return blend(3)
	case 0x0e:
		return vecBinary(blended(1, uint32(imm)&0xff)), true
	case 0x0f:
		return vecBinary(alignRight(uint32(imm) & 0xff)), true
	case 0x14:
		return extractElem(0), !i.l256
	case 0x15:
		return extractElem(1), !i.l256
	case 0x16:
		return extractElem(2 + bit(i.w())), !i.l256
	case 0x17:
		return extractElem(2), !i.l256
	case 0x20:
		return insertElem(0), !i.l256
	case 0x21:
		return insertSingle, !i.l256
	case 0x22:
		return insertElem(2 + bit(i.w())), !i.l256
	case 0x18, 0x38:
		return insertHalf, i.vex && i.l256
	case 0x19, 0x39:
		return extractHalf, i.vex && i.l256
	case 0x44:
		return vecBinary(carryless(imm)), hostISA&ISAPMULL != 0
	case 0x4a, 0x4b, 0x4c:
		size, mask := map[byte]uint32{0x4a: 2, 0x4b: 3, 0x4c: 0}[op], uint32(imm)>>4&15
		return byHalf(selected(size, mask, false), selected(size, mask, true)), i.vex
	case 0xdf:
		return vecUnary(aesKey(uint64(imm) & 0xff)), hostISA&ISAAES != 0
	}
	return none, false
}
