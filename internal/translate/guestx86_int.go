package translate

import mathbits "math/bits"

// The integer instructions that have an entry of their own in a table
// (integer), rather than a case in guestx86_lower.go's: BMI1, BMI2, ADX,
// POPCNT, LZCNT, MOVBE and CRC32, the atomic ones, and the forms of the
// older ones that take more than one step to do on arm64 registers (shifts
// by CL, bit strings in memory, 8- and 16-bit carries, products and
// quotients).
//
// What Intel's manual leaves undefined is as kwemu has it, so that a
// program's results do not depend on whether it is translated: the flags a
// BMI instruction says nothing of stay as they were.

// gxInt is what the lowering needs to know of such an instruction.
type gxInt struct {
	uses, defs int
	// size is that of the memory operand, if it has one, in bits, and how
	// it is accessed.
	size        uint32
	read, write bool
	// steps: it may be kwemu's for some operands.
	steps bool
	lower func(l *gxLower, i *gxInsn)
}

// integer returns i's entry, if it has one.
func (i *gxInsn) integer() (gxInt, bool) {
	var e gxInt
	switch {
	case i.vex:
		e = i.bmi()
	case i.locked || i.isMem && i.m == gxOne && i.op&^1 == 0x86 || i.m == gxOF && (i.op&^1 == 0xb0 || i.op&^1 == 0xc0):
		e = i.atomic()
	case i.m == gxOF38:
		e = i.integer38()
	case i.m == gxOF:
		e = i.integer0F()
	case i.m == gxOne && !i.rep && !i.repne:
		e = i.integerOne()
	}
	return e, e.lower != nil
}

const flagsCOSZ = flagCF | flagOF | flagSZ

// bmi is integer of the VEX encoded instructions.
func (i *gxInsn) bmi() gxInt {
	if i.l256 {
		return gxInt{}
	}
	e := gxInt{size: i.size(), read: true}
	switch {
	case i.m == gxOF38 && i.op == 0xf2 && i.pp == 0:
		e.defs, e.lower = flagsCOSZ, (*gxLower).andNot
	case i.m == gxOF38 && i.op == 0xf3 && i.pp == 0 && i.ext() >= 1 && i.ext() <= 3:
		e.defs, e.lower = flagsCOSZ, (*gxLower).lowestBit
	case i.m == gxOF38 && i.op == 0xf5 && i.pp == 0:
		e.defs, e.lower = flagsCOSZ, (*gxLower).zeroHigh
	case i.m == gxOF38 && i.op == 0xf6 && i.pp == 3:
		e.lower = (*gxLower).multiplyNoFlags
	case i.m == gxOF38 && i.op == 0xf7 && i.pp == 0:
		e.uses, e.defs, e.lower = flagSZ, flagsCOSZ, (*gxLower).bitField // SF stays
	case i.m == gxOF38 && i.op == 0xf7:
		e.lower = (*gxLower).shiftNoFlags
	case i.m == gxOF3A && i.op == 0xf0 && i.pp == 3 && i.vvvv == 0:
		e.lower = func(l *gxLower, i *gxInsn) {
			size := i.size()
			r := l.readRM(i, size, gxT0)
			l.extr(size, i.reg, r, r, uint32(i.imm)&(size-1))
		}
	}
	return e
}

// integer38 is integer of the 0F 38 map.
func (i *gxInsn) integer38() gxInt {
	switch i.op {
	case 0xf0, 0xf1:
		if i.repne {
			size := i.byteOr()
			return gxInt{size: size, read: true, lower: func(l *gxLower, i *gxInsn) {
				r := l.readRM(i, size, gxT0)
				// CRC32CB, CRC32CH, CRC32CW, CRC32CX
				l.word(sf(size) | 0x1ac05000 | r<<16 | uint32(mathbits.TrailingZeros32(size/8))<<10 | i.reg<<5 | i.reg)
			}}
		}
		if i.isMem && !i.rep {
			return gxInt{size: i.size(), read: i.op == 0xf0, write: i.op == 0xf1, lower: (*gxLower).swapBytes}
		}
	case 0xf6:
		if i.size16 == i.rep || i.repne {
			return gxInt{}
		}
		flag, size := flagCF, uint32(32)
		if i.rep {
			flag = flagOF
		}
		if i.w() {
			size = 64
		}
		return gxInt{uses: flag, defs: flag, size: size, read: true, lower: func(l *gxLower, i *gxInsn) { l.addExtended(i, size) }}
	}
	return gxInt{}
}

// integer0F is integer of the 0F map.
func (i *gxInsn) integer0F() gxInt {
	op, size := i.op, i.size()
	switch {
	case op == 0xb8 && i.rep:
		return gxInt{defs: flagsAll, size: size, read: true, lower: (*gxLower).countOnes}
	case (op == 0xbc || op == 0xbd) && i.rep: // the other flags stay
		return gxInt{uses: flagSZ, defs: flagCF | flagSZ, size: size, read: true, lower: (*gxLower).countZeros}
	case i.rep || i.repne:
		return gxInt{}
	case op == 0xc3 && i.isMem && !i.size16: // MOVNTI
		return gxInt{size: size, write: true, lower: func(l *gxLower, i *gxInsn) { l.store(size, i.reg, l.addr(i)) }}
	case op == 0xae && !i.isMem && !i.size16 && i.ext() >= 5: // LFENCE, MFENCE, SFENCE
		return gxInt{lower: func(l *gxLower, i *gxInsn) { l.op(insn{op: opBarrier}) }}
	case (op == 0xa5 || op == 0xad) && size != 16: // SHLD, SHRD by CL
		return gxInt{uses: flagsAll, defs: flagsAll, size: size, read: true, write: true, lower: (*gxLower).doubleShiftByCL}
	case op == 0xa3, op == 0xab, op == 0xb3, op == 0xbb: // BT, BTS, BTR, BTC of a register
		return gxInt{defs: flagCF, size: size, read: true, write: op != 0xa3, lower: func(l *gxLower, i *gxInsn) { l.bitTest(i, uint32(op>>3&3), false) }}
	}
	return gxInt{}
}

// integerOne is integer of the one-byte opcodes.
func (i *gxInsn) integerOne() gxInt {
	op, size := i.op, i.byteOr()
	switch {
	case op < 0x40 && size < 32 && (op>>3 == aluKindAdc || op>>3 == aluKindSbb):
		return gxInt{uses: flagCF, defs: flagsAll, size: size, read: true, write: op&7 < 2, lower: (*gxLower).narrowCarryALU}
	case op >= 0x80 && op <= 0x83 && size < 32 && (i.ext() == aluKindAdc || i.ext() == aluKindSbb):
		return gxInt{uses: flagCF, defs: flagsAll, size: size, read: true, write: true, lower: (*gxLower).narrowCarryALU}
	case op == 0xc0, op == 0xc1, op >= 0xd0 && op <= 0xd3:
		e := gxInt{defs: flagsAll, size: size, read: true, write: true}
		k := i.ext()
		constant := op < 0xd2
		n := i.gxShiftCount(size)
		switch {
		case k == 2 || k == 3: // RCL, RCR
			if !constant || n != 1 {
				return gxInt{}
			}
			e.uses, e.defs, e.lower = flagCF, flagCF|flagOF, (*gxLower).rotateCarry
			return e
		case constant && (n == 0 && !i.isMem || n != 0 && n < size):
			return gxInt{} // shift's
		}
		e.uses = flagsAll // a count of 0 keeps them
		e.lower = (*gxLower).shiftByCount
		return e
	case (op == 0xf6 || op == 0xf7) && size < 32 && i.ext() >= 4:
		e := gxInt{size: size, read: true}
		if i.ext() >= 6 {
			e.steps, e.lower = true, (*gxLower).narrowDivide
		} else {
			e.defs, e.lower = flagCF|flagOF, (*gxLower).narrowMultiply
		}
		return e
	}
	return gxInt{}
}

// ---- BMI and its like ----------------------------------------------------

// keepParity makes PF and AF what gxRes and gxArg say, for an instruction
// that sets the other flags and leaves these. It may use what canonicalize
// uses.
func (l *gxLower) keepParity() {
	if l.live&(flagPF|flagAF) == 0 {
		return
	}
	switch l.flags.kind {
	case gxCanonical, gxAdd:
	case gxLogic, gxLogicC0:
		l.move(64, gxArg, gxRes)
	default:
		l.canonicalize()
	}
}

// signMaskOf is d = all ones if n < v, else 0; both are small and not
// negative.
func (l *gxLower) lessMask(d, n uint32, v int64) {
	l.addSubConst(64, true, false, d, n, v, 0)
	l.extract(64, true, d, d, 63, 1)
}

// andNot is ANDN.
func (l *gxLower) andNot(i *gxInsn) {
	size := i.size()
	r := l.readRM(i, size, gxT0)
	if l.live == 0 {
		l.logic(size, a64And, true, i.reg, r, i.vvvv, 0)
		l.flags = gxFlags{}
		return
	}
	l.keepParity()
	l.logic(size, a64Ands, true, i.reg, r, i.vvvv, 0)
	l.flags = gxFlags{kind: gxAdd} // C is CF, 0
}

// lowestBit is BLSR, BLSMSK or BLSI: CF says whether the operand is 0, but
// for BLSI, whether it is not.
func (l *gxLower) lowestBit(i *gxInsn) {
	size, k := i.size(), i.ext()
	r := l.readRM(i, size, gxT0)
	if k == 3 {
		l.addSub(size, true, false, gxT2, a64ZR, r, 0)
		l.logic(size, a64And, false, gxT2, r, gxT2, 0)
	} else {
		l.addSubConst(size, true, false, gxT2, r, 1, 0)
		l.logic(size, [3]uint32{1: a64And, 2: a64Eor}[k], false, gxT2, r, gxT2, 0)
	}
	if l.live != 0 {
		l.keepParity()
		// If r is not 0 the flags are those of the result less 0 (C, CF
		// clear) or plus 0 (for BLSI); else what the result of 0 gives.
		l.addSubConst(size, true, true, a64ZR, r, 0, 0)
		w := [4]uint32{
			1: 0x7a400800 | 4, // CCMP: Z
			2: 0x7a400800 | 8, // N
			3: 0x3a400800 | 6, // CCMN: Z, C
		}[k]
		l.word(sf(size) | w | condNE<<12 | gxT2<<5)
	}
	l.flags = gxFlags{}
	l.move(size, i.vvvv, gxT2)
}

// zeroHigh is BZHI.
func (l *gxLower) zeroHigh(i *gxInsn) {
	size := i.size()
	r := l.readRM(i, size, gxT0)
	l.keepParity()
	l.extract(64, false, gxT1, i.vvvv, 0, 8)
	l.constant(gxT2, ^uint64(0))
	l.variableShift(size, 0x20, gxT2, gxT2, gxT1)
	l.lessMask(gxT1, gxT1, int64(size))
	l.logic(64, a64And, false, gxT2, gxT2, gxT1, 0) // the bits to clear: none for an index of size or more
	l.logic(size, a64And, true, gxT2, r, gxT2, 0)
	if l.live != 0 {
		l.addSubConst(size, true, true, a64ZR, gxT2, 0, 0)
		l.readNZCV(gxG0)
		l.setFlagBit(gxG0, gxT1, nzcvC)
		l.writeNZCV(gxG0)
	}
	l.flags = gxFlags{}
	l.move(size, i.reg, gxT2)
}

// bitField is BEXTR.
func (l *gxLower) bitField(i *gxInsn) {
	size := i.size()
	r := l.readRM(i, size, gxT0)
	l.canonicalize()
	l.extract(64, false, gxT1, i.vvvv, 0, 8)
	l.extract(64, false, gxT2, i.vvvv, 8, 8)
	l.variableShift(size, 0x24, gxG0, r, gxT1)
	l.lessMask(gxT1, gxT1, int64(size))
	l.logic(64, a64And, false, gxG0, gxG0, gxT1, 0) // 0 from beyond the operand
	l.constant(gxG1, ^uint64(0))
	l.variableShift(size, 0x20, gxG1, gxG1, gxT2)
	l.lessMask(gxT2, gxT2, int64(size))
	l.logic(64, a64And, false, gxG1, gxG1, gxT2, 0)
	l.logic(size, a64And, true, gxT2, gxG0, gxG1, 0)
	if l.live != 0 {
		l.readNZCV(gxG0)
		l.isZero(gxT1, gxT2)
		l.setFlagBit(gxG0, gxT1, nzcvZ)
		l.setFlagBit(gxG0, a64ZR, nzcvV)
		l.constant(gxT1, 1)
		l.setFlagBit(gxG0, gxT1, nzcvC)
		l.writeNZCV(gxG0)
	}
	l.move(size, i.reg, gxT2)
}

// isZero is d = 1 if n is 0, else 0, without a flag. d is not n.
func (l *gxLower) isZero(d, n uint32) {
	l.addSub(64, true, false, d, a64ZR, n, 0)
	l.logic(64, a64Orr, true, d, a64ZR, d, 0) // ^-n
	l.logic(64, a64And, true, d, d, n, 0)     // bit 63: of neither n nor -n
	l.extract(64, false, d, d, 63, 1)
}

// multiplyNoFlags is MULX.
func (l *gxLower) multiplyNoFlags(i *gxInsn) {
	size := i.size()
	r := l.readRM(i, size, gxT0)
	if size == 32 {
		l.word(a64UMULL | r<<16 | gxRDX<<5 | gxT0)
		l.move(32, i.vvvv, gxT0)
		l.extract(64, false, i.reg, gxT0, 32, 32)
		return
	}
	l.word(a64UMULH | r<<16 | gxRDX<<5 | gxT2)
	l.word(a64MUL | r<<16 | gxRDX<<5 | gxT1)
	l.move(64, i.vvvv, gxT1)
	l.move(64, i.reg, gxT2)
}

// shiftNoFlags is SHLX, SARX or SHRX.
func (l *gxLower) shiftNoFlags(i *gxInsn) {
	size := i.size()
	r := l.readRM(i, size, gxT0)
	l.variableShift(size, [4]uint32{1: 0x20, 2: 0x28, 3: 0x24}[i.pp], i.reg, r, i.vvvv)
}

// swapBytes is MOVBE.
func (l *gxLower) swapBytes(i *gxInsn) {
	size := i.size()
	swap := map[uint32]uint32{16: 0x5ac00400, 32: 0x5ac00800, 64: 0xdac00c00}[size] // REV16, REV
	if i.op == 0xf0 {
		l.v2(swap, gxT0, l.readRM(i, size, gxT0))
		l.write(size, gxReg{r: i.reg}, gxT0)
		return
	}
	l.v2(swap, gxT0, i.reg)
	l.store(size, gxT0, l.addr(i))
}

// addExtended is ADCX or ADOX, which add with a carry in CF or OF alone.
func (l *gxLower) addExtended(i *gxInsn, size uint32) {
	r := l.readRM(i, size, gxT0)
	l.canonicalize()
	l.readNZCV(gxG0)
	bit := uint32(nzcvC)
	if i.rep {
		bit = nzcvV
	}
	l.extract(64, false, gxT1, gxG0, bit, 1)
	if !i.rep {
		l.logicConst(64, a64Eor, gxT1, gxT1, 1, 0)
	}
	l.addSubConst(64, true, true, a64ZR, gxT1, 1, 0) // C: the carry
	l.word(sf(size) | 0x3a000000 | r<<16 | i.reg<<5 | i.reg)
	l.cset(gxT1, condHS)
	if !i.rep {
		l.logicConst(64, a64Eor, gxT1, gxT1, 1, 0)
	}
	l.setFlagBit(gxG0, gxT1, bit)
	l.writeNZCV(gxG0)
}

// countOnes is POPCNT.
func (l *gxLower) countOnes(i *gxInsn) {
	size := i.size()
	r := l.readRM(i, size, gxT0)
	if size < 64 {
		l.extract(64, false, gxT0, r, 0, size)
		r = gxT0
	}
	l.v2(0x9e670000, vT0, r)   // FMOV D, X
	l.v2(0x0e205800, vT0, vT0) // CNT V.8B
	l.v2(0x0e31b800, vT0, vT0) // ADDV B
	l.v2(0x1e260000, gxT0, vT0)
	if l.live != 0 { // PF and AF are 0, as all but ZF
		l.constant(gxRes, 1)
		l.constant(gxArg, 1)
		l.addSubConst(64, true, true, a64ZR, gxT0, 0, 0)
	}
	l.flags = gxFlags{}
	l.write(size, gxReg{r: i.reg}, gxT0)
}

// countZeros is TZCNT or LZCNT.
func (l *gxLower) countZeros(i *gxInsn) {
	size := i.size()
	w := max(size, 32)
	r := l.readRM(i, size, gxT0)
	if i.op == 0xbc {
		if size == 16 { // which end the search
			l.logicConst(32, a64Orr, gxT0, r, 1<<16, 0)
			r = gxT0
		}
		l.v2(sf(w)|0x5ac00000, gxT1, r) // RBIT
		r = gxT1
	} else if size == 16 {
		l.lsl(32, gxT0, r, 16)
		l.logicConst(32, a64Orr, gxT0, gxT0, 1<<15, 0)
		r = gxT0
	}
	l.v2(sf(w)|0x5ac01000, gxT1, r) // CLZ
	if l.live&(flagCF|flagSZ) != 0 {
		l.canonicalize()
		l.readNZCV(gxG0)
		l.extract(64, false, gxT2, gxT1, uint32(mathbits.TrailingZeros32(size)), 1) // CF: of 0 the count is size
		l.logicConst(64, a64Eor, gxT2, gxT2, 1, 0)
		l.setFlagBit(gxG0, gxT2, nzcvC)
		l.addSubConst(64, true, false, gxT2, gxT1, 1, 0) // ZF: the count is 0
		l.extract(64, false, gxT2, gxT2, 63, 1)
		l.setFlagBit(gxG0, gxT2, nzcvZ)
		l.writeNZCV(gxG0)
	}
	l.write(size, gxReg{r: i.reg}, gxT1)
}

// ---- atomic instructions ---------------------------------------------------

// The LSE atomics, sequentially consistent.
const (
	wLDADDAL = 0x38e00000
	wLDCLRAL = 0x38e01000
	wLDEORAL = 0x38e02000
	wLDSETAL = 0x38e03000
	wSWPAL   = 0x38e08000
	wCASAL   = 0x08e0fc00
)

// atomic is integer of the locked instructions, of XCHG with memory, which
// is one, and of XADD and CMPXCHG, which are done as if they were. A
// processor's LOCK does nothing to an instruction that writes no memory but
// raise #UD, which is kwemu's; so is an operand that is not aligned.
func (i *gxInsn) atomic() gxInt {
	op, size := i.op, i.byteOr()
	if i.rep || i.repne || i.locked && !i.isMem { // XACQUIRE, XRELEASE: rare
		return gxInt{}
	}
	e := gxInt{defs: flagsAll, size: size, read: true, write: true}
	alu := func(kind uint32) gxInt {
		switch kind {
		case aluKindAdc, aluKindSbb, aluKindCmp:
			return gxInt{}
		}
		e.lower = func(l *gxLower, i *gxInsn) { l.atomicALU(i, kind, size) }
		return e
	}
	if i.m == gxOne {
		switch {
		case op < 0x40 && op&7 < 2:
			return alu(uint32(op >> 3))
		case op == 0x80, op == 0x81, op == 0x83:
			e.size = size
			return alu(i.ext())
		case op == 0x86, op == 0x87:
			e.defs = 0
			e.lower = func(l *gxLower, i *gxInsn) {
				g := i.regOperand(i.reg, size)
				l.atomicOp(wSWPAL, size, l.read(g, gxT1), l.addrReg(i))
				l.write(size, g, gxT0)
			}
			return e
		case op == 0xf6 && i.ext() == 2, op == 0xf7 && i.ext() == 2:
			e.defs = 0
			e.lower = func(l *gxLower, i *gxInsn) {
				l.constant(gxT1, ^uint64(0))
				l.atomicOp(wLDEORAL, size, gxT1, l.addrReg(i))
			}
			return e
		case op == 0xfe && i.ext() < 2, op == 0xff && i.ext() < 2:
			e.uses = flagCF
			e.lower = (*gxLower).atomicIncDec
			return e
		}
		return gxInt{}
	}
	if i.m != gxOF {
		return gxInt{}
	}
	switch op {
	case 0xc0, 0xc1:
		e.lower = (*gxLower).exchangeAdd
		return e
	case 0xb0, 0xb1:
		e.lower = (*gxLower).compareExchange
		return e
	case 0xab, 0xb3, 0xbb, 0xba:
		e.defs, e.size = flagCF, i.size()
		kind, isImm := uint32(op>>3&3), op == 0xba
		if isImm {
			kind = i.ext() & 3
			if i.ext() < 5 {
				return gxInt{}
			}
		}
		e.lower = func(l *gxLower, i *gxInsn) { l.atomicBit(i, kind, isImm) }
		return e
	}
	return gxInt{}
}

// addrReg returns a register with the address of i's memory operand: gxT3,
// or one of the guest's.
func (l *gxLower) addrReg(i *gxInsn) uint32 { return l.inReg(l.addr(i)) }

// inReg is a's address in a register: gxT3, or the one it is.
func (l *gxLower) inReg(a gxAddr) uint32 {
	switch a.mode {
	case modeLiteral:
		l.constant(gxT3, l.pc+uint64(a.off))
	case modeReg:
		l.addSub(64, false, false, gxT3, a.rn, a.rm, a.amount)
	default:
		if a.imm == 0 {
			return a.rn
		}
		l.addSubConst(64, false, false, gxT3, a.rn, a.imm, 0)
	}
	return gxT3
}

// atomicOp is the LSE instruction w of size bits with the operand s at the
// address in at; what was there is in gxT0, zero-extended.
func (l *gxLower) atomicOp(w, size, s, at uint32) {
	l.word(uint32(mathbits.TrailingZeros32(size/8))<<30 | w | s<<16 | at<<5 | gxT0)
}

// atomicALU is a locked ADD, OR, AND, SUB or XOR.
func (l *gxLower) atomicALU(i *gxInsn, kind, size uint32) {
	b := gxSrc{imm: i.imm, isImm: true}
	if i.op < 0x40 {
		b = gxSrc{r: l.read(i.regOperand(i.reg, size), gxT1)}
	}
	s := b.r
	switch {
	case kind == aluKindSub && b.isImm:
		s = gxT2
		l.constant(s, uint64(-b.imm))
	case kind == aluKindSub:
		s = gxT2
		l.addSub(64, true, false, s, a64ZR, b.r, 0)
	case kind == aluKindAnd && b.isImm:
		s = gxT2
		l.constant(s, uint64(^b.imm))
	case kind == aluKindAnd:
		s = gxT2
		l.logic(64, a64Orr, true, s, a64ZR, b.r, 0)
	case b.isImm:
		s = gxT2
		l.constant(s, uint64(b.imm))
	}
	w := map[uint32]uint32{aluKindAdd: wLDADDAL, aluKindSub: wLDADDAL, aluKindOr: wLDSETAL, aluKindAnd: wLDCLRAL, aluKindXor: wLDEORAL}[kind]
	l.atomicOp(w, size, s, l.addrReg(i))
	l.resultFlags(kind, size, gxT0, b)
}

func (l *gxLower) atomicIncDec(i *gxInsn) {
	size, dec := i.byteOr(), i.ext() == 1
	d := uint64(1)
	if dec {
		d = ^uint64(0)
	}
	l.constant(gxT1, d)
	l.atomicOp(wLDADDAL, size, gxT1, l.addrReg(i))
	l.incDecFlags(size, dec, func(kind uint32, one gxSrc) { l.resultFlags(kind, size, gxT0, one) })
}

// exchangeAdd is XADD.
func (l *gxLower) exchangeAdd(i *gxInsn) {
	size := i.byteOr()
	g := i.regOperand(i.reg, size)
	b := l.read(g, gxT1)
	if i.isMem {
		l.atomicOp(wLDADDAL, size, b, l.addrReg(i))
		l.resultFlags(aluKindAdd, size, gxT0, gxSrc{r: b})
		l.write(size, g, gxT0)
		return
	}
	rm := i.regOperand(i.rm, size)
	l.move(64, gxT0, l.read(rm, gxT0))
	l.addSub(max(size, 32), false, false, gxT2, gxT0, b, 0)
	l.resultFlags(aluKindAdd, size, gxT0, gxSrc{r: b})
	l.write(size, g, gxT0)
	l.write(size, rm, gxT2)
}

// compareExchange is CMPXCHG.
func (l *gxLower) compareExchange(i *gxInsn) {
	size := i.byteOr()
	src, rm := l.read(i.regOperand(i.reg, size), gxT1), i.regOperand(i.rm, size)
	if i.isMem {
		l.move(64, gxT0, gxRAX)
		at := l.addrReg(i)
		l.word(uint32(mathbits.TrailingZeros32(size/8))<<30 | wCASAL | gxT0<<16 | at<<5 | src)
	} else if r := l.read(rm, gxT0); size == 32 {
		l.move(32, gxT0, r)
	} else {
		l.move(64, gxT0, r)
	}
	l.live |= flagSZ // the comparison says what follows
	l.aluFlags(aluKindCmp, size, a64ZR, gxRAX, gxSrc{r: gxT0})
	ax := gxReg{r: gxRAX}
	if size >= 32 {
		if !i.isMem {
			l.move(size, gxT1, src)
			l.csel(64, rm.r, gxT1, rm.r, condEQ)
		}
		l.csel(64, gxRAX, gxRAX, gxT0, condEQ)
		return
	}
	if !i.isMem {
		l.csel(64, gxT1, src, gxT0, condEQ)
		l.write(size, rm, gxT1)
	}
	l.csel(64, gxT2, gxRAX, gxT0, condEQ)
	l.write(size, ax, gxT2)
}

// atomicBit is a locked BTS, BTR or BTC (kind 1-3).
func (l *gxLower) atomicBit(i *gxInsn, kind uint32, isImm bool) {
	size := i.size()
	at := l.inReg(l.bitAddr(i, isImm))
	l.bitNumber(i, isImm)
	l.constant(gxT2, 1)
	l.variableShift(64, 0x20, gxT2, gxT2, gxT1)
	l.atomicOp([4]uint32{1: wLDSETAL, 2: wLDCLRAL, 3: wLDEORAL}[kind], size, gxT2, at)
	if l.live&flagCF != 0 {
		l.variableShift(64, 0x24, gxT2, gxT0, gxT1)
		l.changeCF(gxT2)
	}
}

// bitAddr is the address of the word of the bit string at i's memory operand
// that has the bit i names: a register names one that may be anywhere.
func (l *gxLower) bitAddr(i *gxInsn, isImm bool) gxAddr {
	if isImm {
		return l.addr(i)
	}
	size := i.size()
	b := uint32(mathbits.TrailingZeros32(size))
	at := l.addrReg(i)
	l.extract(64, true, gxT2, i.reg, b, size-b)
	l.addSub(64, false, false, gxT3, at, gxT2, b-3)
	return gxAddr{mode: modeOffset, rn: gxT3}
}

// bitNumber sets gxT1 to the number of the bit in its word.
func (l *gxLower) bitNumber(i *gxInsn, isImm bool) {
	if isImm {
		l.constant(gxT1, uint64(i.imm)&uint64(i.size()-1))
	} else {
		l.logicConst(64, a64And, gxT1, i.reg, uint64(i.size()-1), 0)
	}
}

// ---- carries, shifts, products and quotients ---------------------------------

// keptCarry sets d to CF and changes no flag, nor what they are computed
// from: an exit may follow.
func (l *gxLower) keptCarry(d uint32) {
	if !l.flags.shift() {
		l.carry(d)
		return
	}
	cf := l.flags.count - 1 // the bit shifted out last
	if l.flags.kind == gxShl {
		cf = l.flags.size - l.flags.count
	}
	l.extract(64, false, d, gxArg, cf, 1)
}

// narrowCarryALU is ADC or SBB of 8 or 16 bits.
func (l *gxLower) narrowCarryALU(i *gxInsn) {
	size, kind := i.byteOr(), uint32(i.op>>3)
	reg, rm := i.regOperand(i.reg, size), i.regOperand(i.rm, size)
	var a gxAddr
	zero := func(d uint32, g gxReg) {
		if g.high {
			l.extract(64, false, d, g.r, 8, 8)
		} else {
			l.extract(64, false, d, g.r, 0, size)
		}
	}
	operand := func(d uint32) {
		if i.isMem {
			a = l.addr(i)
			l.load(size, d, a)
		} else {
			zero(d, rm)
		}
	}
	dst, toMem := rm, i.isMem
	switch {
	case i.op >= 0x80:
		kind = i.ext()
		operand(gxT0)
		l.constant(gxT1, uint64(i.imm)&(1<<size-1))
	case i.op&7 >= 4:
		dst, toMem = gxReg{r: gxRAX}, false
		zero(gxT0, dst)
		l.constant(gxT1, uint64(i.imm)&(1<<size-1))
	case i.op&2 != 0:
		dst, toMem = reg, false
		zero(gxT0, reg)
		operand(gxT1)
	default:
		operand(gxT0)
		zero(gxT1, reg)
	}
	sub := kind == aluKindSbb
	l.keptCarry(gxT2)
	l.addSub(64, sub, false, gxG1, gxT0, gxT1, 0)
	l.addSub(64, sub, false, gxT2, gxG1, gxT2, 0) // its bit size is the carry or borrow
	if toMem {
		l.store(size, gxT2, a)
	} else {
		l.write(size, dst, gxT2)
	}
	l.flags = gxFlags{}
	if l.live == 0 {
		return
	}
	l.logic(64, a64Eor, false, gxArg, gxT0, gxT1, 0)
	l.move(64, gxRes, gxT2)
	l.testResult(size, gxT2)
	l.readNZCV(gxG0)
	l.extract(64, false, gxG1, gxT2, size, 1)
	l.logicConst(64, a64Eor, gxG1, gxG1, 1, 0)
	l.setFlagBit(gxG0, gxG1, nzcvC)
	// OF: the result's sign differs from the first operand's, and the second
	// operand's is the same as that (of a sum) or not (of a difference).
	l.logic(64, a64Eor, false, gxG1, gxT0, gxT2, 0)
	l.logic(64, a64And, !sub, gxG1, gxG1, gxArg, 0)
	l.extract(64, false, gxG1, gxG1, size-1, 1)
	l.setFlagBit(gxG0, gxG1, nzcvV)
	l.writeNZCV(gxG0)
}

// rotateCarry is RCL or RCR by 1.
func (l *gxLower) rotateCarry(i *gxInsn) {
	size := i.byteOr()
	g := i.regOperand(i.rm, size)
	var a gxAddr
	r := uint32(gxT0)
	if i.isMem {
		a = l.addr(i)
		l.load(size, r, a)
	} else {
		r = l.read(g, r)
	}
	l.keptCarry(gxT2)
	if i.ext() == 2 {
		l.lsl(64, gxT1, r, 1)
		l.logic(64, a64Orr, false, gxT1, gxT1, gxT2, 0)
		l.extract(64, false, gxT0, r, size-1, 1) // CF
	} else {
		l.extract(64, false, gxT1, r, 1, size-1)
		l.logic(64, a64Orr, false, gxT1, gxT1, gxT2, size-1)
		l.extract(64, false, gxT0, r, 0, 1)
	}
	if i.isMem {
		l.store(size, gxT1, a)
	} else {
		l.write(size, g, gxT1)
	}
	if l.live&(flagCF|flagOF) == 0 {
		return
	}
	l.extract(64, false, gxT2, gxT1, size-1, 1)
	if i.ext() == 2 { // OF: the sign differs from CF, or from the bit below it
		l.logic(64, a64Eor, false, gxT2, gxT2, gxT0, 0)
	} else {
		l.extract(64, false, gxT1, gxT1, size-2, 1)
		l.logic(64, a64Eor, false, gxT2, gxT2, gxT1, 0)
	}
	l.changeCFOF(gxT0, gxT2)
}

// shiftByCount is ROL, ROR, SHL, SHR or SAR by CL, or by a constant that is
// 0 or no less than the operand's size: a count of 0 changes no flag.
func (l *gxLower) shiftByCount(i *gxInsn) {
	size, k := i.byteOr(), i.ext()
	g := i.regOperand(i.rm, size)
	var a gxAddr
	r := uint32(gxT0)
	if i.isMem {
		a = l.addr(i)
		l.load(size, r, a)
	} else {
		r = l.read(g, r)
	}
	op := [8]uint32{0: 0x2c, 1: 0x2c, 4: 0x20, 5: 0x24, 6: 0x20, 7: 0x28}[k]
	// The operation is of w bits: a small operand is extended, or repeated
	// (to be rotated) to so many that no count reaches beyond them.
	w := size
	if size < 32 {
		w = 64
		if k < 2 {
			w = 32
			l.extract(64, false, gxT0, r, 0, size)
			for n := size; n < 32; n *= 2 {
				l.logic(32, a64Orr, false, gxT0, gxT0, gxT0, n)
			}
		} else {
			l.extract(64, k == 7, gxT0, r, 0, size)
		}
		r = gxT0
	}
	l.shiftCount(gxG1, i, size)
	if k == 0 { // ROL by n is ROR by -n
		l.addSub(64, true, false, gxG1, a64ZR, gxG1, 0)
	}
	l.variableShift(w, op, gxT1, r, gxG1)
	put := func() {
		if i.isMem {
			l.store(size, gxT1, a)
		} else {
			l.write(size, g, gxT1)
		}
	}
	if i.isMem || l.live == 0 {
		put()
	}
	if l.live == 0 {
		l.flags = gxFlags{}
		return
	}
	l.canonicalize()
	// gxT2: CF; gxT3: OF, if the count is 1.
	switch k {
	case 0:
		l.extract(64, false, gxT2, gxT1, 0, 1)
		l.extract(64, false, gxT3, gxT1, size-1, 1)
		l.logic(64, a64Eor, false, gxT3, gxT3, gxT2, 0)
	case 1:
		l.extract(64, false, gxT2, gxT1, size-1, 1)
		l.extract(64, false, gxT3, gxT1, size-2, 1)
		l.logic(64, a64Eor, false, gxT3, gxT3, gxT2, 0)
	case 4, 6:
		l.shiftCount(gxG1, i, size)
		l.carryOut(gxT2, r, size, true)
		l.extract(64, false, gxT3, gxT1, size-1, 1)
		l.logic(64, a64Eor, false, gxT3, gxT3, gxT2, 0)
	default:
		l.shiftCount(gxG1, i, size)
		l.carryOut(gxT2, r, size, false)
		if k == 5 {
			l.extract(64, false, gxT3, r, size-1, 1)
		} else {
			l.constant(gxT3, 0)
		}
	}
	l.countedFlags(i, size, k >= 2)
	if !i.isMem { // last: it may be RCX, the count
		put()
	}
}

// shiftCount sets d to the count of i, a shift by CL or by a constant.
func (l *gxLower) shiftCount(d uint32, i *gxInsn, size uint32) {
	if i.m == gxOne && i.op < 0xd2 {
		l.constant(d, uint64(i.gxShiftCount(size)))
		return
	}
	l.logicConst(64, a64And, d, gxRCX, uint64(max(size, 32)-1), 0)
}

// carryOut sets d to the bit a shift of r by the count in gxG1, not 0,
// shifts out last. It changes gxG1.
func (l *gxLower) carryOut(d, r, size uint32, left bool) {
	switch {
	case !left:
		l.addSubConst(64, true, false, gxG1, gxG1, 1, 0)
		l.variableShift(64, 0x24, d, r, gxG1)
		l.extract(64, false, d, d, 0, 1)
	case size == 64:
		l.addSub(64, true, false, gxG1, a64ZR, gxG1, 0)
		l.variableShift(64, 0x24, d, r, gxG1)
		l.extract(64, false, d, d, 0, 1)
	default:
		l.variableShift(64, 0x20, d, r, gxG1)
		l.extract(64, false, d, d, size, 1)
	}
}

// countedFlags sets the flags, canonical ones, after a shift (logic) or
// rotate by a count, unless that is 0: gxT1 is the result, gxT2 CF and gxT3
// OF, if the count is 1.
func (l *gxLower) countedFlags(i *gxInsn, size uint32, logic bool) {
	l.readNZCV(gxG0)
	// gxG1: the new flags.
	if logic {
		r := uint32(gxT1)
		if size < 32 {
			l.lsl(32, gxT0, gxT1, 32-size)
			r = gxT0
		}
		l.addSubConst(size, true, true, a64ZR, r, 0, 0)
		l.readNZCV(gxG1)
	} else {
		l.move(64, gxG1, gxG0)
	}
	l.logicConst(64, a64Eor, gxT2, gxT2, 1, 0)
	l.setFlagBit(gxG1, gxT2, nzcvC)
	l.shiftCount(gxT0, i, size)
	l.addSubConst(64, true, true, a64ZR, gxT0, 1, 0)
	l.csel(64, gxT3, gxT3, a64ZR, condEQ)
	l.setFlagBit(gxG1, gxT3, nzcvV)
	l.addSubConst(64, true, true, a64ZR, gxT0, 0, 0)
	l.csel(64, gxG0, gxG0, gxG1, condEQ)
	if logic {
		l.csel(64, gxRes, gxRes, gxT1, condEQ)
		l.csel(64, gxArg, gxArg, gxT1, condEQ)
	}
	l.writeNZCV(gxG0)
}

// doubleShiftByCL is SHLD or SHRD by CL, of 32 or 64 bits.
func (l *gxLower) doubleShiftByCL(i *gxInsn) {
	size, left := i.size(), i.op == 0xa5
	var a gxAddr
	r := i.rm
	if i.isMem {
		a = l.addr(i)
		r = gxT0
		l.load(size, r, a)
	}
	toward, from := uint32(0x24), uint32(0x20)
	if left {
		toward, from = from, toward
	}
	// The other operand's bits that come in: shifted by one and by the
	// count's complement, for all of them to go if the count is 0.
	l.logic(64, a64Orr, true, gxG1, a64ZR, gxRCX, 0)
	if left {
		l.extract(size, false, gxT2, i.reg, 1, size-1)
	} else {
		l.lsl(size, gxT2, i.reg, 1)
	}
	l.variableShift(size, from, gxT2, gxT2, gxG1)
	l.variableShift(size, toward, gxT1, r, gxRCX)
	l.logic(size, a64Orr, false, gxT1, gxT1, gxT2, 0)
	if i.isMem {
		l.store(size, gxT1, a)
	}
	if l.live != 0 {
		l.canonicalize()
		l.shiftCount(gxG1, i, size)
		l.carryOut(gxT2, r, size, left)
		l.logic(64, a64Eor, false, gxT3, r, gxT1, 0)
		l.extract(64, false, gxT3, gxT3, size-1, 1)
		l.countedFlags(i, size, true)
	}
	if !i.isMem {
		l.move(size, i.rm, gxT1)
	}
}

// narrowMultiply is MUL or IMUL of AL or AX.
func (l *gxLower) narrowMultiply(i *gxInsn) {
	size, signed := i.byteOr(), i.ext() == 5
	r := l.readRM(i, size, gxT0)
	l.extract(64, signed, gxT0, r, 0, size)
	l.extract(64, signed, gxT1, gxRAX, 0, size)
	l.word(a64MUL | gxT1<<16 | gxT0<<5 | gxT0)
	l.write(16, gxReg{r: gxRAX}, gxT0)
	if size == 16 {
		l.extract(64, false, gxT1, gxT0, 16, 16)
		l.write(16, gxReg{r: gxRDX}, gxT1)
	}
	l.doesNotFit(gxT2, gxT0, size, signed)
	l.overflow(gxT2)
}

// doesNotFit sets d to 0 if n is a number of size bits, else to something
// else.
func (l *gxLower) doesNotFit(d, n, size uint32, signed bool) {
	l.extract(64, signed, d, n, 0, size)
	l.logic(64, a64Eor, false, d, d, n, 0)
}

// narrowDivide is DIV or IDIV of AX or DX:AX: kwemu runs those that fault.
func (l *gxLower) narrowDivide(i *gxInsn) {
	size, signed := i.byteOr(), i.ext() == 7
	r := l.readRM(i, size, gxT2)
	l.extract(64, signed, gxT2, r, 0, size)
	l.stepIf(true, gxT2)
	if size == 8 {
		l.extract(64, signed, gxT0, gxRAX, 0, 16)
	} else {
		l.extract(64, false, gxT0, gxRAX, 0, 16)
		l.insert(gxT0, gxRDX, 16, 16)
		if signed {
			l.extract(64, true, gxT0, gxT0, 0, 32)
		}
	}
	op := uint32(0x9ac00800) // UDIV
	if signed {
		op = 0x9ac00c00
	}
	l.word(op | gxT2<<16 | gxT0<<5 | gxT1)
	l.doesNotFit(gxG0, gxT1, size, signed)
	l.stepIf(false, gxG0)
	l.word(0x9b008000 | gxT2<<16 | gxT0<<10 | gxT1<<5 | gxT0) // MSUB: the remainder
	if size == 8 {
		l.insert(gxT1, gxT0, 8, 8)
	} else {
		l.write(16, gxReg{r: gxRDX}, gxT0)
	}
	l.write(16, gxReg{r: gxRAX}, gxT1)
}
