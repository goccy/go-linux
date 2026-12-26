package translate

// The amd64 translator's integer data-processing instructions (a64sem.go
// says what each computes) and its loads and stores.

// operand2 is a register that holds the second operand of s (rm XZR when
// 31), to be read only: rcx, or the guest register's own.
func (b *xbuilder) operand2(s sem) xreg {
	a := &b.a
	if s.opnd == opndShifted && s.amount == 0 && !s.not {
		return b.use(rcx, s.rm, false)
	}
	switch s.opnd {
	case opndImm:
		a.movImmKeepFlags(rcx, s.imm)
	case opndShifted:
		b.get(rcx, s.rm, false)
		if s.amount > 0 {
			op := [...]shiftOp{shiftLSL: shShl, shiftLSR: shShr, shiftASR: shSar, shiftROR: shRor}[s.shift]
			a.shiftRI(s.sf, op, rcx, uint8(s.amount))
		}
	case opndExtend:
		b.get(rcx, s.rm, false)
		extendX86(a, rcx, s.extend)
		if s.amount > 0 {
			a.shiftRI(true, shShl, rcx, uint8(s.amount))
		}
	}
	if s.not {
		a.unary(s.sf, unNot, rcx)
	}
	return rcx
}

// immediate is the second operand of s as an x86 instruction's immediate,
// if it is one.
func (s sem) immediate() (int32, bool) {
	v := int64(s.imm)
	if !s.sf {
		v = int64(int32(uint32(s.imm)))
	}
	return int32(v), s.opnd == opndImm && !s.not && v == int64(int32(v))
}

// twoOperands emits rd = rn op the second operand of s, in rd's own
// register if it has one.
func (b *xbuilder) twoOperands(s sem, op aluOp) {
	a := &b.a
	imm, isImm := s.immediate()
	y := rcx
	if !isImm {
		y = b.operand2(s)
	}
	x := b.use(rax, s.rn, s.spN)
	if s.rd == 31 && !s.spD && (op == aluSub || op == aluAnd) { // CMP, TST
		switch {
		case op == aluSub && isImm:
			a.aluRI(s.sf, aluCmp, x, imm)
		case op == aluSub:
			a.aluRR(s.sf, aluCmp, x, y)
		case isImm:
			a.testRI(s.sf, x, imm)
		default:
			a.testRR(s.sf, x, y)
		}
		return
	}
	d := b.result(rax, s.rd, s.spD)
	if d == y && d != x {
		d = rax // rd is the second operand
	}
	if d != x {
		a.movRR(true, d, x)
	}
	if isImm {
		a.aluRI(s.sf, op, d, imm)
	} else {
		a.aluRR(s.sf, op, d, y)
	}
	b.setWhole(s.rd, s.spD, d) // a 32-bit operation clears the high half
}

// extendX86 extends r in place by the A64 extend option (UXTB ... SXTX).
func extendX86(a *xasm, r xreg, option uint32) {
	switch option {
	case 0:
		a.movzx8(r, r)
	case 1:
		a.movzx16(r, r)
	case 2:
		a.movRR(false, r, r)
	case 4:
		a.movsx8(true, r, r)
	case 5:
		a.movsx16(true, r, r)
	case 6:
		a.movsx32(r, r)
	}
}

func dsize(sf bool) uint32 {
	if sf {
		return 64
	}
	return 32
}

func ones(n uint32) uint64 {
	if n >= 64 {
		return ^uint64(0)
	}
	return 1<<n - 1
}

// semInsn emits integer data-processing instruction s.
func (b *xbuilder) semInsn(s sem) {
	a := &b.a
	ds := dsize(s.sf)
	switch s.op {
	case semAddSub:
		op := aluAdd
		kind := flagsAdd
		if s.sub {
			op, kind = aluSub, flagsSub
		}
		b.twoOperands(s, op)
		if s.setFlags {
			b.setFlags(kind)
		}
	case semLogic:
		if s.logic == logicOrr && s.rn == 31 && s.opnd != opndImm { // MOV
			y := b.operand2(s)
			d := b.result(rcx, s.rd, s.spD)
			if d != y || !s.sf {
				a.movRR(s.sf, d, y)
			}
			b.setWhole(s.rd, s.spD, d)
			break
		}
		b.twoOperands(s, [...]aluOp{logicAnd: aluAnd, logicOrr: aluOr, logicEor: aluXor, logicAnds: aluAnd}[s.logic])
		if s.setFlags {
			b.setFlags(flagsLogic)
		}
	case semMovWide:
		shift := 16 * s.hw
		v := s.imm << shift
		if s.wideOp != 3 { // MOVN, MOVZ
			if s.wideOp == 0 {
				v = ^v & ones(ds)
			}
			d := b.result(rax, s.rd, false)
			a.movImm(d, v)
			b.setWhole(s.rd, false, d)
			break
		}
		// MOVK
		b.get(rax, s.rd, false)
		a.movImm(rcx, ^(uint64(0xffff) << shift))
		a.aluRR(true, aluAnd, rax, rcx)
		a.movImm(rcx, v)
		a.aluRR(true, aluOr, rax, rcx)
		b.set(s.rd, false, s.sf, rax)
	case semBitfield:
		b.bitfield(s)
	case semExtr:
		b.get(rax, s.rm, false)
		b.get(rcx, s.rn, false)
		if s.imms > 0 {
			a.shrdRI(s.sf, rax, rcx, uint8(s.imms))
		}
		b.set(s.rd, false, s.sf, rax)
	case semAdcSbc:
		b.get(rax, s.rn, false)
		b.get(rcx, s.rm, false)
		a.load(false, rdx, memOf(xS, 8*miscNZCV))
		a.btRI(rdx, 29) // CF = C
		op, kind := aluAdc, flagsAdd
		if s.sub {
			a.byte1(0xf5) // CMC: x86 subtracts its borrow, !C
			op, kind = aluSbb, flagsSub
		}
		a.aluRR(s.sf, op, rax, rcx)
		b.set(s.rd, false, s.sf, rax)
		if s.setFlags {
			b.setFlags(kind)
		}
	case semCondCmp:
		b.condCF(s.cond)
		skip := a.jcc(ccAE) // the condition fails: nzcv
		b.get(rax, s.rn, false)
		y := b.operand2(s)
		if s.sub {
			a.aluRR(s.sf, aluSub, rax, y)
			b.saveFlags(flagsSub)
		} else {
			a.aluRR(s.sf, aluAdd, rax, y)
			b.saveFlags(flagsAdd)
		}
		done := a.jmp()
		a.patch32(skip, a.pos())
		a.movImm(rax, uint64(s.nzcv)<<28)
		a.store(true, memOf(xS, 8*miscNZCV), rax)
		a.patch32(done, a.pos())
	case semCondSel:
		b.get(rsi, s.rn, false)
		b.get(rdi, s.rm, false)
		switch s.csOp {
		case 1:
			a.lea(rdi, memOf(rdi, 1))
		case 2:
			a.unary(s.sf, unNot, rdi)
		case 3:
			a.unary(s.sf, unNeg, rdi)
		}
		cc, how := ccB, liveCC
		if b.pending >= 0 {
			cc, how = liveCond(b.pending, s.cond)
		} else {
			b.condCF(s.cond)
		}
		switch how {
		case liveCC:
			a.cmov(s.sf, cc, rdi, rsi)
		case liveAlways:
			a.movRR(true, rdi, rsi)
		}
		b.set(s.rd, false, s.sf, rdi)
	case semDP1:
		b.get(rax, s.rn, false)
		b.dp1(s)
		b.set(s.rd, false, s.sf, rax)
	case semDP2:
		b.dp2(s)
	case semDP3:
		b.dp3(s)
	}
}

// bitfield emits SBFM, BFM and UBFM: the field moves by shifts to the
// top and back down (arithmetically for SBFM), and BFM inserts it under
// a mask.
func (b *xbuilder) bitfield(s sem) {
	a := &b.a
	ds := dsize(s.sf)
	immr, imms := s.immr, s.imms
	b.get(rax, s.rn, false)
	up := uint8(ds - 1 - imms)
	var down uint8
	var width, at uint32
	if imms >= immr {
		down = uint8(ds - 1 - imms + immr)
		width, at = imms-immr+1, 0
	} else {
		down = uint8(immr - 1 - imms)
		width, at = imms+1, ds-immr
	}
	if up > 0 {
		a.shiftRI(s.sf, shShl, rax, up)
	}
	if s.bfOp == 0 { // SBFM
		if down > 0 {
			a.shiftRI(s.sf, shSar, rax, down)
		}
	} else if down > 0 {
		a.shiftRI(s.sf, shShr, rax, down)
	}
	if s.bfOp == 1 { // BFM: insert into rd
		mask := ones(width) << at & ones(ds)
		b.get(rcx, s.rd, false)
		a.movImm(rdx, ^mask)
		a.aluRR(true, aluAnd, rcx, rdx)
		a.aluRR(true, aluOr, rax, rcx)
	}
	b.set(s.rd, false, s.sf, rax)
}

// dp1 emits RBIT, REV16, REV32, REV, CLZ and CLS on rax.
func (b *xbuilder) dp1(s sem) {
	a := &b.a
	ds := dsize(s.sf)
	// swap exchanges the bits of rax under mask with those n above:
	// rax = (rax >> n) & mask | (rax & mask) << n.
	swap := func(n uint8, mask uint64) {
		a.movImm(rdx, mask&ones(ds))
		a.movRR(true, rcx, rax)
		a.shiftRI(s.sf, shShr, rcx, n)
		a.aluRR(s.sf, aluAnd, rcx, rdx)
		a.aluRR(s.sf, aluAnd, rax, rdx)
		a.shiftRI(s.sf, shShl, rax, n)
		a.aluRR(s.sf, aluOr, rax, rcx)
	}
	clz := func() {
		// (ds - 1) ^ BSR, and ds for 0: BSR leaves 2*ds - 1 there.
		a.movImm(rdx, uint64(2*ds-1))
		a.movRR(true, rcx, rdx) // what BSR may leave for 0 is a guest value
		a.bsr(s.sf, rcx, rax)
		a.cmov(true, ccE, rcx, rdx)
		a.aluRI(false, aluXor, rcx, int32(ds-1))
		a.movRR(true, rax, rcx)
	}
	switch s.dp1 {
	case 0: // RBIT
		swap(1, 0x5555555555555555)
		swap(2, 0x3333333333333333)
		swap(4, 0x0f0f0f0f0f0f0f0f)
		a.bswap(s.sf, rax)
	case 1: // REV16
		swap(8, 0x00ff00ff00ff00ff)
	case 2: // REV32 (64-bit), REV (32-bit)
		a.bswap(s.sf, rax)
		if s.sf {
			a.shiftRI(true, shRor, rax, 32)
		}
	case 3: // REV
		a.bswap(true, rax)
	case 4: // CLZ
		clz()
	case 5: // CLS: CLZ of (x ^ x >> 1 arithmetic) << 1 | 1, which has
		// a 0 for each bit after the sign that equals it.
		a.movRR(true, rcx, rax)
		a.shiftRI(s.sf, shSar, rcx, uint8(ds-1))
		a.aluRR(s.sf, aluXor, rax, rcx)
		a.shiftRI(s.sf, shShl, rax, 1)
		a.aluRI(s.sf, aluOr, rax, 1)
		clz()
	}
}

// dp2 emits UDIV, SDIV, the shifts by a register and CRC32.
func (b *xbuilder) dp2(s sem) {
	a := &b.a
	b.get(rax, s.rn, false)
	b.get(rcx, s.rm, false)
	if s.dp2 >= 16 {
		b.crc32(s)
		return
	}
	switch s.dp2 {
	case 2, 3: // UDIV, SDIV: by 0 is 0; SDIV of the least by -1 is the least
		a.testRR(s.sf, rcx, rcx)
		zero := a.jcc(ccE)
		var minusOne int
		if s.dp2 == 3 {
			a.aluRI(s.sf, aluCmp, rcx, -1)
			minusOne = a.jcc(ccE)
			a.cqo(s.sf)
			a.unary(s.sf, unIdiv, rcx)
		} else {
			a.movImm(rdx, 0)
			a.unary(s.sf, unDiv, rcx)
		}
		done := a.jmp()
		a.patch32(zero, a.pos())
		a.movImm(rax, 0)
		var done2 int
		if s.dp2 == 3 {
			done2 = a.jmp()
			a.patch32(minusOne, a.pos())
			a.unary(s.sf, unNeg, rax)
		}
		a.patch32(done, a.pos())
		if s.dp2 == 3 {
			a.patch32(done2, a.pos())
		}
	default: // LSLV, LSRV, ASRV, RORV: by rm modulo the width, as x86's CL
		op := [...]shiftOp{8: shShl, 9: shShr, 10: shSar, 11: shRor}[s.dp2]
		a.shiftRCL(s.sf, op, rax)
	}
	b.set(s.rd, false, s.sf, rax)
}

// dp3 emits the multiplies.
func (b *xbuilder) dp3(s sem) {
	a := &b.a
	b.get(rax, s.rn, false)
	b.get(rcx, s.rm, false)
	switch s.dp3 {
	case 0, 1: // MADD, MSUB
		a.imulRR(s.sf, rax, rcx)
	case 2, 3: // SMADDL, SMSUBL
		a.movsx32(rax, rax)
		a.movsx32(rcx, rcx)
		a.imulRR(true, rax, rcx)
	case 10, 11: // UMADDL, UMSUBL
		a.movRR(false, rax, rax)
		a.movRR(false, rcx, rcx)
		a.imulRR(true, rax, rcx)
	case 4: // SMULH
		a.unary(true, unImul, rcx)
		b.set(s.rd, false, true, rdx)
		return
	case 12: // UMULH
		a.unary(true, unMul, rcx)
		b.set(s.rd, false, true, rdx)
		return
	}
	b.get(rcx, s.ra, false)
	switch s.dp3 {
	case 0, 2, 10:
		a.aluRR(s.sf, aluAdd, rcx, rax)
	default:
		a.aluRR(s.sf, aluSub, rcx, rax)
	}
	b.set(s.rd, false, s.sf, rcx)
}

// ---- loads and stores ----------------------------------------------------

// loadStore emits a general-register load or store (and LDAR, STLR;
// x86's loads are all load-acquires):
// the address in rax, the TLB check (the page's host address in rdi),
// the access at rdi + the address's offset in its page, the writeback.
func (b *xbuilder) loadStore(i insn) {
	a := &b.a
	pc := b.insnPC()
	bytes := int64(1) << i.size
	total := bytes
	if i.pair {
		total *= 2
	}
	switch i.mode {
	case modeLiteral:
		a.movImm(rax, pc+uint64(i.off))
	case modeReg:
		b.get(rax, i.rn, true)
		b.get(rcx, i.rm, false)
		extendX86(a, rcx, i.option)
		if i.amount > 0 {
			a.shiftRI(true, shShl, rcx, uint8(i.amount))
		}
		a.aluRR(true, aluAdd, rax, rcx)
	default:
		b.get(rax, i.rn, true)
		if i.mode != modePost && i.imm != 0 {
			addImm64(a, rax, i.imm)
		}
	}
	if i.aligned && i.size > 0 {
		a.testRI(false, rax, int32(bytes-1))
		a.jcc(ccNE)
		k := b.k
		b.later(func(b *xbuilder) { b.stepExit(k) })
	}
	b.tlbCheck(!i.load, total)
	// The data: rdx (and rsi for a pair's second).
	off := memIdx(rdi, r8, 0)
	if i.simd {
		b.vectorData(i, off, int32(bytes))
	} else if i.load {
		if i.pair {
			signed := i.form>>30 == 1 // LDPSW
			b.loadData(rdx, off, i.size, signed, true)
			off2 := off
			off2.disp = int32(bytes)
			b.loadData(rsi, off2, i.size, signed, true)
			if i.rt != 31 {
				b.set(i.rt, false, true, rdx)
			}
			if i.rt2 != 31 {
				b.set(i.rt2, false, true, rsi)
			}
		} else {
			// opc of form: 01 zero-extends, 10 sign-extends to 64 bits,
			// 11 to 32.
			opc := i.form >> 22 & 3
			signed, to64 := opc >= 2, opc == 2
			d := b.result(rdx, i.rt, false)
			b.loadData(d, off, i.size, signed, to64)
			b.setWhole(i.rt, false, d)
		}
	} else if i.aligned {
		// STLR: a store-release, which a later load-acquire (LDAR) of
		// another address must not pass, as x86's store buffer lets a
		// plain store's: XCHG, which locks, orders it before every later
		// access (what Go's atomic stores are on amd64).
		b.get(rdx, i.rt, false)
		a.xchgM(i.size, off, rdx)
	} else {
		b.storeData(off, b.use(rdx, i.rt, false), i.size)
		if i.pair {
			off2 := off
			off2.disp = int32(bytes)
			b.storeData(off2, b.use(rsi, i.rt2, false), i.size)
		}
	}
	switch i.mode {
	case modePre:
		b.set(i.rn, true, true, rax)
	case modePost:
		addImm64(a, rax, i.imm)
		b.set(i.rn, true, true, rax)
	}
}

// vectorData moves the data of a SIMD&FP load or store between the
// guest's memory at off (and off + bytes, a pair's second) and its V
// registers, which stay in struct kw_regs (miscVRegs: r9 holds their
// address): a load writes the register's 16 bytes, its own and zeros
// above, as the architecture's scalar loads do. 16 bytes go through XMM0
// at once, as one access to the other CPUs where the guest's is (aligned,
// whose address has been looked at), the others through rdx.
func (b *xbuilder) vectorData(i insn, off mem, bytes int32) {
	a := &b.a
	a.load(true, r9, memOf(xS, 8*miscVRegs))
	one := func(t uint32, m mem) {
		v := memOf(r9, int32(16*t))
		vhi := memOf(r9, int32(16*t+8))
		if i.load {
			switch bytes {
			case 16:
				if i.aligned {
					a.movdqaLoad(0, m)
				} else {
					a.movdquLoad(0, m)
				}
				a.movdquStore(v, 0)
				return
			case 8:
				a.load(true, rdx, m)
			case 4:
				a.load(false, rdx, m)
			case 2:
				a.loadZX16(rdx, m)
			default:
				a.loadZX8(rdx, m)
			}
			a.store(true, v, rdx)
			a.movImm(rsi, 0)
			a.store(true, vhi, rsi)
			return
		}
		switch bytes {
		case 16:
			a.movdquLoad(0, v)
			if i.aligned {
				a.movdqaStore(m, 0)
			} else {
				a.movdquStore(m, 0)
			}
		case 8:
			a.load(true, rdx, v)
			a.store(true, m, rdx)
		case 4:
			a.load(false, rdx, v)
			a.store(false, m, rdx)
		case 2:
			a.loadZX16(rdx, v)
			a.store16(m, rdx)
		default:
			a.loadZX8(rdx, v)
			a.store8(m, rdx)
		}
	}
	one(i.rt, off)
	if i.pair {
		off.disp += bytes
		one(i.rt2, off)
	}
}

// addImm64 adds v to r (64-bit).
func addImm64(a *xasm, r xreg, v int64) {
	if v >= -1<<31 && v < 1<<31 {
		a.aluRI(true, aluAdd, r, int32(v))
		return
	}
	a.movImm(rcx, uint64(v))
	a.aluRR(true, aluAdd, r, rcx)
}

// loadData loads 1 << size bytes at m into d: zero-extended, or
// sign-extended to 64 bits (to64) or 32.
func (b *xbuilder) loadData(d xreg, m mem, size uint32, signed, to64 bool) {
	a := &b.a
	switch {
	case size == 0 && signed:
		a.loadSX8(to64, d, m)
	case size == 0:
		a.loadZX8(d, m)
	case size == 1 && signed:
		a.loadSX16(to64, d, m)
	case size == 1:
		a.loadZX16(d, m)
	case size == 2 && signed && to64:
		a.loadSX32(d, m)
	case size == 2:
		a.load(false, d, m)
	default:
		a.load(true, d, m)
	}
}

func (b *xbuilder) storeData(m mem, s xreg, size uint32) {
	a := &b.a
	switch size {
	case 0:
		a.store8(m, s)
	case 1:
		a.store16(m, s)
	case 2:
		a.store(false, m, s)
	default:
		a.store(true, m, s)
	}
}

// tlbCheck emits the TLB check of an access of total bytes at rax (a
// store if write) and leaves rdi the host address of its page and r8
// the address's offset in it. The set is indexed by the first byte's
// page, tagged by the last byte's (rdx), the second way looked at out
// of line; a miss of both exits (stubMiss) with the access's site.
//
// While the processor speculates past a mispredicted tag compare, rdi
// is another entry's page: one of the guest's memory, or 0 for an
// emptied entry; the offset keeps the access within it (and the bytes
// after it), never at an address the guest chose.
func (b *xbuilder) tlbCheck(write bool, total int64) {
	a := &b.a
	woff := int32(tlbOffset)
	if write {
		woff += 16
	}
	a.lea(rdx, memOf(rax, int32(total-1)))
	a.shiftRI(true, shShr, rdx, 12)
	a.movRR(true, rsi, rax)
	a.shiftRI(true, shShr, rsi, 12)
	a.aluRI(false, aluAnd, rsi, tlbSets-1)
	a.shiftRI(false, shShl, rsi, 6)
	a.aluRM(true, aluCmp, rdx, memIdx(xS, rsi, woff))
	a.jcc(ccNE)
	at := a.pos()
	b.later(func(b *xbuilder) {
		a := &b.a
		a.aluRM(true, aluCmp, rdx, memIdx(xS, rsi, woff+32))
		a.load(true, rdi, memIdx(xS, rsi, woff+40))
		p := a.jcc(ccE)
		a.patch32(p, at+len(pageLoadBytes(woff)))
		a.leaRIP(rcx, at)
		b.toStub(stubMiss)
	})
	a.load(true, rdi, memIdx(xS, rsi, woff+8))
	b.sites = append(b.sites, uint32(at)<<8|uint32(b.k))
	a.movRR(false, r8, rax)
	a.aluRI(false, aluAnd, r8, 0xfff)
}

// pageLoadBytes is the code of the first way's page load (tlbCheck), so
// that the second way's hit goes on just after it.
func pageLoadBytes(woff int32) []byte {
	var a xasm
	a.load(true, rdi, memIdx(xS, rsi, woff+8))
	return a.b
}

// crc32 emits CRC32B ... CRC32CX (dp2 16-23) of the accumulator rax and
// the value rcx: the value's 8 << size bits folded into the reflected
// CRC a bit at a time, x = x >> 1 ^ (poly if bit 0), 32 at a time for
// CRC32X (kwemu's crcUpdate).
func (b *xbuilder) crc32(s sem) {
	a := &b.a
	poly := uint32(0xedb88320) // CRC-32
	if s.dp2&4 != 0 {
		poly = 0x82f63b78 // CRC-32C
	}
	size := s.dp2 & 3
	steps := func(k int) {
		for range k {
			a.movRR(false, rdx, rax)
			a.aluRI(false, aluAnd, rdx, 1)
			a.unary(false, unNeg, rdx)
			a.aluRI(false, aluAnd, rdx, int32(poly))
			a.shiftRI(false, shShr, rax, 1)
			a.aluRR(false, aluXor, rax, rdx)
		}
	}
	switch size {
	case 0:
		a.movzx8(rcx, rcx)
	case 1:
		a.movzx16(rcx, rcx)
	}
	a.aluRR(false, aluXor, rax, rcx)
	steps(min(8<<size, 32))
	if size == 3 {
		a.shiftRI(true, shShr, rcx, 32)
		a.aluRR(false, aluXor, rax, rcx)
		steps(32)
	}
	b.set(s.rd, false, false, rax)
}
