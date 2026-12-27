package translate

// The guest's NZCV on an amd64 host. At rest it is a word of the state
// (miscNZCV) in the form x86 gives its flags in, that LAHF and SETO make
// of them and ADD and SAHF put back: N, Z and C where SF, ZF and CF are in
// AH, and V in AL. C is its inverse there, x86's CF of a subtraction being
// the borrow: so a word loaded stands for every condition of the guest's
// as a comparison would (liveCond, flagsSub). Bits other than the word's
// mean nothing.
//
// Within a block they are the host's flags from the instruction that sets
// them on (xbuilder.pending), and go to the state only before something
// that changes the host's, if anything may still read them (flush).
const (
	x86FlagV = 0
	x86FlagC = 8 // clear where C is set
	x86FlagZ = 14
	x86FlagN = 15

	x86FlagBits = 1<<x86FlagN | 1<<x86FlagZ | 1<<x86FlagC | 1<<x86FlagV
)

// The word is NZCV by a multiplication, which moves each of its bits to
// its place: with C's inverted, NZCV is the high 4 of 32 bits of the word
// times flagsToNZCV, and the word x86FlagBits of NZCV (as 4 bits) times
// flagsFromNZCV. No other product's bits carry into those.
const (
	flagsToNZCV   = 1<<(nzcvZ-x86FlagZ) | 1<<(nzcvC-x86FlagC) | 1<<(nzcvV-x86FlagV)
	flagsFromNZCV = 1<<(x86FlagZ-2) | 1<<(x86FlagC-1) | 1<<x86FlagV
)

// x86Flags is the word of NZCV (in bits 28-31), x86NZCV NZCV of a word.
func x86Flags(nzcv uint64) uint64 {
	return (nzcv>>28&15 ^ 1<<1) * flagsFromNZCV & x86FlagBits
}

func x86NZCV(word uint64) uint64 {
	return (word&x86FlagBits)*flagsToNZCV&(15<<28) ^ 1<<nzcvC
}

// Kinds of the x86 flags an operation left.
const (
	flagsAdd   = iota // C = CF
	flagsSub          // C = !CF (x86's borrow)
	flagsLogic        // C = 0, V = 0
)

// setFlags records that the operation just done set the guest's NZCV
// in the x86 flags (kind): stored now in a metered block (whose meters
// change the flags), else when they must be (flush).
func (b *xbuilder) setFlags(kind int) {
	if b.metered {
		b.saveFlags(kind)
		return
	}
	b.pending = kind
}

// flush stores the pending NZCV, if any.
func (b *xbuilder) flush() {
	if b.pending >= 0 {
		b.saveFlags(b.pending)
		b.pending = -1
	}
}

// saveFlags stores the guest's NZCV from the x86 flags (of kind). Uses
// rax, whose low 16 bits are the word then.
func (b *xbuilder) saveFlags(kind int) {
	if kind != flagsSub {
		b.a.cmc()
	}
	b.a.lahf()
	b.a.setcc(ccO, rax)
	b.a.store16(memOf(xS, 8*miscNZCV), rax)
}

// loadFlags puts the word in eax in the x86 flags, of flagsSub's kind.
func (b *xbuilder) loadFlags() {
	b.a.addAL(0x7f) // OF: 1 + 127 is past a signed byte
	b.a.sahf()
}

// constFlags makes the x86 flags those of the constant nzcv (4 bits), of
// flagsSub's kind. Uses rax.
func (b *xbuilder) constFlags(nzcv uint32) {
	b.a.movImm(rax, x86Flags(uint64(nzcv)<<28))
	b.loadFlags()
}

// condFlags sets the guest's flags if its condition c holds to those that
// compare leaves in x86's (of flagsSub's kind), else to nzcv.
func (b *xbuilder) condFlags(c, nzcv uint32, compare func()) {
	a := &b.a
	cc, how := b.cond(c)
	switch how {
	case liveAlways:
		compare()
	case liveNever:
		b.constFlags(nzcv)
	default:
		fails := a.jcc(cc ^ 1)
		compare()
		done := a.jmp()
		a.patch32(fails, a.pos())
		b.constFlags(nzcv)
		a.patch32(done, a.pos())
	}
	b.setFlags(flagsSub)
}

// readFlags leaves the guest's flags in rax as the state has them, the
// word alone, and those pending as they are.
func (b *xbuilder) readFlags() {
	a := &b.a
	if b.pending < 0 {
		a.loadZX16(rax, memOf(xS, 8*miscNZCV))
		return
	}
	if b.pending != flagsSub {
		a.cmc()
		b.pending = flagsSub
	}
	a.lahf()
	a.setcc(ccO, rax)
	a.movzx16(rax, rax)
}

// readNZCV leaves the guest's NZCV as MRS reads it in rax. Uses rcx.
func (b *xbuilder) readNZCV() {
	a := &b.a
	if b.pending >= 0 {
		b.flush()
		a.movzx16(rax, rax) // the word, which flush leaves in ax
	} else {
		a.loadZX16(rax, memOf(xS, 8*miscNZCV))
	}
	a.aluRI(false, aluAnd, rax, x86FlagBits)
	a.movImm(rcx, flagsToNZCV)
	a.imulRR(false, rax, rcx)
	a.aluRI(false, aluAnd, rax, -1<<28)
	a.aluRI(false, aluXor, rax, 1<<nzcvC)
}

// writeNZCV sets the guest's NZCV to bits 28-31 of rax, as MSR does. Uses
// rax and rcx.
func (b *xbuilder) writeNZCV() {
	a := &b.a
	a.shiftRI(false, shShr, rax, 28)
	a.aluRI(false, aluXor, rax, 1<<1)
	a.movImm(rcx, flagsFromNZCV)
	a.imulRR(false, rax, rcx)
	a.aluRI(false, aluAnd, rax, x86FlagBits)
	a.store16(memOf(xS, 8*miscNZCV), rax)
}

// flipC makes the guest's C its inverse.
func (b *xbuilder) flipC() {
	switch b.pending {
	case flagsAdd:
		b.pending = flagsSub
	case flagsSub:
		b.pending = flagsAdd
	case flagsLogic: // C = 1, V = 0: as x86 has them of a subtraction
		b.pending = flagsSub
	default:
		a := &b.a
		a.loadZX16(rax, memOf(xS, 8*miscNZCV))
		a.aluRI(false, aluXor, rax, 1<<x86FlagC)
		a.store16(memOf(xS, 8*miscNZCV), rax)
	}
}

// Ways guest condition c can be had of the x86 flags (liveCond).
const (
	liveCC     = iota // the x86 condition
	liveAlways        // c holds
	liveNever         // c fails
)

// cond makes the x86 flags tell guest condition c (EQ ... NV) of the
// guest's NZCV, and says how. Uses rax.
func (b *xbuilder) cond(c uint32) (xcond, int) {
	kind := b.pending
	switch {
	case kind < 0 && c < 14:
		b.a.loadZX16(rax, memOf(xS, 8*miscNZCV))
		b.loadFlags()
		kind = flagsSub
	case kind == flagsAdd && c>>1 == 4: // HI, LS: CF && !ZF has no x86 condition
		b.a.cmc()
		b.pending, kind = flagsSub, flagsSub
	}
	return liveCond(kind, c)
}

// liveCond is guest condition c of the x86 flags of an operation of kind:
// for a subtraction x86's CF is the borrow, ARM's C its inverse; a logical
// operation leaves C and V 0. Of an addition HI and LS have none (cond).
func liveCond(kind int, c uint32) (xcond, int) {
	if c >= 14 {
		return 0, liveAlways
	}
	cc := [7]xcond{ccE, ccAE, ccS, ccO, ccA, ccGE, ccG}[c>>1] // sub's, for c even
	switch {
	case kind == flagsAdd && c>>1 == 1:
		cc = ccB // C = CF
	case kind == flagsLogic && (c>>1 == 1 || c>>1 == 3 || c>>1 == 4):
		// HS, VS, HI: never (C = V = 0); LO, VC, LS: always.
		if c&1 == 0 {
			return 0, liveNever
		}
		return 0, liveAlways
	}
	if c&1 == 1 {
		cc ^= 1 // x86's negation of a condition is its low bit
	}
	return cc, liveCC
}

// carryIn sets CF to what ADC (or SBB, sub) takes for the guest's C: C, or
// its inverse. Uses rdx.
func (b *xbuilder) carryIn(sub bool) {
	a := &b.a
	inverse := b.pending == flagsSub // CF is C's inverse
	if b.pending < 0 {
		a.loadZX16(rdx, memOf(xS, 8*miscNZCV))
		a.btRI(rdx, x86FlagC)
		inverse = true
	}
	if inverse != sub {
		a.cmc()
	}
}

// flagsUse is what an instruction does with the flags.
type flagsUse uint8

const (
	flagsOther flagsUse = iota // it may change the host's, or leave the block
	flagsKept                  // it leaves the host's as they are
	flagsRead                  // it reads them as they are pending, before it changes them
	flagsSet                   // it sets the guest's and reads none
	flagsLost                  // it changes the host's only, and stays in the block
)

func flagsUseOf(i insn) flagsUse {
	switch i.op {
	case opNOP, opADR:
		return flagsKept
	case opBCond, opFlipC:
		return flagsRead
	case opMRS:
		if (i.sys == sysNZCV || i.sys == sysFlags) && i.rt != 31 {
			return flagsRead
		}
	case opMSR:
		if i.sys == sysNZCV || i.sys == sysFlags {
			return flagsSet
		}
	case opCopy:
		s, ok := decodeSem(i.word)
		if !ok {
			if v, vec := decodeVec(i.word); vec && v.op == vecFCsel {
				return flagsRead
			}
			if f, fp := decodeFPSem(i.word); fp {
				switch f.op {
				case fpCCmp:
					return flagsRead
				case fpCmp:
					return flagsSet
				}
			}
			return flagsOther
		}
		switch s.op {
		case semCondSel, semCondCmp:
			return flagsRead
		case semAdcSbc:
			if s.setFlags {
				return flagsRead
			}
			return flagsOther
		case semAddSub, semLogic:
			if s.setFlags {
				return flagsSet
			}
			if s.isMove() {
				return flagsKept
			}
		case semMovWide:
			if s.wideOp != 3 { // MOVK masks
				return flagsKept
			}
		}
		return flagsLost
	}
	return flagsOther
}

// isMove says whether s is MOV of a register.
func (s sem) isMove() bool {
	return s.op == semLogic && s.logic == logicOrr && s.rn == 31 && s.opnd == opndShifted && s.amount == 0 && !s.not
}

// flagsDead says whether the guest's flags are set anew by one of ops
// before any may read them.
func flagsDead(ops []insn) bool {
	for _, i := range ops {
		switch flagsUseOf(i) {
		case flagsSet:
			return true
		case flagsOther, flagsRead:
			return false
		}
	}
	return false
}
