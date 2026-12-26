package translate

import (
	"encoding/binary"
	"fmt"
)

// Translation of a block of guest code into x86-64 code, for amd64
// hosts. The block's shape and its exits are those of the arm64
// translator (translate.go): a charge of the budget, the instructions,
// conditional branches leaving out of line with a refund, an end through
// a link slot, the block's start (a loop) or an exit, and the same exit
// reasons and sites, so that CPU.Run treats both alike. What differs:
//
//   - nothing is copied: each instruction is computed with x86
//     instructions (a64sem.go says what an integer one computes);
//   - the guest's registers stay in the state (S-256 + 8*g), r15 holds S
//     and r14 the budget, and every other register is scratch;
//   - the guest's NZCV is in the state in its own format (miscNZCV) at
//     every instruction boundary: an instruction that sets the flags
//     stores them, and one that reads them tests them there.
//
// The registers (xS, xBudget) are those of x86stubs.go and of enter.

const (
	xS      = r15
	xBudget = r14
)

// x86SSE41, x86FMA: the host has ROUNDSD/ROUNDSS, and the FMA
// instructions (host_amd64.go); the floating-point instructions that need
// them are kwemu's elsewhere.
var x86SSE41, x86FMA bool

// x86SSSE3: the host has PSHUFB (host_amd64.go), which the AdvSIMD
// pairwise operations need (x86adv.go).
var x86SSSE3 bool

// x86AES, x86PCLMUL: the host has AES-NI and PCLMULQDQ (host_amd64.go),
// which AESE ... AESIMC and PMULL of 64-bit elements are computed with
// (crypto.go).
var x86AES, x86PCLMUL bool

// x86SHA: the host has the SHA extensions (SHA256RNDS2, SHA256MSG1,
// SHA256MSG2) and the SSSE3 and SSE4.1 shuffles that put the guest's
// words in their order (host_amd64.go), which SHA256H, SHA256H2,
// SHA256SU0 and SHA256SU1 are computed with (crypto.go); elsewhere in
// general registers.
var x86SHA bool

// x86Ref is a JMP or Jcc to a stub: the rel32 at at.
type x86Ref struct {
	at   int
	stub int
}

type xbuilder struct {
	a     xasm
	refs  []x86Ref
	cold  []xcold
	sites []uint32 // byte position << 8 | instruction index
	links []linkRef
	pc    uint64
	g     guestOps
	n     int
	k     int
	// metered: charge an instruction at a time (translateMetered).
	metered bool
	starts  []int // byte position of each instruction's code
	// pending: the kind (flagsAdd ...) of the x86 flags that hold the
	// guest's NZCV, which the state does not yet: the last instruction
	// set them and none has changed them since; -1 when the state has
	// NZCV (flush).
	pending int
	// target: the instructions a branch of the block goes to from
	// another place in it, where NZCV is in the state.
	target []bool
}

type xcold struct {
	rel  int // the rel32 to patch to the code
	emit func(b *xbuilder)
}

// x86Translatable says whether the amd64 translator takes instruction i
// (decoded by decode).
func x86Translatable(i insn) bool {
	switch i.op {
	case opCopy:
		_, ok := decodeSem(i.word)
		if !ok {
			_, ok = decodeVec(i.word)
		}
		if !ok {
			_, ok = decodeFPSem(i.word)
		}
		if !ok {
			if s, cr := decodeCrypto(i.word); cr {
				return x86CryptoOK(s)
			}
			if s, adv := decodeAdv(i.word); adv {
				return x86AdvOK(s)
			}
			var s afSem
			s, ok = decodeAdvFP(i.word)
			ok = ok && x86AdvFPOK(s)
		}
		return ok
	case opADR, opB, opBCond, opCB, opTB, opBR, opSVC, opNOP, opBarrier, opStep, opFlipC, opUpper, opUpperZero:
		return true
	case opMRS, opMSR, opDCZVA:
		return true
	case opLoadStore, opVecStruct:
		return true
	case opExclusive, opCLREX, opAtomic:
		return true
	}
	return false
}

// x86TranslateUpTo is translateUpTo for an amd64 host.
func x86TranslateUpTo(pc uint64, insns []uint32, features uint64, cpus bool, start func(pc uint64) bool) translation {
	return x86Translate(pc, insns, false, features, cpus, start)
}

// x86TranslateMetered is translateMetered for an amd64 host.
func x86TranslateMetered(pc uint64, insns []uint32, features uint64, cpus bool) translation {
	return x86Translate(pc, insns, true, features, cpus, nil)
}

func x86Translate(pc uint64, insns []uint32, metered bool, features uint64, cpus bool, start func(pc uint64) bool) translation {
	var buf [maxBlock]insn
	ds := buf[:0]
	for _, w := range insns {
		if len(ds) > 0 && start != nil && start(pc+4*uint64(len(ds))) {
			break
		}
		i := decode(w)
		if cpus {
			i = forCPUs(i)
		}
		if i.op == opFallback || needs(i)&^features != 0 || !x86Translatable(i) {
			break
		}
		ds = append(ds, i)
		if endsBlock(i.op) || len(ds) == maxBlock {
			break
		}
	}
	return x86Build(pc, guestOps{ops: ds}, metered)
}

// x86Build is build for an amd64 host.
func x86Build(pc uint64, g guestOps, metered bool) translation {
	n := g.n()
	if n == 0 {
		return translation{}
	}
	b := &xbuilder{pc: pc, g: g, n: n, metered: metered, pending: -1}
	b.target = make([]bool, n)
	for k := range n {
		for _, i := range g.of(k) {
			switch i.op {
			case opBCond, opCB, opTB:
				if t, ok := g.indexOf(pc, g.pcOf(pc, k)+uint64(i.off)); ok && t > k {
					b.target[t] = true
				}
			}
		}
	}
	b.prologue()
	for _, i := range g.ops {
		if fpEnvWord(i.word) {
			b.fpLoad()
			break
		}
	}
	ended := false
	b.starts = make([]int, n)
	for k := range n {
		b.k = k
		if k > 0 {
			if b.target[k] {
				b.flush()
			}
			b.starts[k] = b.a.pos()
			if metered {
				b.meter()
			}
		}
		for _, i := range g.of(k) {
			ended = b.insn(i)
		}
	}
	if !ended {
		b.flush()
		b.jumpTo(g.pcOf(pc, n))
	}
	b.pending = -1 // cold code saves what its branch had (sideExit)
	for len(b.cold) > 0 {
		c := b.cold[0]
		b.cold = b.cold[1:]
		b.a.patch32(c.rel, b.a.pos())
		c.emit(b)
	}
	return translation{code: b.a.b, x86Refs: b.refs, n: n, sites: b.sites, links: b.links, metered: metered, marks: g.marks}
}

func (b *xbuilder) insnPC() uint64 { return b.g.pcOf(b.pc, b.k) }

// later records the rel32 just emitted (of a Jcc or JMP), to code
// emitted after the body.
func (b *xbuilder) later(emit func(b *xbuilder)) {
	b.cold = append(b.cold, xcold{rel: b.a.pos() - 4, emit: emit})
}

func (b *xbuilder) toStub(stub int) {
	p := b.a.jmp()
	b.refs = append(b.refs, x86Ref{at: p, stub: stub})
}

// exit returns to Go with reason, at the guest pc.
func (b *xbuilder) exit(reason uint32, pc uint64) {
	b.a.movImm(rcx, pc)
	b.a.movImm(rax, uint64(reason))
	b.toStub(stubExit)
}

// irqTest leaves ZF clear if the interrupt word is set.
func (b *xbuilder) irqTest() {
	b.a.load(true, rax, memOf(xS, 8*miscIRQ))
	b.a.load(false, rax, memOf(rax, 0))
	b.a.testRR(false, rax, rax)
}

// jumpTo continues at the guest pc, as the arm64 translator's jumpTo.
func (b *xbuilder) jumpTo(pc uint64) {
	if pc == b.pc {
		b.loopBack()
		return
	}
	if pc < b.pc || pc>>12 != b.pc>>12 {
		b.irqTest()
		b.a.jcc(ccNE)
		b.later(func(b *xbuilder) {
			b.a.movImm(rcx, pc)
			b.toStub(stubDispatch)
		})
	}
	// The slot, until linkSlots numbers it: the block's own k-th. MOV
	// ECX, imm32 (at its imm32); JMP [r15 + rcx*8].
	x := linkIndex(uint32(len(b.links)))
	b.a.byte1(0xb9)
	b.links = append(b.links, linkRef{at: b.a.pos(), pc: pc})
	b.a.imm32(int32(x))
	b.a.jmpM(mem{base: xS, index: rcx, scale: 8})
}

// sideExit makes the Jcc just emitted leave the block for taken, as the
// arm64 translator's sideExit.
func (b *xbuilder) sideExit(taken uint64, out []insn) {
	kind := b.pending // the flags to save on the way out
	k := b.k
	before := func(b *xbuilder) {
		b.k, b.pending = k, kind
		for _, i := range out {
			b.insn(i)
		}
		b.flush()
	}
	if t, ok := b.g.indexOf(b.pc, taken); ok && t > k {
		skipped := t - b.k - 1
		if b.metered {
			skipped = 0
		}
		b.later(func(b *xbuilder) {
			before(b)
			if skipped > 0 {
				b.a.aluRI(true, aluAdd, xBudget, int32(skipped))
			}
			p := b.a.jmp()
			b.a.patch32(p, b.starts[t])
		})
		return
	}
	rest := b.n - b.k - 1
	if b.metered {
		rest = 0
	}
	b.later(func(b *xbuilder) {
		before(b)
		if rest > 0 {
			b.a.aluRI(true, aluAdd, xBudget, int32(rest))
		}
		b.jumpTo(taken)
	})
}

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

// Ways guest condition c can be had of pending flags (liveCond).
const (
	liveCC     = iota // the x86 condition
	liveAlways        // c holds
	liveNever         // c fails
	liveNone          // no x86 condition is c
)

// liveCond is guest condition c (EQ ... NV) of the x86 flags of an
// operation of kind: for a subtraction x86's CF is the borrow, ARM's C
// its inverse; a logical operation leaves C and V 0.
func liveCond(kind int, c uint32) (xcond, int) {
	if c >= 14 {
		return 0, liveAlways
	}
	base := [7]xcond{ccE, ccAE, ccS, ccO, ccA, ccGE, ccG}[c>>1] // sub's, for c even
	switch kind {
	case flagsAdd:
		switch c >> 1 {
		case 1:
			base = ccB // C = CF
		case 4:
			return 0, liveNone // HI, LS: CF && !ZF has no x86 condition
		}
	case flagsLogic:
		switch c >> 1 {
		case 1, 3, 4: // HS, VS, HI: never (C = V = 0); LO, VC, LS: always
			if c&1 == 0 {
				return 0, liveNever
			}
			return 0, liveAlways
		}
	}
	if c&1 == 1 {
		base ^= 1 // x86's negation of a condition is its low bit
	}
	return base, liveCC
}

// liveConsumer says whether instruction i reads pending flags as they
// are (B.cond, and the conditional selects that change no flags), so
// that they need not be stored first.
func (b *xbuilder) liveConsumer(i insn) bool {
	if b.pending < 0 {
		return false
	}
	var c uint32
	switch i.op {
	case opBCond:
		c = i.cond
	case opCopy:
		s, ok := decodeSem(i.word)
		if !ok || s.op != semCondSel || s.csOp == 3 { // CSNEG's NEG changes the flags
			return false
		}
		c = s.cond
	default:
		return false
	}
	_, how := liveCond(b.pending, c)
	return how != liveNone
}

// loopBack branches to the block's start, or exits through stubLoopIRQ
// if the interrupt word is set.
func (b *xbuilder) loopBack() {
	b.irqTest()
	p := b.a.jcc(ccE)
	b.a.patch32(p, 0)
	b.blockExit(stubLoopIRQ)
}

// stepExit exits through stubStep for Go to run instruction k: rcx is
// the exit's own address, a site of k.
func (b *xbuilder) stepExit(k int) {
	at := b.a.pos()
	b.sites = append(b.sites, uint32(at)<<8|uint32(k))
	b.a.leaRIP(rcx, at)
	b.toStub(stubStep)
}

// blockExit exits through stub with the block's host address in rcx.
func (b *xbuilder) blockExit(stub int) {
	b.a.leaRIP(rcx, 0)
	b.toStub(stub)
}

func (b *xbuilder) prologue() {
	if b.metered {
		b.meter()
		return
	}
	b.a.aluRI(true, aluSub, xBudget, int32(b.n))
	b.a.jcc(ccS)
	b.later(func(b *xbuilder) { b.blockExit(stubBudget) })
}

// unretired is the arm64 translator's unretired.
func (b *xbuilder) unretired() int {
	if b.metered {
		return 1
	}
	return b.n - b.k
}

// meter charges instruction k of a metered block: an exit through
// stubBudget with its own address (a site of instruction k) when the
// budget went negative.
func (b *xbuilder) meter() {
	at := b.a.pos()
	b.sites = append(b.sites, uint32(at)<<8|uint32(b.k))
	b.a.aluRI(true, aluSub, xBudget, 1)
	b.a.jcc(ccS)
	b.later(func(b *xbuilder) {
		b.a.leaRIP(rcx, at)
		b.toStub(stubBudget)
	})
}

// ---- guest registers ---------------------------------------------------

func gmem(g uint32) mem { return memOf(xS, int32(slot(g))) }

// get puts guest register g in r: 31 is SP if sp, else XZR. A 32-bit
// operand is its low half (the rest is not looked at).
func (b *xbuilder) get(r xreg, g uint32, sp bool) {
	if g == 31 && !sp {
		b.a.movImmKeepFlags(r, 0)
		return
	}
	b.a.load(true, r, gmem(g))
}

// set writes r to guest register g (31: SP if sp, else nothing). A
// 32-bit result is zero-extended (sf false): r's high half is cleared
// first.
func (b *xbuilder) set(g uint32, sp, sf bool, r xreg) {
	if g == 31 && !sp {
		return
	}
	if !sf {
		b.a.movRR(false, r, r)
	}
	b.a.store(true, gmem(g), r)
}

// ---- flags -------------------------------------------------------------

// Kinds of the x86 flags an operation left, for saveFlags.
const (
	flagsAdd   = iota // C = CF
	flagsSub          // C = !CF (x86's borrow)
	flagsLogic        // C = 0, V = 0
)

// saveFlags stores the guest's NZCV from the x86 flags of the operation
// just done (kind), in its format: N 31, Z 30, C 29, V 28. Every flag is
// taken before anything changes them. Uses rax, rcx, rdx, r8.
func (b *xbuilder) saveFlags(kind int) {
	a := &b.a
	for _, r := range []xreg{rax, rcx, rdx, r8} {
		a.movImmKeepFlags(r, 0)
	}
	a.setcc(ccS, rax) // N
	a.setcc(ccE, rcx) // Z
	if kind != flagsLogic {
		if kind == flagsAdd {
			a.setcc(ccB, rdx)
		} else {
			a.setcc(ccAE, rdx)
		}
		a.setcc(ccO, r8) // V
	}
	a.shiftRI(false, shShl, rax, 3)
	a.shiftRI(false, shShl, rcx, 2)
	a.shiftRI(false, shShl, rdx, 1)
	a.aluRR(false, aluOr, rax, rcx)
	a.aluRR(false, aluOr, rax, rdx)
	a.aluRR(false, aluOr, rax, r8)
	a.shiftRI(false, shShl, rax, 28)
	a.store(true, memOf(xS, 8*miscNZCV), rax)
}

// condTable[c] has bit nzcv set where condition c holds for flags nzcv
// (N 8, Z 4, C 2, V 1).
var condTable = func() (t [16]uint16) {
	for c := range uint32(16) {
		for f := range uint32(16) {
			n, z, cf, v := f&8 != 0, f&4 != 0, f&2 != 0, f&1 != 0
			var r bool
			switch c >> 1 {
			case 0:
				r = z
			case 1:
				r = cf
			case 2:
				r = n
			case 3:
				r = v
			case 4:
				r = cf && !z
			case 5:
				r = n == v
			case 6:
				r = n == v && !z
			case 7:
				r = true
			}
			if c&1 == 1 && c != 15 {
				r = !r
			}
			if r {
				t[c] |= 1 << f
			}
		}
	}
	return t
}()

// condCF leaves CF set if guest condition c holds for the guest's NZCV.
// Uses rax and rdx.
func (b *xbuilder) condCF(c uint32) {
	a := &b.a
	a.load(false, rax, memOf(xS, 8*miscNZCV))
	a.shiftRI(false, shShr, rax, 28)
	a.movImmKeepFlags(rdx, uint64(condTable[c]))
	// BT edx, eax: CF = bit eax of edx.
	a.opRR(false, []byte{0x0f, 0xa3}, rax, rdx)
}

// ---- instructions ------------------------------------------------------

// insn translates one instruction and says whether it ended the block.
func (b *xbuilder) insn(i insn) bool {
	a := &b.a
	if i.op == opFlipC && (b.pending == flagsAdd || b.pending == flagsSub) {
		b.pending = flagsAdd + flagsSub - b.pending // the other's C
		return false
	}
	if !b.liveConsumer(i) {
		b.flush()
	}
	switch i.op {
	case opCopy:
		if s, ok := decodeSem(i.word); ok {
			b.semInsn(s)
		} else if v, ok := decodeVec(i.word); ok {
			b.vecInsn(v)
		} else if f, ok := decodeFPSem(i.word); ok {
			b.fpInsn(f)
		} else if s, ok := decodeCrypto(i.word); ok {
			b.cryptoInsn(s)
		} else if s, ok := decodeAdv(i.word); ok {
			b.advInsn(s)
		} else {
			s, _ := decodeAdvFP(i.word)
			b.afInsn(s)
		}
	case opNOP:
	case opADR:
		if i.rt != 31 {
			v := b.insnPC() + uint64(i.off)
			if i.page {
				v = b.insnPC()&^0xfff + uint64(i.off)
			}
			a.movImm(rax, v)
			b.set(i.rt, false, true, rax)
		}
	case opMRS:
		if i.rt != 31 {
			switch i.sys {
			case sysTPIDR:
				a.load(true, rax, memOf(xS, 8*miscTPIDR))
			case sysNZCV:
				a.load(true, rax, memOf(xS, 8*miscNZCV))
			case sysConst:
				a.movImm(rax, i.constVal)
			case sysFPCR:
				a.load(true, r9, memOf(xS, 8*miscVRegs))
				a.load(false, rax, fpField(i.sys))
			case sysFPSR:
				// struct kw_regs's, and the flags MXCSR gathered since.
				b.callFP(stubFPFlags)
				x86FPSRFlags(a, rax, rcx)
				a.load(true, r9, memOf(xS, 8*miscVRegs))
				a.load(false, rcx, fpField(i.sys))
				a.aluRR(false, aluOr, rax, rcx)
			case sysCounter:
				// As the arm64 translator's (miscCounter).
				a.load(true, rax, memOf(xS, 8*miscCounter))
				a.aluRR(true, aluSub, rax, xBudget)
				a.aluRI(true, aluSub, rax, int32(b.unretired()))
			}
			b.set(i.rt, false, true, rax)
		}
	case opMSR:
		b.get(rax, i.rt, false)
		switch i.sys {
		case sysTPIDR:
			a.store(true, memOf(xS, 8*miscTPIDR), rax)
		case sysNZCV:
			a.aluRI(false, aluAnd, rax, -1<<28) // bits 28-31 (a 32-bit AND clears the rest)
			a.store(true, memOf(xS, 8*miscNZCV), rax)
		case sysFPCR:
			// The flags MXCSR gathered into FPSR, FPCR's bits kwemu keeps
			// (fpcrBits) written, and MXCSR loaded again of it.
			b.callFP(stubFPFlags)
			x86FPSRFlags(a, rax, rcx)
			a.load(true, r9, memOf(xS, 8*miscVRegs))
			a.load(false, rcx, fpField(sysFPSR))
			a.aluRR(false, aluOr, rcx, rax)
			a.store(false, fpField(sysFPSR), rcx)
			b.get(rax, i.rt, false)
			a.aluRI(false, aluAnd, rax, fpcrBits)
			a.store(false, fpField(sysFPCR), rax)
			b.callFP(stubFPLoad)
		case sysFPSR:
			// The bits kwemu keeps (fpsrBits), and MXCSR's flags cleared.
			a.aluRI(false, aluAnd, rax, fpsrBits)
			a.load(true, r9, memOf(xS, 8*miscVRegs))
			a.store(false, fpField(i.sys), rax)
			b.callFP(stubFPSave)
		}
	case opBarrier:
		// A guest's DMB or DSB on several CPUs (forCPUs): x86 orders all
		// but a store before a later load already, which MFENCE adds.
		a.mfence()
	case opLoadStore:
		b.loadStore(i)
	case opVecStruct:
		b.vecStruct(i)
	case opDCZVA:
		b.dcZVA(i)
	case opExclusive:
		b.exclusive(i)
	case opCLREX:
		b.closeMonitor()
	case opAtomic:
		b.atomic(i)
	case opB:
		target := b.insnPC() + uint64(i.off)
		if i.link {
			a.movImm(rax, b.insnPC()+4)
			b.set(30, false, true, rax)
		}
		b.jumpTo(target)
		return true
	case opBCond:
		taken := b.insnPC() + uint64(i.off)
		cc, how := ccB, liveAlways
		switch {
		case b.pending >= 0:
			cc, how = liveCond(b.pending, i.cond)
		case i.cond < 14:
			b.condCF(i.cond)
			how = liveCC
		}
		switch how {
		case liveCC:
			a.jcc(cc)
		case liveAlways:
			a.jmp()
		default: // never taken
			return false
		}
		b.sideExit(taken, i.out)
	case opCB, opTB:
		taken := b.insnPC() + uint64(i.off)
		b.get(rax, i.rt, false)
		if i.op == opCB {
			a.testRR(i.is64, rax, rax)
			if i.nonzero {
				a.jcc(ccNE)
			} else {
				a.jcc(ccE)
			}
		} else {
			a.btRI(rax, uint8(i.bit))
			if i.nonzero {
				a.jcc(ccB)
			} else {
				a.jcc(ccAE)
			}
		}
		b.sideExit(taken, i.out)
	case opBR:
		b.get(rcx, i.rn, false)
		if i.link {
			a.movImm(rax, b.insnPC()+4)
			b.set(30, false, true, rax)
		}
		b.toStub(stubDispatch)
		return true
	case opSVC:
		b.exit(exitSyscall, b.insnPC()+4)
		return true
	case opStep:
		b.get(rax, i.rt, false)
		a.testRR(i.is64, rax, rax)
		if i.nonzero {
			a.jcc(ccNE)
		} else {
			a.jcc(ccE)
		}
		k := b.k
		b.later(func(b *xbuilder) { b.stepExit(k) })
	case opFlipC:
		a.load(true, rax, memOf(xS, 8*miscNZCV))
		a.aluRI(false, aluXor, rax, 1<<nzcvC)
		a.store(true, memOf(xS, 8*miscNZCV), rax)
	case opUpper, opUpperZero:
		a.load(true, r9, memOf(xS, 8*miscVRegs))
		upper := int32(upperOffset-gxVOffset) + 16*int32(i.rn)
		for off := int32(0); off < 16; off += 8 {
			switch {
			case i.op == opUpperZero:
				a.movImm(rax, 0)
				a.store(true, memOf(r9, upper+off), rax)
			case i.load:
				a.load(true, rax, memOf(r9, upper+off))
				a.store(true, memOf(r9, 16*int32(i.rt)+off), rax)
			default:
				a.load(true, rax, memOf(r9, 16*int32(i.rt)+off))
				a.store(true, memOf(r9, upper+off), rax)
			}
		}
	default:
		panic(fmt.Sprintf("translate: op %d in an amd64 block", i.op))
	}
	return false
}

var amd64ISA = isa{
	unit:             1,
	translateUpTo:    x86TranslateUpTo,
	translateMetered: x86TranslateMetered,
	takes:            x86Translatable,
	build:            x86Build,
	verify:           x86VerifyIn,
	patchLink: func(t *translation, at int, x uint32) {
		// MOV ECX, x: its imm32.
		binary.LittleEndian.PutUint32(t.code[at:], x)
	},
}

// exclusive emits LDXR, LDAXR, STXR, STLXR and their pairs as the arm64
// translator does (translate.go, exclusive): against the translator's
// monitor in the state (miscResvAddr, miscResvSize), the access a plain
// one of the same size; an address not aligned to the access's bytes,
// and an LDXP of Rt = Rt2, are Go's (stepExit).
func (b *xbuilder) exclusive(i insn) {
	a := &b.a
	if i.pair && i.load && i.rt == i.rt2 {
		b.stepExit(b.k)
		return
	}
	k := i.size // log2 of the bytes
	plain := insn{op: opLoadStore, load: i.load, size: i.size, form: i.size << 30, mode: modeOffset, rn: i.rn, rt: i.rt}
	if i.pair {
		k++
		plain.pair, plain.rt2, plain.form = true, i.rt2, (i.size&1)<<31 // LDP/STP of W or X
	}
	b.get(rax, i.rn, true)
	if k > 0 {
		a.testRI(false, rax, int32(1)<<k-1)
		a.jcc(ccNE)
		kk := b.k
		b.later(func(b *xbuilder) { b.stepExit(kk) })
	}
	if i.load {
		plain.form |= 1 << 22
		b.loadStore(plain) // rax keeps the address (Rt may be Rn)
		a.store(true, memOf(xS, 8*miscResvAddr), rax)
		a.movImm(rax, 1<<k)
		a.store(true, memOf(xS, 8*miscResvSize), rax)
		return
	}
	// The monitor holds [address, address + 1<<k)?
	a.load(true, rcx, memOf(xS, 8*miscResvAddr))
	a.aluRR(true, aluCmp, rcx, rax)
	other := a.jcc(ccNE)
	a.load(true, rcx, memOf(xS, 8*miscResvSize))
	a.aluRI(true, aluCmp, rcx, int32(1)<<k)
	size := a.jcc(ccNE)
	b.loadStore(plain)
	b.status(i.rm, 0)
	b.closeMonitor()
	done := a.jmp()
	a.patch32(other, a.pos())
	a.patch32(size, a.pos())
	b.status(i.rm, 1)
	b.closeMonitor()
	a.patch32(done, a.pos())
}

// status sets Ws, an exclusive store's status.
func (b *xbuilder) status(s uint32, v uint64) {
	if s == 31 {
		return
	}
	b.a.movImm(rax, v)
	b.set(s, false, true, rax)
}

// closeMonitor closes the exclusive monitor.
func (b *xbuilder) closeMonitor() {
	b.a.movImm(rax, closedMonitor)
	b.a.store(true, memOf(xS, 8*miscResvAddr), rax)
}

// atomic emits an LSE atomic memory operation (LD<op>, SWP) or CAS as
// one atomic access of the host's, so that other CPUs see it whole: the
// address must be aligned to the access's bytes (else Go runs it,
// stepExit), every form needs write permission (the TLB's write half,
// through which the read goes too), and the exclusive monitor stays as
// it is. A locked access orders every access around it, which every
// ordering of these asks for at most. Rs and Rt are read before anything
// is written, so that Rs = Rt works; 31 is XZR in both.
//
// LDADD is LOCK XADD and SWP XCHG. The rest, which x86 has no single
// instruction for, read the old value, make the new one and store it by
// LOCK CMPXCHG if the memory still holds the old value; if another CPU
// wrote it in between, Go runs the instruction (stepExit), as it does a
// misaligned one, rather than the block retrying in a loop.
func (b *xbuilder) atomic(i insn) {
	a := &b.a
	bytes := int64(1) << i.size
	total := bytes
	if i.pair {
		total *= 2
	}
	b.get(rax, i.rn, true)
	if i.size > 0 {
		a.testRI(false, rax, int32(total-1))
		a.jcc(ccNE)
		k := b.k
		b.later(func(b *xbuilder) { b.stepExit(k) })
	}
	b.tlbCheck(true, total)
	at := memIdx(rdi, r8, 0)
	if i.pair {
		b.casp(i, at)
		return
	}
	b.get(rsi, i.rm, false) // Rs
	b.get(r9, i.rt, false)  // Rt
	// truncate leaves the low 1 << size bytes of r, zero- or
	// sign-extended to 64 bits.
	truncate := func(r xreg, signed bool) {
		switch {
		case i.size == 0 && signed:
			a.movsx8(true, r, r)
		case i.size == 0:
			a.movzx8(r, r)
		case i.size == 1 && signed:
			a.movsx16(true, r, r)
		case i.size == 1:
			a.movzx16(r, r)
		case i.size == 2 && signed:
			a.movsx32(r, r)
		case i.size == 2:
			a.movRR(false, r, r)
		}
	}
	if i.cas {
		// If the old value is Rs's, Rt is stored; Rs takes the old value,
		// which rax holds either way (CMPXCHG leaves it where they are
		// equal).
		a.movRR(true, rax, rsi)
		truncate(rax, false)
		a.lockCmpxchg(i.size, at, r9)
		if i.rm != 31 {
			b.set(i.rm, false, true, rax)
		}
		return
	}
	op := bits(i.word, 14, 12)
	if bits(i.word, 15, 15) == 1 {
		op = 8 // SWP
	}
	// The old value in rdx, zero-extended.
	switch op {
	case 0, 8: // LDADD, SWP
		a.movRR(true, rdx, rsi)
		if op == 0 {
			a.lockXadd(i.size, at, rdx)
		} else {
			a.xchgM(i.size, at, rdx)
		}
		truncate(rdx, false)
	default:
		b.loadData(rax, at, i.size, false, true)
		a.movRR(true, rcx, rsi) // the new value
		switch op {
		case 1: // LDCLR
			a.unary(true, unNot, rcx)
			a.aluRR(true, aluAnd, rcx, rax)
		case 2: // LDEOR
			a.aluRR(true, aluXor, rcx, rax)
		case 3: // LDSET
			a.aluRR(true, aluOr, rcx, rax)
		default: // LDSMAX, LDSMIN, LDUMAX, LDUMIN: at the access's width
			signed := op <= 5
			a.movRR(true, r10, rax)
			truncate(r10, signed)
			truncate(rcx, signed)
			a.aluRR(true, aluCmp, r10, rcx)
			var keep xcond // where the old value stays
			switch op {
			case 4:
				keep = ccG
			case 5:
				keep = ccL
			case 6:
				keep = ccA
			default:
				keep = ccB
			}
			a.cmov(true, keep, rcx, r10)
		}
		a.lockCmpxchg(i.size, at, rcx)
		a.jcc(ccNE)
		k := b.k
		b.later(func(b *xbuilder) { b.stepExit(k) })
		a.movRR(true, rdx, rax)
	}
	if i.rt != 31 {
		b.set(i.rt, false, true, rdx)
	}
}

// casp emits CASP at the checked address at: if the memory holds
// Rs:Rs+1 (Rs at the lower address), Rt:Rt+1 is stored; Rs, Rs+1 take
// what it held (31 is XZR). A W pair is one 8-byte LOCK CMPXCHG; an X
// pair the 16-byte one of stubCAS16.
func (b *xbuilder) casp(i insn, at mem) {
	a := &b.a
	if i.size == 2 {
		// rax = Rs | Rs+1 << 32, rcx = Rt | Rt+1 << 32.
		pairOf := func(d xreg, g uint32) {
			b.get(d, g, false)
			b.get(rdx, g+1, false)
			a.movRR(false, d, d)
			a.shiftRI(true, shShl, rdx, 32)
			a.aluRR(true, aluOr, d, rdx)
		}
		pairOf(rcx, i.rt)
		pairOf(rax, i.rm)
		a.lockCmpxchg(3, at, rcx)
		a.movRR(true, rdx, rax)
		a.shiftRI(true, shShr, rdx, 32)
		for k, r := range []xreg{rax, rdx} {
			if g := i.rm + uint32(k); g != 31 {
				b.set(g, false, false, r)
			}
		}
		return
	}
	b.get(rax, i.rm, false)
	b.get(r10, i.rm+1, false)
	b.get(r9, i.rt, false)
	b.get(r11, i.rt+1, false)
	b.callFP(stubCAS16)
	for k, r := range []xreg{rax, rdx} {
		if g := i.rm + uint32(k); g != 31 {
			b.set(g, false, true, r)
		}
	}
}

// fpField is the guest's FPCR or FPSR in struct kw_regs, before its V
// registers (r9 holds their address).
func fpField(r sysReg) mem {
	if r == sysFPCR {
		return memOf(r9, regsFPCR-regsV)
	}
	return memOf(r9, regsFPSR-regsV)
}

// dcZVA emits DC ZVA: zero the 64 bytes at Xt rounded down to 64, which
// lie in one page.
func (b *xbuilder) dcZVA(i insn) {
	a := &b.a
	b.get(rax, i.rt, false)
	a.aluRI(true, aluAnd, rax, -64)
	b.tlbCheck(true, 64)
	a.movImm(rdx, 0)
	for off := int32(0); off < 64; off += 8 {
		a.store(true, memIdx(rdi, r8, off), rdx)
	}
}
