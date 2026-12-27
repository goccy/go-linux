package translate

import (
	"fmt"
	mathbits "math/bits"
)

// Translation of one block of guest code into host code.
//
// A block is guest code at consecutive pcs inside one page: at most
// maxBlock instructions, ending after the first unconditional branch or
// SVC, before the first instruction kwemu has to run, or before a pc
// where a block starts already (translateUpTo). It goes on past its
// conditional branches, as the guest does when they are not taken. Its
// code:
//
//	charge the block's instructions; if that leaves the budget
//	negative: exit (stubBudget, with the block's host address)
//	each instruction, translated; a conditional branch, taken, goes out
//	of line, gives back the charge of the instructions it skips and
//	goes on at its target: in the block if that is a later instruction
//	of it, else as the end does (sideExit)
//	the end: a branch through the jump cache (dispatch, which checks the
//	interrupt word) to the next pc, a branch back to the block's start
//	after a check of the interrupt word (stubLoopIRQ if set), or an exit
//
// Out-of-line code follows the body; what is the same for every block
// is in the stubs. A load or store whose TLB set's first way misses
// looks at the second way out of line; on a miss of that too it exits
// (stubMiss) with the access's host address, which sites maps to the
// instruction. Go then refunds the charge of the instructions the block
// did not retire: all of them for stubBudget, from the access on for a
// TLB miss. Where the budget ends inside a block, its metered
// translation (translateMetered) runs it instead.

const maxBlock = 64

const pageSize = 4096

// Runtime stubs a block branches to.
const (
	stubExit     = iota // x16 = reason, x17 = pc: store the state, return to Go
	stubDispatch        // x17 = pc: continue at its translation, or exit
	stubBudget          // x17 = the block's host address: exitBudget
	stubLoopIRQ         // x17 = the block's host address: exitLoopIRQ
	stubMiss            // x17 = an access's host address: exitMiss
	stubFPLoad          // x17 (amd64: rdx) = return address: the guest's FPCR and FPSR into the host's
	stubStep            // x17 = a site of an instruction for Go to run: exitStep
	stubUnlinked        // x17 = a link slot: dispatch to its pc and link it
	// amd64 only (x86stubs.go), rdx = return address: MXCSR kept in the
	// state with its flags cleared; rounding toward zero; back to the
	// kept one with eax's flags added; and eax = its flags.
	stubFPSave
	stubFPRoundZero
	stubFPDone
	stubFPFlags
	// stubCAS16 (amd64 only, rdx = return address): CASP of X registers,
	// a 16-byte compare-and-swap at rdi + r8 (a checked page's write half
	// and the offset in it) of rax:r10 with r9:r11; rax:rdx take what the
	// memory held.
	stubCAS16
	// stubPageCache: the first of 12 (stubPageCacheOf), x16 = an access's
	// address, x17 = its site, where it goes on with x17 its page, x27
	// = its page cache: the TLB check, and the cache filled.
	stubPageCache
	numStubs = stubPageCache + 12
)

type stubRef struct {
	at   int // word index of the B
	stub int
}

type builder struct {
	a    asm
	refs []stubRef
	// cold holds out-of-line code, emitted after the body: each is called
	// with the word index its branch must reach.
	cold  []coldCode
	sites []uint32 // accesses: word index << 8 | instruction index (positions: isa.unit)
	links []linkRef
	pc    uint64 // the block's first instruction
	g     guestOps
	n     int // its instructions
	k     int // the instruction being translated
	// metered: charge an instruction at a time (translateMetered).
	metered bool
	// starts holds the word index of each instruction's code.
	starts []int
}

type coldCode struct {
	branch int // word index of the branch to patch
	emit   func(b *builder)
}

// translation is the host code of the guest code at a pc: words on an
// arm64 host, code on an amd64 host (x86translate.go). Positions in it
// (sites, links, refs) count words or bytes (isa.unit).
type translation struct {
	words   []uint32 // arm64 host code
	code    []byte   // amd64 host code
	refs    []stubRef
	x86Refs []x86Ref
	n       int      // guest instructions; 0: the first one is kwemu's
	sites   []uint32 // its loads and stores (and meters): position << 8 | instruction index
	links   []linkRef
	// metered: charged an instruction at a time (translateMetered).
	metered bool
	// marks are guestOps.marks.
	marks []uint32
}

// size is the bytes of t's host code.
func (t *translation) size() int {
	if t.code != nil {
		return len(t.code)
	}
	return 4 * len(t.words)
}

// copyCode gives t a copy of its code of its own, to patch.
func (t *translation) copyCode() {
	if t.code != nil {
		t.code = append([]byte(nil), t.code...)
		return
	}
	t.words = append([]uint32(nil), t.words...)
}

// isa is a host instruction set's translator: arm64ISA or amd64ISA
// (host, by the build).
type isa struct {
	unit             int // bytes of a position in a translation
	translateUpTo    func(pc uint64, insns []uint32, features uint64, cpus bool, start func(pc uint64) bool) translation
	translateMetered func(pc uint64, insns []uint32, features uint64, cpus bool) translation
	// takes says whether the translator takes instruction i on this host.
	takes func(i insn) bool
	// build translates g, the code of an x86 guest's block at pc.
	build func(pc uint64, g guestOps, metered bool) translation
	// verify checks a translation whose links may take the slots from
	// lo to hi.
	verify func(pc uint64, t translation, lo, hi int, metered bool) error
	// patchLink writes link index x into the link at position at.
	patchLink func(t *translation, at int, x uint32)
	// flags is the guest's NZCV (in bits 28-31) as this host's code has it
	// in the state (miscNZCV), and nzcv NZCV of that.
	flags func(nzcv uint64) uint64
	nzcv  func(flags uint64) uint64
	// word says where the flags are in what sysFlags reads and writes.
	word flagsWord
}

// flagsWord is the form a host has flags in as a word: the bits of Z, C
// and V. C's holds x86's CF instead with cf, which for an x86 guest's code
// is C's inverse (guestx86_lower.go).
type flagsWord struct {
	z, c, v uint32
	cf      bool
}

var arm64ISA = isa{
	unit:             4,
	translateUpTo:    translateUpTo,
	translateMetered: translateMetered,
	takes:            arm64Takes,
	build:            build,
	verify:           verifyIn,
	flags:            func(nzcv uint64) uint64 { return nzcv },
	nzcv:             func(flags uint64) uint64 { return flags },
	word:             flagsWord{z: nzcvZ, c: nzcvC, v: nzcvV},
	patchLink: func(t *translation, at int, x uint32) {
		// MOVZ x17, #x & 0xffff; MOVK x17, #x >> 16, LSL #16.
		t.words[at] = t.words[at]&^(0xffff<<5) | (x&0xffff)<<5
		t.words[at+1] = t.words[at+1]&^(0xffff<<5) | (x>>16)<<5
	},
}

// linkRef is an exit to a pc other than the block's own start (that is
// loopBack), through a link slot (state.links): the MOVZ and MOVK at word
// at take the slot's index when the block is placed. Its code:
//
//	MOVZ x17, #index & 0xffff; MOVK x17, #index >> 16, LSL #16
//	LDR x16, [x25, x17, LSL #3]; BR x16
//
// (index: linkIndex of the slot)
//
// A slot holds the address of its pc's translation once linked, of the
// unlinked stub before. A link to the block's own page is never undone:
// the blocks of one virtual page translated from one linear page are
// checked, made valid again, and dropped together (cpu.go: lookup,
// dropPage, dropVPage), so a block that runs has live targets. A link to
// another page is undone (CPU.unlinkPages) wherever that page's blocks
// may be stale: its mapping flushed (FlushAll, FlushRange) or a block of
// it dropped (forget). An arena reset drops the slots with the code.
type linkRef struct {
	at int
	pc uint64
}

// translateBlock translates the guest instructions insns, which start
// at pc and stay in one page.
func translateBlock(pc uint64, insns []uint32) translation {
	return translate(pc, insns, false, ISAKwemu, false, nil)
}

// translateUpTo is translateBlock that also ends the block before an
// instruction at whose pc a block starts already (start), and links to
// it: superblocks share their tails rather than copy them.
func translateUpTo(pc uint64, insns []uint32, features uint64, cpus bool, start func(pc uint64) bool) translation {
	return translate(pc, insns, false, features, cpus, start)
}

// translateMetered translates the block at pc as translateBlock does,
// but charged an instruction at a time: each instruction subtracts 1
// from the budget first and exits there (stubBudget, with its meter's
// address) when it went negative. Run runs it where the block does not
// fit the budget left, so that translated code retires exactly the
// budget (KW_EV_BUDGET at exactly 0) where kwemu would otherwise run
// the rest.
func translateMetered(pc uint64, insns []uint32, features uint64, cpus bool) translation {
	return translate(pc, insns, true, features, cpus, nil)
}

// arm64Takes says whether the arm64 translator takes instruction i
// (decoded): all but a CASP of a register pair that is not in its homes
// (a host pair: an even register and the next), which it runs as it is.
func arm64Takes(i insn) bool {
	if i.op != opAtomic || !i.pair {
		return true
	}
	for _, g := range []uint32{i.rm, i.rm + 1, i.rt, i.rt + 1} {
		if g != 31 && home[g] != reg(g) {
			return false
		}
	}
	return true
}

// translate translates the instructions from pc on that it takes: those
// decode takes, of the guest's features enabled, for a guest with one
// CPU or with several (cpus; forCPUs).
func translate(pc uint64, insns []uint32, metered bool, features uint64, cpus bool, start func(pc uint64) bool) translation {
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
		if i.op == opFallback || needs(i)&^features != 0 || !arm64Takes(i) {
			break
		}
		ds = append(ds, i)
		if endsBlock(i.op) || len(ds) == maxBlock {
			break
		}
	}
	return build(pc, guestOps{ops: ds}, metered)
}

// build translates g, the code of the block at pc.
func build(pc uint64, g guestOps, metered bool) translation {
	n := g.n()
	if n == 0 {
		return translation{}
	}
	b := &builder{pc: pc, g: g, n: n, metered: metered}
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
		b.jumpTo(g.pcOf(pc, n))
	}
	for len(b.cold) > 0 {
		c := b.cold[0]
		b.cold = b.cold[1:]
		b.a.patch(c.branch, b.a.pos())
		c.emit(b)
	}
	return translation{words: b.a.w, refs: b.refs, n: n, sites: b.sites, links: b.links, metered: metered, marks: g.marks}
}

// forCPUs is what a guest with several CPUs makes of i (shared.go): its
// barriers are the host's, and Go runs its exclusives, with atomic
// operations, and its ISBs, which take the code other CPUs changed.
func forCPUs(i insn) insn {
	switch {
	case i.op == opNOP && isBarrier(i.word):
		i.op = opBarrier
	case i.op == opNOP && isISB(i.word), i.op == opExclusive, i.op == opCLREX:
		i.op = opFallback
	}
	return i
}

func endsBlock(o op) bool {
	switch o {
	case opB, opBR, opSVC:
		return true
	}
	return false
}

// later records a branch just emitted, to code emitted after the body.
func (b *builder) later(emit func(b *builder)) {
	b.cold = append(b.cold, coldCode{branch: b.a.pos() - 1, emit: emit})
}

func (b *builder) toStub(stub int) {
	b.refs = append(b.refs, stubRef{at: b.a.pos(), stub: stub})
	b.a.b(0)
}

// exit returns to Go with reason, at the guest pc.
func (b *builder) exit(reason uint32, pc uint64) {
	b.a.movConst(t1, pc)
	b.a.movz(t0, reason, 0)
	b.toStub(stubExit)
}

// jumpTo continues at the guest pc: the block's own start (a loop)
// after a check of the interrupt word, any other through a link slot
// (after a check of the interrupt word for a pc below the block's or of
// another page).
func (b *builder) jumpTo(pc uint64) {
	if pc == b.pc {
		b.loopBack()
		return
	}
	if pc < b.pc || pc>>12 != b.pc>>12 {
		// A cycle of linked blocks has a branch back or to another page:
		// there it sees the interrupt word, as dispatch would.
		b.a.ldrImm(3, t0, regS, 8*miscIRQ)
		b.a.ldrImm(2, t0, t0, 0)
		b.a.cbnz(false, t0, 0)
		b.later(func(b *builder) {
			b.a.movConst(t1, pc)
			b.toStub(stubDispatch)
		})
	}
	// The slot, until linkSlots numbers it: the block's own k-th.
	x := linkIndex(uint32(len(b.links)))
	b.links = append(b.links, linkRef{at: b.a.pos(), pc: pc})
	b.a.movz(t1, x&0xffff, 0)
	b.a.movk(t1, x>>16, 1)
	b.a.emit(wLinkLoad)
	b.a.br(t0)
}

// sideExit makes the conditional branch just emitted leave the block for
// taken: a block goes on past its conditional branches (the guest's
// fall-through), and the branch's way out gives back the charge of the
// instructions after it, which did not run.
//
// A taken that is a later instruction of the block is reached within it
// instead: the way there gives back the charge of the instructions it
// skips. (A TLB miss after it is charged right too: Run gives back the
// instructions from the access on, and those skipped were given back
// here.) out is done on the way.
func (b *builder) sideExit(taken uint64, out []insn) {
	k := b.k
	before := func(b *builder) {
		b.k = k
		for _, i := range out {
			b.insn(i)
		}
	}
	if t, ok := b.g.indexOf(b.pc, taken); ok && t > k {
		skipped := t - b.k - 1
		if b.metered {
			skipped = 0 // charged at t's own meter
		}
		b.later(func(b *builder) {
			if skipped > 0 {
				b.a.addImm(regBudget, regBudget, uint64(skipped))
			}
			before(b)
			b.a.b(b.starts[t] - b.a.pos())
		})
		return
	}
	rest := b.n - b.k - 1
	if b.metered {
		rest = 0
	}
	b.later(func(b *builder) {
		if rest > 0 {
			b.a.addImm(regBudget, regBudget, uint64(rest))
		}
		before(b)
		b.jumpTo(taken)
	})
}

// loopBack branches to the block's start, or exits through stubLoopIRQ
// if the interrupt word is set.
func (b *builder) loopBack() {
	b.a.ldrImm(3, t0, regS, 8*miscIRQ)
	b.a.ldrImm(2, t0, t0, 0)
	b.a.cbnz(false, t0, 2)
	b.a.b(-b.a.pos())
	b.blockExit(stubLoopIRQ)
}

// stepExit exits through stubStep for Go to run instruction k: x17 is
// the exit's own address, a site of k, as a TLB miss's is its access's;
// Run gives back the charge from k on.
func (b *builder) stepExit(k int) {
	at := b.a.pos()
	b.sites = append(b.sites, uint32(at)<<8|uint32(k))
	b.a.adr(t1, 0)
	b.toStub(stubStep)
}

// blockExit exits through stub with the block's host address in x17.
func (b *builder) blockExit(stub int) {
	b.a.adr(t1, -b.a.pos())
	b.toStub(stub)
}

func (b *builder) prologue() {
	if b.metered {
		b.meter()
		return
	}
	b.a.subImm(regBudget, regBudget, uint64(b.n))
	b.a.tbnz(regBudget, 63, 0)
	b.later(func(b *builder) { b.blockExit(stubBudget) })
}

// unretired is how many instructions the budget was charged for that
// have not retired at the current instruction: it and those after it in
// the block (the block charged them all; a branch within the block
// gives back those it skips), or the current one alone in a metered
// block, whose meter charged it.
func (b *builder) unretired() int {
	if b.metered {
		return 1
	}
	return b.n - b.k
}

// meter charges instruction k of a metered block: an exit through
// stubBudget with its own address (a site of instruction k) when the
// budget went negative.
func (b *builder) meter() {
	at := b.a.pos()
	b.sites = append(b.sites, uint32(at)<<8|uint32(b.k))
	b.a.subImm(regBudget, regBudget, 1)
	b.a.tbnz(regBudget, 63, 0)
	b.later(func(b *builder) {
		b.a.adr(t1, at-b.a.pos())
		b.toStub(stubBudget)
	})
}

// fpLoad has the guest's FPCR and FPSR in the host's from here on: a
// block runs an instruction that depends on them (fpEnvWord) only after
// this. They stay until the exit stub puts the host's back.
func (b *builder) fpLoad() {
	b.a.ldrImm(3, t0, regS, 8*miscFPState)
	b.a.cbz(true, t0, 0)
	back := b.a.pos()
	b.later(func(b *builder) {
		b.a.adr(t1, back-b.a.pos())
		b.toStub(stubFPLoad)
	})
}

// insnPC is the guest address of the instruction being translated.
func (b *builder) insnPC() uint64 { return b.g.pcOf(b.pc, b.k) }

// load puts guest register g (0-30, or guestSP) in a host register:
// its home, or scratch s loaded from the state.
func (b *builder) load(g uint32, s reg) reg {
	if h := home[g]; h != noHome {
		return h
	}
	b.a.ldur(s, regS, slot(g))
	return s
}

// dest is the host register an instruction writes guest register g
// through: its home, or scratch s (stored with store afterwards).
func dest(g uint32, s reg) reg {
	if h := home[g]; h != noHome {
		return h
	}
	return s
}

// store writes s back to guest register g if g has no home.
func (b *builder) store(g uint32, s reg) {
	if home[g] == noHome {
		b.a.stur(s, regS, slot(g))
	}
}

// setReg sets guest register g (not 31) to the host register r.
func (b *builder) setReg(g uint32, r reg) {
	if h := home[g]; h != noHome {
		if h != r {
			b.a.movReg(h, r)
		}
		return
	}
	b.a.stur(r, regS, slot(g))
}

// insn translates one instruction and says whether it ended the block.
func (b *builder) insn(i insn) bool {
	switch i.op {
	case opCopy:
		b.copyInsn(i)
	case opNOP:
	case opBarrier:
		b.a.dmbISH()
	case opADR:
		if i.rt != 31 {
			v := b.insnPC() + uint64(i.off)
			if i.page {
				v = b.insnPC()&^0xfff + uint64(i.off)
			}
			r := dest(i.rt, t0)
			b.a.movConst(r, v)
			b.store(i.rt, r)
		}
	case opMRS:
		if i.rt != 31 {
			r := dest(i.rt, t0)
			switch i.sys {
			case sysTPIDR:
				b.a.ldrImm(3, r, regS, 8*miscTPIDR)
			case sysNZCV, sysFlags:
				b.a.mrsNZCV(r)
			case sysConst:
				b.a.movConst(r, i.constVal)
			case sysFPCR:
				b.a.mrsFPCR(r) // the guest's while translated code runs
			case sysFPSR:
				b.a.mrsFPSR(r)
			case sysCounter:
				b.a.ldrImm(3, r, regS, 8*miscCounter)
				b.a.subReg(r, r, regBudget)
				b.a.subImm(r, r, uint64(b.unretired()))
			}
			b.store(i.rt, r)
		}
	case opMSR:
		r := zr
		if i.rt != 31 {
			r = b.load(i.rt, t0)
		}
		switch i.sys {
		case sysTPIDR:
			b.a.strImm(3, r, regS, 8*miscTPIDR)
		case sysNZCV, sysFlags:
			b.a.msrNZCV(r)
		case sysFPCR, sysFPSR:
			// The bits kwemu keeps (its FPCR_MASK, FPSR_MASK); FPCR's
			// others (trap enables, later features) never reach the host.
			if i.sys == sysFPCR {
				b.a.andW(t2, r, fpcrBits)
				b.a.msrFPCR(t2)
			} else {
				b.a.movz(t3, fpsrBits&0xffff, 0)
				b.a.movk(t3, fpsrBits>>16, 1)
				b.a.andRegW(t2, r, t3)
				b.a.msrFPSR(t2)
			}
		}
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
			b.a.movConst(home[30], b.insnPC()+4)
		}
		b.jumpTo(target)
		return true
	case opBCond:
		taken := b.insnPC() + uint64(i.off)
		b.a.bcond(i.cond, 0)
		b.sideExit(taken, i.out)
	case opCB, opTB:
		taken := b.insnPC() + uint64(i.off)
		r := zr
		if i.rt != 31 {
			r = b.load(i.rt, t2)
		}
		switch {
		case i.op == opCB && i.nonzero:
			b.a.cbnz(i.is64, r, 0)
		case i.op == opCB:
			b.a.cbz(i.is64, r, 0)
		case i.nonzero:
			b.a.tbnz(r, i.bit, 0)
		default:
			b.a.tbz(r, i.bit, 0)
		}
		b.sideExit(taken, i.out)
	case opBR:
		if i.rn == 31 {
			b.a.movz(t1, 0, 0)
		} else if h := home[i.rn]; h != noHome {
			b.a.movReg(t1, h)
		} else {
			b.a.ldur(t1, regS, slot(i.rn))
		}
		if i.link {
			b.a.movConst(home[30], b.insnPC()+4)
		}
		b.toStub(stubDispatch)
		return true
	case opSVC:
		b.exit(exitSyscall, b.insnPC()+4)
		return true
	case opStep:
		r := b.load(i.rt, t2)
		if i.nonzero {
			b.a.cbnz(i.is64, r, 0)
		} else {
			b.a.cbz(i.is64, r, 0)
		}
		k := b.k
		b.later(func(b *builder) { b.stepExit(k) })
	case opFlipC:
		if hostFlagM {
			b.a.emit(wFlipC)
			break
		}
		b.a.mrsNZCV(t0)
		b.a.eorBit(t0, t0, nzcvC)
		b.a.msrNZCV(t0)
	case opUpper, opUpperZero:
		b.a.emit(wUpperBase)
		switch {
		case i.op == opUpperZero:
			b.a.stpX(zr, zr, t0, upperPage+16*int64(i.rn))
		case i.load:
			b.a.emit(wUpperLoad | (upperPage/16+i.rn)<<10 | i.rt)
		default:
			b.a.emit(wUpperStore | (upperPage/16+i.rn)<<10 | i.rt)
		}
	default:
		panic(fmt.Sprintf("translate: op %d in a block", i.op))
	}
	return false
}

// opUpper's code: x16 = the page of the state gxVecs.upper is in, and LDR
// or STR Qt of [x16, #upperPage + 16*n].
const (
	upperPage   = upperOffset & 0xfff
	wUpperBase  = 0x91400000 | upperOffset>>12<<10 | uint32(regS)<<5 | uint32(t0) // ADD x16, x25, #upperOffset&^0xfff
	wUpperLoad  = 0x3dc00000 | uint32(t0)<<5
	wUpperStore = 0x3d800000 | uint32(t0)<<5
)

// wFlipC is CFINV (FEAT_FlagM).
const wFlipC = 0xd500401f

// fpcrBits and fpsrBits are the bits of FPCR and FPSR kwemu keeps
// (ARMv8.0's, with no trap enables): AHP, DN, FZ, RMode; QC, IDC and the
// cumulative exception flags.
const (
	fpcrBits = 1<<26 | 1<<25 | 1<<24 | 3<<22
	fpsrBits = 1<<27 | 1<<7 | 0x1f
)

// copyInsn emits a data-processing instruction as it is, with each
// register field pointing at the register's home or at a scratch
// register that holds it.
func (b *builder) copyInsn(i insn) {
	w := i.word
	scratch := [...]reg{t0, t1, t2, t3}
	// Guest registers without a home: the scratch register of each, and
	// whether any field reads or writes it.
	var sc [32]reg
	var reads, writes [32]bool
	var order []uint32
	guest := func(f field) (uint32, bool) {
		g := w >> f.shift & 31
		return g, g != 31 || f.sp // 31 without sp is XZR
	}
	for _, f := range i.fields {
		g, ok := guest(f)
		if !ok || home[g] != noHome {
			continue
		}
		if !reads[g] && !writes[g] {
			sc[g] = scratch[len(order)]
			order = append(order, g)
		}
		reads[g] = reads[g] || f.read
		writes[g] = writes[g] || f.write
	}
	for _, g := range order {
		if reads[g] {
			b.a.ldur(sc[g], regS, slot(g))
		}
	}
	for _, f := range i.fields {
		g, ok := guest(f)
		if !ok {
			continue
		}
		h := home[g]
		if h == noHome {
			h = sc[g]
		}
		w = w&^(31<<f.shift) | uint32(h)<<f.shift
	}
	b.a.emit(w)
	for _, g := range order {
		if writes[g] {
			b.a.stur(sc[g], regS, slot(g))
		}
	}
}

// loadStore emits a general-register load or store: the address, the
// TLB check, the access through the host address, and the writeback.
func (b *builder) loadStore(i insn) {
	pc := b.insnPC()
	bytes := int64(1) << i.size
	total := bytes
	if i.pair {
		total *= 2
	}
	// t0 = the address of the first byte.
	switch i.mode {
	case modeLiteral:
		b.a.movConst(t0, pc+uint64(i.off))
	case modeReg:
		base := b.load(i.rn, t3)
		idx := zr
		if i.rm != 31 {
			idx = b.load(i.rm, t2)
		}
		// ADD Xd, Xn, Rm, <extend> #amount
		b.a.emit(0x8b200000 | uint32(idx)<<16 | i.option<<13 | i.amount<<10 | uint32(base)<<5 | uint32(t0))
	default:
		base := b.load(i.rn, t3)
		if i.mode == modePost {
			b.addConst(t0, base, 0)
		} else {
			b.addConst(t0, base, i.imm)
		}
	}
	if i.aligned && i.size > 0 {
		b.a.andLowBits(t2, t0, i.size)
		b.a.cbnz(true, t2, 0)
		k := b.k
		b.later(func(b *builder) { b.stepExit(k) })
	}
	// An offset that is no multiple of the bytes (a pair at a register's
	// offset, an unaligned field) would fail the cache's alignment every
	// time: the TLB checks it. (A post-index access is at the register's
	// own address.)
	slots := &pageCacheSlot
	if b.g.marks != nil {
		slots = &gxPageCacheSlot
	}
	if s := slots[i.rn]; s >= 0 && i.mode != modeLiteral && total&(total-1) == 0 && (i.mode == modeReg || i.mode == modePost || i.imm%total == 0) {
		b.pageCache(int(s), !i.load, total)
	} else {
		b.tlbCheck(!i.load, total)
	}
	// The access: t1 is the host address of t0's page.
	if i.pair {
		r1, r2 := b.dataRegs(i, t2, t3)
		b.a.insertPageOffset(t1, t0)
		// opc V 101 0 010 L imm7=0 Rt2 Rn Rt
		b.a.emit(i.form | 0x29000000 | uint32(r2)<<10 | uint32(t1)<<5 | uint32(r1))
		if i.load && !i.simd {
			if i.rt != 31 {
				b.store(i.rt, r1)
			}
			if i.rt2 != 31 {
				b.store(i.rt2, r2)
			}
		}
	} else if i.aligned && !i.simd {
		// LDAR, STLR: the host's own, at the host address (t1 with t0's
		// offset in its page), for their ordering, which a guest with
		// several CPUs sees (a store-release that a later load-acquire
		// must not pass, and the accesses around each).
		b.a.insertPageOffset(t1, t0)
		r1, _ := b.dataRegs(i, t3, t3)
		w := uint32(0x089ffc00) // STLR: size 001000 1 0 0 11111 1 11111 Rn Rt
		if i.load {
			w = 0x08dffc00 // LDAR
		}
		b.a.emit(w | i.size<<30 | uint32(t1)<<5 | uint32(r1))
		if i.load && i.rt != 31 {
			b.store(i.rt, r1)
		}
	} else {
		// The offset in the page apart (it depends on t0 only, so the
		// access waits for no more than the page): t2.
		b.a.pageOffset(t2, t0)
		r1, _ := b.dataRegs(i, t3, t3)
		// size 111 V 00 opc 1 Rm 011 0 10 Rn Rt
		b.a.emit(i.form | 0x38206800 | uint32(t2)<<16 | uint32(t1)<<5 | uint32(r1))
		if i.load && !i.simd && i.rt != 31 {
			b.store(i.rt, r1)
		}
	}
	// Writeback.
	switch i.mode {
	case modePre:
		b.setReg(i.rn, t0)
	case modePost:
		b.addConst(t0, t0, i.imm)
		b.setReg(i.rn, t0)
	}
}

// tlbCheck emits the TLB check of an access of total bytes at t0 (a
// store if write) and leaves the entry's page in t1: the host address of
// t0's page, which the access adds t0's offset in its page to. The entry
// is indexed by the first byte's page (tlbIndex) and tagged with the
// last byte's (t2). A miss of the first way looks at the second, out of
// line, and goes back to the access or exits (stubMiss) with the
// access's host address.
//
// While the processor speculates past a mispredicted tag check, t1 is
// another entry's page: one of the guest's memory, or 0 for an emptied
// entry; the offset keeps the access within that page (and the bytes
// after it), never at an address the guest chose.
func (b *builder) tlbCheck(write bool, total int64) {
	woff := int64(tlbOffset)
	if write {
		woff += 16
	}
	b.a.addImm(t2, t0, uint64(total-1))
	b.a.tlbIndexCode()
	b.a.addReg(t1, regS, t1, 6)
	b.a.ldpX(t3, t1, t1, woff)
	b.a.eorLSR(t3, t3, t2, 12)
	b.a.cbnz(true, t3, 0)
	access := b.a.pos()
	b.sites = append(b.sites, uint32(access)<<8|uint32(b.k))
	b.later(func(b *builder) {
		// The set's address is gone (x17 holds the first way's page):
		// again, and the second way 32 bytes on.
		b.a.tlbIndexCode()
		b.a.addReg(t1, regS, t1, 6)
		b.a.ldpX(t3, t1, t1, woff+32)
		b.a.eorLSR(t3, t3, t2, 12)
		b.a.cbz(true, t3, access-b.a.pos())
		b.a.adr(t1, access-b.a.pos())
		b.toStub(stubMiss)
	})
}

// pageCache emits the check of an access of total bytes at t0 (a store
// if write) against page cache s, and leaves t1 the host address of
// t0's page, as tlbCheck does: when t0 is in the cache's page (valid,
// and writable for a store) and aligned to total, so that the access
// stays in the page, the cache's page; else the TLB's, which the cache
// then takes (stubPageCache, which exits on a miss of the TLB).
func (b *builder) pageCache(s int, write bool, total int64) {
	off := int64(pageCacheOffset + 16*s)
	flags := uint64(pageCacheValid)
	if write {
		flags |= pageCacheWritable
	}
	b.a.ldpX(t3, t1, regS, off)
	b.a.orrImm(t2, t0, flags)
	b.a.eorLSR(t3, t3, t2, 0)
	b.a.andImm(t3, t3, ^uint64(0xfff)|flags|uint64(total-1))
	b.a.cbnz(true, t3, 0)
	hit := b.a.pos()
	b.sites = append(b.sites, uint32(hit)<<8|uint32(b.k))
	b.later(func(b *builder) {
		b.a.movz(t3, uint32(s), 0)
		b.a.adr(t1, hit-b.a.pos())
		b.toStub(stubPageCacheOf(write, total))
	})
}

// stubPageCacheOf is the stub that fills a page cache for an access of
// total bytes (a power of two up to 32), a store if write.
func stubPageCacheOf(write bool, total int64) int {
	s := stubPageCache + 2*mathbits.TrailingZeros64(uint64(total))
	if write {
		s++
	}
	return s
}

// exclusive emits LDXR, LDAXR, STXR, STLXR and their pairs (one CPU: the
// acquire and release orderings are plain accesses), against the
// translator's exclusive monitor in the state, as kwemu's one-CPU
// monitor works: a load opens it on its bytes; a store stores (status
// 0) only on a monitor of exactly its bytes, and closes it either way.
// An address not aligned to the access's bytes, and an LDXP of Rt = Rt2
// (an LDP of those is CONSTRAINED UNPREDICTABLE on the host), are run by
// Go (exitStep, CPU.step): the block exits there (stepExit). The access
// itself is a plain load or store of the same size (loadStore), TLB
// checks and all.
func (b *builder) exclusive(i insn) {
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
	b.addConst(t0, b.load(i.rn, t3), 0)
	if k > 0 {
		b.a.andLowBits(t2, t0, k)
		b.a.cbnz(true, t2, 0)
		k := b.k
		b.later(func(b *builder) { b.stepExit(k) })
	}
	if i.load {
		plain.form |= 1 << 22
		b.loadStore(plain)
		b.a.strImm(3, t0, regS, 8*miscResvAddr)
		b.a.movz(t2, 1<<k, 0)
		b.a.strImm(3, t2, regS, 8*miscResvSize)
		return
	}
	// The monitor holds [t0, t0 + 1<<k)?
	b.a.ldrImm(3, t1, regS, 8*miscResvAddr)
	b.a.eorLSR(t1, t1, t0, 0)
	b.a.cbnz(true, t1, 0)
	other := b.a.pos() - 1
	b.a.ldrImm(3, t1, regS, 8*miscResvSize)
	b.a.eorBit(t1, t1, k)
	b.a.cbnz(true, t1, 0)
	size := b.a.pos() - 1
	b.loadStore(plain)
	b.status(i.rm, 0)
	b.closeMonitor()
	b.a.b(0)
	done := b.a.pos() - 1
	b.a.patch(other, b.a.pos())
	b.a.patch(size, b.a.pos())
	b.status(i.rm, 1)
	b.closeMonitor()
	b.a.patch(done, b.a.pos())
}

// atomic emits an LSE atomic memory operation (LD<op>, SWP) or CAS as
// the host's own instruction on the guest's memory, which on one CPU
// does what kwemu does (lse.zig): the address must be aligned to the
// access's bytes (else Go runs it, stepExit: kwemu refuses it), every
// form needs write permission (the TLB's write half), and the exclusive
// monitor stays as it is. Rs and Rt are read before anything is written,
// so that Rs = Rt works as kwemu's; 31 is XZR in both.
func (b *builder) atomic(i insn) {
	b.addConst(t0, b.load(i.rn, t3), 0)
	bits, total := i.size, int64(1)<<i.size
	if i.pair {
		bits, total = bits+1, total*2
	}
	if bits > 0 {
		b.a.andLowBits(t2, t0, bits)
		b.a.cbnz(true, t2, 0)
		k := b.k
		b.later(func(b *builder) { b.stepExit(k) })
	}
	b.tlbCheck(true, total)
	b.a.insertPageOffset(t1, t0)
	if i.pair {
		// CASP of registers in their homes (arm64Takes), as they are.
		b.a.emit(i.word&^(0x1f<<5) | uint32(t1)<<5)
		return
	}
	operand := func(g uint32, s reg, read bool) reg {
		switch {
		case g == 31:
			return zr
		case read:
			return b.load(g, s)
		}
		return dest(g, s)
	}
	rs := operand(i.rm, t2, true)
	rt := operand(i.rt, t3, i.cas)
	b.a.emit(i.word&^(0x1f<<16|0x1f<<5|0x1f) | uint32(rs)<<16 | uint32(t1)<<5 | uint32(rt))
	switch {
	case i.cas && i.rm != 31:
		b.store(i.rm, rs)
	case !i.cas && i.rt != 31:
		b.store(i.rt, rt)
	}
}

// status sets Ws, an exclusive store's status.
func (b *builder) status(s uint32, v uint32) {
	if s == 31 {
		return
	}
	r := dest(s, t2)
	b.a.movz(r, v, 0)
	b.store(s, r)
}

// closeMonitor closes the exclusive monitor.
func (b *builder) closeMonitor() {
	b.a.movn(t1, 0)
	b.a.strImm(3, t1, regS, 8*miscResvAddr)
}

// dcZVA emits DC ZVA: zero the 64 bytes at Xt rounded down to 64.
func (b *builder) dcZVA(i insn) {
	base := zr
	if i.rt != 31 {
		base = b.load(i.rt, t3)
	}
	// AND Xd, Xn, #~63
	b.a.emit(0x927ae400 | uint32(base)<<5 | uint32(t0))
	b.tlbCheck(true, 64)
	b.a.insertPageOffset(t1, t0)
	for off := int64(0); off < 64; off += 16 {
		b.a.stpX(zr, zr, t1, off)
	}
}

// dataRegs gives the host registers of a load's or store's data
// registers: their homes, or s1 and s2 (loaded from the state for a
// store). Register 31 is XZR.
func (b *builder) dataRegs(i insn, s1, s2 reg) (reg, reg) {
	pick := func(g uint32, s reg) reg {
		if i.simd {
			return reg(g) // V registers are the host's
		}
		if g == 31 {
			return zr
		}
		if i.load {
			return dest(g, s)
		}
		return b.load(g, s)
	}
	r1 := pick(i.rt, s1)
	r2 := zr
	if i.pair {
		r2 = pick(i.rt2, s2)
	}
	return r1, r2
}

// addConst emits d = n + v (n is not SP).
func (b *builder) addConst(d, n reg, v int64) {
	switch {
	case v >= 0 && v < 1<<12:
		b.a.addImm(d, n, uint64(v))
	case v < 0 && v > -(1<<12):
		b.a.subImm(d, n, uint64(-v))
	default:
		// Only unsigned offsets reach here (up to 2^15 for 8-byte
		// loads); 0x1000-aligned parts and the rest.
		if v < 0 || v >= 1<<24 {
			panic(fmt.Sprintf("translate: offset %d", v))
		}
		b.a.addImm(d, n, uint64(v)&^0xfff)
		if v&0xfff != 0 {
			b.a.addImm(d, d, uint64(v)&0xfff)
		}
	}
}

// wLinkLoad is a link's load of its slot: LDR x16, [x25, x17, LSL #3].
var wLinkLoad = 0xf8607800 | uint32(t1)<<16 | uint32(regS)<<5 | uint32(t0)
