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
	n     int
	k     int
	// metered: charge an instruction at a time (translateMetered).
	metered bool
	starts  []int // byte position of each instruction's code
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
		return ok
	case opADR, opB, opBCond, opCB, opTB, opBR, opSVC, opNOP:
		return true
	case opMRS:
		return i.sys == sysTPIDR || i.sys == sysNZCV || i.sys == sysConst
	case opMSR:
		return i.sys == sysTPIDR || i.sys == sysNZCV
	case opLoadStore:
		return !i.simd
	}
	return false
}

// x86TranslateUpTo is translateUpTo for an amd64 host.
func x86TranslateUpTo(pc uint64, insns []uint32, start func(pc uint64) bool) translation {
	return x86Translate(pc, insns, false, start)
}

// x86TranslateMetered is translateMetered for an amd64 host.
func x86TranslateMetered(pc uint64, insns []uint32) translation {
	return x86Translate(pc, insns, true, nil)
}

func x86Translate(pc uint64, insns []uint32, metered bool, start func(pc uint64) bool) translation {
	var buf [maxBlock]insn
	ds := buf[:0]
	for _, w := range insns {
		if len(ds) > 0 && start != nil && start(pc+4*uint64(len(ds))) {
			break
		}
		i := decode(w)
		if i.op == opFallback || !x86Translatable(i) {
			break
		}
		ds = append(ds, i)
		if endsBlock(i.op) || len(ds) == maxBlock {
			break
		}
	}
	if len(ds) == 0 {
		return translation{}
	}
	b := &xbuilder{pc: pc, n: len(ds), metered: metered}
	b.prologue()
	ended := false
	b.starts = make([]int, len(ds))
	for k, i := range ds {
		b.k = k
		if k > 0 {
			b.starts[k] = b.a.pos()
			if metered {
				b.meter()
			}
		}
		ended = b.insn(i)
	}
	if !ended {
		b.jumpTo(pc + 4*uint64(len(ds)))
	}
	for len(b.cold) > 0 {
		c := b.cold[0]
		b.cold = b.cold[1:]
		b.a.patch32(c.rel, b.a.pos())
		c.emit(b)
	}
	return translation{code: b.a.b, x86Refs: b.refs, n: len(ds), sites: b.sites, links: b.links, metered: metered}
}

func (b *xbuilder) insnPC() uint64 { return b.pc + 4*uint64(b.k) }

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
func (b *xbuilder) sideExit(taken uint64) {
	if t := int(taken-b.pc) / 4; taken > b.insnPC() && taken < b.pc+4*uint64(b.n) {
		skipped := t - b.k - 1
		if b.metered {
			skipped = 0
		}
		b.later(func(b *xbuilder) {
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
		if rest > 0 {
			b.a.aluRI(true, aluAdd, xBudget, int32(rest))
		}
		b.jumpTo(taken)
	})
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
	switch i.op {
	case opCopy:
		s, _ := decodeSem(i.word)
		b.semInsn(s)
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
		}
	case opLoadStore:
		b.loadStore(i)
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
		if i.cond >= 14 { // AL, NV: always
			a.jmp()
		} else {
			b.condCF(i.cond)
			a.jcc(ccB)
		}
		b.sideExit(taken)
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
		b.sideExit(taken)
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
	default:
		panic(fmt.Sprintf("translate: op %d in an amd64 block", i.op))
	}
	return false
}

var amd64ISA = isa{
	unit:             1,
	translateUpTo:    x86TranslateUpTo,
	translateMetered: x86TranslateMetered,
	verify:           x86Verify,
	patchLink: func(t *translation, at int, x uint32) {
		// MOV ECX, x: its imm32.
		binary.LittleEndian.PutUint32(t.code[at:], x)
	},
}
