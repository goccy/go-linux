package translate

import mathbits "math/bits"

// An x86-64 guest's code is translated by way of the translators' own
// instructions (insn): each x86 instruction becomes a few of them, which
// both hosts' translators turn into host code, and their verifiers prove,
// as they do an arm64 guest's. What differs for the translators is only
// that an instruction of the guest is several of theirs (guestOps).
//
// The registers those name (state.go: x0-x15, x19-x23 and x30 are in host
// registers on arm64, the others in the state) hold:
//
//	x0-x15    RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8-R15
//	x19, x20  gxRes, gxArg: what flags are computed from (below)
//	x21-x23   gxT0-gxT2: scratch within an instruction
//	x30       gxT3: scratch, and an operand's address
//	x24, x25  the FS and GS bases
//	x26       the RFLAGS bits that are no arithmetic flags (DF ...)
//	x16, x17  gxG0, gxG1: scratch of the rarer instructions
//
// # Flags
//
// SF, ZF, CF and OF are the host's N, Z, C and V, but for C, which is the
// inverse of CF after a subtraction, as arm64 has it. PF is the parity of
// gxRes's low byte, and AF bit 4 of gxRes ^ gxArg. That is their canonical
// form, in which they are where a block starts, and wherever a path leaves
// one.
//
// Within a block an instruction leaves them in the form that costs it
// least, which the lowering keeps track of (gxFlags): C may be CF itself,
// and the flags of a shift are only its operand and result. They are put
// in the canonical form where something needs it. An instruction whose
// flags the next ones overwrite before anything can see them sets none
// (live). Go sees them wherever the block can exit to it, at any access of
// memory: marks says for each instruction in which form they are as it
// starts, and an instruction exits only before it changed any.
const (
	gxRes = 19
	gxArg = 20
	gxT0  = 21
	gxT1  = 22
	gxT2  = 23
	gxT3  = 30
	gxFSB = 24
	gxGSB = 25
	gxRFL = 26
	gxG0  = 16
	gxG1  = 17

	a64ZR = 31
)

// guestOps is the code of a block in the translators' instructions.
type guestOps struct {
	ops []insn
	// first is the index in ops of the first of each guest instruction's,
	// and at its end their number; nil: each is one (an arm64 guest's).
	first []int
	// pcs are the guest instructions' addresses, and the one after the
	// last; nil: 4 bytes each.
	pcs []uint64
	// marks are the marks (gxMark) of an x86 guest's instructions.
	marks []uint32
}

// n is the number of guest instructions.
func (g *guestOps) n() int {
	if g.first == nil {
		return len(g.ops)
	}
	return len(g.first) - 1
}

// of is guest instruction k in the translators' instructions.
func (g *guestOps) of(k int) []insn {
	if g.first == nil {
		return g.ops[k : k+1]
	}
	return g.ops[g.first[k]:g.first[k+1]]
}

// pcOf is the address of guest instruction k of the block at pc.
func (g *guestOps) pcOf(pc uint64, k int) uint64 {
	if g.pcs == nil {
		return pc + 4*uint64(k)
	}
	return g.pcs[k]
}

// indexOf is the guest instruction at address at of the block at pc.
func (g *guestOps) indexOf(pc, at uint64) (int, bool) {
	if g.pcs == nil {
		k := (at - pc) / 4
		return int(k), at >= pc && k < uint64(len(g.ops)) && (at-pc)%4 == 0
	}
	for k, p := range g.pcs[:len(g.pcs)-1] {
		if p == at {
			return k, true
		}
	}
	return 0, false
}

// The flags an instruction reads or writes.
const (
	flagCF = 1 << iota
	flagOF
	flagSZ // SF and ZF
	flagPF
	flagAF
	flagsAll = flagCF | flagOF | flagSZ | flagPF | flagAF
)

// gxMaxExits is the most places an instruction may exit at: an access and
// three tests of DIV's.
const gxMaxExits = 4

// gxFlagsKind is the form the flags are in.
type gxFlagsKind uint32

const (
	gxCanonical gxFlagsKind = iota
	gxAdd                   // canonical, but C is CF
	gxLogic                 // CF, OF and AF are 0; C is 1 and V 0
	gxLogicC0               // the same with C 0
	gxInc                   // N, Z and V; CF is gxArg's bit 0; AF by the result, as INC
	gxDec                   // the same as DEC
	gxShl                   // of a shift of gxArg by count, whose result is gxRes
	gxShr
	gxSar
	gxShrd
)

// gxFlags is the form the flags are in: for a shift, its operand size and
// count.
type gxFlags struct {
	kind        gxFlagsKind
	size, count uint32
}

func (f gxFlags) shift() bool { return f.kind >= gxShl }

// gxMark packs what Go needs to know at an exit in an instruction: its
// offset in its page, and the form of the flags as it starts.
func gxMark(pc uint64, f gxFlags) uint32 {
	return uint32(pc&0xfff) | uint32(f.kind)<<12 | f.count<<16 | uint32(mathbits.TrailingZeros32(max(f.size, 8)/8))<<22
}

func gxMarkOffset(m uint32) uint64 { return uint64(m & 0xfff) }

func gxMarkFlags(m uint32) gxFlags {
	return gxFlags{kind: gxFlagsKind(m >> 12 & 15), count: m >> 16 & 63, size: 8 << (m >> 22 & 3)}
}

// gxEffect is what an instruction does that the lowering of those around
// it depends on.
type gxEffect struct {
	uses, defs int
	// exits: it may leave the block for Go before it has done anything
	// (it accesses memory, or some operands are kwemu's to look at).
	exits bool
	ends  bool // it ends the block
}

// Classes of the opcodes with a ModRM byte that may name memory.
func (i *gxInsn) memExit(e gxEffect) gxEffect {
	e.exits = e.exits || i.isMem
	return e
}

// gxShiftCount is the count of a shift or rotate by an immediate.
func (i *gxInsn) gxShiftCount(size uint32) uint32 {
	n := uint32(1)
	if i.op == 0xc0 || i.op == 0xc1 || i.m == gxOF {
		n = uint32(i.imm)
	}
	if size == 64 {
		return n & 63
	}
	return n & 31
}

// byteOr is the operand size of an opcode whose low bit clear means
// bytes.
func (i *gxInsn) byteOr() uint32 {
	if i.op&1 == 0 {
		return 8
	}
	return i.size()
}

// effect returns i's, and whether the lowering takes i at all: the
// instructions it does not are kwemu's.
func (i *gxInsn) effect() (e gxEffect, ok bool) {
	none := gxEffect{}
	all := gxEffect{defs: flagsAll}
	if i.locked || i.vex {
		return none, false
	}
	if i.m == gxOF {
		return i.effect0F()
	}
	if i.m != gxOne {
		return none, false
	}
	op := i.op
	if i.rep || i.repne {
		// REP RET, PAUSE, and the prefixes that mean nothing to a branch
		// (BND, or a hint) are the only ones taken.
		switch {
		case op == 0xc3 || op == 0xe8 || op == 0xe9 || op == 0xff || op >= 0x70 && op <= 0x7f:
		case op == 0x90 && i.rex&1 == 0:
			return none, true
		default:
			return none, false
		}
	}
	switch {
	case op < 0x40: // ALU
		if k := op >> 3; k == 2 || k == 3 { // ADC, SBB
			if op&1 == 0 || i.size() == 16 {
				return none, false
			}
			all.uses = flagCF
		}
		return i.memExit(all), true
	case op >= 0x50 && op <= 0x5f, op == 0x68, op == 0x6a:
		return gxEffect{exits: true}, i.stackSize() == 64
	case op == 0x63:
		return i.memExit(none), true
	case op == 0x69, op == 0x6b:
		return i.memExit(gxEffect{defs: flagCF | flagOF}), true
	case op >= 0x70 && op <= 0x7f:
		return gxEffect{uses: flagsAll}, true
	case op == 0x80, op == 0x81, op == 0x83:
		if k := i.ext(); k == 2 || k == 3 {
			if op == 0x80 || i.size() == 16 {
				return none, false
			}
			all.uses = flagCF
		}
		return i.memExit(all), true
	case op == 0x84, op == 0x85:
		return i.memExit(all), true
	case op == 0x86, op == 0x87: // of memory it is atomic
		return none, !i.isMem
	case op >= 0x88 && op <= 0x8b:
		return i.memExit(none), true
	case op == 0x8d:
		return none, i.isMem
	case op == 0x8f:
		return gxEffect{exits: true}, i.ext() == 0 && !i.isMem && i.stackSize() == 64
	case op >= 0x90 && op <= 0x99:
		return none, true
	case op >= 0xa0 && op <= 0xa3:
		return gxEffect{exits: true}, !i.addr32
	case op >= 0xa4 && op <= 0xa7, op >= 0xaa && op <= 0xaf: // string instructions, once
		e := gxEffect{exits: true}
		if k := op &^ 1; k == 0xa6 || k == 0xae { // CMPS, SCAS
			e.defs = flagsAll
		}
		return e, !i.addr32
	case op == 0xa8, op == 0xa9:
		return all, true
	case op >= 0xb0 && op <= 0xbf:
		return none, true
	case op == 0xc0, op == 0xc1, op >= 0xd0 && op <= 0xd3:
		return i.shiftEffect()
	case op == 0xc2, op == 0xc3:
		return gxEffect{uses: flagsAll, exits: true, ends: true}, i.stackSize() == 64
	case op == 0xc6, op == 0xc7:
		return i.memExit(none), i.ext() == 0
	case op == 0xc9:
		return gxEffect{exits: true}, i.stackSize() == 64
	case op == 0xe2, op == 0xe3: // LOOP, JRCXZ
		return gxEffect{uses: flagsAll}, !i.addr32
	case op == 0xe8:
		return gxEffect{uses: flagsAll, exits: true, ends: true}, true
	case op == 0xe9, op == 0xeb:
		return gxEffect{uses: flagsAll, ends: true}, true
	case op == 0xf5:
		return gxEffect{uses: flagCF, defs: flagCF}, true
	case op == 0xf8, op == 0xf9:
		return gxEffect{defs: flagCF}, true
	case op == 0xfc, op == 0xfd:
		return none, true
	case op == 0xf6, op == 0xf7:
		switch i.ext() {
		case 0, 1:
			return i.memExit(all), true
		case 2:
			return i.memExit(none), true
		case 3:
			return i.memExit(all), true
		case 4, 5:
			return i.memExit(gxEffect{defs: flagCF | flagOF}), op == 0xf7 && i.size() != 16
		}
		return gxEffect{exits: true}, op == 0xf7 && i.size() != 16
	case op == 0xfe, op == 0xff:
		switch i.ext() {
		case 0, 1:
			return i.memExit(gxEffect{uses: flagCF, defs: flagsAll}), true
		case 2, 4:
			return gxEffect{uses: flagsAll, exits: true, ends: true}, op == 0xff
		case 6:
			return gxEffect{exits: true}, op == 0xff && i.stackSize() == 64
		}
	}
	return none, false
}

// shiftEffect is effect of group 2.
func (i *gxInsn) shiftEffect() (gxEffect, bool) {
	size, k := i.byteOr(), i.ext()
	rotate := k < 2
	if k == 2 || k == 3 { // RCL, RCR
		return gxEffect{}, false
	}
	if i.op >= 0xd2 { // by CL: a count of 0 keeps the flags
		return i.memExit(gxEffect{uses: flagsAll, defs: flagsAll}), size >= 32 && !i.isMem
	}
	n := i.gxShiftCount(size)
	switch {
	case n == 0:
		return gxEffect{}, !i.isMem
	case n >= size:
		return gxEffect{}, false
	case rotate:
		return i.memExit(gxEffect{defs: flagCF | flagOF}), true
	}
	return i.memExit(gxEffect{defs: flagsAll}), true
}

// gxConditionFlags are the flags the conditions read, by their number
// without its low bit (which negates one): O, B, E, BE, S, P, L, LE.
var gxConditionFlags = [8]int{flagOF, flagCF, flagSZ, flagCF | flagSZ, flagSZ, flagPF, flagSZ | flagOF, flagSZ | flagOF}

func (i *gxInsn) effect0F() (e gxEffect, ok bool) {
	none := gxEffect{}
	op := i.op
	switch {
	case op == 0x1e && i.rep, op == 0x1f, op == 0x0d, op == 0x18: // ENDBR64 and other hints, NOP, PREFETCH
		return none, true
	case op >= 0x80 && op <= 0x8f:
		return gxEffect{uses: flagsAll}, true
	}
	if i.rep || i.repne {
		return none, false
	}
	switch {
	case op >= 0x40 && op <= 0x4f, op >= 0x90 && op <= 0x9f: // CMOVcc, SETcc
		return i.memExit(gxEffect{uses: gxConditionFlags[op>>1&7]}), true
	case op == 0xa4, op == 0xac: // SHLD, SHRD by an immediate
		size := i.size()
		if size == 16 || i.gxShiftCount(size) == 0 {
			return none, false
		}
		return i.memExit(gxEffect{defs: flagsAll}), true
	case op == 0xa3, op == 0xab, op == 0xb3, op == 0xbb: // BT, BTS, BTR, BTC of a register
		return gxEffect{defs: flagCF}, !i.isMem && i.size() != 16
	case op == 0xba:
		return i.memExit(gxEffect{defs: flagCF}), i.ext() >= 4 && i.size() != 16
	case op == 0xaf:
		return i.memExit(gxEffect{defs: flagCF | flagOF}), true
	case op == 0xb6, op == 0xb7, op == 0xbe, op == 0xbf:
		return i.memExit(none), true
	case op == 0xbc, op == 0xbd: // BSF, BSR: they change ZF alone
		return i.memExit(gxEffect{uses: flagSZ, defs: flagSZ}), i.size() != 16
	case op >= 0xc8 && op <= 0xcf:
		return none, true
	}
	return none, false
}

// lowerGX makes the translators' instructions of the x86 code at pc (code:
// what follows it in its page), up to the first instruction it does not
// take, or one that ends a block, or where start says a block starts
// already, and at most limit of them. all: every instruction may exit (a
// metered block's).
func lowerGX(pc uint64, code []byte, limit int, all bool, start func(pc uint64) bool) guestOps {
	var is [maxBlock]gxInsn
	var es [maxBlock]gxEffect
	n, at, sites := 0, 0, 0
	for n < limit {
		if n > 0 && start != nil && start(pc+uint64(at)) {
			break
		}
		i, ok := decodeGX(code[at:])
		if !ok {
			break
		}
		e, ok := i.effect()
		if !ok || i.jumps() && (pc+uint64(at+i.len)+uint64(i.imm))>>47 != 0 { // to no canonical address: kwemu's to raise
			break
		}
		// A block has at most 255 sites (block.nsites): an instruction's
		// meter, and its accesses and steps.
		sites++
		if e.exits {
			sites += gxMaxExits
		}
		if sites > 255 {
			break
		}
		is[n], es[n] = i, e
		n++
		at += i.len
		if e.ends {
			break
		}
	}
	if n == 0 {
		return guestOps{}
	}
	l := &gxLower{g: guestOps{first: make([]int, 1, n+1), pcs: make([]uint64, 1, n+1), marks: make([]uint32, 0, n)}}
	l.g.pcs[0] = pc
	// joins: the instructions a branch of the block goes to.
	var joins [maxBlock + 1]bool
	for k := range n {
		l.g.pcs = append(l.g.pcs, l.g.pcs[k]+uint64(is[k].len))
	}
	for k := range n {
		if is[k].conditional() {
			if t, ok := l.g.indexOf(pc, l.g.pcs[k+1]+uint64(is[k].imm)); ok && t > k {
				joins[t] = true
			}
		}
	}
	// live: the flags something may see after each instruction.
	var live [maxBlock]int
	now := flagsAll
	for k := n - 1; k >= 0; k-- {
		if joins[k+1] {
			now = flagsAll
		}
		live[k] = now
		now = now&^es[k].defs | es[k].uses
		if es[k].exits || all {
			now = flagsAll
		}
	}
	for k := range n {
		l.pc, l.next, l.live = l.g.pcs[k], l.g.pcs[k+1], live[k]
		if k > 0 && is[k].isMem && is[k].setsByte() && !l.holds(uint32(is[k].op&15)) {
			// SETcc of memory reads the flags before its store, where it
			// may exit: they are canonical already as it starts.
			l.canonicalize()
			l.g.first[k] = len(l.g.ops)
		}
		l.g.marks = append(l.g.marks, gxMark(l.pc, l.flags))
		l.insn(&is[k])
		if !es[k].ends && (joins[k+1] || k+1 == n) {
			l.canonicalize()
		}
		if l.bad {
			return guestOps{}
		}
		l.g.first = append(l.g.first, len(l.g.ops))
	}
	return l.g
}

// jumps says whether i goes to an address relative to the next instruction.
func (i *gxInsn) jumps() bool {
	return i.conditional() || i.m == gxOne && (i.op == 0xe8 || i.op == 0xe9 || i.op == 0xeb)
}

// conditional says whether i is a conditional branch.
func (i *gxInsn) conditional() bool {
	return i.m == gxOne && (i.op >= 0x70 && i.op <= 0x7f || i.op == 0xe2 || i.op == 0xe3) || i.m == gxOF && i.op >= 0x80 && i.op <= 0x8f
}

// setsByte says whether i is SETcc.
func (i *gxInsn) setsByte() bool { return i.m == gxOF && i.op >= 0x90 && i.op <= 0x9f }

// gxLower lowers a block.
type gxLower struct {
	g        guestOps
	pc, next uint64 // the instruction's address and the next one's
	live     int    // the flags something may see after it
	flags    gxFlags
	// bad: an instruction that effect takes was not lowered, or into
	// something decode does not know (a fault of this file).
	bad bool
}

// ---- the translators' instructions -------------------------------------

func (l *gxLower) op(i insn) { l.g.ops = append(l.g.ops, i) }

// word appends the arm64 instruction w.
func (l *gxLower) word(w uint32) {
	i := decode(w)
	if i.op == opFallback {
		l.bad = true
	}
	l.op(i)
}

// sf is the bit that makes an instruction 64-bit.
func sf(size uint32) uint32 {
	if size == 64 {
		return 1 << 31
	}
	return 0
}

// addSub is rd = rn + rm or rn - rm (sub), which sets the flags with s.
func (l *gxLower) addSub(size uint32, sub, s bool, d, n, m, lsl uint32) {
	l.word(sf(size) | bit(sub)<<30 | bit(s)<<29 | 0x0b000000 | m<<16 | lsl<<10 | n<<5 | d)
}

func bit(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

// addSubConst is addSub of the constant v. It uses t if v does not fit the
// instruction. The flags are those of adding v (or subtracting it).
func (l *gxLower) addSubConst(size uint32, sub, s bool, d, n uint32, v int64, t uint32) {
	u := uint64(v)
	op := sub
	if v < 0 { // the same result and flags, v not being 0
		u, op = uint64(-v), !sub
	}
	imm := uint32(0)
	switch {
	case u < 1<<12:
		imm = uint32(u) << 10
	case u&0xfff == 0 && u < 1<<24:
		imm = 1<<22 | uint32(u>>12)<<10
	default:
		l.constant(t, uint64(v))
		l.addSub(size, sub, s, d, n, t, 0)
		return
	}
	l.word(sf(size) | bit(op)<<30 | bit(s)<<29 | 0x11000000 | imm | n<<5 | d)
}

// Logic operations (opc).
const (
	a64And  = 0
	a64Orr  = 1
	a64Eor  = 2
	a64Ands = 3
)

// logic is rd = rn op rm << lsl, rm inverted with not.
func (l *gxLower) logic(size, op uint32, not bool, d, n, m, lsl uint32) {
	l.word(sf(size) | op<<29 | 0x0a000000 | bit(not)<<21 | m<<16 | lsl<<10 | n<<5 | d)
}

// logicConst is rd = rn op v, by way of t if v is no logical immediate.
func (l *gxLower) logicConst(size, op, d, n uint32, v uint64, t uint32) {
	if size != 64 {
		v &= 0xffffffff
		v |= v << 32
	}
	if f, ok := logicalImm(v); ok {
		l.word(sf(size) | op<<29 | 0x12000000 | f | n<<5 | d)
		return
	}
	if size != 64 {
		v &= 0xffffffff
	}
	l.constant(t, v)
	l.logic(size, op, false, d, n, t, 0)
}

func (l *gxLower) constant(d uint32, v uint64) {
	l.op(insn{op: opADR, rt: d, off: int64(v - l.pc)})
}

func (l *gxLower) move(size, d, m uint32) {
	if size == 64 && d == m {
		return
	}
	l.logic(size, a64Orr, false, d, a64ZR, m, 0)
}

// extract is rd = rn's width bits from lsb, zero- or sign-extended (to
// size bits).
func (l *gxLower) extract(size uint32, signed bool, d, n, lsb, width uint32) {
	opc := uint32(2)
	if signed {
		opc = 0
	}
	l.word(sf(size) | opc<<29 | 0x13000000 | sf(size)>>9 | lsb<<16 | (lsb+width-1)<<10 | n<<5 | d)
}

// insert puts rn's low width bits at rd's lsb.
func (l *gxLower) insert(d, n, lsb, width uint32) {
	l.word(0xb3400000 | (64-lsb)%64<<16 | (width-1)<<10 | n<<5 | d)
}

func (l *gxLower) lsl(size, d, n, by uint32) {
	if by == 0 {
		l.move(size, d, n)
		return
	}
	l.word(sf(size) | 2<<29 | 0x13000000 | sf(size)>>9 | (size-by)%size<<16 | (size-1-by)<<10 | n<<5 | d)
}

// variableShift is a shift of rn by rm modulo size: LSLV (0x20), LSRV
// (0x24), ASRV (0x28), RORV (0x2c).
func (l *gxLower) variableShift(size, op, d, n, m uint32) {
	l.word(sf(size) | 0x1ac00000 | m<<16 | op<<8 | n<<5 | d)
}

// extr is EXTR: rd = the size bits from lsb of n:m.
func (l *gxLower) extr(size, d, n, m, lsb uint32) {
	l.word(sf(size) | 0x13800000 | sf(size)>>9 | m<<16 | lsb<<10 | n<<5 | d)
}

func (l *gxLower) csel(size, d, n, m, cond uint32) {
	l.word(sf(size) | 0x1a800000 | m<<16 | cond<<12 | n<<5 | d)
}

// cset is rd = 1 if cond, else 0.
func (l *gxLower) cset(d, cond uint32) {
	l.word(0x9a800400 | a64ZR<<16 | (cond^1)<<12 | a64ZR<<5 | d)
}

func (l *gxLower) readNZCV(d uint32)  { l.word(0xd53b4200 | d) }
func (l *gxLower) writeNZCV(n uint32) { l.word(0xd51b4200 | n) }

// stepIf exits for kwemu to run the instruction if r is not 0 (or, with
// zero, if it is).
func (l *gxLower) stepIf(zero bool, r uint32) {
	l.op(insn{op: opStep, rt: r, nonzero: !zero, is64: true})
}

// NZCV's bits.
const (
	nzcvV = 28
	nzcvC = 29
	nzcvZ = 30
)

// Conditions of the arm64 instructions.
const (
	condEQ = iota
	condNE
	condHS
	condLO
	condMI
	condPL
	condVS
	condVC
	condHI
	condLS
	condGE
	condLT
	condGT
	condLE
)

// ---- operands -------------------------------------------------------------

// gxAddr is an operand's address, as opLoadStore takes it.
type gxAddr struct {
	mode           int
	rn, rm, amount uint32
	imm, off       int64
}

// smallOffset says whether a load or store takes the offset v itself.
func smallOffset(v int64) bool { return v > -4096 && v < 4096 }

// addr returns the address of i's memory operand. It may use gxT3, which
// keeps its part of the address until the instruction ends.
func (l *gxLower) addr(i *gxInsn) gxAddr {
	if i.ripRel && i.seg == gxNoSegment && !i.addr32 {
		return gxAddr{mode: modeLiteral, off: int64(l.next + uint64(i.disp) - l.pc)}
	}
	if i.addr32 || i.ripRel {
		l.lea(i.addressSize(), gxT3, i)
		if i.seg != gxNoSegment {
			l.addSub(64, false, false, gxT3, i.segBase(), gxT3, 0)
		}
		return gxAddr{mode: modeOffset, rn: gxT3}
	}
	base := i.base
	if i.seg != gxNoSegment {
		if base == gxNone {
			l.move(64, gxT3, i.segBase())
		} else {
			l.addSub(64, false, false, gxT3, i.segBase(), base, 0)
		}
		base = gxT3
	}
	switch {
	case base == gxNone:
		l.constant(gxT3, uint64(i.disp))
		if i.index == gxNone {
			return gxAddr{mode: modeOffset, rn: gxT3}
		}
		return gxAddr{mode: modeReg, rn: gxT3, rm: i.index, amount: i.scale}
	case i.index == gxNone && smallOffset(i.disp):
		return gxAddr{mode: modeOffset, rn: base, imm: i.disp}
	case i.index == gxNone && base != gxT3:
		l.constant(gxT3, uint64(i.disp))
		return gxAddr{mode: modeReg, rn: base, rm: gxT3}
	case i.disp == 0:
		return gxAddr{mode: modeReg, rn: base, rm: i.index, amount: i.scale}
	}
	if i.index != gxNone {
		l.addSub(64, false, false, gxT3, base, i.index, i.scale)
		base = gxT3
	}
	if !smallOffset(i.disp) {
		l.addSubConst(64, false, false, gxT3, base, i.disp, gxG0)
		return gxAddr{mode: modeOffset, rn: gxT3}
	}
	return gxAddr{mode: modeOffset, rn: base, imm: i.disp}
}

// addressSize is the size of i's address in bits.
func (i *gxInsn) addressSize() uint32 {
	if i.addr32 {
		return 32
	}
	return 64
}

// segBase is the register that holds the base of i's segment.
func (i *gxInsn) segBase() uint32 {
	if i.seg == gxGS {
		return gxGSB
	}
	return gxFSB
}

// lea sets d to the low size bits (32 or 64) of the offset of i's memory
// operand in its segment.
func (l *gxLower) lea(size, d uint32, i *gxInsn) {
	mask := ^uint64(0) >> (64 - size)
	switch {
	case i.ripRel:
		l.constant(d, (l.next+uint64(i.disp))&mask)
		return
	case i.base == gxNone && i.index == gxNone:
		l.constant(d, uint64(i.disp)&mask)
		return
	case i.base == gxNone:
		l.lsl(size, d, i.index, i.scale)
	case i.index == gxNone:
		l.addSubConst(size, false, false, d, i.base, i.disp, gxG0)
		return
	default:
		l.addSub(size, false, false, d, i.base, i.index, i.scale)
	}
	if i.disp != 0 {
		l.addSubConst(size, false, false, d, d, i.disp, gxG0)
	}
}

func (a gxAddr) access(load bool, size, t uint32) insn {
	b := uint32(mathbits.TrailingZeros32(size / 8))
	return insn{op: opLoadStore, load: load, size: b, form: b<<30 | bit(load)<<22, mode: a.mode, rn: a.rn, rm: a.rm, option: 3, amount: a.amount, imm: a.imm, off: a.off, rt: t}
}

// load is t = the size bits at a, zero-extended.
func (l *gxLower) load(size, t uint32, a gxAddr) { l.op(a.access(true, size, t)) }

func (l *gxLower) store(size, t uint32, a gxAddr) { l.op(a.access(false, size, t)) }

// loadSigned is load, sign-extended to 64 bits.
func (l *gxLower) loadSigned(size, t uint32, a gxAddr) {
	i := a.access(true, size, t)
	i.form = i.form&^(3<<22) | 2<<22
	l.op(i)
}

// gxReg is a register operand: of 8 bits it may be the second byte of a
// register.
type gxReg struct {
	r    uint32
	high bool
}

func (i *gxInsn) regOperand(r, size uint32) gxReg {
	if size == 8 && i.rex == 0 && r >= 4 && r < 8 {
		return gxReg{r: r - 4, high: true}
	}
	return gxReg{r: r}
}

// read returns a register whose low bits are the operand g; it may be t.
func (l *gxLower) read(g gxReg, t uint32) uint32 {
	if g.high {
		l.extract(64, false, t, g.r, 8, 8)
		return t
	}
	return g.r
}

// write sets the operand g to the low size bits of s: a 32-bit write
// clears the rest of the register, a smaller one keeps it.
func (l *gxLower) write(size uint32, g gxReg, s uint32) {
	switch {
	case size >= 32:
		l.move(size, g.r, s) // of 32 bits also where s is g.r
	case g.high:
		l.insert(g.r, s, 8, 8)
	default:
		l.insert(g.r, s, 0, size)
	}
}

// readRM returns a register that holds i's r/m operand (its low bits):
// loaded into t from memory.
func (l *gxLower) readRM(i *gxInsn, size, t uint32) uint32 {
	if i.isMem {
		l.load(size, t, l.addr(i))
		return t
	}
	return l.read(i.regOperand(i.rm, size), t)
}

// ---- flags ----------------------------------------------------------------

// flip makes C its inverse.
func (l *gxLower) flip() { l.op(insn{op: opFlipC}) }

// setFlagBit sets bit b of the NZCV value in nzcv to bit 0 of r.
func (l *gxLower) setFlagBit(nzcv, r, b uint32) { l.insert(nzcv, r, b, 1) }

// canonicalize puts the flags in their canonical form. It uses gxG0, gxG1
// and gxT3.
func (l *gxLower) canonicalize() {
	l.flagsTo(l.flags)
	l.flags = gxFlags{}
}

// flagsTo emits what makes flags of form f canonical.
func (l *gxLower) flagsTo(f gxFlags) {
	switch f.kind {
	case gxCanonical:
	case gxAdd:
		l.flip()
	case gxLogicC0:
		l.flip()
		l.move(64, gxArg, gxRes)
	case gxLogic:
		l.move(64, gxArg, gxRes)
	case gxInc, gxDec:
		l.readNZCV(gxG0)
		l.logicConst(64, a64Eor, gxG1, gxArg, 1, gxT3)
		l.setFlagBit(gxG0, gxG1, nzcvC)
		l.writeNZCV(gxG0)
		// The operand, whose bit 4 differs from the result's by the carry
		// into it (AF): 1 less or more than the result.
		l.addSubConst(64, f.kind == gxInc, false, gxArg, gxRes, 1, gxT3)
	default:
		l.shiftFlags(f)
	}
}

// shiftFlags makes the flags of a shift by f.count of gxArg, whose result
// is gxRes.
func (l *gxLower) shiftFlags(f gxFlags) {
	l.testResult(f.size, gxRes) // N, Z, C = 1, V = 0
	l.readNZCV(gxG0)
	cf := f.count - 1 // the bit shifted out last
	if f.kind == gxShl {
		cf = f.size - f.count
	}
	l.extract(64, false, gxG1, gxArg, cf, 1)
	l.logic(64, a64Eor, false, gxG0, gxG0, gxG1, nzcvC)
	if f.count == 1 { // OF, which other counts leave undefined: kwemu clears it
		switch f.kind {
		case gxShl: // the sign changed
			l.logic(64, a64Eor, false, gxG1, gxArg, gxRes, 0)
			l.extract(64, false, gxG1, gxG1, f.size-1, 1)
			l.setFlagBit(gxG0, gxG1, nzcvV)
		case gxShrd:
			// The sign changed: the operand's is one bit up from the
			// result's second.
			l.extract(64, false, gxG1, gxRes, f.size-2, 1)
			l.extract(64, false, gxT3, gxRes, f.size-1, 1)
			l.logic(64, a64Eor, false, gxG1, gxG1, gxT3, 0)
			l.setFlagBit(gxG0, gxG1, nzcvV)
		case gxShr: // the operand's sign
			l.extract(64, false, gxG1, gxArg, f.size-1, 1)
			l.setFlagBit(gxG0, gxG1, nzcvV)
		}
	}
	l.writeNZCV(gxG0)
	l.move(64, gxArg, gxRes)
}

// testResult sets N and Z by the low size bits of r, C to 1 and V to 0. It
// uses gxT3.
func (l *gxLower) testResult(size, r uint32) {
	if size < 32 {
		l.lsl(32, gxT3, r, 32-size)
		r = gxT3
	}
	l.addSubConst(size, true, true, a64ZR, r, 0, 0)
}

// holds says whether the flags' form has x86 condition cc as an arm64
// condition (or, of parity, that every form has).
func (l *gxLower) holds(cc uint32) bool {
	c := cc >> 1
	if l.flags.shift() {
		return c == 5
	}
	switch l.flags.kind {
	case gxAdd:
		return c != 3
	case gxLogicC0:
		return c != 1
	case gxInc, gxDec:
		return c != 1 && c != 3
	}
	return true
}

// condition returns the arm64 condition of x86 condition cc (0-15 but for
// 10 and 11, parity) in the flags' form, having made them canonical if they
// have none in it.
func (l *gxLower) condition(cc uint32) uint32 {
	negate := cc & 1
	k := l.flags.kind
	if cc>>1 == 1 && k == gxAdd {
		return condHS ^ negate
	}
	if (k == gxLogic || k == gxLogicC0) && cc>>1 == 3 { // CF is 0: BE is E
		return condEQ ^ negate
	}
	if !l.holds(cc) {
		l.canonicalize()
	}
	return [8]uint32{condVS, condLO, condEQ, condLS, condMI, condAL, condLT, condLE}[cc>>1] ^ negate
}

const condAL = 14

// parity sets d to 1 if PF is clear, else 0.
func (l *gxLower) parity(d uint32) {
	for _, by := range []uint32{4, 2, 1} {
		n := uint32(d)
		if by == 4 {
			n = gxRes
		}
		l.word(0xca400000 | n<<16 | by<<10 | n<<5 | d) // EOR Xd, Xn, Xn, LSR #by
	}
	l.logicConst(64, a64And, d, d, 1, 0)
}

// carry sets d to CF, whose form it leaves alone. A shift's is made
// canonical first.
func (l *gxLower) carry(d uint32) {
	switch l.flags.kind {
	case gxAdd:
		l.cset(d, condHS)
	case gxLogic, gxLogicC0:
		l.constant(d, 0)
	case gxInc, gxDec:
		l.move(64, d, gxArg)
	default:
		if l.flags.shift() {
			l.canonicalize()
		}
		l.cset(d, condLO)
	}
}

// changeCF sets CF to bit 0 of r and leaves the other flags as they are.
// It uses gxG0, gxG1 and gxT3 (r is none of them).
func (l *gxLower) changeCF(r uint32) {
	l.canonicalize()
	l.readNZCV(gxG0)
	l.logicConst(64, a64Eor, gxG1, r, 1, gxT3)
	l.setFlagBit(gxG0, gxG1, nzcvC)
	l.writeNZCV(gxG0)
}

// changeCFOF is changeCF that sets OF to bit 0 of v too.
func (l *gxLower) changeCFOF(r, v uint32) {
	l.canonicalize()
	l.readNZCV(gxG0)
	l.logicConst(64, a64Eor, gxG1, r, 1, gxT3)
	l.setFlagBit(gxG0, gxG1, nzcvC)
	l.setFlagBit(gxG0, v, nzcvV)
	l.writeNZCV(gxG0)
}

// ---- instructions -----------------------------------------------------------

// ALU operations, as opcodes and ModRM number them.
const (
	aluKindAdd = iota
	aluKindOr
	aluKindAdc
	aluKindSbb
	aluKindAnd
	aluKindSub
	aluKindXor
	aluKindCmp
)

// gxSrc is a source operand: a register's low bits, or a constant (sign-
// extended to 64 bits).
type gxSrc struct {
	r     uint32
	imm   int64
	isImm bool
}

// aluValue emits d = a op b of size bits without setting flags (d may be a, and
// has other bits above size). It may use gxG1.
func (l *gxLower) aluValue(kind, size, d, a uint32, b gxSrc) {
	size = max(size, 32)
	switch kind {
	case aluKindAdd, aluKindSub, aluKindCmp:
		if b.isImm {
			l.addSubConst(size, kind != aluKindAdd, false, d, a, b.imm, gxG1)
		} else {
			l.addSub(size, kind != aluKindAdd, false, d, a, b.r, 0)
		}
	default:
		op := map[uint32]uint32{aluKindOr: a64Orr, aluKindAnd: a64And, aluKindXor: a64Eor}[kind]
		if !b.isImm {
			l.logic(size, op, false, d, a, b.r, 0)
			return
		}
		switch v := uint64(b.imm) & (^uint64(0) >> (64 - size)); {
		case v == 0 && kind == aluKindAnd:
			l.constant(d, 0)
		case v == 0:
			l.move(size, d, a)
		case v == ^uint64(0)>>(64-size) && kind == aluKindAnd:
			l.move(size, d, a)
		default:
			l.logicConst(size, op, d, a, uint64(b.imm), gxG1)
		}
	}
}

// aluFlags sets the flags of a op b (of size bits; a and b may have others
// above), and gxRes to the result; and of 32 or 64 bits register d too,
// unless it is a64ZR. a and b are none of gxT3, gxG1. The instruction that
// sets the flags is the last, so that a branch on them follows it.
func (l *gxLower) aluFlags(kind, size, d, a uint32, b gxSrc) {
	if kind != aluKindAdd && kind != aluKindSub && kind != aluKindCmp {
		if kind == aluKindAnd && !b.isImm && size >= 32 && b.r != a {
			if d == a64ZR {
				l.logic(size, a64Ands, false, gxRes, a, b.r, 0)
			} else {
				l.logic(size, a64And, false, gxRes, a, b.r, 0)
				l.logic(size, a64Ands, false, d, a, b.r, 0)
			}
			l.flags = gxFlags{kind: gxLogicC0}
			return
		}
		if (kind == aluKindAnd || kind == aluKindOr) && !b.isImm && size >= 32 && b.r == a {
			// Of a register with itself: its own value.
			if d != a64ZR {
				l.move(size, d, a)
			}
			l.addSubConst(size, true, true, gxRes, a, 0, 0)
			l.flags = gxFlags{kind: gxLogic}
			return
		}
		l.aluValue(kind, size, gxRes, a, b)
		if d != a64ZR {
			l.move(size, d, gxRes)
		}
		l.testResult(size, gxRes)
		l.flags = gxFlags{kind: gxLogic}
		return
	}
	l.auxiliary(a, b)
	sub := kind != aluKindAdd
	l.flags = gxFlags{}
	if !sub {
		l.flags.kind = gxAdd
	}
	if size < 32 {
		l.aluValue(kind, size, gxRes, a, b)
		l.lsl(32, gxT3, a, 32-size)
		if b.isImm {
			l.addSubConst(32, sub, true, a64ZR, gxT3, int64(uint32(b.imm)<<(32-size)), gxG1)
		} else {
			l.addSub(32, sub, true, a64ZR, gxT3, b.r, 32-size)
		}
		return
	}
	if d == a64ZR {
		d = gxRes
	} else {
		l.aluValue(kind, size, gxRes, a, b)
	}
	if b.isImm {
		l.addSubConst(size, sub, true, d, a, b.imm, gxG1)
	} else {
		l.addSub(size, sub, true, d, a, b.r, 0)
	}
}

// auxiliary sets gxArg to a ^ b, as far as AF needs it: bit 4.
func (l *gxLower) auxiliary(a uint32, b gxSrc) {
	if l.live&flagAF == 0 {
		return
	}
	switch {
	case !b.isImm:
		l.logic(64, a64Eor, false, gxArg, a, b.r, 0)
	case b.imm&16 != 0:
		l.logicConst(64, a64Eor, gxArg, a, 16, 0)
	default:
		l.move(64, gxArg, a)
	}
}

// aluToReg is g = g op b and its flags; CMP and TEST (test) set only the
// flags. b is not gxT2.
func (l *gxLower) aluToReg(kind, size uint32, g gxReg, b gxSrc, test bool) {
	if kind == aluKindAdc || kind == aluKindSbb {
		l.carryALU(kind, size, g.r, g.r, b)
		return
	}
	writes := kind != aluKindCmp && !test
	a := l.read(g, gxT2)
	switch {
	case l.live == 0:
		l.flags = gxFlags{}
		if !writes {
			return
		}
		if size >= 32 {
			l.aluValue(kind, size, g.r, a, b)
			return
		}
		l.aluValue(kind, size, gxT2, a, b)
		l.write(size, g, gxT2)
	case size < 32:
		l.aluFlags(kind, size, a64ZR, a, b)
		if writes {
			l.write(size, g, gxRes)
		}
	case kind == aluKindXor && !b.isImm && b.r == g.r: // 0
		l.move(64, gxRes, a64ZR)
		l.addSub(size, true, true, g.r, a64ZR, a64ZR, 0)
		l.flags = gxFlags{kind: gxLogic}
	case writes:
		l.aluFlags(kind, size, g.r, a, b)
	default:
		l.aluFlags(kind, size, a64ZR, a, b)
	}
}

// carryALU is d = a + b + CF or a - b - CF, of 32 or 64 bits, and its
// flags.
func (l *gxLower) carryALU(kind, size, d, a uint32, b gxSrc) {
	if b.isImm {
		l.constant(gxT1, uint64(b.imm))
		b = gxSrc{r: gxT1}
	}
	// C as the instruction takes it: CF for ADC, its inverse for SBC.
	sub := kind == aluKindSbb
	switch {
	case l.flags.kind == gxAdd || l.flags.kind == gxLogicC0:
		if sub {
			l.flip()
		}
	default:
		if l.flags.kind != gxLogic {
			l.canonicalize()
		}
		if !sub {
			l.flip()
		}
	}
	if l.live != 0 {
		l.auxiliary(a, b)
	}
	l.word(sf(size) | bit(sub)<<30 | 0x3a000000 | b.r<<16 | a<<5 | d) // ADCS, SBCS
	l.flags = gxFlags{}
	if l.live != 0 {
		l.move(64, gxRes, d)
		if !sub {
			l.flags.kind = gxAdd
		}
	}
}

// aluToMem is the operand in memory op= b, and its flags.
func (l *gxLower) aluToMem(kind, size uint32, a gxAddr, b gxSrc) {
	l.load(size, gxT0, a)
	if kind == aluKindAdc || kind == aluKindSbb {
		// The flags are untouched until the store is done.
		if b.isImm {
			l.constant(gxT1, uint64(b.imm))
			b = gxSrc{r: gxT1}
		}
		if k := l.flags.kind; l.flags.shift() {
			// CF of a shift: the bit shifted out last.
			cf := l.flags.count - 1
			if k == gxShl {
				cf = l.flags.size - l.flags.count
			}
			l.extract(64, false, gxT2, gxArg, cf, 1)
		} else {
			l.carry(gxT2)
		}
		l.aluValue(map[uint32]uint32{aluKindAdc: aluKindAdd, aluKindSbb: aluKindSub}[kind], size, gxG1, gxT0, b)
		l.addSub(size, kind == aluKindSbb, false, gxT2, gxG1, gxT2, 0)
		l.store(size, gxT2, a)
		l.carryALU(kind, size, gxT0, gxT0, b)
		return
	}
	l.aluValue(kind, size, gxT2, gxT0, b)
	l.store(size, gxT2, a)
	l.resultFlags(kind, size, gxT0, b)
}

// resultFlags is aluFlags for an operation whose result is stored, or that
// has none, if any of its flags may be seen.
func (l *gxLower) resultFlags(kind, size, a uint32, b gxSrc) {
	if l.live == 0 {
		l.flags = gxFlags{}
		return
	}
	l.aluFlags(kind, size, a64ZR, a, b)
}

// incDec is INC or DEC.
func (l *gxLower) incDec(i *gxInsn, size uint32, dec bool) {
	kind, form := uint32(aluKindAdd), gxInc
	if dec {
		kind, form = aluKindSub, gxDec
	}
	one := gxSrc{imm: 1, isImm: true}
	g := i.regOperand(i.rm, size)
	if i.isMem {
		a := l.addr(i)
		l.load(size, gxT0, a)
		l.aluValue(kind, size, gxT2, gxT0, one)
		l.store(size, gxT2, a)
	}
	keepsCF := l.live&flagCF != 0
	if keepsCF { // gxArg keeps it, which AF is had without
		l.carry(gxArg)
		l.live &^= flagAF
	}
	if i.isMem {
		l.resultFlags(kind, size, gxT0, one)
	} else {
		l.aluToReg(kind, size, g, one, false)
	}
	if keepsCF {
		l.flags = gxFlags{kind: form}
	}
}

// shift is SHL, SHR or SAR by a constant below size, not 0.
func (l *gxLower) shiftValue(form gxFlagsKind, size, d, r, n uint32) {
	switch form {
	case gxShl:
		l.lsl(max(size, 32), d, r, n)
	case gxShr:
		l.extract(max(size, 32), false, d, r, n, size-n)
	default:
		l.extract(max(size, 32), true, d, r, n, size-n)
	}
}

// rotateValue is ROR by n, 0 < n < size.
func (l *gxLower) rotateValue(size, d, r, n uint32) {
	if size >= 32 {
		l.extr(size, d, r, r, n)
		return
	}
	l.extract(32, false, gxG1, r, 0, size)
	l.logic(32, a64Orr, false, gxG1, gxG1, gxG1, size) // the value twice
	l.extract(32, false, d, gxG1, n, size)
}

func (l *gxLower) shift(i *gxInsn) {
	size, k := i.byteOr(), i.ext()
	g := i.regOperand(i.rm, size)
	if i.op >= 0xd2 {
		l.shiftByCL(size, k, g.r)
		return
	}
	n := i.gxShiftCount(size)
	if n == 0 {
		l.write(size, g, l.read(g, gxT0))
		return
	}
	var a gxAddr
	r := uint32(gxT0)
	if i.isMem {
		a = l.addr(i)
		l.load(size, gxT0, a)
	} else {
		r = l.read(g, gxT0)
	}
	put := func(s uint32) {
		if i.isMem {
			l.store(size, s, a)
		} else {
			l.write(size, g, s)
		}
	}
	if k < 2 {
		right := n
		if k == 0 {
			right = size - n
		}
		l.rotateValue(size, gxT0, r, right)
		put(gxT0)
		if l.live&(flagCF|flagOF) == 0 {
			return
		}
		l.rotateFlags(k, size, n == 1)
		return
	}
	form := [8]gxFlagsKind{4: gxShl, 5: gxShr, 6: gxShl, 7: gxSar}[k]
	if l.live == 0 {
		l.shiftValue(form, size, gxT0, r, n)
		put(gxT0)
		l.flags = gxFlags{}
		return
	}
	l.shiftValue(form, size, gxT2, r, n)
	if i.isMem {
		l.store(size, gxT2, a)
	}
	l.move(64, gxArg, r)
	l.move(64, gxRes, gxT2)
	if !i.isMem {
		l.write(size, g, gxT2)
	}
	l.flags = gxFlags{kind: form, size: size, count: n}
}

// rotateFlags sets CF and OF after ROL (k 0) or ROR of gxT0, the result.
func (l *gxLower) rotateFlags(k, size uint32, once bool) {
	if k == 0 { // CF is the bit that came in below, OF whether the sign differs
		l.move(64, gxT1, gxT0)
		l.extract(64, false, gxT2, gxT0, size-1, 1)
	} else { // CF is the sign, OF whether the bit below it differs
		l.extract(64, false, gxT1, gxT0, size-1, 1)
		l.extract(64, false, gxT2, gxT0, size-2, 1)
	}
	if once {
		l.logic(64, a64Eor, false, gxT2, gxT2, gxT1, 0)
	} else {
		l.constant(gxT2, 0)
	}
	l.changeCFOF(gxT1, gxT2)
}

// shiftByCL is ROL, ROR, SHL, SHR or SAR of register r, of 32 or 64 bits,
// by CL: a count of 0 changes no flag.
func (l *gxLower) shiftByCL(size, k, r uint32) {
	op := [8]uint32{0: 0x2c, 1: 0x2c, 4: 0x20, 5: 0x24, 6: 0x20, 7: 0x28}[k]
	by := uint32(gxRCX)
	if k == 0 { // ROL by n is ROR by -n
		l.addSub(64, true, false, gxT0, a64ZR, gxRCX, 0)
		by = gxT0
	}
	if l.live == 0 {
		l.variableShift(size, op, r, r, by)
		l.flags = gxFlags{}
		return
	}
	l.canonicalize()
	l.readNZCV(gxG0)
	l.variableShift(size, op, gxT1, r, by) // the result
	// gxT0: the count; gxT2: CF; gxT3: OF, if the count is 1.
	l.logicConst(64, a64And, gxT0, gxRCX, uint64(size-1), 0)
	switch k {
	case 0:
		l.logicConst(64, a64And, gxT2, gxT1, 1, 0)
		l.extract(64, false, gxT3, gxT1, size-1, 1)
		l.logic(64, a64Eor, false, gxT3, gxT3, gxT2, 0)
	case 1:
		l.extract(64, false, gxT2, gxT1, size-1, 1)
		l.extract(64, false, gxT3, gxT1, size-2, 1)
		l.logic(64, a64Eor, false, gxT3, gxT3, gxT2, 0)
	case 4, 6:
		l.addSub(64, true, false, gxT2, a64ZR, gxT0, 0)
		l.variableShift(size, 0x24, gxT2, r, gxT2)
		l.logicConst(64, a64And, gxT2, gxT2, 1, 0)
		l.extract(64, false, gxT3, gxT1, size-1, 1)
		l.logic(64, a64Eor, false, gxT3, gxT3, gxT2, 0)
	default:
		l.addSubConst(64, true, false, gxT2, gxT0, 1, 0)
		l.variableShift(size, 0x24, gxT2, r, gxT2)
		l.logicConst(64, a64And, gxT2, gxT2, 1, 0)
		if k == 5 {
			l.extract(64, false, gxT3, r, size-1, 1)
		} else {
			l.constant(gxT3, 0)
		}
	}
	// gxG1: the new flags.
	if k < 2 {
		l.move(64, gxG1, gxG0)
		l.logicConst(64, a64Eor, gxT2, gxT2, 1, 0)
		l.setFlagBit(gxG1, gxT2, nzcvC)
	} else {
		l.addSubConst(size, true, true, a64ZR, gxT1, 0, 0)
		l.readNZCV(gxG1)
		l.logic(64, a64Eor, false, gxG1, gxG1, gxT2, nzcvC)
	}
	l.addSubConst(64, true, true, a64ZR, gxT0, 1, 0)
	l.csel(64, gxT3, gxT3, a64ZR, condEQ)
	l.setFlagBit(gxG1, gxT3, nzcvV)
	l.addSubConst(64, true, true, a64ZR, gxT0, 0, 0)
	l.csel(64, gxG0, gxG0, gxG1, condEQ)
	if k >= 2 {
		l.csel(64, gxRes, gxRes, gxT1, condEQ)
		l.csel(64, gxArg, gxArg, gxT1, condEQ)
	}
	l.move(size, r, gxT1)
	l.writeNZCV(gxG0)
}

// doubleShift is SHLD or SHRD by a constant.
func (l *gxLower) doubleShift(i *gxInsn) {
	size, n := i.size(), i.gxShiftCount(i.size())
	var a gxAddr
	r := i.rm
	if i.isMem {
		a = l.addr(i)
		r = gxT0
		l.load(size, r, a)
	}
	form := gxShl
	if i.op == 0xa4 {
		l.extr(size, gxT2, r, i.reg, size-n)
	} else {
		form = gxShrd
		l.extr(size, gxT2, i.reg, r, n)
	}
	if i.isMem {
		l.store(size, gxT2, a)
	}
	if l.live != 0 {
		l.move(64, gxArg, r)
		l.move(64, gxRes, gxT2)
		l.flags = gxFlags{kind: form, size: size, count: n}
	}
	if !i.isMem {
		l.move(size, i.rm, gxT2)
	}
}

// push stores r on the stack; it does not change r first even if that is
// RSP.
func (l *gxLower) push(r uint32) {
	l.store(64, r, gxAddr{mode: modePre, rn: gxRSP, imm: -8})
}

// pop loads d, no register of the guest's, or one other than RSP.
func (l *gxLower) pop(d uint32) {
	l.load(64, d, gxAddr{mode: modePost, rn: gxRSP, imm: 8})
}

// jumpTo ends the block with a branch to the address in r, which kwemu
// refuses if it is not canonical; before is done first, once it is known
// to be.
func (l *gxLower) jumpTo(r uint32, before func()) {
	l.extract(64, false, gxT1, r, 47, 17)
	l.stepIf(false, gxT1)
	before()
	l.canonicalize()
	l.op(insn{op: opBR, rn: r})
}

// branch is a conditional branch b to i's target.
func (l *gxLower) branch(i *gxInsn, b insn) {
	b.off = int64(l.next + uint64(i.imm) - l.pc)
	// The way out of the block has the flags canonical; the block goes on
	// with them as they are.
	out := gxLower{pc: l.pc, live: flagsAll}
	out.flagsTo(l.flags)
	b.out = out.g.ops
	l.bad = l.bad || out.bad
	l.op(b)
}

func (l *gxLower) jcc(i *gxInsn) {
	cc := uint32(i.op & 15)
	if cc>>1 == 5 { // PF
		l.parity(gxT0)
		l.branch(i, insn{op: opTB, rt: gxT0, nonzero: cc&1 == 1})
		return
	}
	cond := l.condition(cc)
	l.branch(i, insn{op: opBCond, cond: cond})
}

// divide is DIV or IDIV of RDX:RAX, of 32 or 64 bits: kwemu runs those
// that fault, and those of a 64-bit dividend that needs its high half.
func (l *gxLower) divide(i *gxInsn, signed bool) {
	size := i.size()
	den := l.readRM(i, size, gxT2)
	if size == 32 {
		if signed {
			l.extract(64, true, gxT2, den, 0, 32)
		} else {
			l.move(32, gxT2, den)
		}
		den = gxT2
	}
	l.stepIf(true, den)
	num := uint32(gxRAX)
	if size == 32 {
		l.move(32, gxT0, gxRAX)
		l.insert(gxT0, gxRDX, 32, 32)
		num = gxT0
	} else if signed {
		// The high half is the sign of the low, and not -1 divides, which
		// could overflow.
		l.word(0xca800000 | gxRAX<<16 | 63<<10 | gxRDX<<5 | gxT1) // EOR T1, RDX, RAX, ASR #63
		l.stepIf(false, gxT1)
		l.addSubConst(64, false, false, gxT1, den, 1, 0)
		l.stepIf(true, gxT1)
	} else {
		l.stepIf(false, gxRDX)
	}
	op := uint32(0x9ac00800) // UDIV
	if signed {
		op = 0x9ac00c00
	}
	l.word(op | den<<16 | num<<5 | gxT1)
	if size == 32 { // a quotient of more than 32 bits
		if signed {
			l.extract(64, true, gxG0, gxT1, 0, 32)
			l.logic(64, a64Eor, false, gxG0, gxG0, gxT1, 0)
		} else {
			l.extract(64, false, gxG0, gxT1, 32, 32)
		}
		l.stepIf(false, gxG0)
	}
	l.word(0x9b008000 | den<<16 | num<<10 | gxT1<<5 | gxT0) // MSUB: the remainder
	l.move(size, gxRAX, gxT1)
	l.move(size, gxRDX, gxT0)
}

// overflow sets CF and OF to whether r is not 0.
func (l *gxLower) overflow(r uint32) {
	if l.live&(flagCF|flagOF) == 0 {
		return
	}
	// The other flags stay: r becomes 0 or 1 without a comparison: bit 63
	// of r | -r.
	l.addSub(64, true, false, gxT1, a64ZR, r, 0)
	l.logic(64, a64Orr, false, gxT1, gxT1, r, 0)
	l.extract(64, false, gxT1, gxT1, 63, 1)
	l.changeCFOF(gxT1, gxT1)
}

const (
	a64SMULL = 0x9b207c00
	a64UMULL = 0x9ba07c00
	a64SMULH = 0x9b407c00
	a64UMULH = 0x9bc07c00
	a64MUL   = 0x9b007c00
)

// multiply is MUL or IMUL of RAX by the operand, into RDX:RAX.
func (l *gxLower) multiply(i *gxInsn, signed bool) {
	size := i.size()
	r := l.readRM(i, size, gxT0)
	if size == 32 {
		op := uint32(a64UMULL)
		if signed {
			op = a64SMULL
		}
		l.word(op | r<<16 | gxRAX<<5 | gxT0)
		l.extract(64, false, gxRDX, gxT0, 32, 32)
		l.move(32, gxRAX, gxT0)
		if signed {
			l.extract(64, true, gxT2, gxT0, 0, 32)
			l.logic(64, a64Eor, false, gxT2, gxT2, gxT0, 0)
		} else {
			l.move(64, gxT2, gxRDX)
		}
		l.overflow(gxT2)
		return
	}
	op := uint32(a64UMULH)
	if signed {
		op = a64SMULH
	}
	l.word(op | r<<16 | gxRAX<<5 | gxT2)
	l.word(a64MUL | r<<16 | gxRAX<<5 | gxRAX)
	l.move(64, gxRDX, gxT2)
	if signed {
		l.word(0xca800000 | gxRAX<<16 | 63<<10 | gxT2<<5 | gxT2) // EOR T2, T2, RAX, ASR #63
	}
	l.overflow(gxT2)
}

// multiplyTo is IMUL of two operands into a register.
func (l *gxLower) multiplyTo(i *gxInsn, d uint32, a uint32, b uint32) {
	switch size := i.size(); size {
	case 64:
		l.word(a64SMULH | b<<16 | a<<5 | gxT2)
		l.word(a64MUL | b<<16 | a<<5 | d)
		l.word(0xca800000 | d<<16 | 63<<10 | gxT2<<5 | gxT2) // EOR T2, T2, Xd, ASR #63
	default:
		if size == 16 {
			l.extract(64, true, gxT0, a, 0, 16)
			l.extract(64, true, gxT1, b, 0, 16)
			a, b = gxT0, gxT1
		}
		l.word(a64SMULL | b<<16 | a<<5 | gxT0)
		l.extract(64, true, gxT2, gxT0, 0, size)
		l.logic(64, a64Eor, false, gxT2, gxT2, gxT0, 0)
		l.write(size, gxReg{r: d}, gxT0)
	}
	l.overflow(gxT2)
}

// bitTest is BT, BTS, BTR or BTC (kind 0-3).
func (l *gxLower) bitTest(i *gxInsn, kind uint32, isImm bool) {
	size := i.size()
	var a gxAddr
	r := i.rm
	if i.isMem {
		a = l.addr(i)
		r = gxT0
		l.load(size, r, a)
	}
	if isImm {
		l.constant(gxT1, uint64(i.imm)&uint64(size-1))
	} else {
		l.logicConst(64, a64And, gxT1, i.reg, uint64(size-1), 0)
	}
	l.variableShift(size, 0x24, gxT2, r, gxT1) // CF is its bit 0
	if kind != 0 {
		l.constant(gxG1, 1)
		l.variableShift(size, 0x20, gxT1, gxG1, gxT1) // the bit
		op, not := uint32(a64Orr), false
		switch kind {
		case 2:
			op, not = a64And, true
		case 3:
			op = a64Eor
		}
		l.logic(size, op, not, gxT0, r, gxT1, 0)
		if i.isMem {
			l.store(size, gxT0, a)
		} else {
			l.move(size, i.rm, gxT0)
		}
	}
	if l.live&flagCF != 0 {
		l.changeCF(gxT2)
	}
}

// bitScan is BSF or BSR: of 0 it sets ZF and leaves the register.
func (l *gxLower) bitScan(i *gxInsn, reverse bool) {
	size := i.size()
	r := l.readRM(i, size, gxT0)
	l.canonicalize()
	l.readNZCV(gxG0)
	l.addSubConst(size, true, true, a64ZR, r, 0, 0)
	if reverse {
		l.word(sf(size) | 0x5ac01000 | r<<5 | gxT1)                  // CLZ
		l.logicConst(size, a64Eor, gxT1, gxT1, uint64(size-1), gxG1) // size-1 less it
	} else {
		l.word(sf(size) | 0x5ac00000 | r<<5 | gxT1) // RBIT
		l.word(sf(size) | 0x5ac01000 | gxT1<<5 | gxT1)
	}
	l.csel(size, i.reg, i.reg, gxT1, condEQ)
	l.cset(gxT1, condEQ)
	l.setFlagBit(gxG0, gxT1, nzcvZ)
	l.writeNZCV(gxG0)
}

// stringInsn is MOVS, CMPS, STOS, LODS or SCAS of one element.
func (l *gxLower) stringInsn(i *gxInsn) {
	size := i.byteOr()
	step := int64(size / 8)
	// Backwards (DF) is kwemu's.
	l.extract(64, false, gxT0, gxRFL, 10, 1)
	l.stepIf(false, gxT0)
	src := gxAddr{mode: modeOffset, rn: gxRSI}
	if i.seg != gxNoSegment {
		src = gxAddr{mode: modeReg, rn: i.segBase(), rm: gxRSI}
	}
	dst := gxAddr{mode: modeOffset, rn: gxRDI}
	ax := gxReg{r: gxRAX}
	advance := func(r uint32) { l.addSubConst(64, false, false, r, r, step, 0) }
	switch i.op &^ 1 {
	case 0xa4:
		l.load(size, gxT0, src)
		l.store(size, gxT0, dst)
		advance(gxRSI)
		advance(gxRDI)
	case 0xa6:
		l.load(size, gxT0, src)
		l.load(size, gxT1, dst)
		advance(gxRSI)
		advance(gxRDI)
		l.resultFlags(aluKindCmp, size, gxT0, gxSrc{r: gxT1})
	case 0xaa:
		l.store(size, gxRAX, dst)
		advance(gxRDI)
	case 0xac:
		l.load(size, gxT0, src)
		advance(gxRSI)
		l.write(size, ax, gxT0)
	default:
		l.load(size, gxT0, dst)
		advance(gxRDI)
		l.resultFlags(aluKindCmp, size, gxRAX, gxSrc{r: gxT0})
	}
}

// insn lowers one instruction, which effect takes.
func (l *gxLower) insn(i *gxInsn) {
	if i.m == gxOF {
		l.insn0F(i)
		return
	}
	op := i.op
	switch {
	case op < 0x40:
		kind, size := uint32(op>>3), i.byteOr()
		if op&7 >= 4 {
			l.aluToReg(kind, size, gxReg{r: gxRAX}, gxSrc{imm: i.imm, isImm: true}, false)
			return
		}
		reg := i.regOperand(i.reg, size)
		if op&2 != 0 { // reg op= rm
			l.aluToReg(kind, size, reg, gxSrc{r: l.readRM(i, size, gxT0)}, false)
			return
		}
		l.aluToRM(i, kind, size, gxSrc{r: l.read(reg, gxT1)}, false)
	case op >= 0x50 && op <= 0x57:
		l.push(uint32(op&7) | uint32(i.rex&1)<<3)
	case op >= 0x58 && op <= 0x5f:
		l.popReg(uint32(op&7) | uint32(i.rex&1)<<3)
	case op == 0x8f:
		l.popReg(i.rm)
	case op == 0x63: // MOVSXD
		size := i.size()
		if i.isMem {
			l.loadSigned(32, gxT0, l.addr(i))
		} else {
			l.extract(64, true, gxT0, i.rm, 0, 32)
		}
		l.write(size, gxReg{r: i.reg}, gxT0)
	case op == 0x68, op == 0x6a:
		l.constant(gxT0, uint64(i.imm))
		l.push(gxT0)
	case op == 0x69, op == 0x6b:
		r := l.readRM(i, i.size(), gxT0)
		l.constant(gxT1, uint64(i.imm))
		l.multiplyTo(i, i.reg, r, gxT1)
	case op >= 0x70 && op <= 0x7f:
		l.jcc(i)
	case op == 0x80, op == 0x81, op == 0x83:
		size := i.size()
		if op == 0x80 {
			size = 8
		}
		l.aluToRM(i, i.ext(), size, gxSrc{imm: i.imm, isImm: true}, false)
	case op == 0x84, op == 0x85:
		size := i.byteOr()
		l.aluToRM(i, aluKindAnd, size, gxSrc{r: l.read(i.regOperand(i.reg, size), gxT1)}, true)
	case op == 0x86, op == 0x87:
		size := i.byteOr()
		a, b := i.regOperand(i.reg, size), i.regOperand(i.rm, size)
		l.exchange(size, a, b)
	case op >= 0x88 && op <= 0x8b:
		size := i.byteOr()
		reg, rm := i.regOperand(i.reg, size), i.regOperand(i.rm, size)
		switch {
		case !i.isMem && op&2 != 0:
			l.write(size, reg, l.read(rm, gxT0))
		case !i.isMem:
			l.write(size, rm, l.read(reg, gxT0))
		case op&2 == 0:
			l.store(size, l.read(reg, gxT0), l.addr(i))
		case size >= 32:
			l.load(size, reg.r, l.addr(i))
		default:
			l.load(size, gxT0, l.addr(i))
			l.write(size, reg, gxT0)
		}
	case op == 0x8d:
		if size := i.size(); size >= 32 {
			l.lea(min(size, i.addressSize()), i.reg, i)
			return
		}
		l.lea(i.addressSize(), gxT0, i)
		l.write(16, gxReg{r: i.reg}, gxT0)
	case op >= 0x90 && op <= 0x97:
		r := uint32(op&7) | uint32(i.rex&1)<<3
		if r != gxRAX { // else NOP or PAUSE
			l.exchange(i.size(), gxReg{r: gxRAX}, gxReg{r: r})
		}
	case op == 0x98: // CBW, CWDE, CDQE
		size := i.size()
		l.extract(64, true, gxT0, gxRAX, 0, size/2)
		l.write(size, gxReg{r: gxRAX}, gxT0)
	case op == 0x99: // CWD, CDQ, CQO
		size := i.size()
		l.extract(64, true, gxT0, gxRAX, size-1, 1)
		l.write(size, gxReg{r: gxRDX}, gxT0)
	case op >= 0xa0 && op <= 0xa3:
		size := i.byteOr()
		l.constant(gxT3, uint64(i.imm))
		a := gxAddr{mode: modeOffset, rn: gxT3}
		if i.seg != gxNoSegment {
			a = gxAddr{mode: modeReg, rn: i.segBase(), rm: gxT3}
		}
		if op&2 != 0 {
			l.store(size, gxRAX, a)
		} else {
			l.load(size, gxT0, a)
			l.write(size, gxReg{r: gxRAX}, gxT0)
		}
	case op == 0xa8, op == 0xa9:
		l.aluToReg(aluKindAnd, i.byteOr(), gxReg{r: gxRAX}, gxSrc{imm: i.imm, isImm: true}, true)
	case op >= 0xa4 && op <= 0xaf:
		l.stringInsn(i)
	case op >= 0xb0 && op <= 0xb7:
		l.constant(gxT0, uint64(i.imm)&0xff)
		l.write(8, i.regOperand(uint32(op&7)|uint32(i.rex&1)<<3, 8), gxT0)
	case op >= 0xb8 && op <= 0xbf:
		r, size := uint32(op&7)|uint32(i.rex&1)<<3, i.size()
		if size == 16 {
			l.constant(gxT0, uint64(i.imm)&0xffff)
			l.write(16, gxReg{r: r}, gxT0)
			return
		}
		l.constant(r, uint64(i.imm)&(^uint64(0)>>(64-size)))
	case op == 0xc0, op == 0xc1, op >= 0xd0 && op <= 0xd3:
		l.shift(i)
	case op == 0xc2, op == 0xc3:
		l.load(64, gxT0, gxAddr{mode: modeOffset, rn: gxRSP})
		l.jumpTo(gxT0, func() {
			l.addSubConst(64, false, false, gxRSP, gxRSP, 8+i.imm&0xffff, gxG0)
		})
	case op == 0xc6, op == 0xc7:
		size := i.byteOr()
		v := uint64(i.imm) & (^uint64(0) >> (64 - size))
		g := i.regOperand(i.rm, size)
		if !i.isMem && size >= 32 {
			l.constant(g.r, v)
			return
		}
		s := uint32(a64ZR)
		if v != 0 || !i.isMem {
			l.constant(gxT0, v)
			s = gxT0
		}
		if i.isMem {
			l.store(size, s, l.addr(i))
		} else {
			l.write(size, g, s)
		}
	case op == 0xc9: // LEAVE
		l.load(64, gxT0, gxAddr{mode: modeOffset, rn: gxRBP})
		l.addSubConst(64, false, false, gxRSP, gxRBP, 8, 0)
		l.move(64, gxRBP, gxT0)
	case op == 0xe2: // LOOP
		l.addSubConst(64, true, false, gxRCX, gxRCX, 1, 0)
		l.branch(i, insn{op: opCB, rt: gxRCX, nonzero: true, is64: true})
	case op == 0xe3: // JRCXZ
		l.branch(i, insn{op: opCB, rt: gxRCX, is64: true})
	case op == 0xe8:
		l.constant(gxT0, l.next)
		l.push(gxT0)
		l.jump(i)
	case op == 0xe9, op == 0xeb:
		l.jump(i)
	case op == 0xf5: // CMC
		l.carry(gxT0)
		l.logicConst(64, a64Eor, gxT0, gxT0, 1, 0)
		l.changeCF(gxT0)
	case op == 0xf8, op == 0xf9: // CLC, STC
		l.constant(gxT0, uint64(op&1))
		l.changeCF(gxT0)
	case op == 0xfc: // CLD
		l.logicConst(64, a64And, gxRFL, gxRFL, ^uint64(rflagsDF), 0)
	case op == 0xfd: // STD
		l.logicConst(64, a64Orr, gxRFL, gxRFL, rflagsDF, 0)
	case op == 0xf6, op == 0xf7:
		l.group3(i)
	case op == 0xfe, op == 0xff:
		l.group5(i)
	default:
		l.bad = true
	}
}

// jump ends the block with a jump to i's target.
func (l *gxLower) jump(i *gxInsn) {
	l.canonicalize()
	l.op(insn{op: opB, off: int64(l.next + uint64(i.imm) - l.pc)})
}

func (l *gxLower) exchange(size uint32, a, b gxReg) {
	ra := l.read(a, gxT0)
	if ra != gxT0 {
		l.move(64, gxT0, ra)
	}
	l.write(size, a, l.read(b, gxT1))
	l.write(size, b, gxT0)
}

func (l *gxLower) popReg(r uint32) {
	if r != gxRSP {
		l.pop(r)
		return
	}
	l.load(64, gxRSP, gxAddr{mode: modeOffset, rn: gxRSP})
}

// aluToRM is i's r/m operand op= b; CMP and TEST (test) set only the
// flags.
func (l *gxLower) aluToRM(i *gxInsn, kind, size uint32, b gxSrc, test bool) {
	switch {
	case !i.isMem:
		l.aluToReg(kind, size, i.regOperand(i.rm, size), b, test)
	case kind == aluKindCmp || test:
		l.load(size, gxT0, l.addr(i))
		l.resultFlags(kind, size, gxT0, b)
	default:
		l.aluToMem(kind, size, l.addr(i), b)
	}
}

// group3 is TEST, NOT, NEG, MUL, IMUL, DIV and IDIV.
func (l *gxLower) group3(i *gxInsn) {
	size := i.byteOr()
	switch k := i.ext(); k {
	case 0, 1:
		l.aluToRM(i, aluKindAnd, size, gxSrc{imm: i.imm, isImm: true}, true)
	case 2, 3:
		var a gxAddr
		g := i.regOperand(i.rm, size)
		r := uint32(gxT0)
		if i.isMem {
			a = l.addr(i)
			l.load(size, r, a)
		} else {
			r = l.read(g, gxT0)
		}
		if k == 2 {
			l.logic(max(size, 32), a64Orr, true, gxT2, a64ZR, r, 0)
		} else {
			l.addSub(max(size, 32), true, false, gxT2, a64ZR, r, 0)
		}
		if i.isMem {
			l.store(size, gxT2, a)
		}
		if k == 3 {
			l.negFlags(size, r)
		}
		if !i.isMem {
			l.write(size, g, gxT2)
		}
	case 4, 5:
		l.multiply(i, k == 5)
	default:
		l.divide(i, k == 7)
	}
}

// negFlags sets the flags of 0 - r.
func (l *gxLower) negFlags(size, r uint32) {
	l.flags = gxFlags{}
	if l.live == 0 {
		return
	}
	l.move(64, gxArg, r) // 0 ^ r
	if size < 32 {
		l.addSub(32, true, false, gxRes, a64ZR, r, 0)
		l.addSub(32, true, true, a64ZR, a64ZR, r, 32-size)
		return
	}
	l.addSub(size, true, true, gxRes, a64ZR, r, 0)
}

// group5 is INC, DEC, CALL, JMP and PUSH of an r/m operand.
func (l *gxLower) group5(i *gxInsn) {
	switch i.ext() {
	case 0, 1:
		l.incDec(i, i.byteOr(), i.ext() == 1)
	case 6:
		l.push(l.readRM(i, 64, gxT0))
	default:
		r := l.readRM(i, 64, gxT0)
		if i.ext() == 2 {
			l.move(64, gxT0, r) // CALL RSP: the target is read before the push
			r = gxT0
		}
		l.jumpTo(r, func() {
			if i.ext() == 2 {
				l.constant(gxT2, l.next)
				l.push(gxT2)
			}
		})
	}
}

// insn0F lowers an instruction of the 0F map.
func (l *gxLower) insn0F(i *gxInsn) {
	op := i.op
	switch {
	case op == 0x1e, op == 0x1f, op == 0x0d, op == 0x18:
	case op >= 0x40 && op <= 0x4f:
		size := i.size()
		r := l.readRM(i, size, gxT0)
		cc := uint32(op & 15)
		w := max(size, 32)
		if cc>>1 == 5 {
			// Without the flags: the bits that differ, where PF says so.
			l.parity(gxT1)
			if cc&1 == 0 {
				l.logicConst(64, a64Eor, gxT1, gxT1, 1, 0)
			}
			l.addSub(64, true, false, gxT1, a64ZR, gxT1, 0)
			l.logic(64, a64Eor, false, gxT2, i.reg, r, 0)
			l.logic(64, a64And, false, gxT2, gxT2, gxT1, 0)
			l.logic(64, a64Eor, false, gxT2, gxT2, i.reg, 0)
			l.write(size, gxReg{r: i.reg}, gxT2)
			return
		}
		cond := l.condition(cc)
		if size == 16 {
			l.csel(64, gxT2, r, i.reg, cond)
			l.write(16, gxReg{r: i.reg}, gxT2)
			return
		}
		l.csel(w, i.reg, r, i.reg, cond)
	case op >= 0x80 && op <= 0x8f:
		l.jcc(i)
	case op >= 0x90 && op <= 0x9f:
		cc := uint32(op & 15)
		if cc>>1 == 5 {
			l.parity(gxT0)
			if cc&1 == 0 {
				l.logicConst(64, a64Eor, gxT0, gxT0, 1, 0)
			}
		} else {
			l.cset(gxT0, l.condition(cc))
		}
		if i.isMem {
			l.store(8, gxT0, l.addr(i))
		} else {
			l.write(8, i.regOperand(i.rm, 8), gxT0)
		}
	case op == 0xa4, op == 0xac:
		l.doubleShift(i)
	case op == 0xa3, op == 0xab, op == 0xb3, op == 0xbb:
		l.bitTest(i, uint32(op>>3&3), false)
	case op == 0xba:
		l.bitTest(i, i.ext()&3, true)
	case op == 0xaf:
		l.multiplyTo(i, i.reg, i.reg, l.readRM(i, i.size(), gxT1))
	case op == 0xb6, op == 0xb7, op == 0xbe, op == 0xbf: // MOVZX, MOVSX
		from, size := uint32(8), i.size()
		if op&1 == 1 {
			from = 16
		}
		signed := op >= 0xbe
		d := i.reg
		if size == 16 || signed {
			d = gxT0
		}
		switch {
		case i.isMem && signed:
			l.loadSigned(from, d, l.addr(i))
		case i.isMem:
			l.load(from, d, l.addr(i))
		default:
			g := i.regOperand(i.rm, from)
			lsb := uint32(0)
			if g.high {
				lsb = 8
			}
			l.extract(64, signed, d, g.r, lsb, from)
		}
		if d == gxT0 {
			l.write(size, gxReg{r: i.reg}, gxT0)
		}
	case op == 0xbc, op == 0xbd:
		l.bitScan(i, op == 0xbd)
	case op >= 0xc8 && op <= 0xcf: // BSWAP
		r := uint32(op&7) | uint32(i.rex&1)<<3
		if i.w() {
			l.word(0xdac00c00 | r<<5 | r)
		} else {
			l.word(0x5ac00800 | r<<5 | r)
		}
	default:
		l.bad = true
	}
}
