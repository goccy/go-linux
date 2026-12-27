package translate

import (
	"fmt"
	mathbits "math/bits"
	"sync"
)

// x86Verify proves, on the x86-64 code of a block, what x86translate.go
// promises, before the block is placed in executable memory, as verify
// does for arm64 code: it does not trust the translator.
//
//   - Every byte decodes as an instruction of x86asm.go's forms
//     (decodeX86), from the block's start, and every branch lands on an
//     instruction of the block, on a stub (a placeholder JMP of
//     t.x86Refs) or goes through a link slot (JMP [r15 + rcx*8], rcx an
//     index below the slots there are).
//   - Every access to the guest's memory is at [p + o + d] where p is
//     the page of a TLB entry whose tag compared equal (the read half for
//     a load, the write half for a store) to the page of the last byte of
//     address A, o is A's offset in its page, and d plus the access's
//     bytes is within the bytes the tag check covered. While the
//     processor speculates past a mispredicted compare, p is another
//     entry's page (a guest page, or 0) and o < 4096: the access stays in
//     it and the few bytes after it.
//   - The state (r15) is read only at the guest's registers, NZCV, TPIDR,
//     the exclusive monitor, the counter word (miscCounter), the
//     interrupt word's address, the address of the guest's V registers
//     and the TLB, and written only at the guest's registers, NZCV,
//     TPIDR and the exclusive monitor, with guest values; the V
//     registers (512 bytes at that address) are read and written with
//     guest values only. No host value (r15, r14, a TLB page, a code
//     address) reaches a guest register, the guest's memory or a guest
//     computation, but for CNTVCT_EL0's SUB of r14 from the counter word:
//     a count of instructions, never an address, whose flags are the
//     runtime's.
//   - The host registers of the guest's (x86Pins) hold guest values
//     wherever the block goes on to another block, as they do where it
//     starts.
//   - r15, rsp and rbp are never written; r14 only by the charge of the
//     budget (the first instruction, and each meter) and refunds, which
//     give back less than the charge on any path; every cycle passes the
//     first instruction.
//   - A division never faults: its divisor was tested nonzero (and not
//     -1, for IDIV) and its dividend's high half is 0 (DIV) or the sign
//     of its low half (IDIV) on every path to it.
//   - Exits name what Run reads: a block's start for a budget or loop
//     exit, an access's or a meter's site, a constant reason.
func x86Verify(pc uint64, t translation, links int, metered bool) error {
	return x86VerifyIn(pc, t, 0, links, metered)
}

// x86VerifyIn is x86Verify of a translation whose links may take the
// slots from lo to hi (those of its chunk the CPU gave out).
func x86VerifyIn(pc uint64, t translation, lo, hi int, metered bool) error {
	sc := x86Scratches.Get().(*x86Scratch)
	defer x86Scratches.Put(sc)
	v := &x86verifier{pc: pc, t: t, linksLo: lo, links: hi, metered: metered, s: sc, edges: sc.edges[:0]}
	if t.metered != metered {
		return v.fail(-1, "a translation that is not as metered as it runs")
	}
	err := v.run()
	sc.edges = v.edges[:0]
	return err
}

// x86Scratch is an x86 verifier's working memory, which nothing keeps
// past its x86Verify: the next reuses it (x86Scratches).
type x86Scratch struct {
	ins    []xinsn
	at     []int
	index  []int32
	stub   []int
	site   []int16
	tg     []tgts
	in     []xregs
	has    []bool
	queued []bool
	done   []int
	color  []uint8
	stack  []cycleFrame
	edges  []xedge
	budget []bool
}

var x86Scratches = sync.Pool{New: func() any { return new(x86Scratch) }}

type xkind uint8

const (
	xkUnknown xkind = iota
	xkGuest         // a guest value (ann: what it is of an access's address)
	xkState         // r15
	xkBudget        // r14
	xkIRQPtr        // the interrupt word's address
	xkIRQ           // the interrupt word
	xkPage          // a TLB entry's page (org, woff), not yet checked
	xkChecked       // a TLB entry's page whose tag matched (org, woff, last)
	xkCode          // the address of block position cval
	xkVRegs         // the address of the guest's V registers (miscVRegs)
	xkFPState       // miscFPState: whether the guest's MXCSR is loaded, to test only
	xkFlagsAH       // rax after LAHF: the guest's flags in AH, the rest anything
	xkFlags         // and after SETcc of AL: the guest's in the low 16 bits
)

// Annotations of a guest value derived from an access's address (org:
// the address's version).
const (
	annNone    = iota
	annLastRaw // org + last
	annLast    // (org + last) >> 12
	annSet1    // org >> 12
	annSet2    // (org >> 12) & (tlbSets - 1)
	annSetOff  // the set's offset in the TLB, of org
	annLow     // the low 32 bits of org
	annOffset  // org's offset in its page
	annSign    // the sign of org, as CQO/CDQ (w: 64-bit)
)

type xval struct {
	cval uint64 // known: the constant
	ver  int32  // a guest value's version: the instruction that made it; -1 unknown
	org  int32  // annotations, page, checked: the address's version
	last int32  // annLastRaw, annLast, xkChecked: bytes-1 the check covers
	woff int32  // xkPage, xkChecked: the tag's place in a TLB set
	k    xkind
	ann  uint8
	// known: a constant, cval.
	known bool
	w     bool // annSign: of a 64-bit dividend
	// nz, nm1: tested nonzero, not -1, at 32 bits ([0]) or 64 ([1]).
	nz, nm1 [2]bool
	// aligned: a multiple of 1 << aligned: tested, or low bits of one that
	// was.
	aligned uint8
}

// Flags the verifier follows.
const (
	fUnknown = iota
	fTag     // CMP of annLast(org, last) with a TLB tag at woff
	fBudget  // the charge of the budget
	fTest    // TEST reg, reg (reg, ver, w)
	fCmpM1   // CMP reg, -1 (reg, ver, w)
	fLowBits // TEST reg, last (reg, ver), last one less than a power of 2
	fStub    // a floating-point stub's own (x86stubs.go)
	fFPState // TEST of miscFPState
	fIRQ     // TEST of the interrupt word
	// fOnly: the flag that condition cc and its negation read is a guest
	// computation's, the rest the runtime's: BT writes CF alone, BSR
	// defines ZF alone.
	fOnly
	// fRuntime: flags of the runtime's that nothing may read, neither a
	// branch nor a computation: those of a refund of the budget, or a CMC
	// of the runtime's flags.
	fRuntime
)

type xflags struct {
	k    uint8
	org  int32
	last int32
	woff int32
	reg  xreg
	ver  int32
	w    bool
	eq   bool // fTag: known equal on this path
	cc   xcond
}

// xregs is what the registers hold: those blocks write (scratchX86) in r;
// r15 is the state and r14 the budget throughout, and no other register is
// written.
type xregs struct {
	r        [12]xval
	f        xflags
	refunded int
	// xmm: the XMM registers (bits; 0-7) that hold guest values on
	// every path: written in the block before (at its start they hold
	// the host's).
	xmm uint8
	// fp: the guest's MXCSR is loaded on every path (stubFPLoad ran, or
	// miscFPState tested nonzero), which SSE needs: the host's may be
	// any.
	fp bool
}

// xScratch are the registers blocks write, in the order of xregs.r.
var xScratch = [12]xreg{rax, rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, r12, r13}

// xSlot is the place of each register in xregs.r, -1 for others.
var xSlot = func() (s [16]int8) {
	for i := range s {
		s[i] = -1
	}
	for i, g := range xScratch {
		s[g] = int8(i)
	}
	return s
}()

func (a *xregs) get(g xreg) xval {
	switch {
	case g == xS:
		return xval{k: xkState, ver: -1}
	case g == xBudget:
		return xval{k: xkBudget, ver: -1}
	case xSlot[g&15] >= 0:
		return a.r[xSlot[g&15]]
	}
	return xval{k: xkUnknown, ver: -1}
}

// set records x in scratch register g.
func (a *xregs) set(g xreg, x xval) { a.r[xSlot[g&15]] = x }

func (a *xregs) join(b *xregs) bool {
	changed := false
	if b.refunded > a.refunded {
		a.refunded = b.refunded
		changed = true
	}
	for i := range a.r {
		x, y := a.r[i], b.r[i]
		if x == y {
			continue
		}
		j := xval{k: xkUnknown, ver: -1}
		if x.k == xkGuest && y.k == xkGuest {
			j = xval{k: xkGuest, ver: -1}
		}
		if a.r[i] != j {
			a.r[i] = j
			changed = true
		}
	}
	if a.f != b.f {
		j := xflags{}
		if hostFlags(a.f) || hostFlags(b.f) {
			j.k = fRuntime // the runtime's on one path: nothing may read them
		}
		if a.f != j {
			a.f = j
			changed = true
		}
	}
	if x := a.xmm & b.xmm; x != a.xmm {
		a.xmm = x
		changed = true
	}
	if a.fp && !b.fp {
		a.fp = false
		changed = true
	}
	return changed
}

type x86verifier struct {
	pc uint64
	t  translation
	// linksLo, links: the link slots the block may take, from linksLo
	// to links.
	linksLo, links int
	metered        bool
	ins            []xinsn
	at             []int   // position of each instruction
	index          []int32 // position -> instruction, -1 for none
	stub           []int   // per instruction: the stub of a placeholder JMP, or -1
	site           []int16 // position -> the instruction of a site there, -1 for none
	tg             []tgts  // each instruction's targets
	s              *x86Scratch
	edges          []xedge // step's result, reused
	// budgetExit: the JMPs to stubBudget a charge's test goes to.
	budgetExit []bool
	in         []xregs
	has        []bool
}

func (v *x86verifier) fail(i int, format string, args ...any) error {
	at := -1
	if i >= 0 && i < len(v.at) {
		at = v.at[i]
	}
	return fmt.Errorf("translate: amd64 block at %#x refused at byte %d: %s", v.pc, at, fmt.Sprintf(format, args...))
}

func (v *x86verifier) run() error {
	code := v.t.code
	if len(code) == 0 || v.t.n <= 0 || v.t.n > maxBlock {
		return v.fail(-1, "no code, or %d instructions", v.t.n)
	}
	sc := v.s
	sc.index = sized(sc.index, len(code)+1)
	v.index = sc.index
	for p := range v.index {
		v.index[p] = -1
	}
	v.ins, v.at = sc.ins[:0], sc.at[:0]
	defer func() { sc.ins, sc.at = v.ins[:0], v.at[:0] }()
	for p := 0; p < len(code); {
		i, ok := decodeX86(code, p)
		if !ok {
			v.at = append(v.at, p)
			return v.fail(len(v.at)-1, "bytes that are no instruction the translator makes")
		}
		v.index[p] = int32(len(v.ins))
		v.ins = append(v.ins, i)
		v.at = append(v.at, p)
		p += i.len
	}
	n := len(v.ins)
	sc.stub = sized(sc.stub, n)
	v.stub = sc.stub
	for k := range v.stub {
		v.stub[k] = -1
	}
	for _, r := range v.t.x86Refs {
		k, ok := v.instrAt(r.at - 1)
		if !ok || v.ins[k].op != xJmp || v.ins[k].imm != 0 || r.stub < 0 || r.stub >= numStubs {
			return v.fail(-1, "a stub reference at %d that is no placeholder JMP", r.at)
		}
		v.stub[k] = r.stub
	}
	sc.site = sized(sc.site, len(code))
	v.site = sc.site
	for p := range v.site {
		v.site[p] = -1
	}
	if len(v.t.sites) > 255 {
		return v.fail(-1, "%d sites", len(v.t.sites))
	}
	for j, s := range v.t.sites {
		p, k := int(s>>8), int(s&0xff)
		if _, ok := v.instrAt(p); !ok || k >= v.t.n {
			return v.fail(-1, "a site at %d of instruction %d", p, k)
		}
		if j > 0 && p <= int(v.t.sites[j-1]>>8) {
			return v.fail(-1, "sites out of the order of their positions")
		}
		v.site[p] = int16(k)
	}
	if err := v.cycles(); err != nil {
		return err
	}
	if err := v.charges(); err != nil {
		return err
	}
	sc.in = sized(sc.in, n)
	sc.has = sized(sc.has, n)
	v.in, v.has = sc.in, sc.has
	for k := range v.in[0].r {
		v.in[0].r[k] = xval{k: xkUnknown, ver: -1}
	}
	for _, p := range x86Pins(v.t.marks != nil) {
		v.in[0].set(p.r, xval{k: xkGuest, ver: -1})
	}
	v.has[0] = true
	sc.queued = sized(sc.queued, n)
	queued := sc.queued
	queued[0] = true
	// Each instruction after all that go on to it (cycles: the reverse of
	// the order it was done with them in), and again only if what a branch
	// back to the start brings changes what holds there.
	for again := true; again; {
		again = false
		for j := n - 1; j >= 0; j-- {
			k := sc.done[j]
			if !queued[k] {
				continue
			}
			queued[k] = false
			outs, err := v.step(k, v.in[k])
			if err != nil {
				return err
			}
			for o := range outs {
				o := &outs[o]
				if !v.has[o.to] {
					v.in[o.to] = o.r
					v.has[o.to] = true
				} else if !v.in[o.to].join(&o.r) {
					continue
				}
				queued[o.to] = true
				again = again || o.to == 0
			}
		}
	}
	return nil
}

type xedge struct {
	to int
	r  xregs
}

// tgts are an instruction's targets: n of t.
type tgts struct {
	n int8
	t [2]int32
}

func (g tgts) list() []int32 { return g.t[:g.n] }

// targets are the instructions control goes to after k (none for an
// exit through a stub or a link).
func (v *x86verifier) targets(k int) (tgts, error) {
	i := v.ins[k]
	last := k+1 >= len(v.ins)
	at := func(p int) (int32, error) {
		t, ok := v.instrAt(p)
		if !ok {
			return 0, v.fail(k, "a branch to %d, no instruction of the block", p)
		}
		return int32(t), nil
	}
	switch i.op {
	case xJmp:
		if callStub(v.stub[k]) {
			// A call: it returns to where rdx points, the LEA right
			// before it.
			if k == 0 || v.ins[k-1].op != xLea || !v.ins[k-1].rip || v.ins[k-1].reg != rdx {
				return tgts{}, v.fail(k, "a call of a stub without its return address right before it")
			}
			t, err := at(v.ins[k-1].rel)
			return tgts{n: 1, t: [2]int32{t}}, err
		}
		if v.stub[k] >= 0 {
			return tgts{}, nil
		}
		t, err := at(i.rel)
		return tgts{n: 1, t: [2]int32{t}}, err
	case xJcc:
		t, err := at(i.rel)
		if err != nil {
			return tgts{}, err
		}
		if last {
			return tgts{}, v.fail(k, "a conditional branch at the end")
		}
		return tgts{n: 2, t: [2]int32{int32(k + 1), t}}, nil
	case xJmpMem, xJmpReg, xRet:
		return tgts{}, nil
	}
	if last {
		return tgts{}, v.fail(k, "code that runs past the block's end")
	}
	return tgts{n: 1, t: [2]int32{int32(k + 1)}}, nil
}

// charges checks the budget's charges: the first instruction, and each
// meter of a metered block, is followed by a JS to an exit of its own:
// LEA rcx of the charge's address and a JMP to stubBudget, the only
// budget exits there are (budgetExit).
func (v *x86verifier) charges() error {
	v.s.budget = sized(v.s.budget, len(v.ins))
	v.budgetExit = v.s.budget
	for k, i := range v.ins {
		if k != 0 && !(v.metered && v.isSite(v.at[k]) && i.op == xALUImm) {
			continue
		}
		if k+1 >= len(v.ins) {
			return v.fail(k, "a charge at the block's end")
		}
		j := v.ins[k+1]
		t, ok := v.instrAt(j.rel)
		if j.op != xJcc || j.cc != ccS || !ok || t+1 >= len(v.ins) {
			return v.fail(k+1, "a charge of the budget without its test")
		}
		l := v.ins[t]
		if l.op != xLea || !l.rip || l.reg != rcx || l.rel != v.at[k] || v.ins[t+1].op != xJmp || v.stub[t+1] != stubBudget {
			return v.fail(t, "a budget test to other than its exit")
		}
		v.budgetExit[t+1] = true
	}
	return nil
}

// cycles checks that every cycle passes instruction 0, and keeps each
// instruction's targets (tg) and the order it was done with them in
// (done): each after its targets, but for instruction 0 as one.
func (v *x86verifier) cycles() error {
	n := len(v.ins)
	sc := v.s
	sc.tg = sized(sc.tg, n)
	v.tg = sc.tg
	for k := range v.ins {
		ts, err := v.targets(k)
		if err != nil {
			return err
		}
		v.tg[k] = ts
	}
	sc.color = sized(sc.color, n)
	color := sc.color
	stack := sc.stack[:0]
	defer func() { sc.stack = stack[:0] }()
	sc.done = sc.done[:0]
	for root := range n {
		if color[root] != 0 {
			continue
		}
		color[root] = 1
		stack = append(stack[:0], cycleFrame{root, 0})
		for len(stack) > 0 {
			f := &stack[len(stack)-1]
			ts := v.tg[f.i]
			// Edges into instruction 0 are left out: a cycle through it
			// is charged there.
			for f.next < int(ts.n) && ts.t[f.next] == 0 {
				f.next++
			}
			if f.next == int(ts.n) {
				color[f.i] = 2
				sc.done = append(sc.done, f.i)
				stack = stack[:len(stack)-1]
				continue
			}
			t := int(ts.t[f.next])
			f.next++
			switch color[t] {
			case 1:
				return v.fail(f.i, "a cycle that does not pass the charge of the budget")
			case 0:
				color[t] = 1
				stack = append(stack, cycleFrame{t, 0})
			}
		}
	}
	return nil
}

func scratchX86(r xreg) bool { return xSlot[r&15] >= 0 }

// pinned says whether the host register r is a guest register's.
func (v *x86verifier) pinned(r xreg) bool {
	for _, p := range x86Pins(v.t.marks != nil) {
		if p.r == r {
			return true
		}
	}
	return false
}

// pinsHeld refuses to leave the block for another one unless the guest's
// registers' host registers hold guest values.
func (v *x86verifier) pinsHeld(k int, r *xregs) error {
	for _, p := range x86Pins(v.t.marks != nil) {
		if !isGuestVal(r.get(p.r)) {
			return v.fail(k, "register %d, a guest register's, left with no guest value", p.r)
		}
	}
	return nil
}

func isGuestVal(x xval) bool { return x.k == xkGuest }

// guestSlot says whether m is a guest register's place in the state.
func guestSlot(m mem) bool {
	return m.base == xS && m.index == rsp && m.disp >= int32(slot(0)) && m.disp <= int32(slot(31)) && (m.disp-int32(slot(0)))%8 == 0
}

// vregsAccess says whether m is an access of bytes within the guest's
// V registers (512 bytes at the address miscVRegs holds) or of its FPCR
// or FPSR (4 bytes each, before them in struct kw_regs), which hold guest
// values only; or, of an x86 guest's block, of the high halves of its YMM
// registers (gxVecs).
func vregsAccess(r *xregs, m mem, x86 bool, bytes int32) bool {
	if m.index != rsp || m.base == xS || r.get(m.base).k != xkVRegs {
		return false
	}
	fpcr, fpsr := int32(regsFPCR-regsV), int32(regsFPSR-regsV)
	// In 64 bits: a displacement near 2^31 must not wrap past the bound.
	end := int64(m.disp) + int64(bytes)
	if x86 && m.disp >= upperOffset-gxVOffset && end <= upperOffset-gxVOffset+16*16 {
		return true
	}
	return m.disp >= 0 && end <= 512 || bytes == 4 && (m.disp == fpcr || m.disp == fpsr)
}

// guestField says whether m is a place in the state that holds the
// guest's values: its registers, NZCV, TPIDR, the exclusive monitor.
func guestField(m mem) bool {
	return guestSlot(m) || stateField(m, miscNZCV) || stateField(m, miscTPIDR) || stateField(m, miscResvAddr) || stateField(m, miscResvSize)
}

func stateField(m mem, field int) bool {
	return m.base == xS && m.index == rsp && m.disp == int32(8*field)
}

// tlbPlace is the place in a set (tlbOffset + 16 * half + 32 * way) of
// a TLB operand [r15 + rsi + disp] (with plus: 8 for the page), and
// whether it is one.
func tlbPlace(m mem, plus int32) (int32, bool) {
	if m.base != xS || m.index == rsp || m.scale != 1 {
		return 0, false
	}
	w := m.disp - plus
	switch w {
	case tlbOffset, tlbOffset + 16, tlbOffset + 32, tlbOffset + 48:
		return w, true
	}
	return 0, false
}

// hostFlags says whether the flags are of the runtime's own operations
// (the budget, a TLB tag), which must not reach a guest value.
func hostFlags(f xflags) bool {
	return f.k == fBudget || f.k == fTag || f.k == fStub || f.k == fFPState || f.k == fIRQ || f.k == fOnly || f.k == fRuntime
}

// shiftsNone says whether a shift by a constant is one by 0, of which the
// processor takes the low 5 bits (6 of a 64-bit operand's).
func (i xinsn) shiftsNone() bool {
	if i.w {
		return i.imm&63 == 0
	}
	return i.imm&31 == 0
}

// hostFlag says whether condition cc reads a flag of the runtime's.
func hostFlag(f xflags, cc xcond) bool {
	return hostFlags(f) && !(f.k == fOnly && f.cc == cc&^1)
}

// halfX86 is the TLB half (tlbOffset: read, tlbOffset+16: write) of a
// place in a set.
func halfX86(woff int32) int32 { return tlbOffset + (woff-tlbOffset)&16 }

func (v *x86verifier) step(k int, r xregs) ([]xedge, error) {
	i := v.ins[k]
	pos := v.at[k]
	all := func(r xregs) ([]xedge, error) {
		v.edges = v.edges[:0]
		for _, t := range v.tg[k].list() {
			v.edges = append(v.edges, xedge{int(t), r})
		}
		return v.edges, nil
	}
	get := func(g xreg) xval { return r.get(g) }
	fresh := func() xval { return xval{k: xkGuest, ver: int32(k)} }
	clobber := func() { r.f = xflags{} }
	// partly: the instruction leaves some flags as they were, or undefined,
	// which may be the same: the runtime's stay so.
	partly := func() {
		if hostFlags(r.f) {
			r.f = xflags{k: fRuntime}
		} else {
			clobber()
		}
	}
	// only: as partly, but it writes the flag of condition cc.
	only := func(cc xcond) {
		if hostFlags(r.f) {
			r.f = xflags{k: fOnly, cc: cc}
		} else {
			clobber()
		}
	}
	guestIn := func(gs ...xreg) error {
		for _, g := range gs {
			if !isGuestVal(get(g)) {
				return v.fail(k, "a computation on register %d, which holds no guest value", g)
			}
		}
		return nil
	}
	// The budget's charge: the first instruction, and a metered block's
	// meters (a site).
	if k == 0 || v.metered && v.isSite(pos) && i.op == xALUImm {
		want := int64(v.t.n)
		if v.metered {
			want = 1
		}
		if i.op != xALUImm || !i.w || i.rm != r14 || i.sub != byte(aluSub) || i.imm != want {
			return nil, v.fail(k, "no charge of the budget for the block's instructions")
		}
		if k == 0 {
			r.refunded = 0
		}
		r.f = xflags{k: fBudget}
		return all(r)
	}
	switch i.op {
	case xMovImm:
		x := fresh()
		x.known, x.cval = true, uint64(i.imm)
		if !i.w && i.imm < 0 {
			x.cval = uint64(uint32(i.imm))
		}
		return v.wrote(k, &r, i.reg, x, all)
	case xMovRR:
		// MOV rm, reg: rm = reg.
		s := get(i.reg)
		if s.k != xkGuest {
			return nil, v.fail(k, "a move of a value that is no guest value")
		}
		// Of a guest register's host register the copy is a value of its
		// own, as a load of it from the state is: one version whichever
		// path wrote the register, and an address like any other however
		// the guest computed it.
		if v.pinned(i.reg) {
			return v.wrote(k, &r, i.rm, fresh(), all)
		}
		x := s
		if !i.w {
			x = fresh()
			if s.ann == annNone && s.ver >= 0 && i.rm != i.reg {
				x.ann, x.org, x.aligned = annLow, s.ver, s.aligned
			}
		}
		return v.wrote(k, &r, i.rm, x, all)
	case xLoad, xLoadExt:
		return v.load(k, &r, i, all)
	case xStore:
		return v.store(k, &r, i, all)
	case xLea:
		if i.rip {
			return v.wrote(k, &r, i.reg, xval{k: xkCode, ver: -1, cval: uint64(i.rel)}, all)
		}
		if i.m.index != rsp || i.m.base == xS || !isGuestVal(get(i.m.base)) {
			return nil, v.fail(k, "an address computed of other than one guest value")
		}
		x := fresh()
		if b := get(i.m.base); b.ver >= 0 && b.ann == annNone && i.m.disp >= 0 && i.m.disp < 64 {
			x.ann, x.org, x.last = annLastRaw, b.ver, i.m.disp
		}
		return v.wrote(k, &r, i.reg, x, all)
	case xALU:
		if i.isMem {
			// CMP rdx, [r15 + rsi + tag]: the TLB tag check.
			woff, ok := tlbPlace(i.m, 0)
			if !ok || aluOp(i.sub) != aluCmp || !i.w {
				return nil, v.fail(k, "an operation on memory that is no TLB tag check")
			}
			l, s := get(i.reg), get(i.m.index)
			if l.ann != annLast || s.ann != annSetOff || l.org != s.org {
				return nil, v.fail(k, "a TLB tag compared with no access's last byte, or at another set")
			}
			r.f = xflags{k: fTag, org: l.org, last: l.last, woff: woff}
			return all(r)
		}
		// rm = rm op reg.
		if (aluOp(i.sub) == aluAdc || aluOp(i.sub) == aluSbb) && hostFlag(r.f, ccB) {
			return nil, v.fail(k, "an add or subtract with a carry of the runtime's")
		}
		if aluOp(i.sub) == aluXor && i.rm == i.reg {
			x := fresh()
			x.known, x.cval = true, 0
			clobber()
			return v.wrote(k, &r, i.rm, x, all)
		}
		if i.reg == xBudget {
			// CNTVCT_EL0 (x86translate.go, sysCounter): SUB rm, r14 of
			// the counter word less the budget, a count of
			// instructions; the flags are of the budget's.
			if aluOp(i.sub) != aluSub || !i.w || i.rm == xBudget || get(xBudget).k != xkBudget {
				return nil, v.fail(k, "an operation on the budget other than CNTVCT_EL0's subtraction")
			}
			if err := guestIn(i.rm); err != nil {
				return nil, err
			}
			clobber()
			r.f = xflags{k: fRuntime}
			return v.wrote(k, &r, i.rm, fresh(), all)
		}
		if err := guestIn(i.rm, i.reg); err != nil {
			return nil, err
		}
		clobber()
		if aluOp(i.sub) == aluCmp {
			return all(r)
		}
		return v.wrote(k, &r, i.rm, fresh(), all)
	case xALUImm:
		if i.rm == r14 {
			// A refund: on a path out of the block or forward in it,
			// less than the charge.
			if aluOp(i.sub) != aluAdd || !i.w || v.metered || i.imm <= 0 {
				return nil, v.fail(k, "a change of the budget other than a refund")
			}
			r.refunded += int(i.imm)
			if r.refunded >= v.t.n {
				return nil, v.fail(k, "refunds of as much as the charge")
			}
			r.f = xflags{k: fRuntime} // of the budget's
			return all(r)
		}
		x := get(i.rm)
		if err := guestIn(i.rm); err != nil {
			return nil, err
		}
		clobber()
		switch {
		case aluOp(i.sub) == aluCmp:
			if i.imm == -1 {
				r.f = xflags{k: fCmpM1, reg: i.rm, ver: x.ver, w: i.w}
			}
			return all(r)
		case aluOp(i.sub) == aluAnd && i.imm == tlbSets-1 && !i.w && x.ann == annSet1:
			y := fresh()
			y.ann, y.org = annSet2, x.org
			return v.wrote(k, &r, i.rm, y, all)
		case aluOp(i.sub) == aluAnd && i.imm == 0xfff && !i.w && x.ann == annLow:
			y := fresh()
			y.ann, y.org, y.aligned = annOffset, x.org, x.aligned
			return v.wrote(k, &r, i.rm, y, all)
		}
		return v.wrote(k, &r, i.rm, fresh(), all)
	case xTest, xTestImm:
		g := i.rm
		if get(g).k == xkFPState && i.op == xTest && i.reg == g {
			r.f = xflags{k: fFPState, reg: g}
			return all(r)
		}
		if err := guestIn(g); err != nil {
			// The interrupt word's test.
			if get(g).k == xkIRQ && i.op == xTest && i.reg == g {
				r.f = xflags{k: fIRQ}
				return all(r)
			}
			return nil, err
		}
		clobber()
		if i.op == xTest {
			if err := guestIn(i.reg); err != nil {
				return nil, err
			}
			if i.reg == g {
				r.f = xflags{k: fTest, reg: g, ver: get(g).ver, w: i.w}
			}
		} else if i.imm > 0 && i.imm < 0xfff && i.imm&(i.imm+1) == 0 {
			r.f = xflags{k: fLowBits, reg: g, ver: get(g).ver, last: int32(i.imm)}
		}
		return all(r)
	case xShiftImm, xShiftCL:
		x := get(i.rm)
		if err := guestIn(i.rm); err != nil {
			return nil, err
		}
		if i.op == xShiftCL {
			if err := guestIn(rcx); err != nil {
				return nil, err
			}
		}
		// A count of 0 changes no flag, a rotation CF and OF alone.
		if i.op == xShiftCL || i.shiftsNone() || shiftOp(i.sub) == shRor || shiftOp(i.sub) == shRol {
			partly()
		} else {
			clobber()
		}
		y := fresh()
		if i.op == xShiftImm && i.w {
			switch {
			case shiftOp(i.sub) == shShr && i.imm == 12 && x.ann == annLastRaw:
				y.ann, y.org, y.last = annLast, x.org, x.last
			case shiftOp(i.sub) == shShr && i.imm == 12 && x.ann == annNone && x.ver >= 0:
				y.ann, y.org = annSet1, x.ver
			}
		}
		if i.op == xShiftImm && !i.w && shiftOp(i.sub) == shShl && i.imm == 6 && x.ann == annSet2 {
			y.ann, y.org = annSetOff, x.org
		}
		return v.wrote(k, &r, i.rm, y, all)
	case xUnary:
		if err := guestIn(i.rm); err != nil {
			return nil, err
		}
		switch unOp(i.sub) {
		case unNot: // no flag
			return v.wrote(k, &r, i.rm, fresh(), all)
		case unNeg:
			clobber()
		default:
			partly()
		}
		switch unOp(i.sub) {
		case unNeg:
			return v.wrote(k, &r, i.rm, fresh(), all)
		case unMul, unImul:
			if err := guestIn(rax); err != nil {
				return nil, err
			}
			// Two values: only one may have the instruction's version.
			r.set(rax, fresh())
			r.set(rdx, xval{k: xkGuest, ver: -1})
			return all(r)
		default: // DIV, IDIV
			d, hi := get(i.rm), get(rdx)
			if err := guestIn(rax); err != nil {
				return nil, err
			}
			w := 0
			if i.w {
				w = 1
			}
			if !d.nz[w] {
				return nil, v.fail(k, "a division by a divisor not tested nonzero")
			}
			if unOp(i.sub) == unDiv {
				if !hi.known || hi.cval != 0 {
					return nil, v.fail(k, "an unsigned division of a dividend whose high half is not 0")
				}
			} else if !d.nm1[w] || hi.ann != annSign || hi.org != get(rax).ver || hi.w != i.w || get(rax).ver < 0 {
				return nil, v.fail(k, "a signed division that may overflow")
			}
			r.set(rax, fresh())
			r.set(rdx, xval{k: xkGuest, ver: -1})
			return all(r)
		}
	case xImul, xBsr, xCmov:
		if err := guestIn(i.reg, i.rm); err != nil {
			return nil, err
		}
		if i.op == xCmov && hostFlag(r.f, i.cc) {
			return nil, v.fail(k, "a CMOV on flags of the runtime's")
		}
		switch i.op {
		case xImul:
			partly()
		case xBsr:
			only(ccE)
		}
		return v.wrote(k, &r, i.reg, fresh(), all)
	case xCqo:
		if err := guestIn(rax); err != nil {
			return nil, err
		}
		x := fresh()
		x.ann, x.org, x.w = annSign, get(rax).ver, i.w
		return v.wrote(k, &r, rdx, x, all)
	case xBswap:
		if err := guestIn(i.reg); err != nil {
			return nil, err
		}
		return v.wrote(k, &r, i.reg, fresh(), all)
	case xShrd:
		if err := guestIn(i.reg, i.rm); err != nil {
			return nil, err
		}
		if i.shiftsNone() {
			partly()
		} else {
			clobber()
		}
		return v.wrote(k, &r, i.rm, fresh(), all)
	case xLahf:
		if hostFlags(r.f) {
			return nil, v.fail(k, "a LAHF of flags of the runtime's")
		}
		return v.wrote(k, &r, rax, xval{k: xkFlagsAH, ver: -1}, all)
	case xSahf:
		// All but OF, which stays whose it is.
		if err := guestIn(rax); err != nil {
			return nil, err
		}
		if hostFlags(r.f) {
			return nil, v.fail(k, "a SAHF that leaves OF of the runtime's")
		}
		clobber()
		return all(r)
	case xAddAL:
		if err := guestIn(rax); err != nil {
			return nil, err
		}
		clobber()
		return v.wrote(k, &r, rax, fresh(), all)
	case xSetcc:
		if hostFlag(r.f, i.cc) {
			return nil, v.fail(k, "a SETcc of flags of the runtime's")
		}
		x := get(i.rm)
		if x.k == xkFlagsAH {
			return v.wrote(k, &r, i.rm, xval{k: xkFlags, ver: -1}, all)
		}
		if !x.known || x.cval != 0 {
			return nil, v.fail(k, "a SETcc into a register not cleared first")
		}
		return v.wrote(k, &r, i.rm, fresh(), all)
	case xBtImm, xBtReg:
		if err := guestIn(i.rm); err != nil {
			return nil, err
		}
		if i.op == xBtReg {
			if err := guestIn(i.reg); err != nil {
				return nil, err
			}
		}
		only(ccB)
		return all(r)
	case xCmc:
		// It flips CF alone: the others stay whose they are.
		if r.f.k == fOnly && r.f.cc == ccB {
			return all(r)
		}
		if hostFlags(r.f) {
			r.f = xflags{k: fRuntime}
		} else {
			clobber()
		}
		return all(r)
	case xJcc:
		return v.jcc(k, r)
	case xJmp:
		if s := v.stub[k]; callStub(s) {
			// It returns where rdx points: to the LEA's target (targets),
			// an LFENCE, which a misprediction of the stub's JMP rdx
			// reaches too (every return is to one): nothing runs there
			// on what another place's registers held.
			ret := v.ins[k-1].rel
			if x := get(rdx); x.k != xkCode || x.cval != uint64(ret) {
				return nil, v.fail(k, "a call of a stub with rdx not its return address")
			}
			if t := int(v.tg[k].t[0]); v.ins[t].op != xLfence {
				return nil, v.fail(k, "a stub's return to other than an LFENCE")
			}
			unknown := xval{k: xkUnknown, ver: -1}
			if s == stubCAS16 {
				// CASP of X registers: a store of guest values (r9, r11)
				// at a checked address, compared with guest values (rax,
				// r10), which takes what the memory held (rax, rdx). rcx,
				// rsi and r10 (what rbx held) are the stub's.
				if err := guestIn(rax, r10, r9, r11); err != nil {
					return nil, err
				}
				if err := v.guestAccess(k, &r, memIdx(rdi, r8, 0), 16, true); err != nil {
					return nil, err
				}
				// rax and rdx are of one version no more than a MUL's
				// halves are (a test of one says nothing of the other);
				// the flags are the stub's TEST of rax.
				r.set(rax, fresh())
				r.set(rdx, xval{k: xkGuest, ver: -1})
				r.set(rcx, unknown)
				r.set(rsi, unknown)
				r.set(r10, unknown)
				clobber()
				return all(r)
			}
			if s == stubFPDone && !isGuestVal(get(rax)) {
				return nil, v.fail(k, "flags for stubFPDone that are no guest value")
			}
			if s == stubFPLoad {
				r.fp = true
			}
			// rax (fpFlags: MXCSR's flags, a guest value), rcx, rdx
			// and the flags are the stub's.
			r.set(rax, unknown)
			if s == stubFPFlags {
				r.set(rax, fresh())
			}
			r.set(rcx, unknown)
			r.set(rdx, unknown)
			r.f = xflags{k: fStub}
			return all(r)
		}
		if s := v.stub[k]; s >= 0 {
			return nil, v.toStub(k, r, s)
		}
		return all(r)
	case xLfence, xMfence:
		return all(r)
	case xXadd, xXchg, xCmpxchg:
		// An atomic read and write of the guest's memory (a store, through
		// a checked page's write half) with a guest value, which takes
		// what the memory held: a guest value. CMPXCHG compares rax, a
		// guest value, and writes it.
		if err := guestIn(i.reg); err != nil {
			return nil, err
		}
		if err := v.guestAccess(k, &r, i.m, int32(i.size), true); err != nil {
			return nil, err
		}
		if i.op != xXchg { // XCHG writes no flags
			clobber() // of a guest computation
		}
		if i.op == xCmpxchg {
			if err := guestIn(rax); err != nil {
				return nil, err
			}
			r.set(rax, fresh())
			// It writes the memory on one path and rax on the other;
			// i.reg keeps what it held.
			return all(r)
		}
		return v.wrote(k, &r, i.reg, fresh(), all)
	case xSSE, xSSEFromGen, xSSEToGen, xSSEFlags, xSSELoad, xSSEStore:
		if i.mxcsr && !r.fp {
			return nil, v.fail(k, "floating point where the guest's MXCSR may not be loaded")
		}
		if (i.op == xSSELoad || i.op == xSSEStore) && (i.mAligned || !vregsAccess(&r, i.m, v.t.marks != nil, 16)) {
			if err := v.guestAccess(k, &r, i.m, 16, i.op == xSSEStore); err != nil {
				return nil, err
			}
			// MOVDQA faults on an address that is not aligned (the page is).
			if i.mAligned && (get(i.m.index).aligned < 4 || i.m.disp&15 != 0) {
				return nil, v.fail(k, "an aligned access whose address was not tested aligned")
			}
		}
		if i.xread&^r.xmm != 0 {
			return nil, v.fail(k, "a read of an XMM register the block has not written")
		}
		r.xmm |= i.xwrite
		switch i.op {
		case xSSEFromGen:
			if err := guestIn(i.rm); err != nil {
				return nil, err
			}
		case xSSEToGen:
			return v.wrote(k, &r, i.reg, fresh(), all)
		case xSSEFlags:
			clobber()
		}
		return all(r)
	case xJmpMem:
		// JMP [r15 + rcx*8]: a link slot.
		x := get(rcx)
		if i.m.base != xS || i.m.index != rcx || i.m.scale != 8 || i.m.disp != 0 {
			return nil, v.fail(k, "an indirect branch that is no link")
		}
		if !x.known || x.cval%2 != 0 || x.cval < uint64(linkIndex(uint32(v.linksLo))) || x.cval >= uint64(linkIndex(uint32(min(v.links, maxLinks)))) {
			return nil, v.fail(k, "a link through no slot of the CPU's")
		}
		return nil, v.pinsHeld(k, &r)
	}
	return nil, v.fail(k, "an instruction blocks do not have")
}

// wrote records that the instruction wrote x to g.
func (v *x86verifier) wrote(k int, r *xregs, g xreg, x xval, all func(xregs) ([]xedge, error)) ([]xedge, error) {
	if !scratchX86(g) {
		return nil, v.fail(k, "a write of register %d", g)
	}
	r.set(g, x)
	return all(*r)
}

func (v *x86verifier) isSite(p int) bool { return p >= 0 && p < len(v.site) && v.site[p] >= 0 }

// instrAt is the instruction at position p, if one starts there.
func (v *x86verifier) instrAt(p int) (int, bool) {
	if p < 0 || p >= len(v.index) || v.index[p] < 0 {
		return 0, false
	}
	return int(v.index[p]), true
}

// load checks a load: of a guest register, NZCV, TPIDR, the interrupt
// word, a TLB page, or the guest's memory.
func (v *x86verifier) load(k int, r *xregs, i xinsn, all func(xregs) ([]xedge, error)) ([]xedge, error) {
	if !i.isMem {
		// MOVZX, MOVSX of a register.
		if r.get(i.rm).k == xkFlags && i.size == 2 { // the guest's bits alone
			return v.wrote(k, r, i.reg, xval{k: xkGuest, ver: int32(k)}, all)
		}
		if !isGuestVal(r.get(i.rm)) {
			return nil, v.fail(k, "an extension of a value that is no guest value")
		}
		return v.wrote(k, r, i.reg, xval{k: xkGuest, ver: int32(k)}, all)
	}
	m := i.m
	guest := xval{k: xkGuest, ver: int32(k)}
	switch {
	case i.op == xLoad && guestField(m), i.op == xLoadExt && i.size == 2 && !i.signed && stateField(m, miscNZCV):
		return v.wrote(k, r, i.reg, guest, all)
	case i.op == xLoad && i.w && stateField(m, miscCounter):
		// CNTVCT_EL0 plus the budget (x86translate.go, sysCounter).
		return v.wrote(k, r, i.reg, guest, all)
	case i.op == xLoad && i.w && stateField(m, miscVRegs):
		return v.wrote(k, r, i.reg, xval{k: xkVRegs, ver: -1}, all)
	case vregsAccess(r, m, v.t.marks != nil, int32(i.size)):
		return v.wrote(k, r, i.reg, guest, all)
	case i.op == xLoad && i.w && stateField(m, miscFPState):
		// Whether the guest's MXCSR is loaded (stubFPLoad): the runtime's,
		// for a test and a branch only.
		return v.wrote(k, r, i.reg, xval{k: xkFPState, ver: -1}, all)
	case i.op == xLoad && i.w && stateField(m, miscIRQ):
		return v.wrote(k, r, i.reg, xval{k: xkIRQPtr, ver: -1}, all)
	case i.op == xLoad && !i.w && m.index == rsp && m.disp == 0 && r.get(m.base).k == xkIRQPtr:
		return v.wrote(k, r, i.reg, xval{k: xkIRQ, ver: -1}, all)
	}
	if woff, ok := tlbPlace(m, 8); ok && i.op == xLoad && i.w {
		s := r.get(m.index)
		if s.ann != annSetOff {
			return nil, v.fail(k, "a TLB page loaded at no access's set")
		}
		x := xval{k: xkPage, ver: -1, org: s.org, woff: woff}
		if r.f.k == fTag && r.f.eq && r.f.org == s.org && r.f.woff == woff {
			x = xval{k: xkChecked, ver: -1, org: s.org, woff: halfX86(woff), last: r.f.last}
		}
		return v.wrote(k, r, i.reg, x, all)
	}
	if err := v.guestAccess(k, r, m, int32(i.size), false); err != nil {
		return nil, err
	}
	return v.wrote(k, r, i.reg, guest, all)
}

// store checks a store: of a guest value, to a guest register, NZCV,
// TPIDR, or the guest's memory.
func (v *x86verifier) store(k int, r *xregs, i xinsn, all func(xregs) ([]xedge, error)) ([]xedge, error) {
	m := i.m
	if x := r.get(i.reg); stateField(m, miscNZCV) && i.size == 2 && (x.k == xkFlags || isGuestVal(x)) {
		return all(*r)
	}
	if !isGuestVal(r.get(i.reg)) {
		return nil, v.fail(k, "a store of a value that is no guest value")
	}
	if vregsAccess(r, m, v.t.marks != nil, int32(i.size)) {
		return all(*r)
	}
	if guestField(m) {
		if i.size != 8 {
			return nil, v.fail(k, "a store of part of a guest register")
		}
		return all(*r)
	}
	if err := v.guestAccess(k, r, m, int32(i.size), true); err != nil {
		return nil, err
	}
	return all(*r)
}

// guestAccess checks an access of bytes at m to the guest's memory.
func (v *x86verifier) guestAccess(k int, r *xregs, m mem, bytes int32, store bool) error {
	if m.base == xS || m.index == rsp || m.scale != 1 {
		return v.fail(k, "an access to memory that is neither the state's nor a checked guest page")
	}
	p, o := r.get(m.base), r.get(m.index)
	if p.k != xkChecked || o.ann != annOffset || o.org != p.org {
		return v.fail(k, "a guest access without a TLB check of its address")
	}
	// A load may go through the write half: a page the guest may write
	// it may read (pageOf refuses a writable page that is not readable).
	if store && halfX86(p.woff) != tlbOffset+16 {
		return v.fail(k, "a store through the TLB's read half")
	}
	// In 64 bits: a displacement near 2^31 must not wrap past the bound.
	if m.disp < 0 || int64(m.disp)+int64(bytes) > int64(p.last)+1 {
		return v.fail(k, "an access of %d bytes at %d checked for %d", bytes, m.disp, p.last+1)
	}
	return nil
}

// jcc follows a conditional branch: the TLB check's equality, and the
// divisor's tests, hold on the edges that imply them.
func (v *x86verifier) jcc(k int, r xregs) ([]xedge, error) {
	i := v.ins[k]
	ts := v.tg[k].t
	fall, taken := r, r
	switch r.f.k {
	case fRuntime, fOnly:
		if hostFlag(r.f, i.cc) {
			return nil, v.fail(k, "a branch on flags of the runtime's")
		}
	case fTag:
		// Equal on the JNE's fall-through, the JE's branch; a checked
		// page loaded before the branch (the second way's) is checked
		// there.
		var eqEdge *xregs
		switch i.cc {
		case ccNE:
			eqEdge = &fall
		case ccE:
			eqEdge = &taken
		}
		if eqEdge != nil {
			eqEdge.f.eq = true
			for g, x := range eqEdge.r {
				if x.k == xkPage && x.org == r.f.org && x.woff == r.f.woff {
					eqEdge.r[g] = xval{k: xkChecked, ver: -1, org: x.org, woff: halfX86(x.woff), last: r.f.last}
				}
			}
		}
	case fTest, fCmpM1:
		// Not equal (to 0, to -1) on the JE's fall-through, JNE's branch.
		var neEdge *xregs
		switch i.cc {
		case ccE:
			neEdge = &fall
		case ccNE:
			neEdge = &taken
		}
		if neEdge != nil {
			if x := neEdge.get(r.f.reg); x.k == xkGuest && x.ver == r.f.ver && x.ver >= 0 {
				w := 0
				if r.f.w {
					w = 1
				}
				if r.f.k == fTest {
					x.nz[w] = true
				} else {
					x.nm1[w] = true
				}
				neEdge.set(r.f.reg, x)
			}
		}
	case fLowBits:
		// All 0 on the JNE's fall-through, JE's branch.
		var eqEdge *xregs
		switch i.cc {
		case ccNE:
			eqEdge = &fall
		case ccE:
			eqEdge = &taken
		}
		if eqEdge != nil {
			if x := eqEdge.get(r.f.reg); x.k == xkGuest && x.ver == r.f.ver && x.ver >= 0 {
				x.aligned = uint8(mathbits.OnesCount32(uint32(r.f.last)))
				eqEdge.set(r.f.reg, x)
			}
		}
	case fFPState:
		// Loaded on the JNE's branch, the JE's fall-through.
		switch i.cc {
		case ccNE:
			taken.fp = true
		case ccE:
			fall.fp = true
		}
	case fBudget:
		// The budget's test: JS to its exit, the charge's site.
		if i.cc != ccS {
			return nil, v.fail(k, "a test of the budget other than JS")
		}
	}
	v.edges = append(v.edges[:0], xedge{int(ts[0]), fall}, xedge{int(ts[1]), taken})
	return v.edges, nil
}

// toStub checks an exit through stub s.
func (v *x86verifier) toStub(k int, r xregs, s int) error {
	c, reason := r.get(rcx), r.get(rax)
	switch s {
	case stubExit:
		if !reason.known || reason.cval != exitSyscall || c.k != xkGuest {
			return v.fail(k, "an exit with a reason or pc that is not the translator's")
		}
	case stubDispatch:
		if c.k != xkGuest {
			return v.fail(k, "a dispatch to a pc that is no guest value")
		}
		return v.pinsHeld(k, &r)
	case stubBudget:
		if !v.budgetExit[k] || r.refunded != 0 || c.k != xkCode || !(c.cval == 0 || v.metered && v.isSite(int(c.cval))) {
			return v.fail(k, "a budget exit other than a charge's")
		}
	case stubLoopIRQ:
		if c.k != xkCode || c.cval != 0 {
			return v.fail(k, "a loop's exit without the block's address")
		}
	case stubMiss, stubStep:
		if c.k != xkCode || !v.isSite(int(c.cval)) {
			return v.fail(k, "an exit without an access's site")
		}
		if kk := int(v.site[int(c.cval)]); r.refunded != 0 && r.refunded >= kk {
			return v.fail(k, "an exit after refunds of as much as its instruction's place")
		}
	default:
		return v.fail(k, "a branch to stub %d", s)
	}
	return nil
}

// callStub says whether stub s is one a block calls (x86stubs.go): the
// floating-point stubs and cas16, which return.
func callStub(s int) bool {
	switch s {
	case stubFPLoad, stubFPSave, stubFPRoundZero, stubFPDone, stubFPFlags, stubCAS16:
		return true
	}
	return false
}
