package translate

import (
	"fmt"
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
//     the exclusive monitor, the interrupt word's address and the TLB,
//     and written only at the guest's registers, NZCV, TPIDR and the
//     exclusive monitor, with guest values. No host value
//     (r15, r14, a TLB page, a code address) reaches a guest register,
//     the guest's memory or a guest computation.
//   - r15, rsp, rbp, rbx, r12 and r13 are never written; r14 only by the
//     charge of the budget (the first instruction, and each meter) and
//     refunds, which give back less than the charge on any path; every
//     cycle passes the first instruction.
//   - A division never faults: its divisor was tested nonzero (and not
//     -1, for IDIV) and its dividend's high half is 0 (DIV) or the sign
//     of its low half (IDIV) on every path to it.
//   - Exits name what Run reads: a block's start for a budget or loop
//     exit, an access's or a meter's site, a constant reason.
func x86Verify(pc uint64, t translation, links int, metered bool) error {
	v := &x86verifier{pc: pc, t: t, links: links, metered: metered}
	if t.metered != metered {
		return v.fail(-1, "a translation that is not as metered as it runs")
	}
	return v.run()
}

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
	k     xkind
	ver   int32 // a guest value's version: the instruction that made it; -1 unknown
	ann   uint8
	org   int32 // annotations, page, checked: the address's version
	last  int32 // annLastRaw, annLast, xkChecked: bytes-1 the check covers
	woff  int32 // xkPage, xkChecked: the tag's place in a TLB set
	known bool  // a constant
	cval  uint64
	w     bool // annSign: of a 64-bit dividend
	// nz, nm1: tested nonzero, not -1, at 32 bits ([0]) or 64 ([1]).
	nz, nm1 [2]bool
}

// Flags the verifier follows.
const (
	fUnknown = iota
	fTag     // CMP of annLast(org, last) with a TLB tag at woff
	fBudget  // the charge of the budget
	fTest    // TEST reg, reg (reg, ver, w)
	fCmpM1   // CMP reg, -1 (reg, ver, w)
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
}

type xregs struct {
	r        [16]xval
	f        xflags
	refunded int
}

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
	if a.f != b.f && a.f.k != fUnknown {
		a.f = xflags{}
		changed = true
	}
	return changed
}

type x86verifier struct {
	pc      uint64
	t       translation
	links   int
	metered bool
	ins     []xinsn
	at      []int       // position of each instruction
	index   map[int]int // position -> instruction
	stub    []int       // per instruction: the stub of a placeholder JMP, or -1
	site    map[int]int // position -> instruction index of a site
	// budgetExit: the JMPs to stubBudget a charge's test goes to.
	budgetExit map[int]bool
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
	v.index = map[int]int{}
	for p := 0; p < len(code); {
		i, ok := decodeX86(code, p)
		if !ok {
			v.at = append(v.at, p)
			return v.fail(len(v.at)-1, "bytes that are no instruction the translator makes")
		}
		v.index[p] = len(v.ins)
		v.ins = append(v.ins, i)
		v.at = append(v.at, p)
		p += i.len
	}
	n := len(v.ins)
	v.stub = make([]int, n)
	for k := range v.stub {
		v.stub[k] = -1
	}
	for _, r := range v.t.x86Refs {
		k, ok := v.index[r.at-1]
		if !ok || v.ins[k].op != xJmp || v.ins[k].imm != 0 || r.stub < 0 || r.stub >= numStubs {
			return v.fail(-1, "a stub reference at %d that is no placeholder JMP", r.at)
		}
		v.stub[k] = r.stub
	}
	v.site = map[int]int{}
	if len(v.t.sites) > 255 {
		return v.fail(-1, "%d sites", len(v.t.sites))
	}
	for j, s := range v.t.sites {
		p, k := int(s>>8), int(s&0xff)
		if _, ok := v.index[p]; !ok || k >= v.t.n {
			return v.fail(-1, "a site at %d of instruction %d", p, k)
		}
		if j > 0 && p <= int(v.t.sites[j-1]>>8) {
			return v.fail(-1, "sites out of the order of their positions")
		}
		v.site[p] = k
	}
	if err := v.cycles(); err != nil {
		return err
	}
	if err := v.charges(); err != nil {
		return err
	}
	v.in = make([]xregs, n)
	v.has = make([]bool, n)
	for k := range v.in[0].r {
		v.in[0].r[k] = xval{k: xkUnknown, ver: -1}
	}
	v.in[0].r[r15] = xval{k: xkState, ver: -1}
	v.in[0].r[r14] = xval{k: xkBudget, ver: -1}
	v.has[0] = true
	work := []int{0}
	queued := make([]bool, n)
	queued[0] = true
	for len(work) > 0 {
		k := work[len(work)-1]
		work = work[:len(work)-1]
		queued[k] = false
		outs, err := v.step(k, v.in[k])
		if err != nil {
			return err
		}
		for _, o := range outs {
			if !v.has[o.to] {
				v.in[o.to] = o.r
				v.has[o.to] = true
			} else if !v.in[o.to].join(&o.r) {
				continue
			}
			if !queued[o.to] {
				queued[o.to] = true
				work = append(work, o.to)
			}
		}
	}
	return nil
}

type xedge struct {
	to int
	r  xregs
}

// targets are the instructions control goes to after k (none for an
// exit through a stub or a link).
func (v *x86verifier) targets(k int) ([]int, error) {
	i := v.ins[k]
	next := []int{}
	if k+1 < len(v.ins) {
		next = []int{k + 1}
	}
	at := func(p int) (int, error) {
		t, ok := v.index[p]
		if !ok {
			return 0, v.fail(k, "a branch to %d, no instruction of the block", p)
		}
		return t, nil
	}
	switch i.op {
	case xJmp:
		if v.stub[k] >= 0 {
			return nil, nil
		}
		t, err := at(i.rel)
		return []int{t}, err
	case xJcc:
		t, err := at(i.rel)
		if err != nil {
			return nil, err
		}
		if len(next) == 0 {
			return nil, v.fail(k, "a conditional branch at the end")
		}
		return []int{next[0], t}, nil
	case xJmpMem, xJmpReg, xRet:
		return nil, nil
	}
	if len(next) == 0 {
		return nil, v.fail(k, "code that runs past the block's end")
	}
	return next, nil
}

// charges checks the budget's charges: the first instruction, and each
// meter of a metered block, is followed by a JS to an exit of its own:
// LEA rcx of the charge's address and a JMP to stubBudget, the only
// budget exits there are (budgetExit).
func (v *x86verifier) charges() error {
	v.budgetExit = map[int]bool{}
	for k, i := range v.ins {
		if k != 0 && !(v.metered && v.isSite(v.at[k]) && i.op == xALUImm) {
			continue
		}
		if k+1 >= len(v.ins) {
			return v.fail(k, "a charge at the block's end")
		}
		j := v.ins[k+1]
		t, ok := v.index[j.rel]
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

// cycles checks that every cycle passes instruction 0.
func (v *x86verifier) cycles() error {
	n := len(v.ins)
	succ := make([][]int, n)
	for k := range v.ins {
		ts, err := v.targets(k)
		if err != nil {
			return err
		}
		for _, t := range ts {
			if t != 0 {
				succ[k] = append(succ[k], t)
			}
		}
	}
	color := make([]uint8, n)
	type frame struct{ k, next int }
	for root := range n {
		if color[root] != 0 {
			continue
		}
		color[root] = 1
		stack := []frame{{root, 0}}
		for len(stack) > 0 {
			f := &stack[len(stack)-1]
			if f.next == len(succ[f.k]) {
				color[f.k] = 2
				stack = stack[:len(stack)-1]
				continue
			}
			s := succ[f.k][f.next]
			f.next++
			switch color[s] {
			case 1:
				return v.fail(f.k, "a cycle that does not pass the charge of the budget")
			case 0:
				color[s] = 1
				stack = append(stack, frame{s, 0})
			}
		}
	}
	return nil
}

func scratchX86(r xreg) bool {
	switch r {
	case rax, rcx, rdx, rsi, rdi, r8, r9, r10, r11:
		return true
	}
	return false
}

func isGuestVal(x xval) bool { return x.k == xkGuest }

// guestSlot says whether m is a guest register's place in the state.
func guestSlot(m mem) bool {
	return m.base == xS && m.index == rsp && m.disp >= int32(slot(0)) && m.disp <= int32(slot(31)) && (m.disp-int32(slot(0)))%8 == 0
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
func hostFlags(f xflags) bool { return f.k == fBudget || f.k == fTag }

// halfX86 is the TLB half (tlbOffset: read, tlbOffset+16: write) of a
// place in a set.
func halfX86(woff int32) int32 { return tlbOffset + (woff-tlbOffset)&16 }

func (v *x86verifier) step(k int, r xregs) ([]xedge, error) {
	i := v.ins[k]
	pos := v.at[k]
	all := func(r xregs) ([]xedge, error) {
		ts, err := v.targets(k)
		if err != nil {
			return nil, err
		}
		var e []xedge
		for _, t := range ts {
			e = append(e, xedge{t, r})
		}
		return e, nil
	}
	get := func(g xreg) xval { return r.r[g] }
	fresh := func() xval { return xval{k: xkGuest, ver: int32(k)} }
	clobber := func() { r.f = xflags{} }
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
		x := s
		if !i.w {
			x = fresh()
			if s.ann == annNone && s.ver >= 0 && i.rm != i.reg {
				x.ann, x.org = annLow, s.ver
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
		if (aluOp(i.sub) == aluAdc || aluOp(i.sub) == aluSbb) && hostFlags(r.f) {
			return nil, v.fail(k, "an add or subtract with a carry of the runtime's")
		}
		if aluOp(i.sub) == aluXor && i.rm == i.reg {
			x := fresh()
			x.known, x.cval = true, 0
			clobber()
			return v.wrote(k, &r, i.rm, x, all)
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
			clobber()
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
			y.ann, y.org = annOffset, x.org
			return v.wrote(k, &r, i.rm, y, all)
		}
		return v.wrote(k, &r, i.rm, fresh(), all)
	case xTest, xTestImm:
		g := i.rm
		if err := guestIn(g); err != nil {
			// The interrupt word's test.
			if get(g).k == xkIRQ && i.op == xTest && i.reg == g {
				clobber()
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
		clobber()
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
		clobber()
		switch unOp(i.sub) {
		case unNot, unNeg:
			return v.wrote(k, &r, i.rm, fresh(), all)
		case unMul, unImul:
			if err := guestIn(rax); err != nil {
				return nil, err
			}
			// Two values: only one may have the instruction's version.
			r.r[rax], r.r[rdx] = fresh(), xval{k: xkGuest, ver: -1}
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
			r.r[rax], r.r[rdx] = fresh(), xval{k: xkGuest, ver: -1}
			return all(r)
		}
	case xImul, xBsr, xCmov:
		if err := guestIn(i.reg, i.rm); err != nil {
			return nil, err
		}
		if i.op == xCmov && hostFlags(r.f) {
			return nil, v.fail(k, "a CMOV on flags of the runtime's")
		}
		if i.op != xCmov {
			clobber()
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
		clobber()
		return v.wrote(k, &r, i.rm, fresh(), all)
	case xSetcc:
		if hostFlags(r.f) {
			return nil, v.fail(k, "a SETcc of flags of the runtime's")
		}
		x := get(i.rm)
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
		clobber()
		return all(r)
	case xCmc:
		clobber()
		return all(r)
	case xJcc:
		return v.jcc(k, r)
	case xJmp:
		if s := v.stub[k]; s >= 0 {
			return nil, v.toStub(k, r, s)
		}
		return all(r)
	case xJmpMem:
		// JMP [r15 + rcx*8]: a link slot.
		x := get(rcx)
		if i.m.base != xS || i.m.index != rcx || i.m.scale != 8 || i.m.disp != 0 {
			return nil, v.fail(k, "an indirect branch that is no link")
		}
		if !x.known || x.cval%2 != 0 || x.cval < uint64(linkIndex(0)) || x.cval >= uint64(linkIndex(uint32(min(v.links, maxLinks)))) {
			return nil, v.fail(k, "a link through no slot of the CPU's")
		}
		return nil, nil
	}
	return nil, v.fail(k, "an instruction blocks do not have")
}

// wrote records that the instruction wrote x to g.
func (v *x86verifier) wrote(k int, r *xregs, g xreg, x xval, all func(xregs) ([]xedge, error)) ([]xedge, error) {
	if !scratchX86(g) {
		return nil, v.fail(k, "a write of register %d", g)
	}
	r.r[g] = x
	return all(*r)
}

func (v *x86verifier) isSite(p int) bool {
	_, ok := v.site[p]
	return ok
}

// load checks a load: of a guest register, NZCV, TPIDR, the interrupt
// word, a TLB page, or the guest's memory.
func (v *x86verifier) load(k int, r *xregs, i xinsn, all func(xregs) ([]xedge, error)) ([]xedge, error) {
	if !i.isMem {
		// MOVZX, MOVSX of a register.
		if !isGuestVal(r.r[i.rm]) {
			return nil, v.fail(k, "an extension of a value that is no guest value")
		}
		return v.wrote(k, r, i.reg, xval{k: xkGuest, ver: int32(k)}, all)
	}
	m := i.m
	guest := xval{k: xkGuest, ver: int32(k)}
	switch {
	case i.op == xLoad && guestField(m):
		return v.wrote(k, r, i.reg, guest, all)
	case i.op == xLoad && i.w && stateField(m, miscIRQ):
		return v.wrote(k, r, i.reg, xval{k: xkIRQPtr, ver: -1}, all)
	case i.op == xLoad && !i.w && m.index == rsp && m.disp == 0 && r.r[m.base].k == xkIRQPtr:
		return v.wrote(k, r, i.reg, xval{k: xkIRQ, ver: -1}, all)
	}
	if woff, ok := tlbPlace(m, 8); ok && i.op == xLoad && i.w {
		s := r.r[m.index]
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
	if !isGuestVal(r.r[i.reg]) {
		return nil, v.fail(k, "a store of a value that is no guest value")
	}
	m := i.m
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
	p, o := r.r[m.base], r.r[m.index]
	if p.k != xkChecked || o.ann != annOffset || o.org != p.org {
		return v.fail(k, "a guest access without a TLB check of its address")
	}
	// A load may go through the write half: a page the guest may write
	// it may read (pageOf refuses a writable page that is not readable).
	if store && halfX86(p.woff) != tlbOffset+16 {
		return v.fail(k, "a store through the TLB's read half")
	}
	if m.disp < 0 || m.disp+bytes > p.last+1 {
		return v.fail(k, "an access of %d bytes at %d checked for %d", bytes, m.disp, p.last+1)
	}
	return nil
}

// jcc follows a conditional branch: the TLB check's equality, and the
// divisor's tests, hold on the edges that imply them.
func (v *x86verifier) jcc(k int, r xregs) ([]xedge, error) {
	i := v.ins[k]
	ts, err := v.targets(k)
	if err != nil {
		return nil, err
	}
	fall, taken := r, r
	switch r.f.k {
	case fTag:
		// Equal on the JNE's fall-through, the JE's branch; a checked
		// page loaded before the branch (the second way's) is checked
		// there.
		eqEdge := map[xcond]*xregs{ccNE: &fall, ccE: &taken}[i.cc]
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
		neEdge := map[xcond]*xregs{ccE: &fall, ccNE: &taken}[i.cc]
		if neEdge != nil {
			if x := neEdge.r[r.f.reg]; x.k == xkGuest && x.ver == r.f.ver && x.ver >= 0 {
				w := 0
				if r.f.w {
					w = 1
				}
				if r.f.k == fTest {
					x.nz[w] = true
				} else {
					x.nm1[w] = true
				}
				neEdge.r[r.f.reg] = x
			}
		}
	case fBudget:
		// The budget's test: JS to its exit, the charge's site.
		if i.cc != ccS {
			return nil, v.fail(k, "a test of the budget other than JS")
		}
	}
	return []xedge{{ts[0], fall}, {ts[1], taken}}, nil
}

// toStub checks an exit through stub s.
func (v *x86verifier) toStub(k int, r xregs, s int) error {
	c, reason := r.r[rcx], r.r[rax]
	switch s {
	case stubExit:
		if !reason.known || reason.cval != exitSyscall || c.k != xkGuest {
			return v.fail(k, "an exit with a reason or pc that is not the translator's")
		}
	case stubDispatch:
		if c.k != xkGuest {
			return v.fail(k, "a dispatch to a pc that is no guest value")
		}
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
		if kk := v.site[int(c.cval)]; r.refunded != 0 && r.refunded >= kk {
			return v.fail(k, "an exit after refunds of as much as its instruction's place")
		}
	default:
		return v.fail(k, "a branch to stub %d", s)
	}
	return nil
}
