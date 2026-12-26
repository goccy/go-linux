package translate

import (
	"math/rand/v2"
	"testing"
)

// pinValues numbers what the host registers and the pins' places in the
// state hold: equal numbers are equal values.
type pinValues struct {
	reg  [16]int
	slot [5]int
}

// join keeps the equalities that hold in both.
func (v pinValues) join(w pinValues) pinValues {
	ids := map[[2]int]int{}
	pair := func(a, b int) int {
		k := [2]int{a, b}
		if _, ok := ids[k]; !ok {
			ids[k] = len(ids)
		}
		return ids[k]
	}
	var out pinValues
	for i := range v.reg {
		out.reg[i] = pair(v.reg[i], w.reg[i])
	}
	for i := range v.slot {
		out.slot[i] = pair(v.slot[i], w.slot[i])
	}
	return out
}

// writtenX86 are the general registers instruction i writes.
func writtenX86(i xinsn) []xreg {
	switch i.op {
	case xMovImm, xLoad, xLoadExt, xLea, xImul, xBsr, xCmov, xBswap, xXadd, xXchg, xSSEToGen:
		return []xreg{i.reg}
	case xMovRR, xShiftImm, xShiftCL, xShrd, xSetcc:
		return []xreg{i.rm}
	case xALU, xALUImm:
		if aluOp(i.sub) != aluCmp {
			return []xreg{i.rm}
		}
	case xUnary:
		if op := unOp(i.sub); op != unNot && op != unNeg {
			return []xreg{rax, rdx}
		}
		return []xreg{i.rm}
	case xCqo:
		return []xreg{rdx}
	case xCmpxchg:
		return []xreg{rax}
	}
	return nil
}

// unsettledExit is the position of a branch of tr to another block, or to
// its own start, where a pin's host register does not hold what the state
// has of the guest's register; -1 if there is none.
func unsettledExit(t *testing.T, pc uint64, tr translation) int {
	t.Helper()
	v := &x86verifier{pc: pc, t: tr, links: len(tr.links), metered: tr.metered, s: new(x86Scratch)}
	if err := v.run(); err != nil {
		t.Fatal(err)
	}
	pins := x86Pins(tr.marks != nil)
	next := 100
	fresh := func() int { next++; return next }
	var start pinValues
	for r := range start.reg {
		start.reg[r] = r
	}
	for k, p := range pins {
		start.slot[k] = int(p.r)
	}
	// A block's only cycles are through its start: its other instructions
	// have an order in which every one is after those before it.
	before := make([]int, len(v.ins))
	reached := make([]bool, len(v.ins))
	reached[0] = true
	for work := []int{0}; len(work) > 0; {
		k := work[0]
		work = work[1:]
		for _, to := range v.tg[k].list() {
			before[to]++
			if to != 0 && !reached[to] {
				reached[to] = true
				work = append(work, int(to))
			}
		}
	}
	in := make([]*pinValues, len(v.ins))
	in[0] = &start
	for work := []int{0}; len(work) > 0; {
		k := work[0]
		work = work[1:]
		i, now := v.ins[k], *in[k]
		settled := func() bool {
			for j, p := range pins {
				if !p.scratch && now.reg[p.r] != now.slot[j] {
					return false
				}
			}
			return true
		}
		slotOf := func() int {
			for j, p := range pins {
				if i.isMem && i.m == gmem(p.g) {
					return j
				}
			}
			return -1
		}
		switch s := slotOf(); {
		case i.op == xJmpMem || v.stub[k] == stubDispatch:
			if !settled() {
				return v.at[k]
			}
		case i.op == xJmp && callStub(v.stub[k]):
			for _, r := range []xreg{rax, rcx, rdx} {
				now.reg[r] = fresh()
			}
			if v.stub[k] == stubCAS16 {
				now.reg[rsi], now.reg[r10] = fresh(), fresh()
			}
		case i.op == xStore && s >= 0:
			now.slot[s] = now.reg[i.reg]
		case i.op == xLoad && i.w && s >= 0:
			now.reg[i.reg] = now.slot[s]
		case i.op == xMovRR && i.w:
			now.reg[i.rm] = now.reg[i.reg]
		default:
			for _, r := range writtenX86(i) {
				now.reg[r] = fresh()
			}
		}
		for _, to := range v.tg[k].list() {
			if to == 0 {
				if !settled() {
					return v.at[k]
				}
				continue
			}
			if in[to] == nil {
				c := now
				in[to] = &c
			} else {
				j := in[to].join(now)
				in[to] = &j
			}
			if before[to]--; before[to] == 0 {
				work = append(work, int(to))
			}
		}
	}
	for k := range v.ins {
		if reached[k] && k != 0 && before[k] != 0 {
			t.Fatalf("instruction at %d not looked at", v.at[k])
		}
	}
	return -1
}

// Wherever a block goes on to another one, the host registers of the
// guest's hold what the state has: of an arm64 guest's random code and of
// every x86-64 instruction the lowering takes.
func TestX86PinsAreSettledAtExits(t *testing.T) {
	const pc = 0x401000
	settled := func(what any, tr translation) {
		t.Helper()
		if at := unsettledExit(t, pc, tr); at >= 0 {
			t.Errorf("%x: a guest register's host register holds something else at byte %d", what, at)
		}
	}
	rng := rand.New(rand.NewPCG(5, 6))
	for range 4000 {
		words := make([]uint32, maxBlock)
		for j := range words {
			words[j] = randomWord(rng)
			if rng.IntN(2) == 0 { // Rd one of the pins
				words[j] = words[j]&^31 | x86PinsARM64[rng.IntN(5)].g
			}
		}
		for _, metered := range []bool{false, true} {
			tr := x86Translate(pc, words, metered, ISAKwemu, true, nil)
			if tr.n > 0 {
				settled(words[:tr.n], tr)
			}
		}
	}
	taken := 0
	gxForms(func(name string, code []byte) {
		if t.Failed() {
			return
		}
		i, ok := decodeGX(code)
		if !ok {
			return
		}
		if _, ok := i.effect(); !ok || i.jumps() {
			return
		}
		g := lowerGX(pc, code, len(code), 1, false, nil)
		if g.n() != 1 {
			return
		}
		for _, o := range g.ops {
			if !x86Translatable(o) {
				return
			}
		}
		taken++
		settled(name, x86Build(pc, g, false))
	})
	t.Logf("%d x86-64 encodings", taken)
	if taken < 1000 {
		t.Errorf("only %d x86-64 encodings looked at", taken)
	}
}

// A guest register is an address like any other to the verifier, however
// it was computed and by whichever path.
func TestX86VerifyTakesAnyGuestRegisterAsAnAddress(t *testing.T) {
	for _, words := range [][]uint32{
		// mov x1, x2; lsr x1, x1, #12; ldr x3, [x1]; str x1, [x3]
		{0xaa0203e1, 0xd34cfc21, 0xf9400023, 0xf9000061},
		// mov x1, x2; and w1, w1, #0xff; ldr x3, [x1]; str x1, [x3]
		{0xaa0203e1, 0x12001c21, 0xf9400023, 0xf9000061},
		// ldr x1, [sp, #56]; tbz w0, #31, .+20; sub x20, x20, #2;
		// subs w19, w19, #0x130; b.ne .-36; mov x1, x21;
		// lsr w0, w19, #3; ldrb w2, [x1]
		{0xf9401fe1, 0x36f800a0, 0xd1000a94, 0x7104c673, 0x54fffee1, 0xaa1503e1, 0x53037e60, 0x39400022},
	} {
		tr := x86TranslateUpTo(0x401000, words, ISAKwemu, false, nil)
		if tr.n != len(words) {
			t.Fatalf("translated %d of %d instructions", tr.n, len(words))
		}
		if err := x86Verify(0x401000, tr, len(tr.links), false); err != nil {
			t.Errorf("%08x: %v", words, err)
		}
	}
}

// The verifier wants a guest value in every pin's host register where a
// block goes on to another one.
func TestX86VerifyRefusesAPinLeftWithoutAGuestValue(t *testing.T) {
	for _, p := range x86PinsARM64 {
		for _, c := range []struct {
			name string
			put  func(b *rb)
			ok   bool
		}{
			{"a code address", func(b *rb) { b.a.leaRIP(p.r, 0) }, false},
			{"the address of the V registers", func(b *rb) { b.a.load(true, p.r, memOf(xS, 8*miscVRegs)) }, false},
			{"a constant", func(b *rb) { b.a.movImm(p.r, 7) }, true},
		} {
			var b rb
			b.prologue(1)
			c.put(&b)
			b.end()
			err := x86Verify(0x401000, b.tr(1), 0, false)
			if (err == nil) != c.ok {
				t.Errorf("%s left in register %d: %v", c.name, p.r, err)
			}
		}
	}
}
