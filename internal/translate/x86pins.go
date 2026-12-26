package translate

// The guest's registers in the host's, on an amd64 host. Five of the
// guest's most used registers are in host registers for as long as
// translated code runs, the same ones in every block of a guest's code, so
// that blocks go on to each other with nothing to move. The state has them
// too: a write goes to both (but for x86Pin.scratch), and only reads are
// spared. So the state is whole wherever a block exits to Go, which reads
// and writes the registers there; the entry stub loads them.
//
// Two of the five are scratch registers of the instructions that need many
// (floating point, vectors, cryptography, atomics: insn). After such a one
// they hold something else (xbuilder.stale), and the guest's are read
// from the state, until the next integer instruction or the block's end
// loads them again.

// x86Pin is a guest register (as the translators number them) in a host
// register.
type x86Pin struct {
	g uint32
	r xreg
	// scratch: g holds nothing from one guest instruction to the next, so
	// that Go never reads it, and the state does not have it.
	scratch bool
}

// The pins of an arm64 guest's code and of an x86-64 guest's: those its
// programs name the most. The last two are borrowed.
var (
	x86PinsARM64 = [5]x86Pin{{g: 0, r: rbx}, {g: 31, r: r12}, {g: 1, r: r13}, {g: 2, r: r10}, {g: 3, r: r11}}
	x86PinsX86   = [5]x86Pin{{g: 0, r: rbx}, {g: 4, r: r12}, {g: gxT0, r: r13, scratch: true}, {g: 2, r: r10}, {g: gxRes, r: r11}}
)

// x86Pins are the pins of an x86-64 guest's code (x86), or an arm64 one's.
func x86Pins(x86 bool) *[5]x86Pin {
	if x86 {
		return &x86PinsX86
	}
	return &x86PinsARM64
}

// borrowed says whether instructions use the host register r of a pin as
// a scratch register.
func borrowed(r xreg) bool { return r == r10 || r == r11 }

// pin is the pin of guest register g (31: SP), if it has one.
func (b *xbuilder) pin(g uint32) (x86Pin, bool) {
	for _, p := range x86Pins(b.g.marks != nil) {
		if p.g == g {
			return p, true
		}
	}
	return x86Pin{}, false
}

// held is the host register that holds guest register g now, if one does.
func (b *xbuilder) held(g uint32) (xreg, bool) {
	p, ok := b.pin(g)
	return p.r, ok && !(b.stale && borrowed(p.r))
}

// reload loads the borrowed pins again after instructions that used their
// host registers. It leaves the flags alone.
func (b *xbuilder) reload() {
	if !b.stale {
		return
	}
	b.stale = false
	for _, p := range x86Pins(b.g.marks != nil) {
		if borrowed(p.r) {
			b.a.load(true, p.r, gmem(p.g))
		}
	}
}

// settle makes the state and the pins what they are where a block starts:
// NZCV stored, the pins loaded.
func (b *xbuilder) settle() {
	b.flush()
	b.reload()
}

func gmem(g uint32) mem { return memOf(xS, int32(slot(g))) }

// get puts guest register g in r: 31 is SP if sp, else XZR. A 32-bit
// operand is its low half (the rest is not looked at).
func (b *xbuilder) get(r xreg, g uint32, sp bool) {
	if g == 31 && !sp {
		b.a.movImmKeepFlags(r, 0)
		return
	}
	if h, ok := b.held(g); ok {
		b.a.movRR(true, r, h)
		return
	}
	b.a.load(true, r, gmem(g))
}

// use is a host register that holds guest register g: its own, or r, which
// it is put in. It is to be read only.
func (b *xbuilder) use(r xreg, g uint32, sp bool) xreg {
	if g != 31 || sp {
		if h, ok := b.held(g); ok {
			return h
		}
	}
	b.get(r, g, sp)
	return r
}

// result is the register to compute guest register g in: its own, or r.
// set, with what it gives, then ends the computation.
func (b *xbuilder) result(r xreg, g uint32, sp bool) xreg {
	if g != 31 || sp {
		if h, ok := b.held(g); ok {
			return h
		}
	}
	return r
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
	b.setWhole(g, sp, r)
}

// setWhole is set of a register whose 64 bits are the result.
func (b *xbuilder) setWhole(g uint32, sp bool, r xreg) {
	if g == 31 && !sp {
		return
	}
	p, pinned := b.pin(g)
	if h, ok := b.held(g); ok && h != r {
		b.a.movRR(true, h, r)
	}
	if !pinned || !p.scratch {
		b.a.store(true, gmem(g), r)
	}
}
