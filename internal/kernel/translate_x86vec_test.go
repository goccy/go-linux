package kernel_test

import (
	"fmt"
	"math"
)

// vecValue is eight bytes of numbers vector instructions tell apart:
// doubles, pairs of singles, and integers.
func (a *x86Asm) vecValue() uint64 {
	f := func() float64 {
		switch a.rng.IntN(12) {
		case 0:
			return []float64{0, math.Copysign(0, -1), math.Inf(1), math.Inf(-1), math.NaN(), 1 << 31, -1 << 31, 1<<31 - 1, 1 << 63, -1 << 63, 0.5, 2.5}[a.rng.IntN(12)]
		case 1:
			return float64(a.rng.IntN(2000) - 1000)
		case 2:
			return math.Float64frombits(a.rng.Uint64())
		}
		return (a.rng.Float64() - 0.5) * math.Pow(2, float64(a.rng.IntN(40)-8))
	}
	switch a.rng.IntN(6) {
	case 0, 1:
		return math.Float64bits(f())
	case 2, 3:
		return uint64(math.Float32bits(float32(f()))) | uint64(math.Float32bits(float32(f())))<<32
	case 4:
		return uint64(a.rng.IntN(130)) | uint64(a.rng.IntN(70))<<32
	}
	return uint64(a.value())
}

// x86VecForm is a group of vector instructions of one form: those of ops,
// in map (1: 0F, 2: 0F38, 3: 0F3A) with prefix pp (0 none, 1 66, 2 F3, 3
// F2).
type x86VecForm struct {
	m, pp byte
	ops   []byte
	// legacy: there is an SSE form; vex: a VEX form; wide: one of 256
	// bits (only: no other).
	legacy, vex, wide, only bool
	nds                     bool // the VEX form's vvvv is an operand
	regOnly, memOnly        bool
	ext                     []byte // ModRM.reg is one of these, with a VEX destination in vvvv
	imm                     []byte // the values of an immediate; nil: none
	w                       int    // VEX.W: 0, 1, or 2 for either (legacy: REX.W too)
	gpr                     byte   // 1: ModRM.reg is a general register; 2: ModRM.rm is
}

var allImms = func() (b []byte) {
	for i := range 256 {
		b = append(b, byte(i))
	}
	return b
}()

func immsTo(n int) []byte { return allImms[:n] }

var x86VecForms = []x86VecForm{
	{m: 1, pp: 1, legacy: true, vex: true, wide: true, nds: true, ops: []byte{
		0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x74, 0x75, 0x76,
		0xd4, 0xd5, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0xe0, 0xe3, 0xe4, 0xe5, 0xe8, 0xe9, 0xea, 0xeb,
		0xec, 0xed, 0xee, 0xef, 0xf4, 0xf5, 0xf6, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe,
	}},
	{m: 1, pp: 1, legacy: true, vex: true, wide: true, nds: true, ops: []byte{0xd1, 0xd2, 0xd3, 0xe1, 0xe2, 0xf1, 0xf2, 0xf3}},
	{m: 1, pp: 1, legacy: true, vex: true, wide: true, regOnly: true, ops: []byte{0x71, 0x72}, ext: []byte{2, 4, 6}, imm: immsTo(70)},
	{m: 1, pp: 1, legacy: true, vex: true, wide: true, regOnly: true, ops: []byte{0x73}, ext: []byte{2, 3, 6, 7}, imm: immsTo(70)},
	{m: 1, pp: 0, legacy: true, vex: true, wide: true, nds: true, ops: []byte{0x14, 0x15, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5c, 0x5d, 0x5e, 0x5f}},
	{m: 1, pp: 1, legacy: true, vex: true, wide: true, nds: true, ops: []byte{0x14, 0x15, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5c, 0x5d, 0x5e, 0x5f, 0x7c, 0x7d, 0xd0}},
	{m: 1, pp: 2, legacy: true, vex: true, nds: true, ops: []byte{0x51, 0x58, 0x59, 0x5a, 0x5c, 0x5d, 0x5e, 0x5f}},
	{m: 1, pp: 3, legacy: true, vex: true, nds: true, ops: []byte{0x51, 0x58, 0x59, 0x5a, 0x5c, 0x5d, 0x5e, 0x5f}},
	{m: 1, pp: 3, legacy: true, vex: true, wide: true, nds: true, ops: []byte{0x7c, 0x7d, 0xd0}},
	{m: 1, pp: 0, legacy: true, vex: true, wide: true, ops: []byte{0x10, 0x11, 0x28, 0x29, 0x51, 0x5a, 0x5b}},
	{m: 1, pp: 1, legacy: true, vex: true, wide: true, ops: []byte{0x10, 0x11, 0x28, 0x29, 0x51, 0x5a, 0x5b, 0x6f, 0x7f}},
	{m: 1, pp: 2, legacy: true, vex: true, wide: true, ops: []byte{0x12, 0x16, 0x5b, 0x6f, 0x7f, 0xe6}},
	{m: 1, pp: 3, legacy: true, vex: true, wide: true, ops: []byte{0x12}},
	{m: 1, pp: 1, legacy: true, vex: true, ops: []byte{0xe6, 0xd6}},
	{m: 1, pp: 3, legacy: true, vex: true, ops: []byte{0xe6}},
	{m: 1, pp: 2, legacy: true, vex: true, ops: []byte{0x7e}},
	{m: 1, pp: 1, legacy: true, vex: true, wide: true, memOnly: true, ops: []byte{0x2b, 0xe7}},
	{m: 1, pp: 3, legacy: true, vex: true, wide: true, memOnly: true, ops: []byte{0xf0}},
	{m: 1, pp: 2, legacy: true, vex: true, memOnly: true, ops: []byte{0x10, 0x11}},
	{m: 1, pp: 3, legacy: true, vex: true, memOnly: true, ops: []byte{0x10, 0x11}},
	{m: 1, pp: 2, legacy: true, vex: true, nds: true, regOnly: true, ops: []byte{0x10, 0x11}},
	{m: 1, pp: 3, legacy: true, vex: true, nds: true, regOnly: true, ops: []byte{0x10, 0x11}},
	{m: 1, pp: 0, legacy: true, vex: true, nds: true, ops: []byte{0x12, 0x16}},
	{m: 1, pp: 1, legacy: true, vex: true, nds: true, memOnly: true, ops: []byte{0x12, 0x16}},
	{m: 1, pp: 0, legacy: true, vex: true, memOnly: true, ops: []byte{0x13, 0x17}},
	{m: 1, pp: 0, legacy: true, vex: true, ops: []byte{0x2e, 0x2f}},
	{m: 1, pp: 1, legacy: true, vex: true, ops: []byte{0x2e, 0x2f}},
	{m: 1, pp: 2, legacy: true, vex: true, w: 2, gpr: 1, ops: []byte{0x2c, 0x2d}},
	{m: 1, pp: 3, legacy: true, vex: true, w: 2, gpr: 1, ops: []byte{0x2c, 0x2d}},
	{m: 1, pp: 2, legacy: true, vex: true, nds: true, w: 2, gpr: 2, ops: []byte{0x2a}},
	{m: 1, pp: 3, legacy: true, vex: true, nds: true, w: 2, gpr: 2, ops: []byte{0x2a}},
	{m: 1, pp: 1, legacy: true, vex: true, w: 2, gpr: 2, ops: []byte{0x6e, 0x7e}},
	{m: 1, pp: 0, legacy: true, vex: true, wide: true, regOnly: true, gpr: 1, ops: []byte{0x50}},
	{m: 1, pp: 1, legacy: true, vex: true, wide: true, regOnly: true, gpr: 1, ops: []byte{0x50, 0xd7}},
	{m: 1, pp: 0, legacy: true, vex: true, wide: true, nds: true, ops: []byte{0xc2}, imm: immsTo(8)},
	{m: 1, pp: 1, legacy: true, vex: true, wide: true, nds: true, ops: []byte{0xc2}, imm: immsTo(8)},
	{m: 1, pp: 2, legacy: true, vex: true, nds: true, ops: []byte{0xc2}, imm: immsTo(8)},
	{m: 1, pp: 3, legacy: true, vex: true, nds: true, ops: []byte{0xc2}, imm: immsTo(8)},
	{m: 1, pp: 1, vex: true, wide: true, nds: true, ops: []byte{0xc2}, imm: immsTo(32)},
	{m: 1, pp: 0, legacy: true, vex: true, wide: true, nds: true, ops: []byte{0xc6}, imm: allImms},
	{m: 1, pp: 1, legacy: true, vex: true, wide: true, nds: true, ops: []byte{0xc6}, imm: allImms},
	{m: 1, pp: 1, legacy: true, vex: true, wide: true, ops: []byte{0x70}, imm: allImms},
	{m: 1, pp: 2, legacy: true, vex: true, wide: true, ops: []byte{0x70}, imm: allImms},
	{m: 1, pp: 3, legacy: true, vex: true, wide: true, ops: []byte{0x70}, imm: allImms},
	{m: 1, pp: 1, legacy: true, vex: true, nds: true, gpr: 2, ops: []byte{0xc4}, imm: allImms},
	{m: 1, pp: 1, legacy: true, vex: true, regOnly: true, gpr: 1, ops: []byte{0xc5}, imm: allImms},
	{m: 2, pp: 1, legacy: true, vex: true, wide: true, nds: true, ops: []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x28, 0x29, 0x2b, 0x37,
		0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
	}},
	{m: 2, pp: 1, legacy: true, ops: []byte{0x10, 0x14, 0x15}},
	{m: 2, pp: 1, legacy: true, vex: true, wide: true, ops: []byte{
		0x17, 0x1c, 0x1d, 0x1e, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35,
	}},
	{m: 2, pp: 1, vex: true, wide: true, ops: []byte{0x18, 0x58, 0x59, 0x78, 0x79}},
	{m: 2, pp: 1, vex: true, only: true, ops: []byte{0x19}},
	{m: 2, pp: 1, vex: true, only: true, memOnly: true, ops: []byte{0x1a, 0x5a}},
	{m: 2, pp: 1, vex: true, only: true, nds: true, ops: []byte{0x16, 0x36}},
	{m: 2, pp: 1, vex: true, wide: true, nds: true, w: 2, ops: []byte{0x45, 0x47}},
	{m: 2, pp: 1, vex: true, wide: true, nds: true, ops: []byte{0x46}},
	{m: 2, pp: 1, vex: true, wide: true, nds: true, w: 2, ops: []byte{
		0x96, 0x97, 0x98, 0x9a, 0x9c, 0x9e, 0xa6, 0xa7, 0xa8, 0xaa, 0xac, 0xae, 0xb6, 0xb7, 0xb8, 0xba, 0xbc, 0xbe,
	}},
	{m: 2, pp: 1, vex: true, nds: true, w: 2, ops: []byte{0x99, 0x9b, 0x9d, 0x9f, 0xa9, 0xab, 0xad, 0xaf, 0xb9, 0xbb, 0xbd, 0xbf}},
	{m: 2, pp: 1, legacy: true, vex: true, nds: true, ops: []byte{0xdc, 0xdd, 0xde, 0xdf}},
	{m: 2, pp: 1, legacy: true, vex: true, ops: []byte{0xdb}},
	{m: 2, pp: 0, legacy: true, ops: []byte{0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd}},
	{m: 3, pp: 0, legacy: true, ops: []byte{0xcc}, imm: immsTo(4)},
	{m: 3, pp: 1, vex: true, only: true, w: 1, ops: []byte{0x00, 0x01}, imm: allImms},
	{m: 3, pp: 1, vex: true, wide: true, nds: true, ops: []byte{0x02}, imm: allImms},
	{m: 3, pp: 1, vex: true, wide: true, ops: []byte{0x04, 0x05}, imm: allImms},
	{m: 3, pp: 1, vex: true, only: true, nds: true, ops: []byte{0x06, 0x46, 0x18, 0x38}, imm: allImms},
	{m: 3, pp: 1, vex: true, only: true, ops: []byte{0x19, 0x39}, imm: allImms},
	{m: 3, pp: 1, legacy: true, vex: true, wide: true, ops: []byte{0x08, 0x09}, imm: immsTo(16)},
	{m: 3, pp: 1, legacy: true, vex: true, nds: true, ops: []byte{0x0a, 0x0b}, imm: immsTo(16)},
	{m: 3, pp: 1, legacy: true, vex: true, wide: true, nds: true, ops: []byte{0x0c, 0x0d, 0x0e}, imm: allImms},
	{m: 3, pp: 1, legacy: true, vex: true, wide: true, nds: true, ops: []byte{0x0f}, imm: immsTo(36)},
	{m: 3, pp: 1, legacy: true, vex: true, gpr: 2, ops: []byte{0x14, 0x15, 0x17}, imm: allImms},
	{m: 3, pp: 1, legacy: true, vex: true, gpr: 2, w: 2, ops: []byte{0x16}, imm: allImms},
	{m: 3, pp: 1, legacy: true, vex: true, nds: true, gpr: 2, ops: []byte{0x20}, imm: allImms},
	{m: 3, pp: 1, legacy: true, vex: true, nds: true, gpr: 2, w: 2, ops: []byte{0x22}, imm: allImms},
	{m: 3, pp: 1, legacy: true, vex: true, nds: true, ops: []byte{0x21, 0x44}, imm: allImms},
	{m: 3, pp: 1, vex: true, wide: true, nds: true, ops: []byte{0x4a, 0x4b, 0x4c}, imm: allImms},
	{m: 3, pp: 1, legacy: true, vex: true, ops: []byte{0xdf}, imm: allImms},
}

// emit emits an instruction of op, one of f's.
func (f *x86VecForm) emit(a *x86Asm, op byte) {
	vex := f.vex && (!f.legacy || a.rng.IntN(2) == 0)
	wide := vex && (f.only || f.wide && a.rng.IntN(2) == 0)
	reg := a.rng.IntN(16)
	if f.gpr == 1 {
		reg = a.free()
	}
	rm := operand{reg: a.rng.IntN(16)}
	if f.gpr == 2 {
		rm.reg = a.free()
	}
	if f.memOnly || !f.regOnly && a.rng.IntN(3) == 0 {
		rm = operand{mem: true, disp: int32(a.rng.IntN((x86DataBytes-600)/32) * 32)}
	}
	vvvv := 0
	if f.nds {
		vvvv = a.rng.IntN(16)
	}
	if f.ext != nil {
		vvvv, reg = a.rng.IntN(16), int(f.ext[a.rng.IntN(len(f.ext))])
	}
	if f.m == 1 && op == 0x5a {
		// kwemu makes every NaN it converts the default one; an x86
		// processor keeps its sign and payload, as translated code does.
		// So of no NaN: the operand's exponents get a bit cleared.
		rm = operand{reg: rm.reg}
		if b := byte(rm.reg >> 3); b != 0 { // andps xmm, [r15 + disp32]
			a.emit(0x45, 0x0f, 0x54, 0x87|byte(rm.reg&7)<<3)
		} else {
			a.emit(0x41, 0x0f, 0x54, 0x87|byte(rm.reg&7)<<3)
		}
		a.imm(x86NoNaNs, 4)
		if x := byte(^rm.reg >> 3 & 1); wide { // vmovdqa xmm, xmm: the high half 0
			a.emit(0xc4, x<<7|0x40|x<<5|1, 0x79, 0x6f, 0xc0|byte(rm.reg&7)<<3|byte(rm.reg&7))
		}
	}
	w := f.w == 1 || f.w == 2 && a.rng.IntN(2) == 0
	r, b := byte(reg>>3), byte(rm.reg>>3)
	if rm.mem {
		b = 1
	}
	if vex {
		a.emit(0xc4, (r^1)<<7|1<<6|(b^1)<<5|f.m, x86Bit(w)<<7|byte(^vvvv&15)<<3|x86Bit(wide)<<2|f.pp)
	} else {
		if f.pp != 0 {
			a.emit([]byte{0, 0x66, 0xf3, 0xf2}[f.pp])
		}
		if rex := x86Bit(w)<<3 | r<<2 | b; rex != 0 {
			a.emit(0x40 | rex)
		}
		a.emit([][]byte{{0x0f}, {0x0f, 0x38}, {0x0f, 0x3a}}[f.m-1]...)
	}
	if rm.mem {
		a.emit(op, 0x87|byte(reg&7)<<3)
		a.imm(int64(rm.disp), 4)
	} else {
		a.emit(op, 0xc0|byte(reg&7)<<3|byte(rm.reg&7))
	}
	if f.imm != nil {
		a.emit(f.imm[a.rng.IntN(len(f.imm))])
	}
}

func x86Bit(b bool) byte {
	if b {
		return 1
	}
	return 0
}

// x86VecKinds make vector instructions, and VZEROUPPER.
var x86VecKinds = func() []x86Kind {
	ks := []x86Kind{{"vzeroupper", func(a *x86Asm) { a.emit(0xc5, 0xf8, 0x77) }}}
	for i := range x86VecForms {
		f := &x86VecForms[i]
		for _, op := range f.ops {
			ks = append(ks, x86Kind{fmt.Sprintf("map %d op %#x pp %d", f.m, op, f.pp), func(a *x86Asm) { f.emit(a, op) }})
		}
	}
	return ks
}()
