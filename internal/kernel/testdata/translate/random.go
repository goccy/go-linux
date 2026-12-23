//go:build ignore

package main

// random.inc: groups of random A64 integer instructions for the
// differential test, each between distinct register values and flags
// loaded from a table and a record (DUMP). Every word is a valid
// encoding of its form, built field by field: kwemu raises a reserved
// one as illegal, which would end the program. No instruction writes
// sp, x28 (the table), x29 or x30, and the branches skip one instruction
// forward. Then groups of random scalar floating-point instructions
// (randomFPInc), each instruction's FPSR and NZCV recorded, of random
// AdvSIMD integer instructions (randomAdvInc), each one's FPSR (QC)
// recorded, and of random AdvSIMD instructions of every class, integer
// and floating point (randomSIMDInc), each one's FPSR recorded.

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"strings"
)

const groups = 48

func randomInc() string {
	rng := rand.New(rand.NewPCG(0x60, 0x11))
	var b strings.Builder
	for g := range groups {
		fmt.Fprintf(&b, "\t// group %d\n\tadr\tx28, 2f\n", g)
		for r := 0; r < 28; r += 2 {
			fmt.Fprintf(&b, "\tldp\tx%d, x%d, [x28, #%d]\n", r, r+1, 8*r)
		}
		fmt.Fprintf(&b, "\tldr\tx28, [x28, #224]\n\tmsr\tnzcv, x28\n")
		for range 10 {
			fmt.Fprintf(&b, "\t.inst\t%#08x\n", randomInsn(rng))
		}
		fmt.Fprintf(&b, "\tDUMP\n\tb\t3f\n\t.balign 8\n2:\n")
		for range 28 {
			fmt.Fprintf(&b, "\t.quad\t%#x\n", randomValue(rng))
		}
		fmt.Fprintf(&b, "\t.quad\t%#x\n3:\n", uint64(rng.IntN(16))<<28)
	}
	b.WriteString(randomFPInc())
	b.WriteString(randomAdvInc())
	b.WriteString(randomSIMDInc())
	b.WriteString(randomStructInc())
	b.WriteString(randomFeatureInc())
	return b.String()
}

const fpGroups = 48

// randomFPInc: groups of random scalar floating-point instructions under
// a random FPCR (rounding, FZ, DN), of d0-d15 (values of the edges that
// matter: zeros, infinities, NaNs, denormals, the smallest normal, ties)
// and x0-x8, into d16-d31 and x20-x27. After each, x10-x19 get FPSR and
// NZCV, and FPSR is cleared.
func randomFPInc() string {
	rng := rand.New(rand.NewPCG(0xf9, 0x0e))
	var b strings.Builder
	for _, e := range fpEdges() {
		for _, fpcr := range e.fpcrs {
			var fp [16]uint64
			var ints [9]uint64
			copy(fp[:], e.fp)
			copy(ints[:], e.ints)
			fpGroup(&b, "floating-point edges: "+e.name, fp, ints, 0, fpcr, e.insns)
		}
	}
	for g := range fpGroups {
		var fp [16]uint64
		var ints [9]uint64
		for k := range fp {
			fp[k] = randomFP(rng)
		}
		for k := range ints {
			ints[k] = randomValue(rng)
		}
		nzcv := uint64(rng.IntN(16)) << 28
		fpcr := uint64(rng.IntN(4)) << 22
		if rng.IntN(4) == 0 {
			fpcr |= 1 << 24 // FZ
		}
		if rng.IntN(4) == 0 {
			fpcr |= 1 << 25 // DN
		}
		insns := make([]uint32, 10)
		for k := range insns {
			insns[k] = randomFPInsn(rng)
		}
		fpGroup(&b, fmt.Sprintf("floating-point group %d", g), fp, ints, nzcv, fpcr, insns)
	}
	return b.String()
}

// fpGroup writes a group: d0-d15 and x0-x8 loaded, NZCV and FPCR set,
// FPSR cleared, then each instruction (at most 10) followed by its FPSR
// and NZCV into x10 on, and a record.
func fpGroup(b *strings.Builder, name string, fp [16]uint64, ints [9]uint64, nzcv, fpcr uint64, insns []uint32) {
	fmt.Fprintf(b, "\t// %s\n\tadr\tx28, 2f\n", name)
	for r := 0; r < 16; r += 2 {
		fmt.Fprintf(b, "\tldp\td%d, d%d, [x28, #%d]\n", r, r+1, 8*r)
	}
	for r := 0; r < 8; r += 2 {
		fmt.Fprintf(b, "\tldp\tx%d, x%d, [x28, #%d]\n", r, r+1, 128+8*r)
	}
	b.WriteString("\tldr\tx8, [x28, #192]\n\tldr\tx9, [x28, #200]\n\tmsr\tnzcv, x9\n")
	b.WriteString("\tldr\tx9, [x28, #208]\n\tmsr\tfpcr, x9\n\tmsr\tfpsr, xzr\n")
	for k, w := range insns {
		fmt.Fprintf(b, "\t.inst\t%#08x\n", w)
		fmt.Fprintf(b, "\tmrs\tx%d, fpsr\n\tmrs\tx9, nzcv\n\torr\tx%d, x%d, x9\n\tmsr\tfpsr, xzr\n", 10+k, 10+k, 10+k)
	}
	b.WriteString("\tDUMP\n\tmsr\tfpcr, xzr\n\tb\t3f\n\t.balign 8\n2:\n")
	for _, v := range fp {
		fmt.Fprintf(b, "\t.quad\t%#x\n", v)
	}
	for _, v := range ints {
		fmt.Fprintf(b, "\t.quad\t%#x\n", v)
	}
	fmt.Fprintf(b, "\t.quad\t%#x\n\t.quad\t%#x\n3:\n", nzcv, fpcr)
}

// Instruction words of the edges.
func fdp2(ftype, op, d, n, m uint32) uint32 {
	return 0x1e200800 | ftype<<22 | m<<16 | op<<12 | n<<5 | d
}
func fdp1(ftype, opcode, d, n uint32) uint32 { return 0x1e204000 | ftype<<22 | opcode<<15 | n<<5 | d }
func fdp3(ftype, o1, o0, d, n, m, a uint32) uint32 {
	return 0x1f000000 | ftype<<22 | o1<<21 | m<<16 | o0<<15 | a<<10 | n<<5 | d
}
func ftoInt(sf, ftype, rmode, opcode, d, n uint32) uint32 {
	return sf<<31 | 0x1e200000 | ftype<<22 | rmode<<19 | opcode<<16 | n<<5 | d
}

func f64(v float64) uint64 { return math.Float64bits(v) }
func f32(v float32) uint64 { return uint64(math.Float32bits(v)) }

type fpEdge struct {
	name  string
	fp    []uint64
	ints  []uint64
	insns []uint32
	fpcrs []uint64
}

// Rounding modes and FZ, DN of FPCR.
const (
	rp = 1 << 22
	rm = 2 << 22
	rz = 3 << 22
	fz = 1 << 24
	dn = 1 << 25
)

// fpEdges are cases random values seldom meet: which NaN results, results
// rounded to the smallest normal from below it, FZ's flushes, ties, the
// sticky bit of a large unsigned conversion, the integer ranges' edges.
func fpEdges() []fpEdge {
	const d, s = 1, 0
	const (
		mul, div, add, sub, fmax, fmin, fmaxnm, fminnm = 0, 1, 2, 3, 4, 5, 6, 7
	)
	return []fpEdge{{
		name: "which NaN",
		fp: []uint64{0x7ff8000000000042, 0x7ff0000000000007, f64(1), 0xfff0000000000009, f64(math.Inf(1)), 0,
			0x7fc00042, 0x7f800007, f32(1)},
		insns: []uint32{
			fdp2(d, add, 16, 0, 1), fdp2(d, mul, 17, 1, 0), fdp2(d, sub, 18, 3, 1), fdp2(d, fmax, 19, 0, 1),
			fdp2(d, fminnm, 20, 0, 2), fdp2(d, fmaxnm, 21, 0, 1),
			fdp3(d, 0, 0, 22, 4, 5, 0), // fmadd d22, d4, d5, d0: Inf*0 + a quiet NaN
			fdp3(d, 0, 1, 23, 0, 2, 1), // fmsub d23, d0, d2, d1: the signalling addend first
			fdp3(d, 1, 0, 24, 2, 2, 0), // fnmadd d24, d2, d2, d0: the addend negated
			fdp2(s, add, 25, 6, 7),
		},
		fpcrs: []uint64{0, dn},
	}, {
		name: "NaNs of one source and of two",
		fp:   []uint64{0x7ff8000000000042, 0x7ff0000000000007, f64(1), 0xfff8000000000009, 0x7fc00042, 0x7f912345, 0x7ff0000000000000, f64(-1), 0xfff4abcdef012345},
		insns: []uint32{
			fdp1(d, 3, 16, 1), fdp1(d, 3, 17, 7), // fsqrt of a signalling NaN, of -1
			fdp1(d, 4, 18, 8), fdp1(s, 5, 19, 5), // fcvt of signalling NaNs with payloads
			fdp1(d, 12, 20, 0), fdp1(d, 8, 21, 1), // frinta, frintn
			fdp2(d, fmin, 22, 3, 0), fdp2(d, fminnm, 23, 3, 1), fdp2(d, sub, 24, 6, 6), // Inf - Inf
			fdp3(d, 1, 1, 25, 0, 1, 3),
		},
		fpcrs: []uint64{0, dn},
	}, {
		name: "the smallest normal, from below",
		fp: []uint64{0x0010000000000001, 0x3fefffffffffffff, 0x001fffffffffffff, f64(2), 0x00800001, 0x3f7ffffe, 0x00ffffff,
			0x0010000000000000, f64(1.5), f64(1), f64(0x1p-600), 0x40000000, 0x0018000000000000, 0, f64(math.Ldexp(1-0x1p-30, -126))},
		insns: []uint32{
			fdp2(d, mul, 16, 0, 1), fdp2(d, div, 17, 2, 3), fdp2(s, mul, 18, 4, 5), fdp2(s, div, 19, 6, 11),
			fdp2(d, mul, 20, 7, 9), fdp2(d, sub, 21, 12, 7), fdp2(d, mul, 22, 10, 10),
			fdp3(d, 0, 0, 23, 0, 1, 13), fdp1(d, 4, 24, 14), fdp2(d, fnmulOp, 25, 0, 1),
		},
		fpcrs: []uint64{0, rp, rm, rz, fz, fz | rp, fz | rz},
	}, {
		name: "ties",
		fp:   []uint64{f64(0.5), f64(-0.5), f64(2.5), f64(-2.5), f64(1.5), f32(2.5), f64(0x1p31 - 0.5), f64(-0x1p31 - 0.5), f64(0x1p31), f64(-0x1p31 - 1)},
		insns: []uint32{
			fdp1(d, 12, 16, 0), fdp1(d, 12, 17, 1), fdp1(d, 12, 18, 3), fdp1(s, 12, 19, 5),
			ftoInt(1, d, 0, 4, 20, 2), // fcvtas x20, d2
			ftoInt(1, d, 0, 5, 21, 1), // fcvtau x21, d1
			ftoInt(0, d, 0, 0, 22, 3), // fcvtns w22, d3
			ftoInt(0, d, 3, 0, 23, 6), // fcvtzs w23, d6
			ftoInt(0, d, 3, 0, 24, 7), // fcvtzs w24, d7
			ftoInt(1, d, 1, 0, 25, 1), // fcvtps x25, d1
		},
		fpcrs: []uint64{0, rm},
	}, {
		name: "large unsigned integers",
		ints: []uint64{1<<63 | 1<<10 | 1, 1<<63 | 1<<39 | 1, ^uint64(0), 1 << 63, 1<<63 | 1<<10, 0xffffffff},
		insns: []uint32{
			ftoInt(1, d, 0, 3, 16, 0), ftoInt(1, s, 0, 3, 17, 1), ftoInt(1, d, 0, 3, 18, 2), ftoInt(1, s, 0, 3, 19, 2),
			ftoInt(1, d, 0, 2, 20, 3), ftoInt(1, d, 0, 3, 21, 4), ftoInt(0, s, 0, 3, 22, 5), ftoInt(0, s, 0, 2, 23, 5),
		},
		fpcrs: []uint64{0, rp, rm, rz},
	}, {
		name: "the integer ranges",
		fp:   []uint64{f64(0x1p63), f64(-0x1p63), f64(-0x1p63 - 2048), f64(0x1p64), 0x43efffffffffffff, 0x7ff8000000000000, f64(math.Inf(-1)), f64(-1), f64(0x1p31), f64(-0x1p31)},
		insns: []uint32{
			ftoInt(1, d, 3, 0, 20, 0), ftoInt(1, d, 3, 0, 21, 1), ftoInt(1, d, 3, 0, 22, 2), ftoInt(1, d, 3, 1, 23, 3),
			ftoInt(1, d, 3, 1, 24, 4), ftoInt(1, d, 3, 0, 25, 5), ftoInt(1, d, 3, 1, 26, 6), ftoInt(0, d, 3, 1, 27, 7),
		},
		fpcrs: []uint64{0},
	}, {
		name:  "the 32-bit range",
		fp:    []uint64{f64(0x1p31), f64(-0x1p31), f64(0x1p32), f64(-0x1p31 - 1), f64(0x1p32 - 0.5), f64(-0.75)},
		insns: []uint32{ftoInt(0, d, 3, 0, 20, 0), ftoInt(0, d, 0, 0, 21, 1), ftoInt(0, d, 3, 1, 22, 2), ftoInt(0, d, 3, 0, 23, 3), ftoInt(0, d, 0, 1, 24, 4), ftoInt(0, d, 3, 1, 25, 5), ftoInt(0, d, 0, 1, 26, 5)},
		fpcrs: []uint64{0},
	}}
}

const fnmulOp = 8

// randomFP is a double, or a single in the low half, of the values where
// Arm's and other floating point differ.
func randomFP(rng *rand.Rand) uint64 {
	if rng.IntN(2) == 0 {
		return randomFloat(rng, 11, 52)
	}
	return rng.Uint64()<<32 | randomFloat(rng, 8, 23)
}

// randomFloat is a value of a format of eb exponent and mb fraction bits.
func randomFloat(rng *rand.Rand, eb, mb uint) uint64 {
	emax := uint64(1)<<eb - 1
	bias := emax >> 1
	frac := rng.Uint64() & (1<<mb - 1)
	if rng.IntN(2) == 0 {
		frac &^= 1<<(mb/2) - 1 // short: exact products more often
	}
	sign := uint64(rng.IntN(2)) << (eb + mb)
	var e uint64
	switch rng.IntN(14) {
	case 0: // zero, a denormal
		e = 0
		if rng.IntN(2) == 0 {
			frac = []uint64{0, 1, 1<<mb - 1, 1 << (mb - 1)}[rng.IntN(4)]
		}
	case 1: // infinity, a NaN (quiet or signalling)
		e = emax
		frac = []uint64{0, 0, 1, 1 << (mb - 1), 1<<(mb-1) | 0x42, 1<<(mb-1) - 1}[rng.IntN(6)]
	case 2: // the smallest normal and its neighbours
		e = 1
		frac = []uint64{0, 0, 1, 1<<mb - 1}[rng.IntN(4)]
	case 3: // near 1: one ulp off
		e = bias - uint64(rng.IntN(2))
		frac = []uint64{0, 1, 1<<mb - 1, 1<<mb - 2}[rng.IntN(4)]
	case 4: // small integers and halves: rounding ties
		v := float64(rng.IntN(16)) / 2
		if v == 0 {
			v = 0.5
		}
		return sign | floatBits(v, eb, mb)
	case 5: // the edges of the integer ranges
		v := []float64{0x1p31, 0x1p31 - 1, 0x1p31 - 0.5, 0x1p31 + 1, 0x1p32, 0x1p32 - 1, 0x1p52, 0x1p53 + 2, 0x1p63, 0x1p64, 0x1p63 - 1024}[rng.IntN(11)]
		return sign | floatBits(v, eb, mb)
	case 6: // the largest
		e, frac = emax-1, 1<<mb-1
	case 7, 8: // tiny, near the smallest normal's exponent
		e = uint64(rng.IntN(4))
	case 9, 10: // around 1
		e = bias - 8 + uint64(rng.IntN(16))
	case 11: // half the exponents: products near the smallest normal
		e = bias/2 + uint64(rng.IntN(5)) - 2
	default:
		e = uint64(rng.IntN(int(emax + 1)))
	}
	return sign | e<<mb | frac
}

// floatBits is v (finite, positive, at least the format's smallest
// normal) in a format of eb exponent and mb fraction bits: rounded toward
// zero where it is not exact, infinity above the format's range.
func floatBits(v float64, eb, mb uint) uint64 {
	frac, exp := math.Frexp(v) // v = frac * 2^exp, frac in [0.5, 1)
	bias := 1<<(eb-1) - 1
	e := exp - 1 + bias
	if e >= 1<<eb-1 {
		return (1<<eb - 1) << mb
	}
	m := uint64(math.Ldexp(frac, int(mb)+1)) & (1<<mb - 1)
	return uint64(e)<<mb | m
}

// randomFPInsn is a scalar floating-point instruction of ARMv8.0, single
// or double: of d0-d15 (and x0-x8), into d16-d31 (or x20-x27).
func randomFPInsn(rng *rand.Rand) uint32 {
	ftype := uint32(rng.IntN(2))
	n, m, a := uint32(rng.IntN(16)), uint32(rng.IntN(16)), uint32(rng.IntN(16))
	d := uint32(16 + rng.IntN(16))
	switch rng.IntN(11) {
	case 9: // SCVTF, UCVTF, FCVTZS, FCVTZU with fraction bits (a W register has at most 32)
		sf := uint32(rng.IntN(2))
		scale := uint32(32 + rng.IntN(32))
		if sf == 1 {
			scale = uint32(rng.IntN(64))
		}
		if rng.IntN(2) == 0 {
			return sf<<31 | 0x1e000000 | ftype<<22 | uint32(2+rng.IntN(2))<<16 | scale<<10 | uint32(rng.IntN(9))<<5 | d
		}
		return sf<<31 | 0x1e180000 | ftype<<22 | uint32(rng.IntN(2))<<16 | scale<<10 | n<<5 | uint32(20+rng.IntN(8))
	case 10: // FCVT to or from half precision
		if rng.IntN(2) == 0 {
			return 0x1e204000 | ftype<<22 | 7<<15 | n<<5 | d
		}
		return 0x1e204000 | 3<<22 | (4+ftype)<<15 | n<<5 | d
	case 0, 1: // two sources: FMUL ... FNMUL
		return 0x1e200800 | ftype<<22 | m<<16 | uint32(rng.IntN(9))<<12 | n<<5 | d
	case 2: // FMADD, FMSUB, FNMADD, FNMSUB
		return 0x1f000000 | ftype<<22 | uint32(rng.IntN(2))<<21 | m<<16 | uint32(rng.IntN(2))<<15 | a<<10 | n<<5 | d
	case 3: // one source: FSQRT, FCVT, FRINT*
		opcode := []uint32{3, 5 - ftype, 8, 9, 10, 11, 12, 14, 15}[rng.IntN(9)]
		return 0x1e204000 | ftype<<22 | opcode<<15 | n<<5 | d
	case 4: // FCMP, FCMPE, with a register or #0.0
		opc := uint32(rng.IntN(4)) << 3
		if opc&8 != 0 {
			m = 0
		}
		return 0x1e202000 | ftype<<22 | m<<16 | n<<5 | opc
	case 5: // FCCMP, FCCMPE
		return 0x1e200400 | ftype<<22 | m<<16 | uint32(rng.IntN(16))<<12 | n<<5 | uint32(rng.IntN(2))<<4 | uint32(rng.IntN(16))
	case 6, 7: // FCVT{N,P,M,Z,A}{S,U} to a general register
		sf := uint32(rng.IntN(2))
		rd := uint32(20 + rng.IntN(8))
		if rng.IntN(5) == 0 { // FCVTA
			return sf<<31 | 0x1e200000 | ftype<<22 | uint32(4+rng.IntN(2))<<16 | n<<5 | rd
		}
		return sf<<31 | 0x1e200000 | ftype<<22 | uint32(rng.IntN(4))<<19 | uint32(rng.IntN(2))<<16 | n<<5 | rd
	default: // SCVTF, UCVTF of a general register
		sf := uint32(rng.IntN(2))
		return sf<<31 | 0x1e200000 | ftype<<22 | uint32(2+rng.IntN(2))<<16 | uint32(rng.IntN(9))<<5 | d
	}
}

// randomValue favours the values where flags and widths matter.
func randomValue(rng *rand.Rand) uint64 {
	switch rng.IntN(6) {
	case 0:
		return []uint64{0, 1, ^uint64(0), 1 << 63, 1<<63 - 1, 1 << 31, 1<<31 - 1, 0xffffffff, 0x80000000ffffffff}[rng.IntN(9)]
	case 1:
		return uint64(rng.IntN(64))
	case 2:
		return uint64(int64(rng.IntN(64)) - 32)
	}
	return rng.Uint64()
}

// src is a source register: x0-x27, or 31 (XZR, or SP where the form
// reads SP).
func src(rng *rand.Rand) uint32 {
	if rng.IntN(8) == 0 {
		return 31
	}
	return uint32(rng.IntN(28))
}

// dst is a destination: x0-x27, or 31 where the form writes XZR.
func dst(rng *rand.Rand, xzr bool) uint32 {
	if xzr && rng.IntN(6) == 0 {
		return 31
	}
	return uint32(rng.IntN(28))
}

func randomInsn(rng *rand.Rand) uint32 {
	sf := uint32(rng.IntN(2))
	ds := uint32(32) << sf
	n, d := src(rng), uint32(0)
	m := src(rng)
	switch rng.IntN(17) {
	case 0: // add/sub (immediate)
		op, s := uint32(rng.IntN(2)), uint32(rng.IntN(2))
		d = dst(rng, s == 1)
		return sf<<31 | op<<30 | s<<29 | 0x11000000 | uint32(rng.IntN(2))<<22 | uint32(rng.IntN(4096))<<10 | n<<5 | d
	case 1: // logical (immediate)
		opc := uint32(rng.IntN(4))
		d = dst(rng, opc == 3)
		esizes := []uint32{2, 4, 8, 16, 32}
		if sf == 1 {
			esizes = append(esizes, 64)
		}
		e := esizes[rng.IntN(len(esizes))]
		ones := uint32(rng.IntN(int(e)-1)) + 1
		nb := uint32(0)
		imms := (0x3f &^ (2*e - 1)) | (ones - 1)
		if e == 64 {
			nb, imms = 1, ones-1
		}
		return sf<<31 | opc<<29 | 0x12000000 | nb<<22 | uint32(rng.IntN(int(e)))<<16 | imms<<10 | n<<5 | d
	case 2: // move wide
		opc := []uint32{0, 2, 3}[rng.IntN(3)]
		hw := uint32(rng.IntN(int(2 + 2*sf)))
		d = dst(rng, true)
		return sf<<31 | opc<<29 | 0x12800000 | hw<<21 | uint32(rng.IntN(65536))<<5 | d
	case 3: // bitfield
		opc := uint32(rng.IntN(3))
		d = dst(rng, true)
		return sf<<31 | opc<<29 | 0x13000000 | sf<<22 | uint32(rng.IntN(int(ds)))<<16 | uint32(rng.IntN(int(ds)))<<10 | n<<5 | d
	case 4: // extract
		d = dst(rng, true)
		return sf<<31 | 0x13800000 | sf<<22 | m<<16 | uint32(rng.IntN(int(ds)))<<10 | n<<5 | d
	case 5: // logical (shifted register)
		d = dst(rng, true)
		return sf<<31 | uint32(rng.IntN(4))<<29 | 0x0a000000 | uint32(rng.IntN(4))<<22 | uint32(rng.IntN(2))<<21 | m<<16 | uint32(rng.IntN(int(ds)))<<10 | n<<5 | d
	case 6: // add/sub (shifted register)
		d = dst(rng, true)
		return sf<<31 | uint32(rng.IntN(4))<<29 | 0x0b000000 | uint32(rng.IntN(3))<<22 | m<<16 | uint32(rng.IntN(int(ds)))<<10 | n<<5 | d
	case 7: // add/sub (extended register)
		s := uint32(rng.IntN(2))
		d = dst(rng, s == 1)
		return sf<<31 | uint32(rng.IntN(2))<<30 | s<<29 | 0x0b200000 | m<<16 | uint32(rng.IntN(8))<<13 | uint32(rng.IntN(5))<<10 | n<<5 | d
	case 8: // add/sub with carry
		d = dst(rng, true)
		return sf<<31 | uint32(rng.IntN(4))<<29 | 0x1a000000 | m<<16 | n<<5 | d
	case 9: // conditional compare (register or immediate)
		imm := uint32(rng.IntN(2))
		return sf<<31 | uint32(rng.IntN(2))<<30 | 0x3a400000 | uint32(rng.IntN(32))<<16 | uint32(rng.IntN(16))<<12 | imm<<11 | n<<5 | uint32(rng.IntN(16))
	case 10: // conditional select
		d = dst(rng, true)
		return sf<<31 | uint32(rng.IntN(2))<<30 | 0x1a800000 | m<<16 | uint32(rng.IntN(16))<<12 | uint32(rng.IntN(2))<<10 | n<<5 | d
	case 11: // data processing (1 source)
		opc := uint32(rng.IntN(5 + int(sf)))
		if sf == 0 && opc == 3 {
			opc = 2
		}
		opc = []uint32{0, 1, 2, 3, 4, 5}[opc]
		d = dst(rng, true)
		return sf<<31 | 0x5ac00000 | opc<<10 | n<<5 | d
	case 12: // data processing (2 source)
		opc := []uint32{2, 3, 8, 9, 10, 11}[rng.IntN(6)]
		d = dst(rng, true)
		return sf<<31 | 0x1ac00000 | m<<16 | opc<<10 | n<<5 | d
	case 13: // data processing (3 source)
		code := uint32(rng.IntN(2))
		if sf == 1 {
			code = []uint32{0, 1, 2, 3, 4, 10, 11, 12}[rng.IntN(8)]
		}
		a := src(rng)
		if code == 4 || code == 12 {
			a = 31
		}
		d = dst(rng, true)
		return sf<<31 | 0x1b000000 | code>>1<<21 | m<<16 | code&1<<15 | a<<10 | n<<5 | d
	case 14: // B.cond over the next instruction
		return 0x54000040 | uint32(rng.IntN(16))
	case 15: // CBZ, CBNZ, TBZ, TBNZ over the next instruction
		if rng.IntN(2) == 0 {
			return sf<<31 | 0x34000040 | uint32(rng.IntN(2))<<24 | uint32(rng.IntN(28))
		}
		bit := uint32(rng.IntN(64))
		return bit>>5<<31 | 0x36000000 | uint32(rng.IntN(2))<<24 | (bit&31)<<19 | 2<<5 | uint32(rng.IntN(28))
	default: // MRS and MSR of NZCV
		if rng.IntN(2) == 0 {
			return 0xd53b4200 | dst(rng, false)
		}
		return 0xd51b4200 | uint32(rng.IntN(28))
	}
}

const advGroups = 64

// randomAdvInc: groups of random AdvSIMD integer instructions (three
// same, vector and scalar; DUP, INS, UMOV, SMOV; across lanes) of v0-v15
// (elements at the edges: zero, ones, the signed bounds) and x0-x8, into
// v16-v31 and x20-x27. After each, x10 on gets FPSR, which is cleared.
func randomAdvInc() string {
	rng := rand.New(rand.NewPCG(0xad, 0x51))
	var b strings.Builder
	// Saturation at 32 and 64 bits, both ways, vector and scalar.
	const (
		i64max, i64min = 1<<63 - 1, 1 << 63
		i32max, i32min = 1<<31 - 1, 1 << 31
	)
	ts := func(q, u, size, opcode, d, n, m uint32) uint32 {
		return q<<30 | u<<29 | 0x0e200400 | size<<22 | m<<16 | opcode<<11 | n<<5 | d
	}
	tss := func(u, size, opcode, d, n, m uint32) uint32 {
		return u<<29 | 0x5e200400 | size<<22 | m<<16 | opcode<<11 | n<<5 | d
	}
	advGroup(&b, "AdvSIMD saturation edges", [16][2]uint64{
		{i64max, i64min}, {1, ^uint64(0)}, {i64min, i64max}, {^uint64(0), 0},
		{i32min<<32 | i32max, i32min<<32 | i32max}, {0xffffffff<<32 | 1, 1<<32 | 0xffffffff},
		{0xffffffff, 0}, {1, 1 << 32},
	}, [9]uint64{}, []uint32{
		ts(1, 0, 3, 1, 16, 0, 1), // sqadd v16.2d, v0.2d, v1.2d
		ts(1, 0, 3, 5, 17, 2, 1), // sqsub v17.2d, v2.2d, v1.2d
		ts(1, 1, 3, 1, 18, 3, 1), // uqadd v18.2d, v3.2d, v1.2d
		ts(1, 1, 3, 5, 19, 1, 3), // uqsub v19.2d, v1.2d, v3.2d
		ts(1, 0, 2, 1, 20, 4, 5), // sqadd v20.4s, v4.4s, v5.4s
		ts(1, 0, 2, 5, 21, 4, 5), // sqsub v21.4s, v4.4s, v5.4s
		ts(1, 1, 2, 1, 22, 6, 7), // uqadd v22.4s, v6.4s, v7.4s
		ts(1, 1, 2, 5, 23, 7, 6), // uqsub v23.4s, v7.4s, v6.4s
		tss(0, 3, 1, 24, 0, 1),   // sqadd d24, d0, d1
		tss(0, 2, 5, 25, 4, 5),   // sqsub s25, s4, s5
	})
	// The edges of the operations of 64-bit elements, the doubling
	// multiplies, the estimates, the byte operations and table lookups.
	edges := [16][2]uint64{
		{i64max, i64min}, {1, ^uint64(0)}, {63, 64}, {65, 0xc0}, {0xc1, 0xbf}, {0x80, 0x7f},
		{1<<63 | 1, i64max - 1}, {0x80000000ffffffff, 0x7fffffffc0000000}, {0x4000000040800000, 0x3fffffffbfffffff},
		{0x0123456789abcdef, 0xff00f00f80017ffe}, {0x00017fff80008000, 0xffff800000018000},
		{0x8000000080000000, 0x7fffffff80000000}, {i64max, i64min}, {i64min, ^uint64(0)},
		{0x0102030405060708, 0x090a0b0c0d0e0f10}, {0x7f40302f201f100f, 0x9041011130ff8000},
	}
	for k, insns := range [][]string{{
		"sshl\tv16.2d, v0.2d, v2.2d", "ushl\tv17.2d, v0.2d, v3.2d", "srshl\tv18.2d, v0.2d, v4.2d",
		"urshl\tv19.2d, v0.2d, v4.2d", "sqshl\tv20.2d, v1.2d, v2.2d", "uqshl\tv21.2d, v6.2d, v2.2d",
		"sqrshl\tv22.2d, v6.2d, v5.2d", "uqrshl\tv23.2d, v0.2d, v5.2d", "urshl\tv24.2d, v13.2d, v3.2d",
		"srshl\tv25.2d, v13.2d, v3.2d",
	}, {
		"orr\tv20.16b, v0.16b, v0.16b", "suqadd\tv20.2d, v6.2d", "orr\tv21.16b, v13.16b, v13.16b",
		"suqadd\tv21.2d, v1.2d", "orr\tv22.16b, v1.16b, v1.16b", "usqadd\tv22.2d, v13.2d",
		"usqadd\tv23.2d, v0.2d", "sqabs\tv24.2d, v0.2d", "sqneg\tv25.2d, v13.2d", "sqshlu\tv26.2d, v6.2d, #63",
	}, {
		"sqdmull\tv16.4s, v10.4h, v10.4h", "sqdmull\tv17.2d, v11.2s, v11.2s", "sqdmlal\tv12.2d, v11.2s, v11.2s",
		"sqdmlsl\tv13.2d, v11.2s, v11.2s", "sqrdmulh\tv18.8h, v10.8h, v10.8h", "sqdmulh\tv19.4s, v11.4s, v11.4s",
		"sqrshrn\tv20.2s, v0.2d, #32", "uqrshrn\tv21.2s, v0.2d, #1", "sqrshrun\tv22.2s, v0.2d, #32",
		"uqxtn\tv23.2s, v0.2d",
	}, {
		"cnt\tv16.16b, v9.16b", "rbit\tv17.16b, v9.16b", "not\tv18.16b, v9.16b", "cls\tv19.16b, v9.16b",
		"clz\tv20.8h, v9.8h", "cls\tv21.4s, v0.4s", "urecpe\tv22.4s, v7.4s", "urecpe\tv23.4s, v8.4s",
		"ursqrte\tv24.4s, v7.4s", "ursqrte\tv25.4s, v8.4s",
	}, {
		"sshr\tv16.2d, v0.2d, #64", "ushr\tv17.2d, v0.2d, #64", "srshr\tv18.2d, v0.2d, #64",
		"urshr\tv19.2d, v0.2d, #64", "srsra\tv20.2d, v13.2d, #64", "sri\tv21.2d, v0.2d, #64",
		"sli\tv22.2d, v1.2d, #63", "uqshl\tv23.2d, v6.2d, #1", "sqshl\tv24.2d, v6.2d, #1", "uqshl\td25, d0, #63",
	}, {
		"tbl\tv16.16b, {v0.16b}, v15.16b", "tbl\tv17.16b, {v0.16b, v1.16b}, v15.16b",
		"tbl\tv18.8b, {v1.16b, v2.16b, v3.16b}, v15.8b", "tbl\tv19.16b, {v0.16b, v1.16b, v2.16b, v3.16b}, v15.16b",
		".inst\t0x4e0f73c9 // tbx v9.16b, {v30.16b-v1.16b}, v15.16b: the registers wrap", "tbx\tv8.8b, {v14.16b}, v15.8b",
		"ext\tv21.16b, v0.16b, v1.16b, #15", "ext\tv22.8b, v9.8b, v1.8b, #7", "pmul\tv23.16b, v9.16b, v15.16b",
		"pmull2\tv24.8h, v9.16b, v15.16b",
	}, {
		"ushl\tv16.2d, v13.2d, v4.2d", "sri\tv17.2d, v13.2d, #63", "zip2\tv18.4s, v9.4s, v14.4s",
		"uzp2\tv19.8h, v9.8h, v14.8h", "trn2\tv20.16b, v9.16b, v14.16b", "sqxtun2\tv21.16b, v10.8h",
		"xtn2\tv22.8h, v11.4s", "shll2\tv23.2d, v11.4s, #32", "uaddlp\tv24.2d, v11.4s", "sadalp\tv25.1d, v11.2s",
	}} {
		advGroupAsm(&b, fmt.Sprintf("AdvSIMD integer edges %d", k), edges, [9]uint64{}, insns)
	}
	// Floating point: FMULX of infinity and zero (of a flushed denormal
	// under FZ), the "2" forms, large fixed-point conversions, FZ.
	fpEdges := [16][2]uint64{
		{0x7ff0000000000000, 0}, {1 << 63, 0xfff0000000000000},
		{0x800000007f800000, 0x7fc0000000000001}, {0x43d0000000000000, 0xc3c0000000000000},
		{0x402000003fc00000, 0x000000017f800001}, {0x7f80000000000000, 0x00000002ff800000},
	}
	for k, insns := range [][]string{{
		"fmulx\tv16.2d, v0.2d, v1.2d", "fmulx\tv17.4s, v2.4s, v5.4s", "fcvtl2\tv18.2d, v4.4s", "fcvtl\tv19.2d, v4.2s",
		"fcvtzs\tv20.2d, v3.2d, #8", "fcvtzu\tv21.2d, v3.2d, #3", "scvtf\tv22.2d, v3.2d, #64", "fmulx\td23, d0, d1",
		"fcvtn2\tv24.4s, v3.2d", "fmul\tv25.4s, v2.4s, v5.s[1]",
	}, {
		"mov\tx9, #0x1000000", "msr\tfpcr, x9", "fmulx\tv16.4s, v2.4s, v5.4s", "fcmeq\tv17.4s, v2.4s, #0.0",
		"fadd\tv18.4s, v2.4s, v2.4s", "fcvtzs\tv19.4s, v2.4s, #31", "facge\tv20.4s, v2.4s, v5.4s",
		"fmaxnm\tv21.4s, v2.4s, v4.4s", "fmulx\ts22, s2, v5.s[3]", "msr\tfpcr, xzr",
	}, {
		"frecps\tv16.4s, v2.4s, v5.4s", "frsqrts\tv17.4s, v2.4s, v5.4s", "frsqrts\tv18.2d, v0.2d, v1.2d",
		"frsqrts\tv19.4s, v4.4s, v4.4s", "frsqrts\tv20.2d, v3.2d, v3.2d", "frecps\td21, d3, d3",
		"frsqrts\ts22, s2, s2", "frsqrts\tv23.4s, v2.4s, v2.4s", "frecps\tv24.2d, v3.2d, v1.2d",
		"frsqrts\tv25.4s, v4.4s, v2.4s",
	}} {
		advGroupAsm(&b, fmt.Sprintf("AdvSIMD floating-point edges %d", k), fpEdges, [9]uint64{}, insns)
	}
	// Half precision, the estimates and rounding to odd, under each
	// rounding and FZ, AHP, DN.
	cvtEdges := [16][2]uint64{
		{0x477fef00477ff000, 0x3300000033800000}, {0xffc123457f800001, 0x38800000ff800000},
		{0xbeaaaaab3eaaaaab, 0x3f80000100000001}, {0x0001fc007e557c01, 0x3c0080007bff03ff},
		{0x3ff0000000000001, 0x36a0000000000001}, {0x47efffffffffffff, 0x7ff0000000000001},
		{0x0040000000000001, 0x808000007f000000}, {1, 0x7fe0000000000000},
		{0xb300000133000001, 0x477fefff387fe000}, {0x7e7fffff7e800000, 0x7fd0000000000000},
		{0x3e60000000000001, 0x40effc0000000001},
	}
	cvts := [][]string{{
		"fcvtn\tv16.4h, v0.4s", "fcvtn2\tv16.8h, v1.4s", "fcvtn\tv17.4h, v2.4s", "fcvtn2\tv17.8h, v8.4s",
		"fcvtl\tv18.4s, v3.4h", "fcvtl2\tv19.4s, v3.8h", "fcvtxn\tv20.2s, v4.2d",
	}, {
		"fcvtxn2\tv20.4s, v5.2d", "frecpe\tv21.4s, v6.4s", "frsqrte\tv22.4s, v6.4s", "frecpe\tv23.2d, v7.2d",
		"frsqrte\tv24.2d, v7.2d", "frecpx\ts25, s6", "frecpx\td26, d7",
	}, {
		"fcvtxn\ts27, d4", "fcvtxn\ts28, d5", "frecpx\ts29, s2", "frecpe\ts30, s2", "frsqrte\ts31, s8",
		"frsqrte\tv21.4s, v2.4s", "frecpe\tv22.4s, v8.4s",
	}, {
		"frecpe\tv21.4s, v9.4s", "frecpe\tv22.2d, v9.2d", "frsqrte\tv23.4s, v9.4s", "frsqrte\tv24.2d, v9.2d",
		"fcvt\th25, d10", "fcvt\th26, s0", "fcvt\ts27, h3",
	}, {
		"fcvt\td28, h3", "fcvt\th29, d4", "fcvt\th30, d5", "fcvt\th31, s1", "fcvt\th16, d7", "fcvt\ts17, h18",
		"fcvt\th18, d6",
	}}
	k := 0
	for _, fpcr := range []uint64{0, rp | fz | 1<<26, rm | dn, rz | fz, rp, rm | 1<<26} {
		for _, list := range cvts {
			insns := []string{fmt.Sprintf("mov\tx9, #%#x", fpcr), "msr\tfpcr, x9"}
			insns = append(insns, list...)
			insns = append(insns, "msr\tfpcr, xzr")
			advGroupAsm(&b, fmt.Sprintf("AdvSIMD conversion edges %d", k), cvtEdges, [9]uint64{}, insns)
			k++
		}
	}
	// CRC32 and CRC32C of every size, of values at the edges.
	for k := range 2 {
		var ints [9]uint64
		for r := range ints {
			ints[r] = randomValue(rng)
		}
		ints[0], ints[1] = ^uint64(0), 1<<63|1
		c := []string{"", "c"}[k]
		advGroupAsm(&b, fmt.Sprintf("CRC32 %d", k), [16][2]uint64{}, ints, []string{
			"crc32" + c + "b\tw20, w0, w1", "crc32" + c + "h\tw21, w2, w3", "crc32" + c + "w\tw22, w4, w5",
			"crc32" + c + "x\tw23, w6, x7", "crc32" + c + "b\tw24, w8, w0", "crc32" + c + "x\tw25, w1, x0",
			"crc32" + c + "w\tw26, w0, w1", "crc32" + c + "h\tw27, w1, w0",
		})
	}
	// The cryptographic instructions, of random values, some with their
	// destination a source too.
	for g, insns := range [][]string{{
		"aese\tv16.16b, v0.16b", "aesd\tv17.16b, v1.16b", "aesmc\tv18.16b, v2.16b", "aesimc\tv19.16b, v3.16b",
		"sha1c\tq20, s4, v5.4s", "sha1p\tq21, s6, v7.4s", "sha1m\tq22, s8, v9.4s", "sha1su0\tv23.4s, v10.4s, v11.4s",
		"sha1h\ts24, s12", "sha1su1\tv25.4s, v13.4s",
	}, {
		"sha256h\tq16, q0, v1.4s", "sha256h2\tq17, q2, v3.4s", "sha256su0\tv18.4s, v4.4s", "sha256su1\tv19.4s, v5.4s, v6.4s",
		"sha512h\tq20, q7, v8.2d", "sha512h2\tq21, q9, v10.2d", "sha512su0\tv22.2d, v11.2d", "sha512su1\tv23.2d, v12.2d, v13.2d",
		"pmull\tv24.1q, v14.1d, v15.1d", "pmull2\tv25.1q, v0.2d, v1.2d",
	}, {
		"eor3\tv16.16b, v0.16b, v1.16b, v2.16b", "bcax\tv17.16b, v3.16b, v4.16b, v5.16b", "rax1\tv18.2d, v6.2d, v7.2d",
		"xar\tv19.2d, v8.2d, v9.2d, #13", "xar\tv20.2d, v10.2d, v11.2d, #0", "sha256h2\tq13, q13, v14.4s",
		"sha1c\tq14, s14, v14.4s", "aese\tv15.16b, v15.16b", "pmull2\tv0.1q, v0.2d, v0.2d", "sha512h\tq1, q1, v1.2d",
	}} {
		for k := range 3 {
			var v [16][2]uint64
			for r := range v {
				v[r][0], v[r][1] = rng.Uint64(), rng.Uint64()
			}
			advGroupAsm(&b, fmt.Sprintf("crypto %d.%d", g, k), v, [9]uint64{}, insns)
		}
	}
	for g := range advGroups {
		var v [16][2]uint64
		var ints [9]uint64
		for r := range v {
			v[r][0], v[r][1] = randomVec(rng)
		}
		for r := range ints {
			ints[r] = randomValue(rng)
		}
		insns := make([]uint32, 10)
		for k := range insns {
			insns[k] = randomAdvInsn(rng)
		}
		advGroup(&b, fmt.Sprintf("AdvSIMD group %d", g), v, ints, insns)
	}
	return b.String()
}

// advGroup writes a group: v0-v15 and x0-x8 loaded, FPSR cleared, then
// each instruction (at most 10) followed by its FPSR into x10 on, and a
// record.
func advGroup(b *strings.Builder, name string, v [16][2]uint64, ints [9]uint64, insns []uint32) {
	lines := make([]string, len(insns))
	for k, w := range insns {
		lines[k] = fmt.Sprintf(".inst\t%#08x", w)
	}
	advGroupAsm(b, name, v, ints, lines)
}

// advGroupAsm is advGroup of instructions in assembly.
func advGroupAsm(b *strings.Builder, name string, v [16][2]uint64, ints [9]uint64, insns []string) {
	fmt.Fprintf(b, "\t// %s\n\tadr\tx28, 2f\n", name)
	for r := range 16 {
		fmt.Fprintf(b, "\tldr\tq%d, [x28, #%d]\n", r, 16*r)
	}
	for r := 0; r < 8; r += 2 {
		fmt.Fprintf(b, "\tldp\tx%d, x%d, [x28, #%d]\n", r, r+1, 256+8*r)
	}
	b.WriteString("\tldr\tx8, [x28, #320]\n\tmsr\tfpsr, xzr\n")
	for k, insn := range insns {
		fmt.Fprintf(b, "\t%s\n\tmrs\tx%d, fpsr\n\tmsr\tfpsr, xzr\n", insn, 10+k)
	}
	b.WriteString("\tDUMP\n\tb\t3f\n\t.balign 16\n2:\n")
	for _, x := range v {
		fmt.Fprintf(b, "\t.quad\t%#x, %#x\n", x[0], x[1])
	}
	for _, x := range ints {
		fmt.Fprintf(b, "\t.quad\t%#x\n", x)
	}
	b.WriteString("3:\n")
}

// randomVec is 128 bits of elements of one size, each random or at an
// edge.
func randomVec(rng *rand.Rand) (uint64, uint64) {
	if rng.IntN(4) == 0 {
		return rng.Uint64(), rng.Uint64()
	}
	w := uint(8) << rng.IntN(4)
	var half [2]uint64
	for h := range half {
		for at := uint(0); at < 64; at += w {
			var e uint64
			switch rng.IntN(8) {
			case 0:
				e = 0
			case 1:
				e = ^uint64(0)
			case 2:
				e = 1 << (w - 1) // the signed minimum
			case 3:
				e = 1<<(w-1) - 1 // the signed maximum
			case 4:
				e = uint64(rng.IntN(8))
			case 5:
				e = uint64(-int64(rng.IntN(8)))
			default:
				e = rng.Uint64()
			}
			if w < 64 {
				e &= 1<<w - 1
			}
			half[h] |= e << at
		}
	}
	return half[0], half[1]
}

// advThreeSame is the integer three same class (opcode, U) with the
// sizes (bit i: size i) of its vector and scalar forms.
var advThreeSame = []struct {
	opcode, u   uint32
	vec, scalar uint32
}{
	{0, 0, 7, 0}, {0, 1, 7, 0}, {1, 0, 15, 15}, {1, 1, 15, 15}, {2, 0, 7, 0}, {2, 1, 7, 0},
	{4, 0, 7, 0}, {4, 1, 7, 0}, {5, 0, 15, 15}, {5, 1, 15, 15}, {6, 0, 15, 8}, {6, 1, 15, 8},
	{7, 0, 15, 8}, {7, 1, 15, 8}, {8, 0, 15, 8}, {8, 1, 15, 8}, {9, 0, 15, 15}, {9, 1, 15, 15},
	{10, 0, 15, 8}, {10, 1, 15, 8}, {11, 0, 15, 15}, {11, 1, 15, 15}, {12, 0, 7, 0}, {12, 1, 7, 0},
	{13, 0, 7, 0}, {13, 1, 7, 0}, {14, 0, 7, 0}, {14, 1, 7, 0}, {15, 0, 7, 0}, {15, 1, 7, 0},
	{16, 0, 15, 8}, {16, 1, 15, 8}, {17, 0, 15, 8}, {17, 1, 15, 8}, {18, 0, 7, 0}, {18, 1, 7, 0},
	{19, 0, 7, 0}, {19, 1, 1, 0}, {20, 0, 7, 0}, {20, 1, 7, 0}, {21, 0, 7, 0}, {21, 1, 7, 0},
	{22, 0, 6, 6}, {22, 1, 6, 6}, {23, 0, 15, 0},
}

// pickSize is a random size of the set, -1 for none.
func pickSize(rng *rand.Rand, set uint32) int {
	var sizes []int
	for z := range 4 {
		if set>>z&1 == 1 {
			sizes = append(sizes, z)
		}
	}
	if len(sizes) == 0 {
		return -1
	}
	return sizes[rng.IntN(len(sizes))]
}

// randomAdvInsn is an AdvSIMD integer instruction kwemu runs.
func randomAdvInsn(rng *rand.Rand) uint32 {
	n, m := uint32(rng.IntN(16)), uint32(rng.IntN(16))
	d := uint32(16 + rng.IntN(16))
	q := uint32(rng.IntN(2))
	for {
		switch rng.IntN(10) {
		case 0, 1, 2, 3, 4: // three same, vector
			t := advThreeSame[rng.IntN(len(advThreeSame))]
			z := pickSize(rng, t.vec)
			if z == 3 {
				q = 1
			}
			return q<<30 | t.u<<29 | 0x0e200400 | uint32(z)<<22 | m<<16 | t.opcode<<11 | n<<5 | d
		case 5: // three same, scalar
			t := advThreeSame[rng.IntN(len(advThreeSame))]
			z := pickSize(rng, t.scalar)
			if z < 0 {
				continue
			}
			return t.u<<29 | 0x5e200400 | uint32(z)<<22 | m<<16 | t.opcode<<11 | n<<5 | d
		case 6: // across lanes: SADDLV/UADDLV, ADDV, [SU]MAXV, [SU]MINV
			op := []uint32{0b00011, 0b11011, 0b01010, 0b11010}[rng.IntN(4)]
			u := uint32(rng.IntN(2))
			if op == 0b11011 {
				u = 0
			}
			z := uint32(rng.IntN(3))
			if z == 2 {
				q = 1
			}
			return q<<30 | u<<29 | 0x0e300800 | z<<22 | op<<12 | n<<5 | d
		default: // copy
			z := uint32(rng.IntN(4))
			imm5 := uint32(rng.IntN(16>>z))<<(z+1) | 1<<z
			switch rng.IntN(6) {
			case 0: // DUP (element)
				if z == 3 {
					q = 1
				}
				return q<<30 | 0x0e000400 | imm5<<16 | n<<5 | d
			case 1: // INS (element)
				imm4 := uint32(rng.IntN(16>>z)) << z
				return 0x6e000400 | imm5<<16 | imm4<<11 | n<<5 | d
			case 2: // INS (general)
				return 0x4e001c00 | imm5<<16 | uint32(rng.IntN(9))<<5 | d
			case 3: // SMOV
				if z == 3 {
					continue
				}
				if z == 2 {
					q = 1
				}
				return q<<30 | 0x0e002c00 | imm5<<16 | n<<5 | uint32(20+rng.IntN(8))
			case 4: // UMOV
				q = 0
				if z == 3 {
					q = 1
				}
				return q<<30 | 0x0e003c00 | imm5<<16 | n<<5 | uint32(20+rng.IntN(8))
			default: // DUP (element), scalar
				return 0x5e000400 | imm5<<16 | n<<5 | d
			}
		}
	}
}

const simdGroups = 240

// simdClasses are the AdvSIMD data-processing classes (mask, value of the
// fixed bits), from which randomSIMDInc draws words.
var simdClasses = [][2]uint32{
	{0x9f200400, 0x0e200400}, {0xdf200400, 0x5e200400}, // three same
	{0x9f200c00, 0x0e200000}, {0xdf200c00, 0x5e200000}, // three different
	{0x9f3e0c00, 0x0e200800}, {0xdf3e0c00, 0x5e200800}, // two-register miscellaneous
	{0x9f3e0c00, 0x0e300800}, {0xdf3e0c00, 0x5e300800}, // across lanes, scalar pairwise
	{0x9f800400, 0x0f000400}, {0xdf800400, 0x5f000400}, // shift by immediate
	{0x9f000400, 0x0f000000}, {0xdf000400, 0x5f000000}, // by element
	{0x9fe08400, 0x0e000400}, {0xdfe08400, 0x5e000400}, // copy
	{0xbf208c00, 0x0e000000}, {0xbf208c00, 0x0e000800}, {0xbf208400, 0x2e000000}, // TBL, permute, EXT
}

// randomSIMDInc: groups of random AdvSIMD instructions of every class,
// integer and floating point, under a random FPCR (rounding, FZ, DN,
// AHP), of v0-v31 (integer elements at their edges, or floating-point
// lanes of the values where Arm's and other floating point differ) and
// x0-x8, into v20-v27 (x20-x27 for UMOV, SMOV). Each word is one LLVM's
// ARMv8.0 disassembler takes (llvm-mc, from PATH or $LLVM_MC): kwemu runs
// exactly those. After each, x10 on gets FPSR, which is cleared.
func randomSIMDInc() string {
	rng := rand.New(rand.NewPCG(0x51, 0xd0))
	var cands []uint32
	for range 4 * simdGroups * 10 {
		c := simdClasses[rng.IntN(len(simdClasses))]
		w := rng.Uint32()&^c[0] | c[1]
		w = w&^31 | uint32(20+rng.IntN(8))
		cands = append(cands, w)
	}
	valid := llvmValid(cands)
	var words []uint32
	for k, w := range cands {
		if valid[k] {
			words = append(words, w)
		}
	}
	if len(words) < simdGroups*10 {
		log.Fatalf("%d valid AdvSIMD words of %d", len(words), len(cands))
	}
	var b strings.Builder
	for g := range simdGroups {
		simdGroup(&b, rng, fmt.Sprintf("AdvSIMD, all classes, group %d", g), words[10*g:10*g+10])
	}
	return b.String()
}

// simdGroup writes a group of AdvSIMD instructions words as
// randomSIMDInc's are: under a random FPCR (rounding, FZ, DN, AHP), of
// random v0-v31 and x0-x8, FPSR read after each.
func simdGroup(b *strings.Builder, rng *rand.Rand, title string, words []uint32) {
	var v [32][2]uint64
	var ints [9]uint64
	for r := range v {
		v[r][0], v[r][1] = randomLanes(rng)
	}
	for r := range ints {
		ints[r] = randomValue(rng)
	}
	fpcr := uint64(rng.IntN(4)) << 22
	if rng.IntN(4) == 0 {
		fpcr |= fz
	}
	if rng.IntN(4) == 0 {
		fpcr |= dn
	}
	if rng.IntN(8) == 0 {
		fpcr |= 1 << 26 // AHP
	}
	fmt.Fprintf(b, "\t// %s\n\tadr\tx28, 2f\n", title)
	for r := range 32 {
		fmt.Fprintf(b, "\tldr\tq%d, [x28, #%d]\n", r, 16*r)
	}
	b.WriteString("\tadd\tx28, x28, #512\n")
	for r := 0; r < 8; r += 2 {
		fmt.Fprintf(b, "\tldp\tx%d, x%d, [x28, #%d]\n", r, r+1, 8*r)
	}
	b.WriteString("\tldr\tx8, [x28, #64]\n\tldr\tx9, [x28, #72]\n\tmsr\tfpcr, x9\n\tmsr\tfpsr, xzr\n")
	for k, w := range words {
		fmt.Fprintf(b, "\t.inst\t%#08x\n\tmrs\tx%d, fpsr\n\tmsr\tfpsr, xzr\n", w, 10+k)
	}
	b.WriteString("\tDUMP\n\tmsr\tfpcr, xzr\n\tb\t3f\n\t.balign 16\n2:\n")
	for _, x := range v {
		fmt.Fprintf(b, "\t.quad\t%#x, %#x\n", x[0], x[1])
	}
	for _, x := range ints {
		fmt.Fprintf(b, "\t.quad\t%#x\n", x)
	}
	fmt.Fprintf(b, "\t.quad\t%#x\n3:\n", fpcr)
}

const featureGroups = 32

// randomFeatureInc: groups of random instructions of the optional
// features beyond the crypto ones, written as randomSIMDInc's: SDOT and
// UDOT, vector and by element (DOTPROD), and FJCVTZS (JSCVT), of every
// register and form, into v20-v27 (w20-w27 for FJCVTZS, whose NZCV the
// group's last one leaves).
func randomFeatureInc() string {
	rng := rand.New(rand.NewPCG(0x52, 0xd1))
	field := func(n int) uint32 { return uint32(rng.IntN(n)) }
	var b strings.Builder
	for g := range featureGroups {
		words := make([]uint32, 10)
		for k := range words {
			d := 20 + field(8)
			switch field(3) {
			case 0: // SDOT, UDOT (vector): 0 Q U 01110 10 0 Rm 1 0010 1 Rn Rd
				words[k] = 0x0e809400 | field(2)<<30 | field(2)<<29 | field(32)<<16 | field(32)<<5 | d
			case 1: // by element: 0 Q U 01111 10 L M Rm 1110 H 0 Rn Rd
				words[k] = 0x0f80e000 | field(2)<<30 | field(2)<<29 | field(2)<<21 | field(32)<<16 | field(2)<<11 | field(32)<<5 | d
			default: // FJCVTZS Wd, Dn
				words[k] = 0x1e7e0000 | field(32)<<5 | d
			}
		}
		simdGroup(&b, rng, fmt.Sprintf("SDOT, UDOT and FJCVTZS, group %d", g), words)
	}
	return b.String()
}

// randomLanes is 128 bits of integer elements (randomVec) or of
// floating-point lanes of one format.
func randomLanes(rng *rand.Rand) (uint64, uint64) {
	var eb, mb uint
	switch rng.IntN(4) {
	case 0:
		return randomVec(rng)
	case 1:
		eb, mb = 11, 52
	case 2:
		eb, mb = 8, 23
	default:
		eb, mb = 5, 10
	}
	w := 1 + eb + mb
	var half [2]uint64
	for h := range half {
		for at := uint(0); at < 64; at += w {
			half[h] |= randomFloat(rng, eb, mb) << at
		}
	}
	return half[0], half[1]
}

// llvmValid says which of words LLVM's ARMv8.0 disassembler takes.
func llvmValid(words []uint32) []bool {
	tool := os.Getenv("LLVM_MC")
	if tool == "" {
		tool = "llvm-mc"
	}
	var in bytes.Buffer
	for _, w := range words {
		fmt.Fprintf(&in, "%#02x %#02x %#02x %#02x\n", byte(w), byte(w>>8), byte(w>>16), byte(w>>24))
	}
	cmd := exec.Command(tool, "--disassemble", "-triple=aarch64")
	cmd.Stdin = &in
	var errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = io.Discard, &errs
	if err := cmd.Run(); err != nil {
		log.Fatalf("%s: %v", tool, err)
	}
	valid := make([]bool, len(words))
	for k := range valid {
		valid[k] = true
	}
	// Each refused word is a warning naming its input line.
	for _, l := range strings.Split(errs.String(), "\n") {
		var line, col int
		if _, err := fmt.Sscanf(l, "<stdin>:%d:%d: warning: invalid instruction encoding", &line, &col); err == nil {
			valid[line-1] = false
		}
	}
	return valid
}

const structGroups = 48

// randomStructInc: groups of random AdvSIMD load and store structures
// (those llvm-mc takes), each based at x9 (or SP, set to it): a load at
// the group's table
// (v0-v31's values), a store in the data area (1 KiB on, or across its
// page's end into the next page for the last groups, where kwemu moves
// them), with no, an immediate or a register (x11) post-index. After
// each, x12 on gets the base. At the end the stored bytes are loaded into
// v24-v31.
func randomStructInc() string {
	rng := rand.New(rand.NewPCG(0x57, 0x0c))
	var cands []uint32
	for range 8 * structGroups * 6 {
		w := rng.Uint32()&^0xbe000000 | 0x0c000000
		rt := uint32(rng.IntN(32)) // a list may wrap from V31 to V0
		rm := uint32(0)
		if w>>23&1 == 1 { // post-index: by the bytes or by x11
			rm = 31
			if rng.IntN(2) == 0 {
				rm = 11
			}
		}
		w = w&^(31<<16|31<<5|31) | rm<<16 | 9<<5 | rt
		cands = append(cands, w)
	}
	valid := llvmValid(cands)
	var words []uint32
	for k, w := range cands {
		if valid[k] {
			words = append(words, w)
		}
	}
	if len(words) < structGroups*6 {
		log.Fatalf("%d valid structure words of %d", len(words), len(cands))
	}
	var b strings.Builder
	for g := range structGroups {
		off := 1024 + rng.IntN(64)
		if g >= structGroups-4 {
			off = 4096 - 8 - rng.IntN(40) // across the page's end
		}
		fmt.Fprintf(&b, "\t// AdvSIMD structures, group %d\n\tadr\tx28, 2f\n", g)
		for r := range 32 {
			fmt.Fprintf(&b, "\tldr\tq%d, [x28, #%d]\n", r, 16*r)
		}
		fmt.Fprintf(&b, "\tadr\tx20, data\n\tadd\tx20, x20, #%d\n\tadd\tx21, x28, #%d\n", off, rng.IntN(64))
		for k, w := range words[6*g : 6*g+6] {
			base := "x20"
			if w>>22&1 == 1 {
				base = "x21"
			}
			fmt.Fprintf(&b, "\tmov\tx9, %s\n\tmov\tx11, #%d\n", base, rng.IntN(64)-16)
			if k%3 == 2 {
				// Based at SP, which points there for the instruction.
				fmt.Fprintf(&b, "\tmov\tx22, sp\n\tmov\tsp, x9\n\t.inst\t%#08x\n\tmov\tx9, sp\n\tmov\tsp, x22\n", w|31<<5)
			} else {
				fmt.Fprintf(&b, "\t.inst\t%#08x\n", w)
			}
			fmt.Fprintf(&b, "\tmov\tx%d, x9\n", 12+k)
		}
		b.WriteString("\tld1\t{v24.16b, v25.16b, v26.16b, v27.16b}, [x20], #64\n\tld1\t{v28.16b, v29.16b, v30.16b, v31.16b}, [x20]\n")
		b.WriteString("\tDUMP\n\tb\t3f\n\t.balign 16\n2:\n")
		for range 32 {
			x, y := randomLanes(rng)
			fmt.Fprintf(&b, "\t.quad\t%#x, %#x\n", x, y)
		}
		b.WriteString("\t.skip\t128\n3:\n")
	}
	return b.String()
}
