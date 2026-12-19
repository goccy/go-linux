//go:build ignore

package main

// random.inc: groups of random A64 integer instructions for the
// differential test, each between distinct register values and flags
// loaded from a table and a record (DUMP). Every word is a valid
// encoding of its form, built field by field: kwemu raises a reserved
// one as illegal, which would end the program. No instruction writes
// sp, x28 (the table), x29 or x30, and the branches skip one instruction
// forward.

import (
	"fmt"
	"math/rand/v2"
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
	return b.String()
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
