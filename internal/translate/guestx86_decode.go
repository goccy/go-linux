package translate

import "encoding/binary"

// Decoding of the instructions of an x86-64 guest in 64-bit mode (Intel
// SDM volume 2, chapter 2 and appendix A): prefixes, opcode, operands
// and length. What an instruction does is guestx86_lower.go's; an
// instruction this decoder refuses is kwemu's.

// gxMap is an opcode map.
type gxMap uint8

const (
	gxOne  gxMap = iota // one-byte opcodes
	gxOF                // 0F
	gxOF38              // 0F 38
	gxOF3A              // 0F 3A
)

// Guest general registers, as instructions number them.
const (
	gxRAX = iota
	gxRCX
	gxRDX
	gxRBX
	gxRSP
	gxRBP
	gxRSI
	gxRDI
)

// Segments an instruction names with a prefix that has a base in 64-bit
// mode.
type gxSegment uint8

const (
	gxNoSegment gxSegment = iota
	gxFS
	gxGS
)

// gxMaxLen is the length no instruction exceeds.
const gxMaxLen = 15

// gxNone is the base or index of an address without one.
const gxNone = 0xff

// gxInsn is a decoded instruction.
type gxInsn struct {
	len int
	m   gxMap
	op  byte // the last opcode byte

	rex                                byte // 0: none
	size16, addr32, repne, rep, locked bool
	seg                                gxSegment

	// vex: a VEX prefix, its vvvv, L and pp; W is rex's, with R, X, B.
	vex  bool
	vvvv uint32
	l256 bool
	pp   byte

	hasModRM bool
	reg, rm  uint32 // ModRM.reg and, of a register operand, ModRM.rm, with REX's bits
	isMem    bool   // ModRM.rm is memory: base + index << scale + disp
	base     uint32 // gxNone: none
	index    uint32 // gxNone: none
	scale    uint32
	ripRel   bool // disp is from the next instruction
	disp     int64

	imm int64 // sign-extended from its own bytes
}

// w says whether the operand size is 64 bits by REX.W or VEX.W.
func (i *gxInsn) w() bool { return i.rex&8 != 0 }

// ext is ModRM.reg as an opcode extension.
func (i *gxInsn) ext() uint32 { return i.reg & 7 }

// size is the operand size in bits of an instruction whose default is 32.
func (i *gxInsn) size() uint32 {
	switch {
	case i.w():
		return 64
	case i.size16 && !i.vex:
		return 16
	}
	return 32
}

// stackSize is the operand size of an instruction that defaults to 64
// bits (PUSH, POP, near branches).
func (i *gxInsn) stackSize() uint32 {
	if i.size16 && !i.w() {
		return 16
	}
	return 64
}

// gxImm is the kind of an instruction's immediate.
type gxImm uint8

const (
	immNone gxImm = iota
	imm8
	imm16
	imm32    // 32 bits whatever the operand size (near branches)
	immZ     // 16 or 32 bits by the operand size
	immV     // 16, 32 or 64 bits (MOV r, imm)
	immMoffs // an address
	imm16_8  // ENTER
)

// decodeGX decodes the instruction at the start of code. ok is false for
// bytes that are none, and for an instruction that goes on past the end of
// code.
func decodeGX(code []byte) (i gxInsn, ok bool) {
	if len(code) > gxMaxLen {
		code = code[:gxMaxLen]
	}
	p := 0
	next := func() (byte, bool) {
		if p >= len(code) {
			return 0, false
		}
		p++
		return code[p-1], true
	}
	var b byte
prefixes:
	for {
		if b, ok = next(); !ok {
			return i, false
		}
		switch b {
		case 0x26, 0x2e, 0x36, 0x3e: // ES, CS, SS, DS: no base in 64-bit mode
		case 0x64:
			i.seg = gxFS
		case 0x65:
			i.seg = gxGS
		case 0x66:
			i.size16 = true
		case 0x67:
			i.addr32 = true
		case 0xf0:
			i.locked = true
		case 0xf2:
			i.repne, i.rep = true, false
		case 0xf3:
			i.rep, i.repne = true, false
		default:
			if b&0xf0 == 0x40 {
				i.rex = b
				continue
			}
			break prefixes
		}
		i.rex = 0 // a REX prefix not right before the opcode counts for nothing
	}
	switch b {
	case 0xc4, 0xc5:
		if i.rex != 0 || i.size16 || i.rep || i.repne || i.locked {
			return i, false
		}
		if !i.decodeVEX(b, next) {
			return i, false
		}
	case 0x0f:
		if b, ok = next(); !ok {
			return i, false
		}
		i.m = gxOF
		switch b {
		case 0x38:
			i.m = gxOF38
			b, ok = next()
		case 0x3a:
			i.m = gxOF3A
			b, ok = next()
		}
		if !ok {
			return i, false
		}
		i.op = b
	default:
		i.op = b
	}
	modrm, imm, ok := i.operands()
	if !ok {
		return i, false
	}
	if modrm {
		i.hasModRM = true
		if !i.decodeModRM(code, &p) {
			return i, false
		}
		if i.m == gxOne && (i.op == 0xf6 || i.op == 0xf7) && i.ext() < 2 { // TEST rm, imm
			imm = imm8
			if i.op == 0xf7 {
				imm = immZ
			}
		}
	}
	if !i.decodeImm(imm, code, &p) {
		return i, false
	}
	i.len = p
	return i, true
}

// decodeVEX decodes the VEX prefix that starts with b, and the opcode.
func (i *gxInsn) decodeVEX(b byte, next func() (byte, bool)) bool {
	i.vex = true
	i.m = gxOF
	v, ok := next()
	if !ok {
		return false
	}
	i.rex = 0x40 | ^v>>5&4 // R
	if b == 0xc4 {
		i.rex |= ^v >> 5 & 3 // X, B
		i.m = gxMap(v & 0x1f)
		if i.m < gxOF || i.m > gxOF3A {
			return false
		}
		if v, ok = next(); !ok {
			return false
		}
		i.rex |= v >> 4 & 8 // W
	}
	i.vvvv = uint32(^v >> 3 & 15)
	i.l256 = v&4 != 0
	i.pp = v & 3
	i.op, ok = next()
	return ok
}

// operands says whether the opcode has a ModRM byte, and its immediate
// (that of group 3 depends on ModRM: decodeGX). ok is false for the
// opcodes 64-bit mode does not have.
func (i *gxInsn) operands() (modrm bool, imm gxImm, ok bool) {
	op := i.op
	switch i.m {
	case gxOF38:
		return true, immNone, true
	case gxOF3A:
		return true, imm8, true
	case gxOF:
		switch {
		case op <= 0x03, op == 0x0d, op >= 0x10 && op <= 0x23, op >= 0x28 && op <= 0x2f, op >= 0x40 && op <= 0x6f:
			return true, immNone, true
		case op >= 0x70 && op <= 0x73:
			return true, imm8, true
		case op == 0x77: // EMMS, VZEROUPPER
			return false, immNone, true
		case op >= 0x74 && op <= 0x7f, op >= 0x90 && op <= 0x9f:
			return true, immNone, true
		case op >= 0x80 && op <= 0x8f:
			return false, imm32, true
		case op == 0xa4, op == 0xac, op == 0xba, op == 0xc2, op >= 0xc4 && op <= 0xc6:
			return true, imm8, true
		case op == 0xa3, op == 0xa5, op == 0xab, op >= 0xad && op <= 0xaf, op >= 0xb0 && op <= 0xc7, op >= 0xd0:
			return true, immNone, true
		}
		return false, immNone, true
	}
	switch {
	case op < 0x40:
		switch op & 7 {
		case 0, 1, 2, 3:
			return true, immNone, true
		case 4:
			return false, imm8, true
		case 5:
			return false, immZ, true
		}
		return false, immNone, false // PUSH and POP of segments, DAA ...
	case op >= 0x50 && op <= 0x5f:
		return false, immNone, true
	case op == 0x63:
		return true, immNone, true
	case op == 0x68:
		return false, immZ, true
	case op == 0x69:
		return true, immZ, true
	case op == 0x6a:
		return false, imm8, true
	case op == 0x6b:
		return true, imm8, true
	case op >= 0x6c && op <= 0x6f:
		return false, immNone, true
	case op >= 0x70 && op <= 0x7f:
		return false, imm8, true
	case op == 0x80, op == 0x83, op == 0xc0, op == 0xc1, op == 0xc6:
		return true, imm8, true
	case op == 0x81, op == 0xc7:
		return true, immZ, true
	case op >= 0x84 && op <= 0x8f, op >= 0xd0 && op <= 0xd3, op >= 0xd8 && op <= 0xdf, op == 0xf6, op == 0xf7, op == 0xfe, op == 0xff:
		return true, immNone, true
	case op >= 0x90 && op <= 0x99, op >= 0x9b && op <= 0x9f, op >= 0xa4 && op <= 0xa7, op >= 0xaa && op <= 0xaf:
		return false, immNone, true
	case op >= 0xa0 && op <= 0xa3:
		return false, immMoffs, true
	case op == 0xa8, op >= 0xb0 && op <= 0xb7, op == 0xcd, op >= 0xe0 && op <= 0xe7, op == 0xeb:
		return false, imm8, true
	case op == 0xa9:
		return false, immZ, true
	case op >= 0xb8 && op <= 0xbf:
		return false, immV, true
	case op == 0xc2, op == 0xca:
		return false, imm16, true
	case op == 0xc8:
		return false, imm16_8, true
	case op == 0xe8, op == 0xe9:
		return false, imm32, true
	case op == 0xc3, op == 0xc9, op == 0xcb, op == 0xcc, op == 0xcf, op == 0xd7, op >= 0xec && op <= 0xef, op == 0xf1, op == 0xf4, op == 0xf5, op >= 0xf8 && op <= 0xfd:
		return false, immNone, true
	}
	return false, immNone, false
}

// decodeModRM decodes the ModRM byte at p, and the SIB byte and the
// displacement of a memory operand.
func (i *gxInsn) decodeModRM(code []byte, p *int) bool {
	if *p >= len(code) {
		return false
	}
	b := code[*p]
	*p++
	r, x, bb := uint32(i.rex>>2&1)<<3, uint32(i.rex>>1&1)<<3, uint32(i.rex&1)<<3
	mod, rm := b>>6, uint32(b&7)
	i.reg = r | uint32(b>>3&7)
	i.base, i.index = gxNone, gxNone
	if mod == 3 || i.m == gxOF && i.op >= 0x20 && i.op <= 0x23 { // MOV of CRn, DRn names a register whatever mod says
		i.rm = bb | rm
		return true
	}
	i.isMem = true
	dispBytes := [3]int{0, 1, 4}[mod]
	if rm == 4 {
		if *p >= len(code) {
			return false
		}
		s := code[*p]
		*p++
		i.scale = uint32(s >> 6)
		if idx := x | uint32(s>>3&7); idx != gxRSP {
			i.index = idx
		}
		if s&7 == 5 && mod == 0 {
			dispBytes = 4
		} else {
			i.base = bb | uint32(s&7)
		}
	} else if rm == 5 && mod == 0 {
		i.ripRel = true
		dispBytes = 4
	} else {
		i.base = bb | rm
	}
	v, ok := signedLE(code, p, dispBytes)
	i.disp = v
	return ok
}

func (i *gxInsn) decodeImm(kind gxImm, code []byte, p *int) bool {
	n := 0
	switch kind {
	case immNone:
		return true
	case imm8:
		n = 1
	case imm16:
		n = 2
	case imm16_8:
		n = 3
	case imm32:
		n = 4
	case immZ, immV:
		n = 4
		if kind == immV && i.w() {
			n = 8
		} else if i.size16 && !i.w() {
			n = 2
		}
	case immMoffs:
		n = 8
		if i.addr32 {
			n = 4
		}
	}
	v, ok := signedLE(code, p, n)
	i.imm = v
	return ok
}

// signedLE reads the n-byte little-endian integer at p, sign-extended.
func signedLE(code []byte, p *int, n int) (int64, bool) {
	if n == 0 {
		return 0, true
	}
	if *p+n > len(code) {
		return 0, false
	}
	var b [8]byte
	copy(b[:], code[*p:*p+n])
	*p += n
	return sext(binary.LittleEndian.Uint64(b[:]), uint(8*n)), true
}
