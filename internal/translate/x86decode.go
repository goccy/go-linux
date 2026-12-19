package translate

import "encoding/binary"

// A decoder of the x86-64 instructions x86asm.go makes, for the verifier
// (x86verify.go): it accepts those encodings, and refuses every other
// byte sequence (other opcodes, prefixes, operand sizes, addressing
// forms), so that what the verifier reasons about is what runs.

// xop is an instruction the decoder knows.
type xop uint8

const (
	xBad      xop = iota
	xMovRR        // mov r/m(reg), reg (89): rm = src? see fields
	xLoad         // reg = [m] (8b), sized by w
	xStore        // [m] = reg (89, 88, 66 89), size bytes
	xLoadExt      // reg = extend([m]) or extend(rm) (0f b6/b7/be/bf, 63)
	xMovImm       // reg = imm (b8+r, REX.W b8+r, c7 /0)
	xALU          // rm = rm op reg (01 ...), or reg = reg op [m] (03 ...): alu
	xALUImm       // rm = rm op imm (81, 83)
	xTest         // flags of rm & reg (85)
	xTestImm      // flags of rm & imm (f7 /0)
	xShiftImm     // rm shifted by imm (c1)
	xShiftCL      // rm shifted by cl (d3)
	xUnary        // f7 /2../7 on rm
	xImul         // reg = reg * rm (0f af)
	xCqo          // rdx = sign of rax (99)
	xBswap        // 0f c8+r
	xBsr          // reg = bsr rm (0f bd)
	xShrd         // rm = (reg:rm) >> imm (0f ac)
	xSetcc        // low byte of rm = cond (0f 90+cc)
	xCmov         // reg = rm if cond (0f 40+cc)
	xBtImm        // CF = bit imm of rm (0f ba /4)
	xBtReg        // CF = bit reg of rm (0f a3)
	xJcc          // jcc rel32
	xJmp          // jmp rel32
	xJmpReg       // jmp rm (ff /4, register)
	xJmpMem       // jmp [m] (ff /4, memory)
	xLea          // reg = address of m (8d), m may be RIP-relative
	xCmc          // f5
	xRet          // c3
)

// xinsn is a decoded instruction.
type xinsn struct {
	op    xop
	len   int
	w     bool  // REX.W: 64-bit operation
	size  uint8 // bytes of a memory access (xLoad, xStore, xLoadExt)
	reg   xreg  // ModRM reg (with REX.R), or the register of b8+r / c8+r
	rm    xreg  // ModRM rm register when !isMem
	isMem bool
	m     mem
	rip   bool // m is RIP-relative: m.disp from the next instruction
	imm   int64
	sub   uint8 // ModRM reg field as an opcode extension, or the alu op
	cc    xcond
	// xLoadExt: how it extends.
	signed bool
	rel    int // xJcc, xJmp, xLea with rip: target position
}

// decodeX86 decodes the instruction at code[p:].
func decodeX86(code []byte, p int) (xinsn, bool) {
	var i xinsn
	q := p
	at := func(n int) bool { return q+n <= len(code) }
	op16 := false
	if at(1) && code[q] == 0x66 {
		op16 = true
		q++
	}
	var rex byte
	if at(1) && code[q]&0xf0 == 0x40 {
		rex = code[q]
		q++
	}
	i.w = rex&8 != 0
	rexR, rexX, rexB := xreg(rex>>2&1)<<3, xreg(rex>>1&1)<<3, xreg(rex&1)<<3
	if !at(1) {
		return i, false
	}
	b0 := code[q]
	q++
	// modrm decodes a ModRM (and SIB, displacement) at q.
	modrm := func() bool {
		if !at(1) {
			return false
		}
		mr := code[q]
		q++
		mod, reg, rm := mr>>6, xreg(mr>>3&7), xreg(mr&7)
		i.reg = reg | rexR
		i.sub = byte(reg)
		if mod == 3 {
			i.rm = rm | rexB
			return true
		}
		i.isMem = true
		if rm == 4 {
			if !at(1) {
				return false
			}
			sib := code[q]
			q++
			ss, idx, base := sib>>6, xreg(sib>>3&7)|rexX, xreg(sib&7)|rexB
			if base&7 == 5 && mod == 0 {
				return false // no base: never made
			}
			i.m = mem{base: base, index: idx, scale: 1 << ss}
		} else if rm == 5 && mod == 0 {
			if !at(4) || rexB != 0 {
				return false
			}
			i.rip = true
			i.m.disp = int32(binary.LittleEndian.Uint32(code[q:]))
			q += 4
			i.m.index = rsp
			return true
		} else {
			i.m = mem{base: rm | rexB, index: rsp, scale: 1}
		}
		switch mod {
		case 1:
			if !at(1) {
				return false
			}
			i.m.disp = int32(int8(code[q]))
			q++
		case 2:
			if !at(4) {
				return false
			}
			i.m.disp = int32(binary.LittleEndian.Uint32(code[q:]))
			q += 4
		}
		return true
	}
	imm8 := func() bool {
		if !at(1) {
			return false
		}
		i.imm = int64(int8(code[q]))
		q++
		return true
	}
	imm32 := func() bool {
		if !at(4) {
			return false
		}
		i.imm = int64(int32(binary.LittleEndian.Uint32(code[q:])))
		q += 4
		return true
	}
	ok := false
	if op16 && b0 != 0x89 {
		return i, false
	}
	switch {
	case b0 == 0x89:
		ok = modrm()
		if i.isMem {
			i.op, i.size = xStore, 4
			if i.w {
				i.size = 8
			}
			if op16 {
				if i.w {
					return i, false
				}
				i.size = 2
			}
		} else {
			i.op = xMovRR
			if op16 {
				return i, false
			}
		}
	case b0 == 0x88:
		ok = modrm() && i.isMem && !i.w
		i.op, i.size = xStore, 1
	case b0 == 0x8b:
		ok = modrm() && i.isMem
		i.op, i.size = xLoad, 4
		if i.w {
			i.size = 8
		}
	case b0 == 0x63:
		ok = modrm() && i.w
		i.op, i.size, i.signed = xLoadExt, 4, true
	case b0 >= 0xb8 && b0 <= 0xbf:
		i.op = xMovImm
		i.reg = xreg(b0-0xb8) | rexB
		if i.w {
			if !at(8) {
				return i, false
			}
			i.imm = int64(binary.LittleEndian.Uint64(code[q:]))
			q += 8
			ok = true
		} else {
			ok = imm32()
			i.imm = int64(uint32(i.imm))
		}
	case b0 == 0xc7:
		ok = modrm() && !i.isMem && i.sub == 0 && i.w && imm32()
		i.op, i.reg = xMovImm, i.rm
	case b0&0xc7 == 0x01 && b0 < 0x40:
		ok = modrm() && !i.isMem
		i.op, i.sub = xALU, b0>>3
	case b0&0xc7 == 0x03 && b0 < 0x40:
		ok = modrm() && i.isMem
		i.op, i.sub = xALU, b0>>3
	case b0 == 0x81:
		ok = modrm() && !i.isMem && imm32()
		i.op = xALUImm
	case b0 == 0x83:
		ok = modrm() && !i.isMem && imm8()
		i.op = xALUImm
	case b0 == 0x85:
		ok = modrm() && !i.isMem
		i.op = xTest
	case b0 == 0xf7:
		ok = modrm() && !i.isMem
		switch {
		case i.sub == 0:
			ok = ok && imm32()
			i.op = xTestImm
		case i.sub >= 2:
			i.op = xUnary
		default:
			ok = false
		}
	case b0 == 0xc1:
		ok = modrm() && !i.isMem && imm8() && (i.sub <= 1 || i.sub == 4 || i.sub == 5 || i.sub == 7)
		i.op = xShiftImm
		i.imm &= 0xff
	case b0 == 0xd3:
		ok = modrm() && !i.isMem && (i.sub <= 1 || i.sub == 4 || i.sub == 5 || i.sub == 7)
		i.op = xShiftCL
	case b0 == 0x99:
		i.op, ok = xCqo, true
	case b0 == 0x8d:
		ok = modrm() && i.isMem && i.w
		i.op = xLea
	case b0 == 0xf5:
		i.op, ok = xCmc, true
	case b0 == 0xc3:
		i.op, ok = xRet, rex == 0
	case b0 == 0xe9:
		ok = rex == 0 && imm32()
		i.op = xJmp
	case b0 == 0xff:
		ok = modrm() && i.sub == 4 && !i.w
		if i.isMem {
			i.op = xJmpMem
		} else {
			i.op = xJmpReg
		}
	case b0 == 0x0f:
		if !at(1) {
			return i, false
		}
		b1 := code[q]
		q++
		switch {
		case b1 == 0xb6 || b1 == 0xb7 || b1 == 0xbe || b1 == 0xbf:
			ok = modrm()
			i.op = xLoadExt
			i.size = 1 + b1&1
			i.signed = b1 >= 0xbe
		case b1 == 0xaf:
			ok = modrm() && !i.isMem
			i.op = xImul
		case b1 >= 0xc8 && b1 <= 0xcf:
			i.op, i.reg, ok = xBswap, xreg(b1-0xc8)|rexB, true
		case b1 == 0xbd:
			ok = modrm() && !i.isMem
			i.op = xBsr
		case b1 == 0xac:
			ok = modrm() && !i.isMem && imm8()
			i.op = xShrd
			i.imm &= 0xff
		case b1 >= 0x90 && b1 <= 0x9f:
			ok = modrm() && !i.isMem && i.sub == 0 && !i.w
			i.op, i.cc = xSetcc, xcond(b1-0x90)
		case b1 >= 0x40 && b1 <= 0x4f:
			ok = modrm() && !i.isMem
			i.op, i.cc = xCmov, xcond(b1-0x40)
		case b1 == 0xba:
			ok = modrm() && !i.isMem && i.sub == 4 && imm8()
			i.op = xBtImm
			i.imm &= 0xff
		case b1 == 0xa3:
			ok = modrm() && !i.isMem
			i.op = xBtReg
		case b1 >= 0x80 && b1 <= 0x8f:
			ok = rex == 0 && imm32()
			i.op, i.cc = xJcc, xcond(b1-0x80)
		}
	}
	if !ok {
		return xinsn{}, false
	}
	// A byte register 4-7 is SPL..DIL only with a REX prefix; without
	// one it is AH..BH, which the translator never names.
	highByte := func(r xreg) bool { return rex == 0 && r >= 4 && r < 8 }
	switch {
	case b0 == 0x88 && highByte(i.reg),
		i.op == xSetcc && highByte(i.rm),
		i.op == xLoadExt && !i.isMem && i.size == 1 && highByte(i.rm):
		return xinsn{}, false
	}
	i.len = q - p
	switch i.op {
	case xJcc, xJmp:
		i.rel = q + int(i.imm)
	case xLea:
		if i.rip {
			i.rel = q + int(i.m.disp)
		}
	}
	if i.rip && i.op != xLea {
		return xinsn{}, false
	}
	return i, true
}
