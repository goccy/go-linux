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
	xLahf         // 9f: AH = SF, ZF, AF, PF, CF
	xSahf         // 9e: those of AH
	xAddAL        // al = al + imm (04)
	xRet          // c3
	xLfence       // 0f ae e8
	xMfence       // 0f ae f0
	xXadd         // lock xadd [m], reg (f0 0f c0/c1), size bytes
	xXchg         // xchg [m], reg (86, 87), size bytes
	xCmpxchg      // lock cmpxchg [m], reg (f0 0f b0/b1), size bytes; rax compared
	// SSE and FMA (x86sse below), on XMM0-7 and registers only:
	xSSE        // XMM registers written from XMM registers
	xSSEFromGen // an XMM register written from general register rm
	xSSEToGen   // general register reg written from an XMM register
	xSSEFlags   // UCOMIS, COMIS: ZF, PF, CF of a compare, the rest cleared
	xSSELoad    // MOVDQU or MOVDQA xmm, [m]: 16 bytes
	xSSEStore   // MOVDQU or MOVDQA [m], xmm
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
	// mAligned: m must be aligned to its 16 bytes, or the instruction faults.
	mAligned bool
	m        mem
	rip      bool // m is RIP-relative: m.disp from the next instruction
	imm      int64
	sub      uint8 // ModRM reg field as an opcode extension, or the alu op
	cc       xcond
	// xLoadExt: how it extends.
	signed bool
	rel    int // xJcc, xJmp, xLea with rip: target position
	// SSE: the XMM registers (bits) it reads and writes, and whether it
	// depends on MXCSR (floating point: its rounding, its flags).
	xread, xwrite uint8
	mxcsr         bool
}

// decodeX86 decodes the instruction at code[p:].
func decodeX86(code []byte, p int) (xinsn, bool) {
	if i, ok, sse := decodeSSE(code, p); sse {
		return i, ok
	}
	var i xinsn
	q := p
	at := func(n int) bool { return q+n <= len(code) }
	op16 := false
	if at(1) && code[q] == 0x66 {
		op16 = true
		q++
	}
	lock := false
	if at(1) && code[q] == 0xf0 {
		lock = true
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
	// rmwSize sizes an atomic's memory access: a byte form (byteOp), else
	// 2, 4 or 8 bytes by the prefixes.
	rmwSize := func(byteOp bool) bool {
		switch {
		case byteOp && (op16 || i.w):
			return false
		case byteOp:
			i.size = 1
		case op16 && i.w:
			return false
		case op16:
			i.size = 2
		case i.w:
			i.size = 8
		default:
			i.size = 4
		}
		return true
	}
	rmw := b0 == 0x86 || b0 == 0x87 || b0 == 0x0f && at(1) && (code[q]&0xfe == 0xc0 || code[q]&0xfe == 0xb0)
	if op16 && b0 != 0x89 && !rmw {
		return i, false
	}
	// LOCK goes with XADD and CMPXCHG only (XCHG of memory locks without
	// it).
	if lock != (b0 == 0x0f && at(1) && (code[q]&0xfe == 0xc0 || code[q]&0xfe == 0xb0)) {
		return i, false
	}
	switch {
	case b0 == 0x86 || b0 == 0x87:
		ok = modrm() && i.isMem && rmwSize(b0 == 0x86)
		i.op = xXchg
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
	case b0 == 0x9f:
		i.op, ok = xLahf, rex == 0
	case b0 == 0x9e:
		i.op, ok = xSahf, rex == 0
	case b0 == 0x04:
		ok = rex == 0 && imm8()
		i.op = xAddAL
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
		case b1 == 0xae:
			ok = rex == 0 && at(1) && (code[q] == 0xe8 || code[q] == 0xf0)
			i.op = xLfence
			if ok && code[q] == 0xf0 {
				i.op = xMfence
			}
			q++
		case b1 == 0xc0 || b1 == 0xc1:
			ok = modrm() && i.isMem && rmwSize(b1 == 0xc0)
			i.op = xXadd
		case b1 == 0xb0 || b1 == 0xb1:
			ok = modrm() && i.isMem && rmwSize(b1 == 0xb0)
			i.op = xCmpxchg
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
		(i.op == xXadd || i.op == xXchg || i.op == xCmpxchg) && i.size == 1 && highByte(i.reg),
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

// sseInt are the SSE2 integer operations (66 0F op, XMM registers) the
// AdvSIMD translation (x86adv.go) makes, sse38 those of 66 0F 38 op with
// the feature each needs (SSSE3 0, SSE4.1 1).
var sseInt = map[byte]bool{
	0xd4: true, 0xfc: true, 0xfd: true, 0xfe: true, // PADDQ, B, W, D
	0xf8: true, 0xf9: true, 0xfa: true, 0xfb: true, // PSUBB, W, D, Q
	0xdc: true, 0xdd: true, 0xd8: true, 0xd9: true, // PADDUS, PSUBUS
	0xec: true, 0xed: true, 0xe8: true, 0xe9: true, // PADDS, PSUBS
	0x74: true, 0x75: true, 0x76: true, // PCMPEQ
	0x64: true, 0x65: true, 0x66: true, // PCMPGT
	0xdb: true, 0xdf: true, 0xeb: true, 0xef: true, // PAND, PANDN, POR, PXOR
	0xde: true, 0xda: true, 0xee: true, 0xea: true, // PMAXUB, PMINUB, PMAXSW, PMINSW
	0xd5: true, 0xe0: true, 0xe3: true, // PMULLW, PAVGB, PAVGW
	0x6c: true, 0x6d: true, 0x62: true, // PUNPCKLQDQ, PUNPCKHQDQ, PUNPCKLDQ
}

var sse38 = map[byte]uint8{
	0x00: 0,                            // PSHUFB
	0x3c: 1, 0x3e: 1, 0x3d: 1, 0x3f: 1, // PMAXSB, UW, SD, UD
	0x38: 1, 0x3a: 1, 0x39: 1, 0x3b: 1, // PMINSB, UW, SD, UD
	0x40: 1,                            // PMULLD
	0xdb: 2, 0xdc: 2, 0xdd: 2, 0xdf: 2, // AESIMC, AESENC, AESENCLAST, AESDECLAST (AES-NI)
}

// decodeSSE decodes the SSE and FMA instructions x86asm.go makes for
// x86fp.go, where code[p:] starts with one (sse): with a mandatory
// prefix, REX, 0F and an opcode, or VEX (C4). Each names XMM0-7 only
// (no REX bit extends an XMM register) and no memory; FMA and ROUNDS
// only where the host has them (x86FMA, x86SSE41): elsewhere they fault.
func decodeSSE(code []byte, p int) (i xinsn, ok, sse bool) {
	q := p
	at := func(n int) bool { return q+n <= len(code) }
	if !at(1) {
		return i, false, false
	}
	if code[q] == 0xc4 {
		// VEX: C4 [R X B 00010] [W vvvv L 01] op ModRM (VFM*231SD/SS).
		if !at(5) {
			return i, false, true
		}
		b1, b2, op, mr := code[q+1], code[q+2], code[q+3], code[q+4]
		vvvv := ^b2 >> 3 & 15
		if !x86FMA || b1 != 0xe2 || b2&7 != 1 || vvvv >= 8 || mr>>6 != 3 {
			return i, false, true
		}
		switch op {
		case fmaAdd, fmaSub, fmaNAdd, fmaNSub:
		default:
			return i, false, true
		}
		d, s2 := mr>>3&7, mr&7
		i.op, i.len, i.mxcsr = xSSE, 5, true
		i.xread, i.xwrite = 1<<d|1<<vvvv|1<<s2, 1<<d
		return i, true, true
	}
	var prefix byte
	switch code[q] {
	case 0x66, 0xf2, 0xf3:
		prefix = code[q]
		q++
	}
	var rex byte
	if at(1) && code[q]&0xf0 == 0x40 {
		rex = code[q]
		q++
	}
	if !at(2) || code[q] != 0x0f {
		return i, false, prefix == 0xf2 || prefix == 0xf3
	}
	op := code[q+1]
	q += 2
	// MOVDQU and MOVDQA to or from memory: [base + index * scale + disp],
	// REX.B for the base, REX.X for the index. (MOVDQA of two registers is
	// below.)
	if (prefix == 0xf3 || prefix == 0x66 && at(1) && code[q]>>6 != 3) && (op == 0x6f || op == 0x7f) {
		if !at(1) || rex&^3 != 0x40 && rex != 0 {
			return xinsn{}, false, true
		}
		mr := code[q]
		q++
		mod, reg, rm := mr>>6, xreg(mr>>3&7), xreg(mr&7)
		if mod == 3 || mod == 0 && rm == 5 {
			return xinsn{}, false, true
		}
		i.isMem, i.mAligned = true, prefix == 0x66
		i.m = mem{base: rm | xreg(rex&1)<<3, index: rsp, scale: 1}
		if rm == 4 {
			if !at(1) || code[q]&7 == 5 && mod == 0 {
				return xinsn{}, false, true
			}
			sib := code[q]
			q++
			i.m = mem{base: xreg(sib&7 | rex&1<<3), index: xreg(sib>>3&7 | rex>>1&1<<3), scale: 1 << (sib >> 6)}
		} else if rex&2 != 0 {
			return xinsn{}, false, true // an index it has not
		}
		switch mod {
		case 0:
		case 1:
			if !at(1) {
				return xinsn{}, false, true
			}
			i.m.disp = int32(int8(code[q]))
			q++
		default:
			if !at(4) {
				return xinsn{}, false, true
			}
			i.m.disp = int32(binary.LittleEndian.Uint32(code[q:]))
			q += 4
		}
		if op == 0x6f {
			i.op, i.xwrite = xSSELoad, 1<<reg
		} else {
			i.op, i.xread = xSSEStore, 1<<reg
		}
		i.len = q - p
		return i, true, true
	}
	modrm := func() (reg, rm xreg, ok bool) {
		if !at(1) || code[q]>>6 != 3 {
			return 0, 0, false
		}
		mr := code[q]
		q++
		return xreg(mr >> 3 & 7), xreg(mr & 7), true
	}
	// gen: which ModRM field is a general register (REX.R or REX.B may
	// extend it, and REX.W size it); 0 for none.
	const (
		none = iota
		genReg
		genRM
	)
	gen := none
	shiftImm := false
	var op3a byte // 66 0F 3A's opcode
	var sha byte  // NP 0F 38's opcode
	switch {
	case prefix == 0x66 && (sseInt[op] || op == 0x6f || op == 0x70): // 6F: MOVDQA xmm, xmm; 70: PSHUFD
		i.op = xSSE
	case prefix == 0 && op == 0x38:
		// SHA256RNDS2, SHA256MSG1, SHA256MSG2 (the SHA extensions).
		if !at(1) || !x86SHA || code[q] != shaRNDS2 && code[q] != shaMSG1 && code[q] != shaMSG2 {
			return xinsn{}, false, true
		}
		sha = code[q]
		q++
		i.op = xSSE
	case prefix == 0x66 && op == 0x38:
		if !at(1) {
			return xinsn{}, false, true
		}
		need, ok := sse38[code[q]]
		if !ok || need == 0 && !x86SSSE3 || need == 1 && !x86SSE41 || need == 2 && !x86AES {
			return xinsn{}, false, true
		}
		q++
		i.op = xSSE
	case prefix == 0x66 && (op == 0x71 || op == 0x72 || op == 0x73):
		// PSRL, PSRA, PSLL by imm8 (/2, /4, /6), PSRLDQ, PSLLDQ (/3, /7).
		i.op, shiftImm = xSSE, true
	case prefix == 0x66 && op == 0xd7: // PMOVMSKB r32, xmm
		i.op, gen = xSSEToGen, genReg
	case prefix == 0x66 && op == 0x6e:
		i.op, gen = xSSEFromGen, genRM
	case prefix == 0x66 && op == 0x7e:
		i.op, gen = xSSEToGen, genRM
	case (prefix == 0xf2 || prefix == 0xf3) && op == 0x2a:
		i.op, gen = xSSEFromGen, genRM
	case (prefix == 0xf2 || prefix == 0xf3) && op == 0x2c:
		i.op, gen = xSSEToGen, genReg
	case (prefix == 0xf2 || prefix == 0xf3) && (op == sseSqrt || op == sseAdd || op == sseMul || op == sseCvt || op == sseSub || op == sseDiv):
		i.op = xSSE
	case (prefix == 0 || prefix == 0x66) && (op == 0x2e || op == 0x2f):
		i.op = xSSEFlags
	case prefix == 0x66 && op == 0x3a:
		// ROUNDSS, ROUNDSD, PBLENDW (SSE4.1); PALIGNR (SSSE3); PCLMULQDQ
		// of the low or high halves.
		switch {
		case !at(1):
			return i, false, true
		case code[q] == 0x0a || code[q] == 0x0b || code[q] == 0x0e:
			if !x86SSE41 {
				return i, false, true
			}
		case code[q] == 0x0f:
			if !x86SSSE3 {
				return i, false, true
			}
		case code[q] == 0x44:
			if !x86PCLMUL {
				return i, false, true
			}
		default:
			return i, false, true
		}
		op3a = code[q]
		q++
		i.op = xSSE
	case prefix == 0:
		return i, false, false // another two-byte opcode: decodeX86's
	default:
		return i, false, true
	}
	reg, rm, ok := modrm()
	if !ok {
		return xinsn{}, false, true
	}
	if shiftImm {
		ext := byte(reg)
		valid := op == 0x71 && (ext == 2 || ext == 4 || ext == 6) || op == 0x72 && (ext == 2 || ext == 4 || ext == 6) || op == 0x73 && (ext == 2 || ext == 3 || ext == 6 || ext == 7)
		if !valid || rex != 0 || !at(1) {
			return xinsn{}, false, true
		}
		q++
		i.xread, i.xwrite = 1<<rm, 1<<rm
		i.len = q - p
		return i, true, true
	}
	// REX: W and the general register's extension only.
	switch {
	case rex&0x02 != 0, // X
		rex&0x04 != 0 && gen != genReg,
		rex&0x01 != 0 && gen != genRM,
		rex&0x08 != 0 && gen == none:
		return xinsn{}, false, true
	}
	i.w = rex&8 != 0
	switch gen {
	case genReg:
		i.reg = reg | xreg(rex>>2&1)<<3
	case genRM:
		i.rm = rm | xreg(rex&1)<<3
	}
	// The XMM registers: reg's and rm's that are no general register.
	// A write of part of one (all but MOVD/MOVQ to one) reads it too.
	switch {
	case i.op == xSSEFromGen && op == 0x6e:
		i.xwrite = 1 << reg
	case i.op == xSSEFromGen:
		i.xread, i.xwrite = 1<<reg, 1<<reg
	case i.op == xSSEToGen && gen == genRM:
		i.xread = 1 << reg
	case i.op == xSSEToGen:
		i.xread = 1 << rm
	case i.op == xSSEFlags:
		i.xread = 1<<reg | 1<<rm
	case prefix == 0x66 && (op == 0x6f || op == 0x70):
		i.xread, i.xwrite = 1<<rm, 1<<reg
	case sha == shaRNDS2: // and XMM0, the words of the two rounds
		i.xread, i.xwrite = 1<<reg|1<<rm|1, 1<<reg
	default:
		i.xread, i.xwrite = 1<<reg|1<<rm, 1<<reg
	}
	if i.op == xSSEToGen && gen == genRM {
		i.reg = i.rm // the general register written
	}
	rounds := op == 0x3a && (op3a == 0x0a || op3a == 0x0b)
	if op == 0x3a || op == 0x70 {
		// The immediate: ROUNDS's mode (0-15), PCLMULQDQ's halves (low
		// or high of both), any for PSHUFD, PALIGNR and PBLENDW.
		if !at(1) || rounds && code[q] > 15 || op3a == 0x44 && code[q] != 0x00 && code[q] != 0x11 {
			return xinsn{}, false, true
		}
		q++
	}
	// Floating point: arithmetic, conversions, compares, ROUNDS.
	i.mxcsr = prefix == 0xf2 || prefix == 0xf3 || op == 0x2e || op == 0x2f || rounds
	i.len = q - p
	return i, true, true
}
