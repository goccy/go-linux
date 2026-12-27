package translate

import "encoding/binary"

// An assembler of the x86-64 instructions the amd64 translator emits
// (x86translate.go). It builds no other forms: x86verify.go accepts the
// code it makes and nothing else, so a form added here is one more for
// the verifier to know.

// xreg is an x86-64 general register, numbered as in the encoding.
type xreg uint8

const (
	rax xreg = iota
	rcx
	rdx
	rbx
	rsp
	rbp
	rsi
	rdi
	r8
	r9
	r10
	r11
	r12
	r13
	r14
	r15
)

// xasm accumulates x86-64 code.
type xasm struct {
	b []byte
}

func (a *xasm) pos() int { return len(a.b) }

func (a *xasm) byte1(v ...byte) { a.b = append(a.b, v...) }

func (a *xasm) imm32(v int32) { a.b = binary.LittleEndian.AppendUint32(a.b, uint32(v)) }

func (a *xasm) imm64(v uint64) { a.b = binary.LittleEndian.AppendUint64(a.b, v) }

// rex emits a REX prefix for operand width w (64-bit) and the high bits
// of the ModRM reg, SIB index and ModRM rm (or opcode) registers, if any
// is needed; byteRegs forces one so that registers 4-7 are spl..dil, not
// ah..bh, in byte forms.
func (a *xasm) rex(w bool, r, x, b xreg, byteRegs bool) {
	v := byte(0x40)
	if w {
		v |= 8
	}
	if r >= 8 {
		v |= 4
	}
	if x >= 8 {
		v |= 2
	}
	if b >= 8 {
		v |= 1
	}
	if v != 0x40 || byteRegs {
		a.byte1(v)
	}
}

// modrmReg emits ModRM for a register-direct operand rm and reg field r.
func (a *xasm) modrmReg(r, rm xreg) { a.byte1(0xc0 | byte(r&7)<<3 | byte(rm&7)) }

// mem is a memory operand [base + index*scale + disp]; index rsp means
// none.
type mem struct {
	base  xreg
	index xreg
	scale uint8 // 1, 2, 4, 8
	disp  int32
}

func memOf(base xreg, disp int32) mem { return mem{base: base, index: rsp, scale: 1, disp: disp} }

func memIdx(base, index xreg, disp int32) mem {
	if index == rsp {
		panic("translate: rsp as an index")
	}
	return mem{base: base, index: index, scale: 1, disp: disp}
}

// modrmMem emits ModRM, SIB and displacement for memory operand m with
// reg field r.
func (a *xasm) modrmMem(r xreg, m mem) {
	mod := byte(2) // disp32
	switch {
	case m.disp == 0 && m.base&7 != 5: // rbp and r13 always take a displacement
		mod = 0
	case m.disp >= -128 && m.disp <= 127:
		mod = 1
	}
	if m.index == rsp && m.base&7 != 4 {
		a.byte1(mod<<6 | byte(r&7)<<3 | byte(m.base&7))
	} else {
		ss := map[uint8]byte{1: 0, 2: 1, 4: 2, 8: 3}[m.scale]
		a.byte1(mod<<6|byte(r&7)<<3|4, ss<<6|byte(m.index&7)<<3|byte(m.base&7))
	}
	switch mod {
	case 1:
		a.byte1(byte(int8(m.disp)))
	case 2:
		a.imm32(m.disp)
	}
}

// op emits a one- or two-byte opcode with a register-direct ModRM.
func (a *xasm) opRR(w bool, opcode []byte, r, rm xreg) {
	a.rex(w, r, 0, rm, false)
	a.byte1(opcode...)
	a.modrmReg(r, rm)
}

// opRM emits an opcode with a memory ModRM.
func (a *xasm) opRM(w bool, opcode []byte, r xreg, m mem) {
	a.rex(w, r, m.index, m.base, false)
	a.byte1(opcode...)
	a.modrmMem(r, m)
}

// ---- moves -------------------------------------------------------------

// movRR: d = s.
func (a *xasm) movRR(sf bool, d, s xreg) { a.opRR(sf, []byte{0x89}, s, d) }

// load: d = [m], 64 or 32 bits.
func (a *xasm) load(sf bool, d xreg, m mem) { a.opRM(sf, []byte{0x8b}, d, m) }

// store: [m] = s, 64 or 32 bits.
func (a *xasm) store(sf bool, m mem, s xreg) { a.opRM(sf, []byte{0x89}, s, m) }

// load8/16: d = zero-extended byte or halfword at m.
func (a *xasm) loadZX8(d xreg, m mem)  { a.opRM(false, []byte{0x0f, 0xb6}, d, m) }
func (a *xasm) loadZX16(d xreg, m mem) { a.opRM(false, []byte{0x0f, 0xb7}, d, m) }

// loadSX8/16/32: d = sign-extended to 64 (sf) or 32 bits.
func (a *xasm) loadSX8(sf bool, d xreg, m mem)  { a.opRM(sf, []byte{0x0f, 0xbe}, d, m) }
func (a *xasm) loadSX16(sf bool, d xreg, m mem) { a.opRM(sf, []byte{0x0f, 0xbf}, d, m) }
func (a *xasm) loadSX32(d xreg, m mem)          { a.opRM(true, []byte{0x63}, d, m) }

// store8/16: the low byte or halfword of s to m.
func (a *xasm) store8(m mem, s xreg) {
	a.rex(false, s, m.index, m.base, s >= 4 && s < 8)
	a.byte1(0x88)
	a.modrmMem(s, m)
}

func (a *xasm) store16(m mem, s xreg) {
	a.byte1(0x66)
	a.opRM(false, []byte{0x89}, s, m)
}

// movImm: d = v, by the shortest form: 32-bit (zero-extending), sign-
// extended 32-bit, or 64-bit.
func (a *xasm) movImm(d xreg, v uint64) {
	switch {
	case v == 0:
		a.opRR(false, []byte{0x31}, d, d) // xor d, d (changes the flags)
	case v <= 0xffffffff:
		a.rex(false, 0, 0, d, false)
		a.byte1(0xb8 + byte(d&7))
		a.imm32(int32(uint32(v)))
	case int64(v) >= -1<<31 && int64(v) < 1<<31:
		a.rex(true, 0, 0, d, false)
		a.byte1(0xc7)
		a.modrmReg(0, d)
		a.imm32(int32(v))
	default:
		a.rex(true, 0, 0, d, false)
		a.byte1(0xb8 + byte(d&7))
		a.imm64(v)
	}
}

// movImmKeepFlags is movImm without the xor form, for where the flags
// are live.
func (a *xasm) movImmKeepFlags(d xreg, v uint64) {
	if v == 0 {
		a.rex(false, 0, 0, d, false)
		a.byte1(0xb8 + byte(d&7))
		a.imm32(0)
		return
	}
	a.movImm(d, v)
}

// movzx8/16: d = the low byte or halfword of s, zero-extended.
func (a *xasm) movzx8(d, s xreg) {
	a.rex(false, d, 0, s, s >= 4 && s < 8)
	a.byte1(0x0f, 0xb6)
	a.modrmReg(d, s)
}

func (a *xasm) movzx16(d, s xreg) { a.opRR(false, []byte{0x0f, 0xb7}, d, s) }

// movsx8/16/32: d = the low byte, halfword or word of s, sign-extended to
// 64 (sf) or 32 bits.
func (a *xasm) movsx8(sf bool, d, s xreg) {
	a.rex(sf, d, 0, s, s >= 4 && s < 8)
	a.byte1(0x0f, 0xbe)
	a.modrmReg(d, s)
}

func (a *xasm) movsx16(sf bool, d, s xreg) { a.opRR(sf, []byte{0x0f, 0xbf}, d, s) }
func (a *xasm) movsx32(d, s xreg)          { a.opRR(true, []byte{0x63}, d, s) }

// lea: d = address of m.
func (a *xasm) lea(d xreg, m mem) { a.opRM(true, []byte{0x8d}, d, m) }

// ---- arithmetic and logic ----------------------------------------------

// The group-1 operations, by their ModRM reg field and their register
// form's opcode (op r/m, r).
type aluOp uint8

const (
	aluAdd aluOp = 0
	aluOr  aluOp = 1
	aluAdc aluOp = 2
	aluSbb aluOp = 3
	aluAnd aluOp = 4
	aluSub aluOp = 5
	aluXor aluOp = 6
	aluCmp aluOp = 7
)

// aluRR: d = d op s (cmp: flags of d - s).
func (a *xasm) aluRR(sf bool, op aluOp, d, s xreg) { a.opRR(sf, []byte{byte(op)<<3 | 1}, s, d) }

// aluRI: d = d op imm (sign-extended 32-bit).
func (a *xasm) aluRI(sf bool, op aluOp, d xreg, imm int32) {
	a.rex(sf, 0, 0, d, false)
	if imm >= -128 && imm <= 127 {
		a.byte1(0x83)
		a.modrmReg(xreg(op), d)
		a.byte1(byte(int8(imm)))
		return
	}
	a.byte1(0x81)
	a.modrmReg(xreg(op), d)
	a.imm32(imm)
}

// aluRM: d = d op [m].
func (a *xasm) aluRM(sf bool, op aluOp, d xreg, m mem) { a.opRM(sf, []byte{byte(op)<<3 | 3}, d, m) }

// testRR: flags of d & s.
func (a *xasm) testRR(sf bool, d, s xreg) { a.opRR(sf, []byte{0x85}, s, d) }

// testRI: flags of d & imm (sign-extended 32-bit).
func (a *xasm) testRI(sf bool, d xreg, imm int32) {
	a.rex(sf, 0, 0, d, false)
	a.byte1(0xf7)
	a.modrmReg(0, d)
	a.imm32(imm)
}

// Group-2 shifts, by their ModRM reg field.
type shiftOp uint8

const (
	shRol shiftOp = 0
	shRor shiftOp = 1
	shShl shiftOp = 4
	shShr shiftOp = 5
	shSar shiftOp = 7
)

// shiftRI: d = d shift n.
func (a *xasm) shiftRI(sf bool, op shiftOp, d xreg, n uint8) {
	a.rex(sf, 0, 0, d, false)
	a.byte1(0xc1)
	a.modrmReg(xreg(op), d)
	a.byte1(n)
}

// shiftRCL: d = d shift cl.
func (a *xasm) shiftRCL(sf bool, op shiftOp, d xreg) {
	a.rex(sf, 0, 0, d, false)
	a.byte1(0xd3)
	a.modrmReg(xreg(op), d)
}

// Group-3 unary operations on rdx:rax and a register.
type unOp uint8

const (
	unNot  unOp = 2
	unNeg  unOp = 3
	unMul  unOp = 4 // rdx:rax = rax * r, unsigned
	unImul unOp = 5 // rdx:rax = rax * r, signed
	unDiv  unOp = 6 // rax = rdx:rax / r, rdx = remainder, unsigned
	unIdiv unOp = 7
)

func (a *xasm) unary(sf bool, op unOp, r xreg) {
	a.rex(sf, 0, 0, r, false)
	a.byte1(0xf7)
	a.modrmReg(xreg(op), r)
}

// imulRR: d = d * s (low half).
func (a *xasm) imulRR(sf bool, d, s xreg) { a.opRR(sf, []byte{0x0f, 0xaf}, d, s) }

// cqo / cdq: rdx = the sign of rax.
func (a *xasm) cqo(sf bool) {
	if sf {
		a.byte1(0x48)
	}
	a.byte1(0x99)
}

// bswap: reverse the bytes of r.
func (a *xasm) bswap(sf bool, r xreg) {
	a.rex(sf, 0, 0, r, false)
	a.byte1(0x0f, 0xc8+byte(r&7))
}

// bsr: d = the index of the highest set bit of s (ZF if s is 0, d then
// unchanged on the processors that matter, undefined by the manual).
func (a *xasm) bsr(sf bool, d, s xreg) { a.opRR(sf, []byte{0x0f, 0xbd}, d, s) }

// shld/shrd by an immediate: d = (d:s) shifted.
func (a *xasm) shrdRI(sf bool, d, s xreg, n uint8) {
	a.opRR(sf, []byte{0x0f, 0xac}, s, d)
	a.byte1(n)
}

// ---- flags -------------------------------------------------------------

// x86 condition codes (the low nibble of Jcc, SETcc, CMOVcc).
type xcond uint8

const (
	ccO  xcond = 0x0
	ccNO xcond = 0x1
	ccB  xcond = 0x2 // CF
	ccAE xcond = 0x3 // !CF
	ccE  xcond = 0x4 // ZF
	ccNE xcond = 0x5
	ccBE xcond = 0x6 // CF | ZF
	ccA  xcond = 0x7
	ccS  xcond = 0x8 // SF
	ccNS xcond = 0x9
	ccP  xcond = 0xa // PF
	ccNP xcond = 0xb
	ccL  xcond = 0xc // SF != OF
	ccGE xcond = 0xd
	ccLE xcond = 0xe // ZF | SF != OF
	ccG  xcond = 0xf
)

// setcc: the low byte of d = cond (the rest unchanged: zero it first).
func (a *xasm) setcc(c xcond, d xreg) {
	a.rex(false, 0, 0, d, d >= 4 && d < 8)
	a.byte1(0x0f, 0x90+byte(c))
	a.modrmReg(0, d)
}

// lahf puts SF, ZF, AF, PF and CF in AH; sahf takes them from there. They
// leave OF alone, and lahf every flag.
func (a *xasm) lahf() { a.byte1(0x9f) }
func (a *xasm) sahf() { a.byte1(0x9e) }

// cmc makes CF its inverse.
func (a *xasm) cmc() { a.byte1(0xf5) }

// addAL emits ADD AL, imm: of AL's 8 bits, and OF of them.
func (a *xasm) addAL(imm int8) { a.byte1(0x04, byte(imm)) }

// cmov: d = s if cond.
func (a *xasm) cmov(sf bool, c xcond, d, s xreg) { a.opRR(sf, []byte{0x0f, 0x40 + byte(c)}, d, s) }

// bt: CF = bit n of r.
func (a *xasm) btRI(r xreg, n uint8) {
	a.rex(true, 0, 0, r, false)
	a.byte1(0x0f, 0xba)
	a.modrmReg(4, r)
	a.byte1(n)
}

// ---- control -----------------------------------------------------------

// jcc emits a Jcc rel32 and returns the position of its rel32, to patch.
func (a *xasm) jcc(c xcond) int {
	a.byte1(0x0f, 0x80+byte(c))
	p := a.pos()
	a.imm32(0)
	return p
}

// jmp emits a JMP rel32 and returns the position of its rel32.
func (a *xasm) jmp() int {
	a.byte1(0xe9)
	p := a.pos()
	a.imm32(0)
	return p
}

// jmpR: jump to the address in r.
func (a *xasm) jmpR(r xreg) {
	a.rex(false, 0, 0, r, false)
	a.byte1(0xff)
	a.modrmReg(4, r)
}

// jmpM: jump to the address at m.
func (a *xasm) jmpM(m mem) {
	a.rex(false, 0, m.index, m.base, false)
	a.byte1(0xff)
	a.modrmMem(4, m)
}

// patch32 makes the rel32 at p reach position target.
func (a *xasm) patch32(p, target int) {
	binary.LittleEndian.PutUint32(a.b[p:], uint32(int32(target-(p+4))))
}

// leaRIP: d = the address of position target (RIP-relative).
func (a *xasm) leaRIP(d xreg, target int) int {
	a.rex(true, d, 0, 0, false)
	a.byte1(0x8d, byte(d&7)<<3|5)
	p := a.pos()
	a.imm32(0)
	a.patch32(p, target)
	return p
}

func (a *xasm) ret() { a.byte1(0xc3) }

// lfence: no later instruction runs, even speculatively, before every
// earlier one is done.
func (a *xasm) lfence() { a.byte1(0x0f, 0xae, 0xe8) }

// mfence orders every load and store before it against every one after
// it (a guest's full barrier on several CPUs).
func (a *xasm) mfence() { a.byte1(0x0f, 0xae, 0xf0) }

// ---- atomics --------------------------------------------------------------

// memRMW emits an instruction that reads and writes 1 << size bytes at m
// with register r: [66] [prefix] REX op (op8 for a byte), ModRM.
func (a *xasm) memRMW(prefix []byte, size uint32, op8, op []byte, r xreg, m mem) {
	if size == 1 {
		a.byte1(0x66)
	}
	a.byte1(prefix...)
	a.rex(size == 3, r, m.index, m.base, size == 0 && r >= 4 && r < 8)
	if size == 0 {
		a.byte1(op8...)
	} else {
		a.byte1(op...)
	}
	a.modrmMem(r, m)
}

// lockXadd: LOCK XADD [m], r, of 1 << size bytes: [m] += r, and r takes
// what [m] held (zero-extended to 32 bits for 4 bytes; the rest of r is
// kept for 1 and 2).
func (a *xasm) lockXadd(size uint32, m mem, r xreg) {
	a.memRMW([]byte{0xf0}, size, []byte{0x0f, 0xc0}, []byte{0x0f, 0xc1}, r, m)
}

// xchgM: XCHG [m], r, of 1 << size bytes, which locks without a prefix:
// [m] takes r, and r what [m] held (as lockXadd).
func (a *xasm) xchgM(size uint32, m mem, r xreg) {
	a.memRMW(nil, size, []byte{0x86}, []byte{0x87}, r, m)
}

// lockCmpxchg: LOCK CMPXCHG [m], r, of 1 << size bytes: if [m] equals
// rax's low bytes, [m] takes r and ZF is set; else rax's low bytes take
// what [m] held (zero-extending at 4 bytes) and ZF is clear.
func (a *xasm) lockCmpxchg(size uint32, m mem, r xreg) {
	a.memRMW([]byte{0xf0}, size, []byte{0x0f, 0xb0}, []byte{0x0f, 0xb1}, r, m)
}

// lockCmpxchg16b: LOCK CMPXCHG16B [m] (stubs only): if the 16 bytes at m
// equal rdx:rax, they take rcx:rbx and ZF is set; else rdx:rax take them.
func (a *xasm) lockCmpxchg16b(m mem) {
	a.byte1(0xf0)
	a.opRM(true, []byte{0x0f, 0xc7}, 1, m)
}

// ---- SSE ----------------------------------------------------------------

// xmmOp emits a legacy SSE instruction: an optional mandatory prefix (0
// for none), REX (w: 64-bit general operand), 0F, the opcode bytes, and
// a register-direct ModRM of reg and rm.
func (a *xasm) xmmOp(prefix byte, w bool, opcode []byte, reg, rm xreg) {
	if prefix != 0 {
		a.byte1(prefix)
	}
	a.rex(w, reg, 0, rm, false)
	a.byte1(0x0f)
	a.byte1(opcode...)
	a.modrmReg(reg, rm)
}

// xmmMem is xmmOp with a memory operand (LDMXCSR, STMXCSR: stubs only).
func (a *xasm) xmmMem(prefix byte, w bool, opcode []byte, reg xreg, m mem) {
	if prefix != 0 {
		a.byte1(prefix)
	}
	a.rex(w, reg, m.index, m.base, false)
	a.byte1(0x0f)
	a.byte1(opcode...)
	a.modrmMem(reg, m)
}

// fpPrefix is the mandatory prefix of a scalar single (F3) or double
// (F2) operation.
func fpPrefix(double bool) byte {
	if double {
		return 0xf2
	}
	return 0xf3
}

// movqToX: x = r (MOVQ, or MOVD for 32 bits), the rest of x cleared.
func (a *xasm) movqToX(w bool, x, r xreg) { a.xmmOp(0x66, w, []byte{0x6e}, x, r) }

// movqFromX: r = the low 64 (or 32, zero-extended) bits of x.
func (a *xasm) movqFromX(w bool, r, x xreg) { a.xmmOp(0x66, w, []byte{0x7e}, x, r) }

// Scalar arithmetic, by opcode.
const (
	sseSqrt = 0x51
	sseAdd  = 0x58
	sseMul  = 0x59
	sseCvt  = 0x5a // CVTSD2SS (F2), CVTSS2SD (F3)
	sseSub  = 0x5c
	sseDiv  = 0x5e
)

// arithS: d = d op s, a scalar single or double.
func (a *xasm) arithS(double bool, op byte, d, s xreg) {
	a.xmmOp(fpPrefix(double), false, []byte{op}, d, s)
}

// ucomis / comis: the flags of d and s compared (COMIS raises invalid
// on any NaN, UCOMIS on a signalling one): unordered ZF PF CF, less CF,
// equal ZF.
func (a *xasm) ucomis(double, signalling bool, d, s xreg) {
	var prefix byte
	if double {
		prefix = 0x66
	}
	op := byte(0x2e)
	if signalling {
		op = 0x2f
	}
	a.xmmOp(prefix, false, []byte{op}, d, s)
}

// cvtsi2s: x = the signed integer in r (64-bit if w), rounded by MXCSR.
func (a *xasm) cvtsi2s(double, w bool, x, r xreg) { a.xmmOp(fpPrefix(double), w, []byte{0x2a}, x, r) }

// cvtts2si: r = x truncated to a signed integer (64-bit if w); the
// least integer, and invalid, where it does not fit.
func (a *xasm) cvtts2si(double, w bool, r, x xreg) { a.xmmOp(fpPrefix(double), w, []byte{0x2c}, r, x) }

// rounds: d = s rounded to an integral value by mode (ROUNDSD/ROUNDSS,
// SSE4.1): 0 nearest even, 1 down, 2 up, 3 toward zero, 4 MXCSR's;
// with 8, no inexact.
func (a *xasm) rounds(double bool, d, s xreg, mode uint8) {
	op := byte(0x0a)
	if double {
		op = 0x0b
	}
	a.xmmOp(0x66, false, []byte{0x3a, op}, d, s)
	a.byte1(mode)
}

// The SHA extensions' SHA256 instructions (NP 0F 38 op).
const (
	shaRNDS2 = 0xcb // d = two rounds of the state d (CDGH), s (ABEF) with the words of XMM0
	shaMSG1  = 0xcc // d + sigma0 of the next words, the fourth s's word 0
	shaMSG2  = 0xcd // d + sigma1 of the words before, s's 2-3 the first
)

// sha emits d = op(d, s) of the SHA extensions.
func (a *xasm) sha(op byte, d, s xreg) { a.xmmOp(0, false, []byte{0x38, op}, d, s) }

// pshufd: d = the 32-bit words of s picked by the four 2-bit fields of
// imm, word 0's first.
func (a *xasm) pshufd(d, s xreg, imm uint8) {
	a.xmmOp(0x66, false, []byte{0x70}, d, s)
	a.byte1(imm)
}

// palignr (SSSE3): d = the 16 bytes from byte n of s:d (s the low 16).
func (a *xasm) palignr(d, s xreg, n uint8) {
	a.xmmOp(0x66, false, []byte{0x3a, 0x0f}, d, s)
	a.byte1(n)
}

// pblendw (SSE4.1): d's 16-bit words where imm's bit is set taken from s.
func (a *xasm) pblendw(d, s xreg, imm uint8) {
	a.xmmOp(0x66, false, []byte{0x3a, 0x0e}, d, s)
	a.byte1(imm)
}

// ldmxcsr / stmxcsr: MXCSR from or to the 32 bits at m.
func (a *xasm) ldmxcsr(m mem) { a.xmmMem(0, false, []byte{0xae}, 2, m) }
func (a *xasm) stmxcsr(m mem) { a.xmmMem(0, false, []byte{0xae}, 3, m) }

// FMA forms (VFMADD231 and kin): d = ±(s1 * s2) ± d.
const (
	fmaAdd  = 0xb9 // d + s1*s2
	fmaSub  = 0xbb // s1*s2 - d
	fmaNAdd = 0xbd // d - s1*s2
	fmaNSub = 0xbf // -(s1*s2) - d
)

// fma231 emits VFxxx231SD or SS d, s1, s2 (VEX.LIG.66.0F38, W1 for
// double).
func (a *xasm) fma231(double bool, op byte, d, s1, s2 xreg) {
	r, b := byte(1), byte(1) // VEX stores R and B inverted
	if d >= 8 {
		r = 0
	}
	if s2 >= 8 {
		b = 0
	}
	w := byte(0)
	if double {
		w = 1
	}
	a.byte1(0xc4, r<<7|1<<6|b<<5|0x02, w<<7|(^byte(s1)&15)<<3|0x01, op)
	a.modrmReg(d, s2)
}
