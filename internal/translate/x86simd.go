package translate

// The amd64 translator's SIMD&FP instructions whose results are bits
// moved, combined or chosen, never computed in floating point: vector
// logic (AND, BIC, ORR, ORN, EOR, BSL, BIT, BIF), DUP of a general
// register, the modified immediates (MOVI, MVNI, ORR, BIC, FMOV), FMOV
// between registers, FABS, FNEG and FCSEL. The guest's V registers stay
// in struct kw_regs (miscVRegs); these work on them eight bytes at a
// time through general registers.

// vecOp is such an instruction.
type vecOp uint8

const (
	vecNone      vecOp = iota
	vecLogic           // logic: 0 AND, 1 BIC, 2 ORR, 3 ORN, 4 EOR, 5 BSL, 6 BIT, 7 BIF
	vecDup             // DUP Vd.T, Rn: esize bytes
	vecImm             // MOVI/MVNI (imm, not) or ORR/BIC (orr: imm, not = BIC) of imm
	vecFMovToFP        // FMOV Vd(.D[1] if top), Rn: esize bytes
	vecFMovToGen       // FMOV Rd, Vn(.D[1] if top): esize bytes
	vecFMovReg         // FMOV, FABS, FNEG Vd, Vn of esize bytes (fpBit: 0 mov, 1 abs, 2 neg)
	vecFCsel           // FCSEL Vd, Vn, Vm, cond: esize bytes
)

type vecSem struct {
	op         vecOp
	q          bool // 128 bits (else 64, the upper half cleared)
	rd, rn, rm uint32
	logic      uint32
	esize      uint32 // bytes
	imm        uint64 // vecImm: the 64-bit pattern
	not, orr   bool
	top        bool
	sf         bool // vecFMovToGen: a 64-bit general register
	fp         uint32
	cond       uint32
}

// decodeVec returns the meaning of w if it is an instruction of this
// file. Its forms are those decode.go copies on an arm64 host.
func decodeVec(w uint32) (vecSem, bool) {
	s := vecSem{q: bits(w, 30, 30) == 1, rd: bits(w, 4, 0), rn: bits(w, 9, 5), rm: bits(w, 20, 16)}
	switch {
	case w&0x9f20fc00 == 0x0e201c00: // AdvSIMD logical: 0 Q U 01110 opc2 1 Rm 000111 Rn Rd
		s.op = vecLogic
		s.logic = bits(w, 29, 29)<<2 | bits(w, 23, 22)
		return s, true
	case w&0xbfe0fc00 == 0x0e000c00: // DUP (general): 0 Q 001110000 imm5 000011 Rn Rd
		imm5 := bits(w, 20, 16)
		if imm5&0xf == 0 || imm5&0xf == 8 && !s.q {
			return vecSem{}, false
		}
		s.op = vecDup
		s.esize = 1 << uint(trailingZeros(imm5))
		return s, true
	case w&0x9ff80400 == 0x0f000400: // AdvSIMD modified immediate
		op, cmode := bits(w, 29, 29), bits(w, 15, 12)
		if bits(w, 11, 11) == 1 || cmode == 15 && op == 1 && !s.q {
			return vecSem{}, false
		}
		imm8 := bits(w, 18, 16)<<5 | bits(w, 9, 5)
		s.op = vecImm
		s.imm = expandImm(op, cmode, imm8)
		switch {
		case cmode&1 == 1 && cmode>>2 != 3: // ORR, BIC
			s.orr, s.not = true, op == 1
		case cmode == 14 || cmode == 15: // MOVI of bytes or a 64-bit mask, FMOV
		default:
			s.not = op == 1 // MVNI
		}
		return s, true
	}
	if w&0x7f20fc00 == 0x1e200000 { // FP <-> integer conversions: FMOV only
		ftype, rmode, opcode, sf := bits(w, 23, 22), bits(w, 20, 19), bits(w, 18, 16), bits(w, 31, 31)
		s.sf = sf == 1
		switch {
		case opcode == 6 && rmode == 0 && sf == ftype && ftype <= 1: // FMOV Rd, Sn / Dn
			s.op, s.esize = vecFMovToGen, 4<<ftype
		case opcode == 7 && rmode == 0 && sf == ftype && ftype <= 1: // FMOV Sd / Dd, Rn
			s.op, s.esize = vecFMovToFP, 4<<ftype
		case opcode == 6 && ftype == 2 && sf == 1 && rmode == 1: // FMOV Xd, Vn.D[1]
			s.op, s.esize, s.top = vecFMovToGen, 8, true
		case opcode == 7 && ftype == 2 && sf == 1 && rmode == 1: // FMOV Vd.D[1], Xn
			s.op, s.esize, s.top = vecFMovToFP, 8, true
		default:
			return vecSem{}, false
		}
		return s, true
	}
	ftype := bits(w, 23, 22)
	if ftype > 1 {
		return vecSem{}, false
	}
	s.esize = 4 << ftype
	switch {
	case w&0xff207c00 == 0x1e204000 && bits(w, 20, 15) <= 2: // FMOV, FABS, FNEG (register)
		s.op, s.fp = vecFMovReg, bits(w, 20, 15)
		return s, true
	case w&0xff200c00 == 0x1e200c00: // FCSEL
		s.op, s.cond = vecFCsel, bits(w, 15, 12)
		return s, true
	case w&0xff201fe0 == 0x1e201000: // FMOV (scalar, immediate)
		imm8 := bits(w, 20, 13)
		s.op = vecImm
		s.q = false
		s.imm = fpImm(imm8, ftype == 1)
		return s, true
	}
	return vecSem{}, false
}

func trailingZeros(v uint32) int {
	n := 0
	for v&1 == 0 && n < 32 {
		v >>= 1
		n++
	}
	return n
}

// expandImm is the architecture's AdvSIMDExpandImm.
func expandImm(op, cmode, imm8 uint32) uint64 {
	i := uint64(imm8)
	rep := func(v uint64, width uint) uint64 {
		r := uint64(0)
		for s := uint(0); s < 64; s += width {
			r |= v << s
		}
		return r
	}
	switch cmode >> 1 {
	case 0:
		return rep(i, 32)
	case 1:
		return rep(i<<8, 32)
	case 2:
		return rep(i<<16, 32)
	case 3:
		return rep(i<<24, 32)
	case 4:
		return rep(i, 16)
	case 5:
		return rep(i<<8, 16)
	case 6:
		if cmode&1 == 0 {
			return rep(i<<8|0xff, 32)
		}
		return rep(i<<16|0xffff, 32)
	}
	switch {
	case cmode&1 == 0 && op == 0:
		return rep(i, 8)
	case cmode&1 == 0:
		r := uint64(0)
		for b := uint(0); b < 8; b++ {
			if i>>b&1 == 1 {
				r |= 0xff << (8 * b)
			}
		}
		return r
	case op == 0:
		return rep(fpImm(imm8, false), 32)
	}
	return fpImm(imm8, true)
}

// fpImm is the architecture's VFPExpandImm of imm8 for a single (the
// low 32 bits) or a double.
func fpImm(imm8 uint32, double bool) uint64 {
	a, b, cdefgh := uint64(imm8>>7), uint64(imm8>>6&1), uint64(imm8&0x3f)
	if double {
		exp := (1 - b) << 10
		if b == 1 {
			exp |= 0xff << 2
		}
		exp |= cdefgh >> 4
		return a<<63 | exp<<52 | (cdefgh&0xf)<<48
	}
	exp := (1 - b) << 7
	if b == 1 {
		exp |= 0x1f << 2
	}
	exp |= cdefgh >> 4
	return a<<31 | exp<<23 | (cdefgh&0xf)<<19
}

func vlo(t uint32) mem { return memOf(r9, int32(16*t)) }
func vhi(t uint32) mem { return memOf(r9, int32(16*t+8)) }

// vecInsn emits instruction s.
func (b *xbuilder) vecInsn(s vecSem) {
	a := &b.a
	a.load(true, r9, memOf(xS, 8*miscVRegs))
	// upper ends a 64-bit result: the register's upper half cleared.
	upper := func() {
		if !s.q {
			a.movImm(rsi, 0)
			a.store(true, vhi(s.rd), rsi)
		}
	}
	halves := 1
	if s.q {
		halves = 2
	}
	switch s.op {
	case vecLogic:
		for h := 0; h < halves; h++ {
			at := func(t uint32) mem { m := vlo(t); m.disp += int32(8 * h); return m }
			a.load(true, rax, at(s.rn))
			a.load(true, rcx, at(s.rm))
			switch s.logic {
			case 0: // AND
				a.aluRR(true, aluAnd, rax, rcx)
			case 1: // BIC
				a.unary(true, unNot, rcx)
				a.aluRR(true, aluAnd, rax, rcx)
			case 2: // ORR
				a.aluRR(true, aluOr, rax, rcx)
			case 3: // ORN
				a.unary(true, unNot, rcx)
				a.aluRR(true, aluOr, rax, rcx)
			case 4: // EOR
				a.aluRR(true, aluXor, rax, rcx)
			default:
				// BSL: d = (n & d) | (m & ~d); BIT: d = (n & m) | (d & ~m);
				// BIF: d = (n & ~m) | (d & m). All: x ^ ((x ^ y) & sel).
				a.load(true, rdx, at(s.rd))
				var x, y, sel xreg
				switch s.logic {
				case 5:
					x, y, sel = rcx, rax, rdx // m ^ ((m ^ n) & d)
				case 6:
					x, y, sel = rdx, rax, rcx // d ^ ((d ^ n) & m)
				default:
					x, y, sel = rax, rdx, rcx // n ^ ((n ^ d) & m)
				}
				a.movRR(true, rsi, x)
				a.aluRR(true, aluXor, rsi, y)
				a.aluRR(true, aluAnd, rsi, sel)
				a.aluRR(true, aluXor, rsi, x)
				a.movRR(true, rax, rsi)
			}
			a.store(true, at(s.rd), rax)
		}
		upper()
	case vecDup:
		b.get(rax, s.rn, false)
		switch s.esize {
		case 1:
			a.movzx8(rax, rax)
			a.movImm(rcx, 0x0101010101010101)
		case 2:
			a.movzx16(rax, rax)
			a.movImm(rcx, 0x0001000100010001)
		case 4:
			a.movRR(false, rax, rax)
			a.movImm(rcx, 0x0000000100000001)
		}
		if s.esize < 8 {
			a.imulRR(true, rax, rcx)
		}
		a.store(true, vlo(s.rd), rax)
		if s.q {
			a.store(true, vhi(s.rd), rax)
		}
		upper()
	case vecImm:
		for h := 0; h < halves; h++ {
			at := vlo(s.rd)
			at.disp += int32(8 * h)
			v := s.imm
			if s.not {
				v = ^v
			}
			a.movImm(rax, v)
			if s.orr {
				a.load(true, rcx, at)
				if s.not { // BIC: & ~imm
					a.aluRR(true, aluAnd, rax, rcx)
				} else {
					a.aluRR(true, aluOr, rax, rcx)
				}
			}
			a.store(true, at, rax)
		}
		if !s.orr {
			upper()
		} else if !s.q {
			upper()
		}
	case vecFMovToFP:
		b.get(rax, s.rn, false)
		if s.top {
			a.store(true, vhi(s.rd), rax)
			return
		}
		if s.esize == 4 {
			a.movRR(false, rax, rax)
		}
		a.store(true, vlo(s.rd), rax)
		a.movImm(rsi, 0)
		a.store(true, vhi(s.rd), rsi)
	case vecFMovToGen:
		m := vlo(s.rn)
		if s.top {
			m = vhi(s.rn)
		}
		a.load(s.esize == 8, rax, m)
		b.set(s.rd, false, s.esize == 8, rax)
	case vecFMovReg:
		a.load(s.esize == 8, rax, vlo(s.rn))
		sign := uint64(1) << (8*s.esize - 1)
		switch s.fp {
		case 1: // FABS
			a.movImm(rcx, ^sign)
			a.aluRR(true, aluAnd, rax, rcx)
		case 2: // FNEG
			a.movImm(rcx, sign)
			a.aluRR(true, aluXor, rax, rcx)
		}
		a.store(true, vlo(s.rd), rax)
		a.movImm(rsi, 0)
		a.store(true, vhi(s.rd), rsi)
	case vecFCsel:
		a.load(s.esize == 8, rsi, vlo(s.rn))
		a.load(s.esize == 8, rdi, vlo(s.rm))
		cc, how := b.cond(s.cond)
		switch how {
		case liveCC:
			a.cmov(true, cc, rdi, rsi)
		case liveAlways:
			a.movRR(true, rdi, rsi)
		}
		a.store(true, vlo(s.rd), rdi)
		a.movImmKeepFlags(rsi, 0)
		a.store(true, vhi(s.rd), rsi)
	}
}
