package translate

// The cryptographic instructions, as kwemu has them (its crypto.zig and,
// for PMULL of 64-bit elements, simd_long.zig): AES (AESE, AESD, AESMC,
// AESIMC), SHA1, SHA256, SHA512, SHA3 (EOR3, BCAX, RAX1, XAR) and PMULL,
// PMULL2 (1Q from 1D). decodeCrypto accepts exactly the encodings kwemu
// runs where their feature is enabled; the guest's features (needs) and
// the host's (hostISA) decide whether one is translated. An arm64 host
// copies them; an amd64 host computes AES with AES-NI, PMULL with
// PCLMULQDQ, SHA256 with the SHA extensions where it has them (x86SHA),
// the rest in general registers (cryptoInsn).

// cryptoOp is a cryptographic instruction.
type cryptoOp uint8

const (
	crAESE cryptoOp = iota + 1
	crAESD
	crAESMC
	crAESIMC
	crSHA1C
	crSHA1P
	crSHA1M
	crSHA1SU0
	crSHA256H
	crSHA256H2
	crSHA256SU1
	crSHA1H
	crSHA1SU1
	crSHA256SU0
	crSHA512H
	crSHA512H2
	crSHA512SU1
	crRAX1
	crSHA512SU0
	crEOR3
	crBCAX
	crXAR
	crPMULL
)

// cryptoSem is an instruction decodeCrypto accepts.
type cryptoSem struct {
	op             cryptoOp
	feature        uint64 // ISAAES ...
	rd, rn, rm, ra uint32
	imm            uint32 // XAR: the rotation
	part           bool   // PMULL2: of the upper halves
}

// decodeCrypto returns the meaning of w if it is a cryptographic
// instruction.
func decodeCrypto(w uint32) (cryptoSem, bool) {
	s := cryptoSem{rd: bits(w, 4, 0), rn: bits(w, 9, 5), rm: bits(w, 20, 16), ra: bits(w, 14, 10)}
	switch {
	case w&0xff3e0c00 == 0x4e280800: // AES: 01001110 size 10100 opcode 10 Rn Rd
		opcode := bits(w, 16, 12)
		if bits(w, 23, 22) != 0 || opcode < 4 || opcode > 7 {
			return cryptoSem{}, false
		}
		s.op, s.feature = []cryptoOp{crAESE, crAESD, crAESMC, crAESIMC}[opcode-4], ISAAES
	case w&0xff208c00 == 0x5e000000: // three-register SHA: 01011110 size 0 Rm 0 opcode 00 Rn Rd
		op := bits(w, 14, 12)
		if bits(w, 23, 22) != 0 || op == 7 {
			return cryptoSem{}, false
		}
		s.op = []cryptoOp{crSHA1C, crSHA1P, crSHA1M, crSHA1SU0, crSHA256H, crSHA256H2, crSHA256SU1}[op]
		s.feature = ISASHA1
		if op >= 4 {
			s.feature = ISASHA2
		}
	case w&0xff3e0c00 == 0x5e280800: // two-register SHA: 01011110 size 10100 opcode 10 Rn Rd
		opcode := bits(w, 16, 12)
		if bits(w, 23, 22) != 0 || opcode > 2 {
			return cryptoSem{}, false
		}
		s.op = []cryptoOp{crSHA1H, crSHA1SU1, crSHA256SU0}[opcode]
		s.feature = []uint64{ISASHA1, ISASHA1, ISASHA2}[opcode]
	case w&0xffe0b000 == 0xce608000: // three-register SHA512: 11001110 011 Rm 1 O 00 opcode Rn Rd
		if bits(w, 14, 14) != 0 {
			return cryptoSem{}, false
		}
		op := bits(w, 11, 10)
		s.op = []cryptoOp{crSHA512H, crSHA512H2, crSHA512SU1, crRAX1}[op]
		s.feature = ISASHA512
		if op == 3 {
			s.feature = ISASHA3
		}
	case w&0xfffff000 == 0xcec08000: // two-register SHA512: 11001110 11000000 1000 opcode Rn Rd
		if bits(w, 11, 10) != 0 {
			return cryptoSem{}, false
		}
		s.op, s.feature = crSHA512SU0, ISASHA512
	case w&0xff808000 == 0xce000000: // four-register: 11001110 0 Op0 Rm 0 Ra Rn Rd
		op0 := bits(w, 22, 21)
		if op0 >= 2 {
			return cryptoSem{}, false
		}
		s.op, s.feature = []cryptoOp{crEOR3, crBCAX}[op0], ISASHA3
	case w&0xffe00000 == 0xce800000: // XAR: 11001110 100 Rm imm6 Rn Rd
		s.op, s.feature, s.imm = crXAR, ISASHA3, bits(w, 15, 10)
	case w&0xbfe0fc00 == 0x0ee0e000: // PMULL, PMULL2 (1Q from 1D): 0 Q 0 01110 11 1 Rm 1110 00 Rn Rd
		s.op, s.feature, s.part = crPMULL, ISAPMULL, bits(w, 30, 30) == 1
	default:
		return cryptoSem{}, false
	}
	return s, true
}

// AES-NI (66 0F 38 op) and PCLMULQDQ (66 0F 3A 44 ib).
const (
	aesIMC     = 0xdb
	aesENC     = 0xdc
	aesENCLAST = 0xdd
	aesDECLAST = 0xdf
)

// pclmulqdq: d = the carry-less product of a 64-bit half of d (imm bit
// 0) and of s (imm bit 4).
func (a *xasm) pclmulqdq(d, s xreg, imm byte) {
	a.xmmOp(0x66, false, []byte{0x3a, 0x44}, d, s)
	a.byte1(imm)
}

// x86CryptoOK says whether the amd64 translator computes instruction s:
// AES with AES-NI, PMULL with PCLMULQDQ, the rest always.
func x86CryptoOK(s cryptoSem) bool {
	switch s.feature {
	case ISAAES:
		return x86AES
	case ISAPMULL:
		return x86PCLMUL
	}
	return true
}

// cryptoInsn emits instruction s on an amd64 host.
func (b *xbuilder) cryptoInsn(s cryptoSem) {
	a := &b.a
	a.load(true, r9, memOf(xS, 8*miscVRegs))
	switch s.op {
	case crAESE, crAESD, crAESMC, crAESIMC:
		// XMM2 = 0, the round keys: AESE is ShiftRows and SubBytes of
		// Vd ^ Vn (AESENCLAST's but the key), AESD the inverses
		// (AESDECLAST's), AESMC MixColumns (AESENC's after AESDECLAST's
		// undoes the rest), AESIMC InvMixColumns (AESIMC's).
		a.movImm(rax, 0)
		a.movqToX(true, 2, rax)
		a.movdquLoad(1, vlo(s.rn))
		switch s.op {
		case crAESE, crAESD:
			a.movdquLoad(0, vlo(s.rd))
			a.p(pXOR, 0, 1)
			op := byte(aesENCLAST)
			if s.op == crAESD {
				op = aesDECLAST
			}
			a.p38(op, 0, 2)
		case crAESMC:
			a.movdqa(0, 1)
			a.p38(aesDECLAST, 0, 2)
			a.p38(aesENC, 0, 2)
		default:
			a.movdqa(0, 1) // XMM0 written before AESIMC names it
			a.p38(aesIMC, 0, 0)
		}
		a.movdquStore(vlo(s.rd), 0)
	case crPMULL:
		imm := byte(0x00)
		if s.part {
			imm = 0x11
		}
		a.movdquLoad(0, vlo(s.rn))
		a.movdquLoad(1, vlo(s.rm))
		a.pclmulqdq(0, 1, imm)
		a.movdquStore(vlo(s.rd), 0)
	case crSHA1C, crSHA1P, crSHA1M:
		b.sha1Hash(s)
	case crSHA256H, crSHA256H2:
		if x86SHA {
			b.sha256HashSHA(s)
		} else {
			b.sha256Hash(s)
		}
	case crSHA256SU0, crSHA256SU1:
		if x86SHA {
			b.sha256ScheduleSHA(s)
		} else {
			b.cryptoLanes(s)
		}
	default:
		b.cryptoLanes(s)
	}
}

// sha256HashSHA is sha256Hash with the SHA extensions: SHA256RNDS2 runs
// two rounds on the state as ABEF and CDGH (A in the top word), so the
// guest's X = (a, b, c, d) and Y = (e, f, g, h) (a, e in word 0) are
// shuffled into those, and back. After two rounds the old ABEF is the
// new CDGH: the second SHA256RNDS2 takes it as CDGH, and after it the
// state is its result (ABEF) and the first's (CDGH).
func (b *xbuilder) sha256HashSHA(s cryptoSem) {
	a := &b.a
	xv, yv := s.rd, s.rn
	if s.op == crSHA256H2 {
		xv, yv = s.rn, s.rd
	}
	a.movdquLoad(1, vlo(xv))
	a.movdquLoad(2, vlo(yv))
	a.movdquLoad(0, vlo(s.rm))
	a.pshufd(3, 1, 0xb1)  // (b, a, d, c)
	a.pshufd(2, 2, 0x1b)  // (h, g, f, e)
	a.movdqa(4, 3)        //
	a.palignr(4, 2, 8)    // ABEF: (f, e, b, a)
	a.pblendw(2, 3, 0xf0) // CDGH: (h, g, d, c)
	a.sha(shaRNDS2, 2, 4) // rounds 1-2 with words 0-1: XMM2 = ABEF
	a.pshufd(0, 0, 0x0e)  // words 2-3 into 0-1
	a.sha(shaRNDS2, 4, 2) // rounds 3-4: XMM4 = ABEF, XMM2 is CDGH
	a.pshufd(3, 4, 0x1b)  // (a, b, e, f)
	a.pshufd(2, 2, 0xb1)  // (g, h, c, d)
	if s.op == crSHA256H {
		a.movdqa(1, 3)
		a.pblendw(1, 2, 0xf0) // X: (a, b, c, d)
		a.movdquStore(vlo(s.rd), 1)
		return
	}
	a.palignr(2, 3, 8) // Y: (e, f, g, h)
	a.movdquStore(vlo(s.rd), 2)
}

// sha256ScheduleSHA emits SHA256SU0 and SHA256SU1 with the SHA
// extensions: SHA256SU0 is SHA256MSG1 of Vd and Vn; SHA256SU1 is
// SHA256MSG2 of Vd plus T0 (m<31:0> : n<127:32>) and Vm.
func (b *xbuilder) sha256ScheduleSHA(s cryptoSem) {
	a := &b.a
	a.movdquLoad(1, vlo(s.rd))
	a.movdquLoad(2, vlo(s.rn))
	if s.op == crSHA256SU0 {
		a.sha(shaMSG1, 1, 2)
		a.movdquStore(vlo(s.rd), 1)
		return
	}
	a.movdquLoad(3, vlo(s.rm))
	a.movdqa(0, 3)
	a.palignr(0, 2, 4) // T0
	a.p(pADDD, 0, 1)
	a.sha(shaMSG2, 0, 3)
	a.movdquStore(vlo(s.rd), 0)
}

// lane32, setLane32: element k (of 32 bits) of V register v, and to it.
func lane32(v, k uint32) mem { return memOf(r9, int32(16*v+4*k)) }

// sha1Hash emits SHA1C, SHA1P, SHA1M: four rounds on (a, b, c, d) = Vd
// and e = Sn with the schedule words of Vm, in general registers: the
// five words in r10, r11, rsi, rdi, r8, renamed as they rotate.
func (b *xbuilder) sha1Hash(s cryptoSem) {
	a := &b.a
	x := []xreg{r10, r11, rsi, rdi}
	y := r8
	for k, r := range x {
		a.load(false, r, lane32(s.rd, uint32(k)))
	}
	a.load(false, y, lane32(s.rn, 0))
	for e := range uint32(4) {
		// rax = f(x1, x2, x3)
		switch s.op {
		case crSHA1C: // ((x2 ^ x3) & x1) ^ x3
			a.movRR(false, rax, x[2])
			a.aluRR(false, aluXor, rax, x[3])
			a.aluRR(false, aluAnd, rax, x[1])
			a.aluRR(false, aluXor, rax, x[3])
		case crSHA1P:
			a.movRR(false, rax, x[1])
			a.aluRR(false, aluXor, rax, x[2])
			a.aluRR(false, aluXor, rax, x[3])
		default: // (x1 & x2) | ((x1 | x2) & x3)
			a.movRR(false, rax, x[1])
			a.aluRR(false, aluAnd, rax, x[2])
			a.movRR(false, rcx, x[1])
			a.aluRR(false, aluOr, rcx, x[2])
			a.aluRR(false, aluAnd, rcx, x[3])
			a.aluRR(false, aluOr, rax, rcx)
		}
		a.aluRR(false, aluAdd, y, rax)
		a.movRR(false, rax, x[0])
		a.shiftRI(false, shRol, rax, 5)
		a.aluRR(false, aluAdd, y, rax)
		a.load(false, rax, lane32(s.rm, e))
		a.aluRR(false, aluAdd, y, rax)
		a.shiftRI(false, shRol, x[1], 30)
		// <Y, X> = ROL(Y:X, 32): x = (y, x0, x1, x2), y = x3.
		x, y = []xreg{y, x[0], x[1], x[2]}, x[3]
	}
	for k, r := range x {
		a.store(false, lane32(s.rd, uint32(k)), r)
	}
}

// sha256Hash emits SHA256H (X = Vd, Y = Vn: the new X) and SHA256H2 (X
// = Vn, Y = Vd: the new Y): four rounds with the schedule words of Vm.
// X's words are in r10, r11, rsi, rdi, Y's in XMM4-7, renamed as they
// rotate; rax, rcx, rdx, r8 are the rounds' scratch.
func (b *xbuilder) sha256Hash(s cryptoSem) {
	a := &b.a
	xv, yv := s.rd, s.rn
	if s.op == crSHA256H2 {
		xv, yv = s.rn, s.rd
	}
	x := []xreg{r10, r11, rsi, rdi}
	y := []xreg{4, 5, 6, 7}
	for k := range uint32(4) {
		a.load(false, x[k], lane32(xv, k))
		a.load(false, rax, lane32(yv, k))
		a.movqToX(false, y[k], rax)
	}
	getY := func(r xreg, k int) { a.movqFromX(false, r, y[k]) }
	// sigma puts in d the rotations of src (32 bits) by the three
	// amounts, xored. Uses rcx.
	sigma := func(d, src xreg, r1, r2, r3 uint8) {
		a.movRR(false, d, src)
		a.shiftRI(false, shRor, d, r1)
		a.movRR(false, rcx, src)
		a.shiftRI(false, shRor, rcx, r2)
		a.aluRR(false, aluXor, d, rcx)
		a.movRR(false, rcx, src)
		a.shiftRI(false, shRor, rcx, r3)
		a.aluRR(false, aluXor, d, rcx)
	}
	for e := range uint32(4) {
		// t1 = y3 + Sigma1(y0) + Ch(y0, y1, y2) + w (rax).
		getY(r8, 0)
		sigma(rax, r8, 6, 11, 25)
		getY(rcx, 1)
		getY(rdx, 2)
		a.aluRR(false, aluXor, rcx, rdx)
		a.aluRR(false, aluAnd, rcx, r8)
		a.aluRR(false, aluXor, rcx, rdx)
		a.aluRR(false, aluAdd, rax, rcx)
		getY(rcx, 3)
		a.aluRR(false, aluAdd, rax, rcx)
		a.load(false, rcx, lane32(s.rm, e))
		a.aluRR(false, aluAdd, rax, rcx)
		a.aluRR(false, aluAdd, x[3], rax)
		// y3 = t1 + Sigma0(x0) + Maj(x0, x1, x2) (rax).
		sigma(r8, x[0], 2, 13, 22)
		a.aluRR(false, aluAdd, rax, r8)
		a.movRR(false, rcx, x[0])
		a.aluRR(false, aluAnd, rcx, x[1])
		a.movRR(false, rdx, x[0])
		a.aluRR(false, aluOr, rdx, x[1])
		a.aluRR(false, aluAnd, rdx, x[2])
		a.aluRR(false, aluOr, rcx, rdx)
		a.aluRR(false, aluAdd, rax, rcx)
		// <Y, X> = ROL(Y:X, 32): x = (y3, x0, x1, x2), y = (x3, y0, y1,
		// y2). x3 goes where y3 was, y3 where x3 was.
		a.movqToX(false, y[3], x[3])
		a.movRR(false, x[3], rax)
		x, y = []xreg{x[3], x[0], x[1], x[2]}, []xreg{y[3], y[0], y[1], y[2]}
	}
	for k := range uint32(4) {
		if s.op == crSHA256H {
			a.store(false, lane32(s.rd, k), x[k])
			continue
		}
		getY(rax, int(k))
		a.store(false, lane32(s.rd, k), rax)
	}
}

// cryptoLanes emits the rest: SHA1H, SHA1SU0, SHA1SU1, SHA256SU0,
// SHA256SU1 on 32-bit words, SHA512H, SHA512H2, SHA512SU0, SHA512SU1,
// EOR3, BCAX, RAX1, XAR on 64-bit ones; each result word into r10, r11
// (rsi, rdi), stored once all are computed.
func (b *xbuilder) cryptoLanes(s cryptoSem) {
	a := &b.a
	w32 := func(r xreg, v, k uint32) { a.load(false, r, lane32(v, k)) }
	w64 := func(r xreg, v, k uint32) { a.load(true, r, memOf(r9, int32(16*v+8*k))) }
	// sigma32 puts in d of src: the rotations right by r1, r2, xored
	// with src shifted right by sh (rotated by r3 where sh is 0).
	ror := func(w bool, d, src xreg, n uint8) {
		a.movRR(w, d, src)
		a.shiftRI(w, shRor, d, n)
	}
	sig := func(w bool, d, src xreg, r1, r2, r3 uint8, shift bool) {
		ror(w, d, src, r1)
		ror(w, rcx, src, r2)
		a.aluRR(w, aluXor, d, rcx)
		a.movRR(w, rcx, src)
		if shift {
			a.shiftRI(w, shShr, rcx, r3)
		} else {
			a.shiftRI(w, shRor, rcx, r3)
		}
		a.aluRR(w, aluXor, d, rcx)
	}
	store32 := func(regs ...xreg) {
		for k, r := range regs {
			a.store(false, lane32(s.rd, uint32(k)), r)
		}
	}
	store64 := func(lo, hi xreg) {
		a.store(true, vlo(s.rd), lo)
		a.store(true, vhi(s.rd), hi)
	}
	switch s.op {
	case crSHA1H: // Sd = ROL(Sn, 30), the rest cleared
		w32(rax, s.rn, 0)
		a.shiftRI(false, shRol, rax, 30)
		a.store(true, vlo(s.rd), rax)
		a.movImm(rcx, 0)
		a.store(true, vhi(s.rd), rcx)
	case crSHA1SU0: // (n<63:0> : d<127:64>) ^ d ^ m
		regs := []xreg{r10, r11, rsi, rdi}
		src := [][2]uint32{{s.rd, 2}, {s.rd, 3}, {s.rn, 0}, {s.rn, 1}}
		for k, r := range regs {
			w32(r, src[k][0], src[k][1])
			w32(rax, s.rd, uint32(k))
			a.aluRR(false, aluXor, r, rax)
			w32(rax, s.rm, uint32(k))
			a.aluRR(false, aluXor, r, rax)
		}
		store32(regs...)
	case crSHA1SU1: // T = d ^ (n >> 32); words rotated left by 1, the top also ^ ROL(T0, 2)
		regs := []xreg{r10, r11, rsi, rdi}
		for k, r := range regs {
			w32(r, s.rd, uint32(k))
			if k < 3 {
				w32(rax, s.rn, uint32(k)+1)
				a.aluRR(false, aluXor, r, rax)
			}
		}
		a.movRR(false, r8, r10)
		a.shiftRI(false, shRol, r8, 2)
		for _, r := range regs {
			a.shiftRI(false, shRol, r, 1)
		}
		a.aluRR(false, aluXor, rdi, r8)
		store32(regs...)
	case crSHA256SU0: // T = n<31:0> : d<127:32>; d + sigma0(T) per word
		regs := []xreg{r10, r11, rsi, rdi}
		src := [][2]uint32{{s.rd, 1}, {s.rd, 2}, {s.rd, 3}, {s.rn, 0}}
		for k, r := range regs {
			w32(rdx, src[k][0], src[k][1])
			sig(false, r, rdx, 7, 18, 3, true)
			w32(rax, s.rd, uint32(k))
			a.aluRR(false, aluAdd, r, rax)
		}
		store32(regs...)
	case crSHA256SU1:
		// T0 = m<31:0> : n<127:32>; words 0-1 sigma1 of m's words 2-3,
		// words 2-3 sigma1 of the new 0-1; plus d's word and T0's.
		regs := []xreg{r10, r11, rsi, rdi}
		t0 := [][2]uint32{{s.rn, 1}, {s.rn, 2}, {s.rn, 3}, {s.rm, 0}}
		for k, r := range regs {
			if k < 2 {
				w32(rdx, s.rm, uint32(k)+2)
			} else {
				a.movRR(false, rdx, regs[k-2])
			}
			sig(false, r, rdx, 17, 19, 10, true)
			w32(rax, s.rd, uint32(k))
			a.aluRR(false, aluAdd, r, rax)
			w32(rax, t0[k][0], t0[k][1])
			a.aluRR(false, aluAdd, r, rax)
		}
		store32(regs...)
	case crSHA512H:
		// hi = Ch(y1, x0, x1) + Sigma1(y1) + w1; lo = Ch(hi + y0, y1, x0) +
		// Sigma1(hi + y0) + w0 (w = Vd, x = Vn, y = Vm).
		w64(rsi, s.rm, 1) // y1
		w64(rdi, s.rn, 0) // x0
		w64(r8, s.rn, 1)  // x1
		b.ch64(r11, rsi, rdi, r8)
		sig(true, rdx, rsi, 14, 18, 41, false)
		a.aluRR(true, aluAdd, r11, rdx)
		w64(rax, s.rd, 1)
		a.aluRR(true, aluAdd, r11, rax)
		w64(r8, s.rm, 0)               // y0
		a.aluRR(true, aluAdd, r8, r11) // tmp
		b.ch64(r10, r8, rsi, rdi)
		sig(true, rdx, r8, 14, 18, 41, false)
		a.aluRR(true, aluAdd, r10, rdx)
		w64(rax, s.rd, 0)
		a.aluRR(true, aluAdd, r10, rax)
		store64(r10, r11)
	case crSHA512H2:
		// hi = Maj(x0, y1, y0) + Sigma0(y0) + w1; lo = Maj(hi, y0, y1) +
		// Sigma0(hi) + w0.
		w64(rdi, s.rn, 0) // x0
		w64(rsi, s.rm, 1) // y1
		w64(r8, s.rm, 0)  // y0
		b.maj64(r11, rdi, rsi, r8)
		sig(true, rdx, r8, 28, 34, 39, false)
		a.aluRR(true, aluAdd, r11, rdx)
		w64(rax, s.rd, 1)
		a.aluRR(true, aluAdd, r11, rax)
		b.maj64(r10, r11, r8, rsi)
		sig(true, rdx, r11, 28, 34, 39, false)
		a.aluRR(true, aluAdd, r10, rdx)
		w64(rax, s.rd, 0)
		a.aluRR(true, aluAdd, r10, rax)
		store64(r10, r11)
	case crSHA512SU0: // (w0 + sigma0(w1), w1 + sigma0(x0))
		for k, r := range []xreg{r10, r11} {
			if k == 0 {
				w64(rdx, s.rd, 1)
			} else {
				w64(rdx, s.rn, 0)
			}
			sig(true, r, rdx, 1, 8, 7, true)
			w64(rax, s.rd, uint32(k))
			a.aluRR(true, aluAdd, r, rax)
		}
		store64(r10, r11)
	case crSHA512SU1: // w + sigma1(x) + y, per half
		for k, r := range []xreg{r10, r11} {
			w64(rdx, s.rn, uint32(k))
			sig(true, r, rdx, 19, 61, 6, true)
			w64(rax, s.rd, uint32(k))
			a.aluRR(true, aluAdd, r, rax)
			w64(rax, s.rm, uint32(k))
			a.aluRR(true, aluAdd, r, rax)
		}
		store64(r10, r11)
	case crEOR3, crBCAX, crRAX1, crXAR:
		for k, r := range []xreg{r10, r11} {
			w64(r, s.rn, uint32(k))
			w64(rax, s.rm, uint32(k))
			switch s.op {
			case crEOR3: // n ^ m ^ a
				a.aluRR(true, aluXor, r, rax)
				w64(rax, s.ra, uint32(k))
				a.aluRR(true, aluXor, r, rax)
			case crBCAX: // n ^ (m & ~a)
				w64(rcx, s.ra, uint32(k))
				a.unary(true, unNot, rcx)
				a.aluRR(true, aluAnd, rax, rcx)
				a.aluRR(true, aluXor, r, rax)
			case crRAX1: // n ^ ROL(m, 1)
				a.shiftRI(true, shRol, rax, 1)
				a.aluRR(true, aluXor, r, rax)
			default: // ROR(n ^ m, imm6)
				a.aluRR(true, aluXor, r, rax)
				if s.imm != 0 {
					a.shiftRI(true, shRor, r, uint8(s.imm))
				}
			}
		}
		store64(r10, r11)
	}
}

// ch64 puts Ch(x, y, z) = (x & y) ^ (~x & z) in d (64 bits). Uses rcx.
func (b *xbuilder) ch64(d, x, y, z xreg) {
	a := &b.a
	a.movRR(true, d, x)
	a.aluRR(true, aluAnd, d, y)
	a.movRR(true, rcx, x)
	a.unary(true, unNot, rcx)
	a.aluRR(true, aluAnd, rcx, z)
	a.aluRR(true, aluXor, d, rcx)
}

// maj64 puts Maj(x, y, z) = (x & y) ^ (x & z) ^ (y & z) in d (64 bits).
// Uses rcx.
func (b *xbuilder) maj64(d, x, y, z xreg) {
	a := &b.a
	a.movRR(true, d, x)
	a.aluRR(true, aluAnd, d, y)
	a.movRR(true, rcx, x)
	a.aluRR(true, aluAnd, rcx, z)
	a.aluRR(true, aluXor, d, rcx)
	a.movRR(true, rcx, y)
	a.aluRR(true, aluAnd, rcx, z)
	a.aluRR(true, aluXor, d, rcx)
}
