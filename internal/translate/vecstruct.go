package translate

// AdvSIMD load and store structures, as kwemu has them (its
// simd_ldst.zig): multiple structures (LD1-LD4, ST1-ST4 of 1-4
// registers), single structure (LD1-LD4, ST1-ST4 of one element of each
// register; LD1R-LD4R, the element replicated), each without and with a
// post-index (by the bytes moved for Rm 31, else by Xm). Registers wrap
// from V31 to V0. An arm64 host runs the instruction itself, at the host
// address of the guest's (a form without the post-index, x17 its base),
// after the TLB check of all its bytes; an amd64 host moves the elements
// (vecStructData). A move of bytes on two pages misses the TLB, and
// kwemu runs it.

// vecStruct is such an instruction.
type vecStruct struct {
	load      bool
	multiple  bool
	q         bool
	replicate bool   // LD1R-LD4R
	selem     uint32 // the elements of a structure (registers of LD2-LD4, ST2-ST4)
	nregs     uint32 // the registers
	size      uint8  // log2 of an element's bytes
	index     uint32 // single structure: the element
	post      bool
	rt        uint32 // the first register
	rn, rm    uint32 // the base (31: SP), the post-index's register (31: by the bytes)
}

// bytes is the number of bytes the instruction moves.
func (s vecStruct) bytes() int64 {
	if s.multiple {
		per := int64(8)
		if s.q {
			per = 16
		}
		return per * int64(s.nregs)
	}
	return int64(s.selem) << s.size
}

// decodeVecStruct returns the meaning of w (0 Q 0011 0 S P L ...) if it is
// a load or store structure kwemu runs.
func decodeVecStruct(w uint32) (vecStruct, bool) {
	if w&0xbe000000 != 0x0c000000 {
		return vecStruct{}, false
	}
	s := vecStruct{
		load: bits(w, 22, 22) == 1, q: bits(w, 30, 30) == 1, post: bits(w, 23, 23) == 1,
		rt: bits(w, 4, 0), rn: bits(w, 9, 5), rm: bits(w, 20, 16),
	}
	size := bits(w, 11, 10)
	if bits(w, 24, 24) == 0 { // multiple structures
		if s.post && bits(w, 21, 21) == 1 || !s.post && bits(w, 21, 16) != 0 {
			return vecStruct{}, false
		}
		rs, ok := map[uint32][2]uint32{
			0b0000: {1, 4}, 0b0010: {4, 1}, 0b0100: {1, 3}, 0b0110: {3, 1}, 0b0111: {1, 1}, 0b1000: {1, 2}, 0b1010: {2, 1},
		}[bits(w, 15, 12)]
		if !ok || size == 3 && !s.q && rs[1] != 1 {
			return vecStruct{}, false
		}
		s.multiple, s.selem, s.nregs, s.size = true, rs[1], rs[0]*rs[1], uint8(size)
		return s, true
	}
	// Single structure.
	if !s.post && bits(w, 20, 16) != 0 {
		return vecStruct{}, false
	}
	opcode, sbit := bits(w, 15, 13), bits(w, 12, 12)
	s.selem = (opcode&1)<<1 | bits(w, 21, 21) + 1
	s.nregs = s.selem
	qb := bits(w, 30, 30)
	switch opcode >> 1 {
	case 0:
		s.size, s.index = 0, qb<<3|sbit<<2|size
	case 1:
		if size&1 != 0 {
			return vecStruct{}, false
		}
		s.size, s.index = 1, qb<<2|sbit<<1|size>>1
	case 2:
		switch {
		case size == 0:
			s.size, s.index = 2, qb<<1|sbit
		case size == 1 && sbit == 0:
			s.size, s.index = 3, qb
		default:
			return vecStruct{}, false
		}
	default:
		if !s.load || sbit != 0 {
			return vecStruct{}, false
		}
		s.replicate, s.size = true, uint8(size)
	}
	return s, true
}

// hostForm is w without its post-index (bit 23, Rm), based at register
// n: the access a host makes of it.
func hostForm(w uint32, n uint32) uint32 {
	return w&^(1<<23|31<<16|31<<5) | n<<5
}

// vecStruct emits a load or store structure on an arm64 host: the
// address (t0), the TLB check of its bytes, the instruction itself at
// the host address (t1), and the post-index.
func (b *builder) vecStruct(i insn) {
	s, _ := decodeVecStruct(i.word)
	base := b.load(s.rn, t3)
	b.addConst(t0, base, 0)
	b.tlbCheck(!s.load, s.bytes())
	b.a.insertPageOffset(t1, t0)
	b.a.emit(hostForm(i.word, uint32(t1)))
	if s.post {
		if s.rm == 31 {
			b.addConst(t0, t0, s.bytes())
		} else {
			// ADD t0, t0, Xm
			b.a.emit(0x8b000000 | uint32(b.load(s.rm, t2))<<16 | uint32(t0)<<5 | uint32(t0))
		}
		b.setReg(s.rn, t0)
	}
}

// vecStruct emits a load or store structure on an amd64 host: the
// address (rax), the TLB check of its bytes, the elements moved between
// the guest's memory and struct kw_regs's V registers (r9) through rdx,
// and the post-index.
func (b *xbuilder) vecStruct(i insn) {
	a := &b.a
	s, _ := decodeVecStruct(i.word)
	b.get(rax, s.rn, true)
	b.tlbCheck(!s.load, s.bytes())
	a.load(true, r9, memOf(xS, 8*miscVRegs))
	guest := func(off int64) mem { return memIdx(rdi, r8, int32(off)) }
	reg := func(k uint32) uint32 { return (s.rt + k) % 32 }
	// move moves element e (of 1 << size bytes) of V register v and the
	// guest's bytes at off.
	move := func(v, e uint32, size uint8, off int64) {
		if s.load {
			b.loadData(rdx, guest(off), uint32(size), false, false)
			b.storeLane(v, size, e, rdx)
			return
		}
		b.loadLane(rdx, v, size, e, false)
		b.storeData(guest(off), rdx, uint32(size))
	}
	switch {
	case s.multiple && s.selem == 1:
		// LD1, ST1: the registers' bytes in order, eight at a time.
		per := uint32(1)
		if s.q {
			per = 2
		}
		for k := range s.nregs {
			for h := range per {
				move(reg(k), h, 3, int64(8*(k*per+h)))
			}
		}
	case s.multiple:
		// Element e of register k is the structure e's element k.
		n := uint32(8) >> s.size
		if s.q {
			n *= 2
		}
		for e := range n {
			for k := range s.selem {
				move(reg(k), e, s.size, int64(e*s.selem+k)<<s.size)
			}
		}
	case s.replicate:
		for k := range s.selem {
			b.loadData(rdx, guest(int64(k)<<s.size), uint32(s.size), false, false)
			if s.size < 3 {
				a.movImm(rcx, splat(s.size, 1))
				a.imulRR(true, rdx, rcx)
			}
			a.store(true, vlo(reg(k)), rdx)
			if !s.q {
				a.movImm(rdx, 0)
			}
			a.store(true, vhi(reg(k)), rdx)
		}
	default:
		for k := range s.selem {
			move(reg(k), s.index, s.size, int64(k)<<s.size)
		}
	}
	if s.load && s.multiple && !s.q {
		// A 64-bit register's upper half is cleared.
		a.movImm(rdx, 0)
		for k := range s.nregs {
			a.store(true, vhi(reg(k)), rdx)
		}
	}
	if s.post {
		if s.rm == 31 {
			addImm64(a, rax, s.bytes())
		} else {
			b.get(rcx, s.rm, false)
			a.aluRR(true, aluAdd, rax, rcx)
		}
		b.set(s.rn, true, true, rax)
	}
}
