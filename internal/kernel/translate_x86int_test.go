package kernel_test

// alignedMemory is a memory operand an atomic instruction does not split.
func (a *x86Asm) alignedMemory() operand {
	return operand{mem: true, disp: int32(a.rng.IntN((x86DataBytes-600)/8) * 8)}
}

// atomicRM is alignedMemory, or now and then any other.
func (a *x86Asm) atomicRM() operand {
	if a.rng.IntN(8) == 0 {
		return a.memory()
	}
	return a.alignedMemory()
}

// wideSize is a size but 8 bits.
func (a *x86Asm) wideSize() int { return []int{16, 32, 64}[a.rng.IntN(3)] }

// vexOp emits a VEX encoded instruction on general registers, of 32 or 64
// bits.
func (a *x86Asm) vexOp(m, pp, op byte, reg, vvvv int, rm operand) {
	b := byte(rm.reg >> 3)
	if rm.mem {
		b = 1
	}
	a.emit(0xc4, (byte(reg>>3)^1)<<7|1<<6|(b^1)<<5|m, byte(a.rng.IntN(2))<<7|byte(^vvvv&15)<<3|pp, op)
	r := byte(reg&7) << 3
	switch {
	case !rm.mem:
		a.emit(0xc0 | r | byte(rm.reg&7))
	case rm.index:
		a.emit(0x84|r, rm.scale<<6|6<<3|7)
		a.imm(int64(rm.disp), 4)
	default:
		a.emit(0x87 | r)
		a.imm(int64(rm.disp), 4)
	}
}

// x86IntKinds make the integer instructions that came after the 386's, the
// atomic ones, and forms x86Kinds does not have.
var x86IntKinds = []x86Kind{
	{"tzcnt, lzcnt, popcnt", func(a *x86Asm) {
		a.emit(0xf3)
		a.op(a.wideSize(), []byte{0x0f, []byte{0xbc, 0xbd, 0xb8}[a.rng.IntN(3)]}, a.free(), a.rm())
	}},
	{"tzcnt, lzcnt, bsf, bsr of 0", func(a *x86Asm) {
		r := a.free()
		a.op(32, []byte{0x83}, 4, operand{reg: r}) // and r, 0
		a.imm(0, 1)
		if a.rng.IntN(2) == 0 {
			a.emit(0xf3)
		}
		a.op(a.wideSize(), []byte{0x0f, 0xbc | byte(a.rng.IntN(2))}, a.free(), operand{reg: r})
	}},
	{"andn", func(a *x86Asm) { a.vexOp(2, 0, 0xf2, a.free(), a.free(), a.rm()) }},
	{"blsr, blsmsk, blsi", func(a *x86Asm) {
		r := a.rm()
		if a.rng.IntN(4) == 0 && !r.mem {
			a.op(32, []byte{0x83}, 4, r) // and r, 0
			a.imm(0, 1)
		}
		a.vexOp(2, 0, 0xf3, 1+a.rng.IntN(3), a.free(), r)
	}},
	{"bzhi, bextr", func(a *x86Asm) {
		n := a.free()
		if a.rng.IntN(3) != 0 { // of a start and length in range
			a.op(32, []byte{0x81}, 4, operand{reg: n}) // and n, mask
			a.imm(0x7f3f, 4)
		}
		a.vexOp(2, 0, []byte{0xf5, 0xf7}[a.rng.IntN(2)], a.free(), n, a.rm())
	}},
	{"pdep, pext", func(a *x86Asm) { a.vexOp(2, byte(2+a.rng.IntN(2)), 0xf5, a.free(), a.free(), a.rm()) }},
	{"mulx", func(a *x86Asm) { a.vexOp(2, 3, 0xf6, a.free(), a.free(), a.rm()) }},
	{"shlx, sarx, shrx", func(a *x86Asm) { a.vexOp(2, byte(1+a.rng.IntN(3)), 0xf7, a.free(), a.free(), a.rm()) }},
	{"rorx", func(a *x86Asm) {
		a.vexOp(3, 3, 0xf0, a.free(), 0, a.rm())
		a.imm(int64(a.rng.IntN(256)), 1)
	}},
	{"adcx, adox", func(a *x86Asm) {
		a.emit([]byte{0x66, 0xf3}[a.rng.IntN(2)])
		a.op([]int{32, 64}[a.rng.IntN(2)], []byte{0x0f, 0x38, 0xf6}, a.free(), a.rm())
	}},
	{"movbe", func(a *x86Asm) {
		a.op(a.wideSize(), []byte{0x0f, 0x38, 0xf0 | byte(a.rng.IntN(2))}, a.free(), a.memory())
	}},
	{"crc32", func(a *x86Asm) {
		s := a.size()
		a.emit(0xf2)
		a.op(s, []byte{0x0f, 0x38, 0xf0 | wide(s)}, a.free(), a.rm())
	}},
	{"movnti", func(a *x86Asm) { a.op([]int{32, 64}[a.rng.IntN(2)], []byte{0x0f, 0xc3}, a.free(), a.memory()) }},
	{"lfence, mfence, sfence", func(a *x86Asm) { a.emit(0x0f, 0xae, 0xe8|byte(a.rng.IntN(3))<<3) }},
	{"rcl, rcr", func(a *x86Asm) {
		s := a.size()
		a.op(s, []byte{0xd0 | wide(s)}, 2+a.rng.IntN(2), a.rm())
	}},
	{"shld, shrd by cl", func(a *x86Asm) {
		if a.rng.IntN(2) == 0 {
			a.emit(0xb9) // mov ecx, n
			a.imm([]int64{0, 1, 31, 32, 63, 64}[a.rng.IntN(6)], 4)
		}
		a.op(a.wideSize(), []byte{0x0f, []byte{0xa5, 0xad}[a.rng.IntN(2)]}, a.free(), a.rm())
	}},
	{"shift by a count of the size or more", func(a *x86Asm) {
		s := []int{8, 16}[a.rng.IntN(2)]
		a.op(s, []byte{0xc0 | wide(s)}, a.rng.IntN(8), a.rm())
		a.imm(int64(s+a.rng.IntN(20)), 1)
	}},
	{"div, idiv of 8 and 16 bits", func(a *x86Asm) {
		s, k := []int{8, 16}[a.rng.IntN(2)], a.rng.IntN(2)
		r := []int{3, 9, 12}[a.rng.IntN(3)]
		a.op(32, []byte{0x83}, 1, operand{reg: r}) // or r, 0x41
		a.imm(0x41, 1)
		a.op(32, []byte{0x83}, 4, operand{reg: r}) // and r, 0x7f
		a.imm(0x7f, 1)
		if k == 1 && a.rng.IntN(2) == 0 {
			a.op(32, []byte{0xf7}, 3, operand{reg: r}) // neg r
		}
		if s == 8 {
			a.emit(0x25) // and eax, 0x1fff
			a.imm(0x1fff, 4)
		} else {
			a.emit(0x81, 0xe2) // and edx, 0x1f
			a.imm(0x1f, 4)
		}
		if r >= 8 || s == 16 {
			a.op(s, []byte{0xf6 | wide(s)}, 6+k, operand{reg: r})
		} else {
			a.emit(0xf6, 0xc0|byte(6+k)<<3|byte(r)) // of bl
		}
	}},
	{"bt ... btc of a bit string", func(a *x86Asm) {
		r := a.free()
		a.op(32, []byte{0x81}, 4, operand{reg: r}) // and r, mask
		a.imm(0x1fff, 4)
		m := a.memory()
		m.index, m.disp = false, int32(a.rng.IntN(2000))
		if a.rng.IntN(2) == 0 {
			a.op(64, []byte{0xf7}, 3, operand{reg: r}) // neg r
			m.disp += 1024
		}
		a.op(a.wideSize(), []byte{0x0f, 0xa3 | byte(a.rng.IntN(4))<<3}, r, m)
	}},
	{"rep movs, rep stos", func(a *x86Asm) {
		// Of up to 1000 bytes within the data, at any distance.
		size := a.rng.IntN(4) // log2
		to, from := a.rng.IntN(2000), a.rng.IntN(2000)
		if a.rng.IntN(2) == 0 { // near, and overlapping
			from = to + a.rng.IntN(40)
			if a.rng.IntN(2) == 0 {
				to, from = from, to
			}
		}
		a.emit(0x56, 0x49, 0x8d, 0xb7) // push rsi; lea rsi, [r15 + from]
		a.imm(int64(from), 4)
		a.emit(0x49, 0x8d, 0xbf) // lea rdi, [r15 + to]
		a.imm(int64(to), 4)
		a.emit(0xb9) // mov ecx, count
		a.imm(int64(a.rng.IntN(1000>>size)), 4)
		a.emit([]byte{0xf3, 0xf3, 0xf2}[a.rng.IntN(3)])
		a.emit([][]byte{{}, {0x66}, {}, {0x48}}[size]...)
		op := []byte{0xa4, 0xaa}[a.rng.IntN(2)]
		if size > 0 {
			op |= 1
		}
		a.emit(op, 0x5e) // rep movs or stos; pop rsi
	}},
	{"lock alu", func(a *x86Asm) {
		s := a.size()
		a.emit(0xf0)
		k := []int{0, 1, 2, 3, 4, 5, 6}[a.rng.IntN(7)]
		switch a.rng.IntN(3) {
		case 0:
			a.op(s, []byte{byte(k)<<3 | wide(s)}, a.free(), a.atomicRM())
		case 1:
			if s == 8 {
				s = 64
			}
			a.op(s, []byte{0x83}, k, a.atomicRM())
			a.imm(a.value(), 1)
		default:
			a.op(s, []byte{0x80 | wide(s)}, k, a.atomicRM())
			a.imm(a.value(), min(s, 32)/8)
		}
	}},
	{"lock inc, dec, not, neg", func(a *x86Asm) {
		s := a.size()
		a.emit(0xf0)
		if a.rng.IntN(2) == 0 {
			a.op(s, []byte{0xfe | wide(s)}, a.rng.IntN(2), a.atomicRM())
		} else {
			a.op(s, []byte{0xf6 | wide(s)}, 2+a.rng.IntN(2), a.atomicRM())
		}
	}},
	{"lock bts, btr, btc", func(a *x86Asm) {
		s := a.wideSize()
		if a.rng.IntN(2) == 0 {
			a.emit(0xf0)
			a.op(s, []byte{0x0f, 0xba}, 5+a.rng.IntN(3), a.atomicRM())
			a.imm(int64(a.rng.IntN(256)), 1)
			return
		}
		r := a.free()
		a.op(32, []byte{0x81}, 4, operand{reg: r}) // and r, mask
		a.imm(0xfff, 4)
		a.emit(0xf0)
		a.op(s, []byte{0x0f, 0xab + byte(a.rng.IntN(2))*8}, r, a.alignedMemory())
	}},
	{"xchg with memory", func(a *x86Asm) {
		s := a.size()
		a.op(s, []byte{0x86 | wide(s)}, a.free(), a.atomicRM())
	}},
	{"xadd", func(a *x86Asm) {
		s := a.size()
		if a.rng.IntN(3) == 0 { // of two registers that are not one
			a.op(s, []byte{0x0f, 0xc0 | wide(s)}, []int{8, 9, 10}[a.rng.IntN(3)], operand{reg: []int{0, 3, 11, 12}[a.rng.IntN(4)]})
			return
		}
		if a.rng.IntN(2) == 0 {
			a.emit(0xf0)
		}
		a.op(s, []byte{0x0f, 0xc0 | wide(s)}, a.free(), a.atomicRM())
	}},
	{"cmpxchg", func(a *x86Asm) {
		s := a.size()
		rm := a.atomicRM()
		if a.rng.IntN(3) == 0 {
			rm = operand{reg: a.free()}
		}
		if a.rng.IntN(2) == 0 { // of one that is equal
			a.op(64, []byte{0x8b}, 0, rm) // mov rax, rm
		}
		if rm.mem && a.rng.IntN(2) == 0 {
			a.emit(0xf0)
		}
		a.op(s, []byte{0x0f, 0xb0 | wide(s)}, a.free(), rm)
	}},
}
