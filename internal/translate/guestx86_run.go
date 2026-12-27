package translate

import (
	"fmt"
	mathbits "math/bits"
	"unsafe"
)

// Running an x86-64 guest's code: RunX86 is kw_x64_run as Run is kw_run,
// with the same loop, blocks, TLB and exits. What is the guest's own is
// here: its registers and flags in the state (guestx86_lower.go says where
// they are), the accesses of its instructions (for the TLB's misses, and
// for the stores kwemu makes), and the code it changes without saying so.
//
// # Changed code
//
// An x86 processor runs code as it is in memory, however it was written.
// Both kwemu, which keeps code decoded, and the translations hold copies of
// it. So every page either has run code from is one of CPU.pages, into
// which translated code has no write entry in its TLB: a store into one
// leaves for Go, which drops the page's translations and has kwemu make
// the store, whose own copies follow it. What kwemu stores is looked at
// before (storesX86), and what the kernel stores it says (CodeWritten). A
// page that becomes one of CPU.pages (again) may have been stored in since
// kwemu last ran code of it: kwemu looks at what it decoded from it again
// (CPU.written).

// struct kw_x64_regs.
const (
	x64RIP     = 128
	x64RFLAGS  = 136
	x64FSBase  = 152
	x64GSBase  = 160
	x64Compat  = 180
	x64MXCSR   = 284
	x64YMM     = 448
	x64Shadow  = 960
	x64RegsLen = 992
)

// RFLAGS's bits.
const (
	rflagsCF = 1 << 0
	rflagsPF = 1 << 2
	rflagsAF = 1 << 4
	rflagsZF = 1 << 6
	rflagsSF = 1 << 7
	rflagsTF = 1 << 8
	rflagsDF = 1 << 10
	rflagsOF = 1 << 11
	rflagsRF = 1 << 16
	rflagsAC = 1 << 18

	rflagsArith = rflagsCF | rflagsPF | rflagsAF | rflagsZF | rflagsSF | rflagsOF
)

// RunX86 is kw_x64_run(cpu, regs), as Run is kw_run: kwemu runs
// kw_x64_run of kwemu.
func (c *CPU) RunX86(mem []byte, cpu, regs uint64, kwemu func() uint32, yield func()) uint32 {
	c.enter(mem, true)
	if regs+x64RegsLen > uint64(len(mem)) || regs&31 != 0 {
		panic(fmt.Sprintf("translate: struct kw_x64_regs at %#x is outside the memory", regs))
	}
	left := c.le64(cpu + cpuBudget)
	if left == 0 {
		return c.event(cpu, evBudget, left)
	}
	if c.compatX86(regs) {
		return c.kwemuRest(cpu, &left, kwemu)
	}
	irq, pending := c.irqWord(cpu)
	if pending {
		return c.event(cpu, evInterrupt, left)
	}
	c.irqPointer().Store(uint64(irq))
	c.st.misc[miscVRegs] = uint64(uintptr(unsafe.Pointer(&c.st.vecs.v)))
	c.loadRegs(regs)
	ev := c.loop(cpu, regs, left, kwemu, yield)
	if c.reportsStores() {
		c.Stores()
	}
	return ev
}

// compatX86 says whether the guest runs 32-bit code, which kwemu runs by
// itself.
func (c *CPU) compatX86(regs uint64) bool { return c.le32(regs+x64Compat) != 0 }

// untranslatedX86 says whether the guest's 64-bit code is in a mode that
// translated code does not follow: single steps, the instruction after a
// load of SS, and alignment faults.
func (c *CPU) untranslatedX86(regs uint64) bool {
	return c.steppedX86(regs) || c.st.regs[gxRFL]&rflagsAC != 0
}

// steppedX86 says whether kwemu has something to do after the guest's next
// instruction: a single step's trap, or the end of a load of SS's shadow.
func (c *CPU) steppedX86(regs uint64) bool {
	return c.st.regs[gxRFL]&rflagsTF != 0 || c.le64(regs+x64Shadow) != 0
}

// kwemuRest has kwemu run the budget left, and returns its event. What it
// stored in is not known: every page of code is looked at again, on the
// other CPUs too, which see what a 32-bit program changes of code they run
// (in memory it shares with a 64-bit one) no sooner.
func (c *CPU) kwemuRest(cpu uint64, left *uint64, kwemu func() uint32) uint32 {
	c.setUnenrolled(true)
	c.put64(cpu+cpuBudget, *left)
	ev := kwemu()
	now := c.le64(cpu + cpuBudget)
	c.stats.Kwemu += int(*left - now)
	*left = now
	c.flushAll()
	c.wroteAnywhere()
	return ev
}

// loadRegsX86 is loadRegs of struct kw_x64_regs.
func (c *CPU) loadRegsX86(regs uint64) {
	copy(bytesOf(&c.st.regs), c.mem[regs:regs+16*8])
	c.pc = c.le64(regs + x64RIP)
	c.st.regs[gxFSB] = c.le64(regs + x64FSBase)
	c.st.regs[gxGSB] = c.le64(regs + x64GSBase)
	f := c.le64(regs + x64RFLAGS)
	// The bits that are no arithmetic flag; RF only to the next
	// instruction, which any that runs is.
	c.st.regs[gxRFL] = f &^ (rflagsArith | rflagsRF)
	c.nzcv, c.st.regs[gxRes], c.st.regs[gxArg] = canonicalFlags(f)
	c.st.misc[miscNZCV] = host.flags(c.nzcv)
	c.loadVecsX86(regs)
}

// MXCSR's bits.
const (
	mxcsrDAZ   = 1 << 6
	mxcsrMasks = 0x3f << 7
	mxcsrRC    = 13
	mxcsrFTZ   = 1 << 15
)

// loadVecsX86 loads the vector registers and MXCSR: its rounding into
// FPCR, and what it asks of the arithmetic beyond that into gxFPM.
func (c *CPU) loadVecsX86(regs uint64) {
	v := &c.st.vecs
	ymm := (*[16][2][2]uint64)(unsafe.Pointer(&c.mem[regs+x64YMM]))
	for r := range ymm {
		v.v[r], v.upper[r] = ymm[r][0], ymm[r][1]
	}
	m := c.le32(regs + x64MXCSR)
	c.st.regs[gxFPM] = uint64(m&(mxcsrDAZ|mxcsrFTZ) | ^m&mxcsrMasks)
	rc := m >> mxcsrRC & 3
	*v.fpcr() = (rc>>1 | rc<<1&2) << 22 // down is 1 of x86's and 2 of arm64's, up the other
	*v.fpsr() = 0
}

// fpcr and fpsr are where the exit and FP stubs have FPCR and FPSR.
func (v *gxVecs) fpcr() *uint32 { return (*uint32)(unsafe.Pointer(&v.fp[len(v.fp)-regsV+regsFPCR])) }
func (v *gxVecs) fpsr() *uint32 { return (*uint32)(unsafe.Pointer(&v.fp[len(v.fp)-regsV+regsFPSR])) }

// storeVecsX86 is the other way: MXCSR gains the flags of FPSR.
func (c *CPU) storeVecsX86(regs uint64) {
	v := &c.st.vecs
	ymm := (*[16][2][2]uint64)(unsafe.Pointer(&c.mem[regs+x64YMM]))
	for r := range ymm {
		ymm[r][0], ymm[r][1] = v.v[r], v.upper[r]
	}
	// IOC, DZC, OFC, UFC, IXC are bits 0-4; IE, ZE, OE, UE, PE 0 and 2-5.
	if f := *v.fpsr(); f&0x1f != 0 {
		c.put32(regs+x64MXCSR, c.le32(regs+x64MXCSR)|f&1|f&0x1e<<1)
	}
}

func (c *CPU) storeRegsX86(regs uint64) {
	copy(c.mem[regs:regs+16*8], bytesOf(&c.st.regs))
	c.storeVecsX86(regs)
	c.put64(regs+x64RIP, c.pc)
	c.put64(regs+x64FSBase, c.st.regs[gxFSB])
	c.put64(regs+x64GSBase, c.st.regs[gxGSB])
	c.put64(regs+x64RFLAGS, c.st.regs[gxRFL]|arithFlags(gxFlags{}, c.nzcv, c.st.regs[gxRes], c.st.regs[gxArg]))
}

func flagIf(b bool, f uint64) uint64 {
	if b {
		return f
	}
	return 0
}

// canonicalFlags is the canonical form (guestx86_lower.go) of the
// arithmetic flags of rflags.
func canonicalFlags(rflags uint64) (nzcv, res, arg uint64) {
	nzcv = flagIf(rflags&rflagsSF != 0, 1<<31) | flagIf(rflags&rflagsZF != 0, 1<<nzcvZ) |
		flagIf(rflags&rflagsCF == 0, 1<<nzcvC) | flagIf(rflags&rflagsOF != 0, 1<<nzcvV)
	res = flagIf(rflags&rflagsPF == 0, 1) // one bit set: odd
	return nzcv, res, res ^ rflags&rflagsAF
}

// arithFlags are RFLAGS's arithmetic flags in form f: what flagsTo's code
// computes.
func arithFlags(f gxFlags, nzcv, res, arg uint64) uint64 {
	n, z, c, v := nzcv>>31&1 != 0, nzcv>>nzcvZ&1 != 0, nzcv>>nzcvC&1 != 0, nzcv>>nzcvV&1 != 0
	af := (res^arg)&rflagsAF != 0
	cf := !c
	switch f.kind {
	case gxCanonical:
	case gxAdd:
		cf = c
	case gxLogic, gxLogicC0:
		cf, af = false, false
	case gxInc:
		cf, af = arg&1 != 0, (res^(res-1))&rflagsAF != 0
	case gxDec:
		cf, af = arg&1 != 0, (res^(res+1))&rflagsAF != 0
	default:
		sign := func(x uint64) bool { return x>>(f.size-1)&1 != 0 }
		n, z, af, v = sign(res), res<<(64-f.size) == 0, false, false
		cf = arg>>(f.count-1)&1 != 0
		if f.kind == gxShl {
			cf = arg>>(f.size-f.count)&1 != 0
		}
		if f.count == 1 {
			switch f.kind {
			case gxShl, gxShrd:
				v = sign(arg) != sign(res)
			case gxShr:
				v = sign(arg)
			}
		}
	}
	return flagIf(n, rflagsSF) | flagIf(z, rflagsZF) | flagIf(cf, rflagsCF) | flagIf(v, rflagsOF) |
		flagIf(mathbits.OnesCount8(uint8(res))&1 == 0, rflagsPF) | flagIf(af, rflagsAF)
}

// atInsnX86 is what the state is at an exit at instruction k of block b:
// it returns its pc, and makes the flags canonical.
func (c *CPU) atInsnX86(b *block, k int) uint64 {
	marks := b.sites + uint32(b.nsites)
	m := c.chunks[b.addr/arenaChunk].sites[marks+uint32(k)]
	if f := gxMarkFlags(m); f.kind != gxCanonical {
		r := &c.st.regs
		c.nzcv, r[gxRes], r[gxArg] = canonicalFlags(arithFlags(f, c.nzcv, r[gxRes], r[gxArg]))
		c.st.misc[miscNZCV] = host.flags(c.nzcv)
	}
	return b.pc()&^0xfff | gxMarkOffset(m)
}

// decodeAt decodes the instruction at pc, which may go on in the next
// page.
func (c *CPU) decodeAt(cpu, pc uint64) (gxInsn, bool) {
	lin, ok := c.fetchPage(cpu, pc)
	if !ok {
		return gxInsn{}, false
	}
	code := c.mem[lin+pc&0xfff : lin+pageSize]
	if len(code) < gxMaxLen {
		if next, ok := c.fetchPage(cpu, pc+pageSize); ok {
			code = append(append(make([]byte, 0, 2*gxMaxLen), code...), c.mem[next:next+gxMaxLen]...)
		}
	}
	return decodeGX(code)
}

// coldX86 is cold of x86 code: up to an instruction that may go elsewhere
// than to the next, in stretches that end before each that may store.
func (c *CPU) coldX86(cpu, regs uint64, left *uint64, kwemu func() uint32) (uint32, bool) {
	pc, n := c.pc, 0
	var first gxInsn // of the n
	for range maxBlock {
		i, ok := c.decodeAt(cpu, pc)
		if ok && n > 0 && (i.mayStore() || c.whole16(&i)) {
			if ev, ok := c.kwemuRunX86(cpu, regs, left, kwemu, n, &first); !ok || c.pc != pc {
				return ev, ok
			}
			n = 0
			i, ok = c.decodeAt(cpu, pc) // which the stretch may have written
		}
		if ok && n == 0 {
			if ev, ran, ok := c.goX86(cpu, regs, left, &i); ran {
				if !ok || *left == 0 {
					return ev, ok
				}
				pc = c.pc
				continue
			}
		}
		if n == 0 {
			first = i
		}
		n++
		if !ok {
			break // kwemu's to raise
		}
		c.keepCodeX86(cpu, pc, i.len)
		if i.leaves() {
			break
		}
		pc += uint64(i.len)
	}
	return c.kwemuRunX86(cpu, regs, left, kwemu, n, &first)
}

// keepCodeX86 makes the page (or pages) of the instruction of n bytes at
// pc, which kwemu is about to run, ones of c.pages.
func (c *CPU) keepCodeX86(cpu, pc uint64, n int) {
	for _, at := range []uint64{pc, pc + uint64(n) - 1} {
		if lin, ok := c.fetchPage(cpu, at); ok {
			c.keepX86(at>>12, lin)
		}
		if pc>>12 == (pc+uint64(n)-1)>>12 {
			return
		}
	}
}

// keepX86 makes lin, mapped at vpn, one of c.pages, of x86-64 code: a record of arm64 code
// it had is of a program that has gone, or runs beside.
func (c *CPU) keepX86(vpn, lin uint64) {
	p := c.pages[lin]
	if p != nil && !p.x86 {
		c.dropPage(lin)
		p = nil
	}
	if p == nil {
		c.keepPage(vpn, lin)
	}
}

// CodeWritten follows kw_x64_code_written: the kernel wrote the n bytes at
// the linear address lin.
func (c *CPU) CodeWritten(lin, n uint64) {
	if n == 0 {
		return
	}
	for page := lin &^ 0xfff; page <= lin+n-1; page += pageSize {
		c.wrote(page)
	}
}

// leaves says whether the instruction after i may be another than the next
// one.
func (i *gxInsn) leaves() bool {
	op := i.op
	switch i.m {
	case gxOne:
		switch {
		case op >= 0x70 && op <= 0x7f, op == 0xc2, op == 0xc3, op >= 0xca && op <= 0xcf, op >= 0xe0 && op <= 0xe3,
			op >= 0xe8 && op <= 0xeb, op == 0xf1, op == 0xf4:
			return true
		case op == 0xff:
			return i.ext() >= 2 && i.ext() <= 5
		case op == 0xc7:
			return i.ext() == 7
		}
	case gxOF:
		return op >= 0x80 && op <= 0x8f || op == 0x05 || op == 0x0b || op == 0x34 || op == 0x35
	}
	return false
}

// gxAccess is an access of memory.
type gxAccess struct {
	va, size    uint64
	read, write bool
}

// addressX86 is the address of i's memory operand, i at pc.
func (c *CPU) addressX86(i *gxInsn, pc uint64) uint64 {
	va := uint64(i.disp)
	if i.ripRel {
		va += pc + uint64(i.len)
	} else {
		if i.base != gxNone {
			va += c.st.regs[i.base]
		}
		if i.index != gxNone {
			va += c.st.regs[i.index] << i.scale
		}
	}
	return c.segmentX86(i, va)
}

// segmentX86 is the address of offset va in i's segment.
func (c *CPU) segmentX86(i *gxInsn, va uint64) uint64 {
	if i.addr32 {
		va = uint64(uint32(va))
	}
	if i.seg != gxNoSegment {
		va += c.st.regs[i.segBase()]
	}
	return va
}

// accessesX86 are the accesses of instruction i at c.pc, one the lowering
// takes (guestx86_lower.go).
func (c *CPU) accessesX86(i *gxInsn) []gxAccess {
	var as []gxAccess
	add := func(va, size uint64, read, write bool) {
		as = append(as, gxAccess{va: va, size: size, read: read, write: write})
	}
	if i.isMem {
		if size, read, write := i.operandAccess(); size != 0 {
			va := c.addressX86(i, c.pc)
			if i.bitString() {
				va += uint64(sext(c.st.regs[i.reg], uint(size)) >> mathbits.TrailingZeros32(size) * int64(size/8))
			}
			add(va, uint64(size/8), read, write)
		}
	}
	if i.m != gxOne {
		return as
	}
	r := &c.st.regs
	sp, op := r[gxRSP], i.op
	switch {
	case i.pushes():
		add(sp-8, 8, false, true)
	case op >= 0x58 && op <= 0x5f, op == 0x8f, op == 0xc2, op == 0xc3:
		add(sp, 8, true, false)
	case op == 0xc9:
		add(r[gxRBP], 8, true, false)
	case op >= 0xa0 && op <= 0xa3:
		add(c.segmentX86(i, uint64(i.imm)), uint64(i.byteOr()/8), op&2 == 0, op&2 != 0)
	case op >= 0xa4 && op <= 0xa7, op >= 0xaa && op <= 0xaf:
		n := uint64(i.byteOr() / 8)
		if k := op &^ 1; k == 0xa4 || k == 0xa6 || k == 0xac {
			add(c.segmentX86(i, r[gxRSI]), n, true, false)
		}
		if k := op &^ 1; k != 0xac {
			store := k == 0xa4 || k == 0xaa
			add(r[gxRDI], n, !store, store)
		}
	}
	return as
}

// bitString says whether i is BT, BTS, BTR or BTC of a bit a register
// names, which may be beyond the operand.
func (i *gxInsn) bitString() bool {
	return i.m == gxOF && (i.op == 0xa3 || i.op == 0xab || i.op == 0xb3 || i.op == 0xbb)
}

// pushes says whether i stores eight bytes below RSP.
func (i *gxInsn) pushes() bool {
	op := i.op
	return i.m == gxOne && (op >= 0x50 && op <= 0x57 || op == 0x68 || op == 0x6a || op == 0xe8 || op == 0xff && (i.ext() == 2 || i.ext() == 6))
}

// operandAccess is the size in bits of i's memory operand and how i, an
// instruction the lowering takes, accesses it; a size of 0: not at all.
func (i *gxInsn) operandAccess() (size uint32, read, write bool) {
	if v, ok := i.integer(); ok {
		return v.size, v.read, v.write
	}
	if v, ok := i.vector(); ok {
		return v.access(i)
	}
	op := i.op
	if i.m == gxOF {
		size = i.size()
		switch {
		case op >= 0x40 && op <= 0x4f, op == 0xaf, op == 0xbc, op == 0xbd:
			return size, true, false
		case op >= 0x90 && op <= 0x9f:
			return 8, false, true
		case op == 0xa4, op == 0xac:
			return size, true, true
		case op == 0xba:
			return size, true, i.ext() != 4
		case op == 0xb6, op == 0xbe:
			return 8, true, false
		case op == 0xb7, op == 0xbf:
			return 16, true, false
		}
		return 0, false, false
	}
	size = i.byteOr()
	switch {
	case op < 0x40:
		return size, true, op&2 == 0 && op>>3 != aluKindCmp
	case op == 0x63:
		return 32, true, false
	case op == 0x69, op == 0x6b:
		return i.size(), true, false
	case op >= 0x80 && op <= 0x83:
		return size, true, i.ext() != aluKindCmp
	case op == 0x84, op == 0x85, op == 0x8a, op == 0x8b:
		return size, true, false
	case op == 0x88, op == 0x89, op == 0xc6, op == 0xc7:
		return size, false, true
	case op == 0xc0, op == 0xc1, op >= 0xd0 && op <= 0xd3:
		return size, true, true
	case op == 0xf6, op == 0xf7:
		return size, true, i.ext() == 2 || i.ext() == 3
	case op == 0xfe, op == 0xff:
		if i.ext() >= 2 {
			return 64, true, false
		}
		return size, true, true
	}
	return 0, false, false
}

// fillX86 is fill of the x86 instruction at pc: the entries of all its
// accesses.
func (c *CPU) fillX86(cpu uint64) bool {
	i, ok := c.decodeAt(cpu, c.pc)
	if !ok {
		return false
	}
	as := c.accessesX86(&i)
	for _, a := range as {
		if a.va&0xfff+a.size > pageSize {
			return false
		}
		acc := accRead
		if a.write {
			acc = accWrite
		}
		page, ok := c.walk(cpu, a.va, acc)
		if !ok {
			return false
		}
		if a.write {
			if c.pages[page] != nil {
				c.dropPage(page) // as in fill
				return false
			}
			if c.x86CodeIn(page) { // another CPU's
				return false
			}
			c.setTLB(a.va>>12, uint64(c.base)+page, true)
		}
		if a.read {
			c.setTLB(a.va>>12, uint64(c.base)+page, false)
		}
	}
	return len(as) != 0
}

// mayStore says whether kwemu may write memory as it runs i: whether
// storesX86 has a range for it.
func (i *gxInsn) mayStore() bool {
	switch {
	case i.x87():
		return i.x87Stores()
	case i.isMem && !i.onlyLoads(), i.pushes():
		return true
	case i.m == gxOne:
		switch i.op &^ 1 {
		case 0xa4, 0xaa, 0x6c: // MOVS, STOS, INS
			return true
		}
		// PUSHF, ENTER; MOV moffs, rAX; CALL far
		return i.op == 0x9c || i.op == 0xc8 || i.op == 0xa2 || i.op == 0xa3
	case i.m == gxOF:
		return i.op == 0xa0 || i.op == 0xa8 || i.op == 0xf7 // PUSH FS, GS; MASKMOVQ, MASKMOVDQU
	}
	return false
}

// onlyLoads says whether i is known to write nothing to its memory
// operand.
func (i *gxInsn) onlyLoads() bool {
	op := i.op
	if i.x87() {
		return !i.x87Stores()
	}
	if v, ok := i.integer(); ok {
		return !v.write
	}
	if v, ok := i.vector(); ok {
		_, _, write := v.access(i)
		return !write
	}
	if i.vex || i.m != gxOne && i.m != gxOF {
		return false
	}
	if i.m == gxOF {
		return op >= 0x18 && op <= 0x1f || op == 0x0d || op == 0xa3 || op == 0xb8 || op == 0x10 && !i.vex || op == 0x28 || op == 0x6f ||
			op >= 0x40 && op <= 0x4f || op == 0xaf || op == 0xb6 || op == 0xb7 || op >= 0xbc && op <= 0xbf
	}
	size, _, write := i.operandAccess()
	return size != 0 && !write || op == 0x8d
}

// storesX86 are the ranges of addresses instruction i at c.pc may write as
// kwemu runs it, from the current registers.
func (c *CPU) storesX86(i *gxInsn) []gxAccess {
	var as []gxAccess
	add := func(va, size uint64) { as = append(as, gxAccess{va: va, size: size}) }
	r := &c.st.regs
	if i.isMem && !i.onlyLoads() {
		va, size := c.addressX86(i, c.pc), uint64(64)
		if i.m == gxOF {
			switch i.op {
			case 0xab, 0xb3, 0xbb: // BTS, BTR, BTC: the bit's number reaches beyond the operand
				va += uint64(sext(r[i.reg], uint(i.size())) >> 3)
				va -= 8
			case 0xae, 0xc7: // FXSAVE, XSAVE, XSAVEC
				size = pageSize
			}
		}
		if i.m == gxOne && i.op == 0xdd { // FNSAVE
			size = 128
		}
		add(va, size)
	}
	if i.pushes() {
		add(r[gxRSP]-8, 8)
	}
	switch i.m {
	case gxOne:
		switch op := i.op; {
		case op&^1 == 0xa4, op&^1 == 0xaa, op&^1 == 0x6c:
			// One call of kwemu's does no more than this of a repeated one.
			const most = 128 << 10
			n := uint64(8)
			if i.rep || i.repne {
				count := r[gxRCX]
				if i.addr32 {
					count = uint64(uint32(count))
				}
				n = min(count, most) * 8
				n = min(n, most)
			}
			va := r[gxRDI]
			if i.addr32 {
				va = uint64(uint32(va))
			}
			if r[gxRFL]&rflagsDF != 0 {
				va -= n
			}
			add(va, n+8)
		case op == 0x9c, op == 0xff && i.ext() == 3:
			add(r[gxRSP]-16, 16)
		case op == 0xc8:
			add(r[gxRSP]-512, 512)
		case op == 0xa2, op == 0xa3:
			add(c.segmentX86(i, uint64(i.imm)), 8)
		}
	case gxOF:
		switch i.op {
		case 0xa0, 0xa8:
			add(r[gxRSP]-8, 8)
		case 0xf7:
			add(c.segmentX86(i, r[gxRDI]), 16)
		}
	}
	return as
}

// kwemuRunX86 is kwemuRun of n instructions, the first of which is i.
func (c *CPU) kwemuRunX86(cpu, regs uint64, left *uint64, kwemu func() uint32, n int, i *gxInsn) (uint32, bool) {
	var stored [2]uint64
	return c.kwemuRunStoring(cpu, regs, left, kwemu, n, c.invalidateStoreTargetX86(cpu, i, stored[:0]))
}

// invalidateStoreTargetX86 is invalidateStoreTarget of the x86 instruction
// i, which is at pc.
func (c *CPU) invalidateStoreTargetX86(cpu uint64, i *gxInsn, stored []uint64) []uint64 {
	if !i.mayStore() {
		return stored
	}
	for _, a := range c.storesX86(i) {
		for va, n := a.va&^0xfff, (a.va&0xfff+a.size+pageSize-1)/pageSize; n > 0; va, n = va+pageSize, n-1 {
			if page, ok := c.walk(cpu, va, accWrite); ok {
				stored = c.target(page, stored)
			} else if va == a.va&^0xfff && c.shared != nil {
				// kwemu raises the fault, or stores through an entry of its
				// TLB that is about to be flushed.
				stored = append(stored, everyPage)
			}
		}
	}
	return stored
}

// x87After is how many instructions kwemu runs from c.pc, where i is, at
// once: with an x87 one, the others right after it, up to one that may
// store. The lowering takes none of them, and they come in groups.
func (c *CPU) x87After(cpu uint64, i *gxInsn) int {
	n, pc, next := 1, c.pc, *i
	for next.x87() && n < maxBlock {
		pc += uint64(next.len)
		var ok bool
		if next, ok = c.decodeAt(cpu, pc); !ok || !next.x87() || next.mayStore() {
			break
		}
		c.keepCodeX86(cpu, pc, next.len)
		n++
	}
	return n
}

// x87 says whether i is an instruction of the x87 FPU's.
func (i *gxInsn) x87() bool { return i.m == gxOne && i.op&^7 == 0xd8 }

// x87Stores says whether i, an x87 instruction, writes memory.
func (i *gxInsn) x87Stores() bool {
	if !i.isMem {
		return false
	}
	switch i.op {
	case 0xd9: // FST, FSTP; FNSTENV, FNSTCW
		return i.ext()&3 >= 2
	case 0xdb: // FISTTP, FIST, FISTP; FSTP of 80 bits
		return i.ext() >= 1 && i.ext() <= 3 || i.ext() == 7
	case 0xdd, 0xdf: // FISTTP, FST, FSTP; FNSAVE, FNSTSW; FBSTP, FISTP
		return i.ext() >= 1 && i.ext() <= 3 || i.ext() >= 6
	}
	return false
}

// goX86 has Go run instruction i at pc, if it is one Go runs rather than
// kwemu: a repeated one, in large steps, and those of 16 bytes at once.
// ran says whether it did; ok is false when that ended the run with the
// event ev.
func (c *CPU) goX86(cpu, regs uint64, left *uint64, i *gxInsn) (ev uint32, ran, ok bool) {
	if *left == 0 || c.steppedX86(regs) {
		return 0, false, false
	}
	if c.whole16(i) {
		if ev, ran, ok = c.access16(cpu, regs, *left, i); !ok {
			return ev, ran, false
		}
	} else if c.untranslatedX86(regs) || !c.repeatX86(cpu, i) {
		return 0, false, false
	}
	*left--
	c.stats.Native++
	c.put64(cpu+cpuICount, c.le64(cpu+cpuICount)+1)
	return 0, true, true
}
