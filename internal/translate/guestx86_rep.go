package translate

import "encoding/binary"

// repeatMost is the most bytes repeatX86 stores at once: more is left for
// the next step, after a look at the budget and the interrupts.
const repeatMost = 64 << 10

// repeatX86 runs REP MOVS or REP STOS i at c.pc, a page at a time, or as
// much of it as a step may do, leaving pc at i then. false: it has done
// nothing, and kwemu runs i: another instruction, one that goes backwards or
// has 32-bit addresses, one that faults or stores into code at once, or that
// copies a number onto a part of itself.
func (c *CPU) repeatX86(cpu uint64, i *gxInsn) bool {
	k := i.op &^ 1
	r := &c.st.regs
	if i.m != gxOne || i.locked || !i.rep && !i.repne || k != 0xa4 && k != 0xaa || i.addr32 || r[gxRFL]&rflagsDF != 0 {
		return false
	}
	if _, pending := c.irqWord(cpu); pending {
		return false // kwemu's to say
	}
	size := uint64(i.byteOr() / 8)
	done := uint64(0)
	for r[gxRCX] != 0 && done < repeatMost {
		dst := r[gxRDI]
		n := pageSize - dst&0xfff
		src := uint64(0)
		if k == 0xa4 {
			src = c.segmentX86(i, r[gxRSI])
			n = min(n, pageSize-src&0xfff)
		}
		count := min(r[gxRCX], n/size)
		n = count * size
		if n == 0 { // an element in two pages
			return done != 0
		}
		to, ok := c.walk(cpu, dst, accWrite)
		if !ok || c.pages[to] != nil {
			return done != 0
		}
		to += dst & 0xfff
		if k == 0xa4 {
			from, ok := c.walk(cpu, src, accRead)
			if !ok {
				return done != 0
			}
			from += src & 0xfff
			if d := to - from; to > from && d < n {
				// Onto what is still to be read: no more than up to that.
				if count = d / size; count == 0 {
					return done != 0
				}
				n = count * size
			}
			copy(c.mem[to:to+n], c.mem[from:from+n])
			r[gxRSI] += n
		} else {
			fill(c.mem[to:to+n], r[gxRAX], size)
		}
		c.wroteGo(to &^ 0xfff)
		r[gxRDI] += n
		r[gxRCX] -= count
		done += n
	}
	if r[gxRCX] == 0 {
		c.pc += uint64(i.len)
	}
	return true
}

// fill sets b to repeated elements of size bytes, the low ones of v.
func fill(b []byte, v, size uint64) {
	var e [8]byte
	binary.LittleEndian.PutUint64(e[:], v)
	n := copy(b, e[:size])
	for n < len(b) {
		n += copy(b[n:], b[:n])
	}
}
