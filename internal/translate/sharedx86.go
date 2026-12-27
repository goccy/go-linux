package translate

import (
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// x86Code is the part of Shared of x86-64 code, which changes without a
// word: a store changes what every CPU runs next.
//
// The linear pages CPUs run x86-64 code from are enrolled here. No CPU's
// translated code stores into one through its TLB: the store leaves for
// Go, and so it is known. What the CPUs have to follow is a log of pages:
//
//   - A page is enrolled before its code is read (enroll). The other CPUs
//     then drop their write entries of it.
//   - After a store into an enrolled page (wrote) it is enrolled no longer,
//     and the CPUs drop their translations of it.
//
// Both wait until no CPU runs translated code that has not followed the log
// so far. A CPU follows it before it enters translated code (begin); one
// that is in translated code is stopped as an interrupt stops it: its
// pointer to the interrupt word, which every cycle of translated code reads
// through, is made to point to a word that is set. So a store has reached
// every CPU's translations before the instruction after it runs, and a page
// that is read to be translated has no store on its way but those Go or
// kwemu make, which end in wrote.
//
// CPUs that run arm64 code take no part in the waiting: they tell of their
// stores as they return to the kernel (CPU.stored), as kwemu does of its
// own arm64 code's.
type x86Code struct {
	// pages: of a linear page (uint64) that is or was enrolled, how many
	// pages the log had after the last change of that, times two, and one
	// while it is enrolled (uint64). mu is held to change one.
	pages sync.Map
	log   changeLog

	mu   sync.Mutex
	cpus []*CPU

	// others is how many CPUs may hold code only kwemu runs (32-bit
	// programs') decoded, which is not enrolled: while there are any, the
	// CPUs tell of the pages they stored in as they return to the kernel.
	others atomic.Int32
}

// everyPage, in the log: any page may have been stored in.
const everyPage = ^uint64(0)

// stopWord is the interrupt word of a CPU told to leave translated code.
var stopWord uint32 = 1

// changeLog is a log of pages; page g is at pages[g%len(pages)] while g is
// among the last len(pages) (mu).
type changeLog struct {
	gen   atomic.Uint64
	mu    sync.Mutex
	pages []uint64
}

// add appends page, and returns how many the log has then.
func (l *changeLog) add(page uint64) uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	g := l.gen.Load()
	l.pages[g%uint64(len(l.pages))] = page
	l.gen.Store(g + 1)
	return g + 1
}

// since returns the pages added after the first seen, and how many there
// are in all; missed: they are no longer known.
func (l *changeLog) since(seen uint64) (pages []uint64, gen uint64, missed bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	g, n := l.gen.Load(), uint64(len(l.pages))
	if g-seen > n {
		return nil, g, true
	}
	pages = make([]uint64, 0, g-seen)
	for x := seen; x < g; x++ {
		pages = append(pages, l.pages[x%n])
	}
	return pages, g, false
}

// enroll makes lin a page x86-64 code is run from, on every CPU, before c
// reads code of it.
func (c *CPU) enroll(lin uint64) {
	if c.shared != nil {
		c.followed(c.setEnrolled(lin, true))
	}
}

// setEnrolled makes lin enrolled or not, and returns how many pages the log
// had when it became that.
func (c *CPU) setEnrolled(lin uint64, on bool) uint64 {
	s := &c.shared.x86
	bit := uint64(0)
	if on {
		bit = 1
	}
	if v, ok := s.pages.Load(lin); ok && v.(uint64)&1 == bit {
		return v.(uint64) >> 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.pages.Load(lin); ok && v.(uint64)&1 == bit {
		return v.(uint64) >> 1
	}
	// The page first: a CPU that has followed the log so far must not find
	// it enrolled as it was before.
	gen := s.log.gen.Load() + 1
	s.pages.Store(lin, gen<<1|bit)
	c.logged(lin)
	return gen
}

// logged adds page to the log, x86Code.mu held; c itself has nothing to
// follow of it.
func (c *CPU) logged(page uint64) {
	if gen := c.shared.x86.log.add(page); c.seenX86 == gen-1 {
		c.seenX86 = gen
	}
}

// wroteAnywhere follows stores into pages c does not know.
func (c *CPU) wroteAnywhere() {
	if c.shared == nil {
		return
	}
	s := &c.shared.x86
	s.mu.Lock()
	c.logged(everyPage)
	gen := s.log.gen.Load()
	s.mu.Unlock()
	c.followed(gen)
}

// x86CodeIn says whether a CPU may have translations of x86-64 code of page
// lin. The stores c made before are seen by one that enrolls the page after
// this. If false, no CPU still runs translations the page had.
func (c *CPU) x86CodeIn(lin uint64) bool {
	if c.shared == nil {
		p := c.pages[lin]
		return p != nil && p.x86
	}
	c.at.Add(0) // a full barrier
	v, ok := c.shared.x86.pages.Load(lin)
	if ok && v.(uint64)&1 == 0 {
		c.followed(v.(uint64) >> 1)
	}
	return ok && v.(uint64)&1 != 0
}

// wrote follows stores into page lin, made: the translations of its x86-64
// code go, on every CPU.
func (c *CPU) wrote(lin uint64) {
	if !c.x86CodeIn(lin) {
		return
	}
	if c.pages[lin] != nil {
		c.dropPage(lin)
	}
	if c.shared != nil {
		c.followed(c.setEnrolled(lin, false))
	}
}

// followed waits until no other CPU runs translated code without having
// followed the first gen pages of the log.
func (c *CPU) followed(gen uint64) {
	s := &c.shared.x86
	s.mu.Lock()
	cpus := s.cpus // never written in place
	s.mu.Unlock()
	for _, o := range cpus {
		if o == c {
			continue
		}
		for n := 0; ; n++ {
			at := o.at.Load()
			if at == 0 || at > gen {
				break
			}
			o.irqPointer().Store(uint64(uintptr(unsafe.Pointer(&stopWord))))
			if n < 100 {
				runtime.Gosched()
			} else {
				time.Sleep(20 * time.Microsecond) // the host runs something else than o
			}
		}
	}
}

func (c *CPU) irqPointer() *atomic.Uint64 {
	return (*atomic.Uint64)(unsafe.Pointer(&c.st.misc[miscIRQ]))
}

// begin goes before translated code of x86-64 code runs, end after. false:
// it may not run yet, since c had to follow the log first.
func (c *CPU) begin(cpu uint64) bool {
	if !c.x86 || c.shared == nil {
		return true
	}
	log := &c.shared.x86.log
	irq, _ := c.irqWord(cpu)
	c.irqPointer().Store(uint64(irq))
	c.at.Store(c.seenX86 + 1)
	if log.gen.Load() == c.seenX86 {
		return true
	}
	c.at.Store(0)
	c.followX86()
	return false
}

func (c *CPU) end() {
	if c.x86 && c.shared != nil {
		c.at.Store(0)
	}
}

// followX86 follows the log: of each page in it, the translations and the
// write entries go.
func (c *CPU) followX86() {
	pages, gen, missed := c.shared.x86.log.since(c.seenX86)
	c.seenX86 = gen
	if missed {
		for lin, p := range c.pages {
			if p.x86 {
				c.dropPage(lin)
			}
		}
	}
	if missed || slices.Contains(pages, everyPage) {
		c.flushAll() // which has every page looked at again
	}
	hosts := make(map[uint64]bool, len(pages))
	for _, lin := range pages {
		if p := c.pages[lin]; p != nil && p.x86 {
			c.dropPage(lin)
		}
		hosts[uint64(c.base)+lin] = true
	}
	c.dropWritable(hosts)
}

// setUnenrolled says that kwemu ran code that is not enrolled, or (false)
// that it trusts none of it any more, having dropped its TLB.
func (c *CPU) setUnenrolled(on bool) {
	if c.shared == nil || c.unenrolled == on {
		return
	}
	c.unenrolled = on
	if on {
		c.shared.x86.others.Add(1)
	} else {
		c.shared.x86.others.Add(-1)
	}
}

// kwemuFollowed has kwemu run what the caller has prepared, as begin and end
// have translated code run: no page of code changes from the last time c
// followed the log, before which it decoded the instructions, to the end.
// ran is false if one has.
func (c *CPU) kwemuFollowed(cpu uint64, kwemu func() uint32) (ev uint32, ran bool) {
	if !c.begin(cpu) {
		return 0, false
	}
	defer c.end() // also where kwemu does not come back
	return kwemu(), true
}

// whole16 says whether i accesses 16 bytes of memory at once, as other CPUs
// see it, which kwemu does only for its own accesses: CMPXCHG16B, and the
// moves whose address must be aligned.
func (c *CPU) whole16(i *gxInsn) bool {
	if !i.isMem || i.m != gxOF || i.rep || i.repne {
		return false
	}
	if i.op == 0xc7 {
		return !i.vex && i.ext() == 1 && i.w() && !i.size16
	}
	if i.locked || i.reservedVEX() {
		return false // kwemu's to refuse
	}
	switch i.op {
	case 0x28, 0x29, 0x2b: // MOVAPS, MOVAPD, MOVNTPS, MOVNTPD
		return c.shared != nil && !i.l256 && i.pp <= 1
	case 0x6f, 0x7f, 0xe7: // MOVDQA, MOVNTDQ
		return c.shared != nil && !i.l256 && (i.size16 || i.vex && i.pp == 1)
	}
	return false
}

// access16 runs i, one of whole16's, at c.pc with the host's 16-byte
// compare-and-swap. ran is false if it left i to kwemu, for a general
// protection fault; ok is false if i faulted, with the event ev. (kwemu
// must not run it to raise the fault: another CPU may map the page
// meanwhile.)
func (c *CPU) access16(cpu, regs, left uint64, i *gxInsn) (ev uint32, ran, ok bool) {
	va := c.addressX86(i, c.pc)
	if va&15 != 0 || va>>47 != 0 {
		return 0, false, false
	}
	exchange, load := i.op == 0xc7, i.op == 0x28 || i.op == 0x6f
	acc := accWrite
	if load {
		acc = accRead
	}
	lin, w := c.pageOf(cpu, va, acc)
	switch w {
	case walkKwemu:
		return 0, false, false
	case walkFault:
		ev, _ = c.fault(cpu, regs, left, va, acc)
		return ev, true, false
	}
	r, v := &c.st.regs, &c.st.vecs
	p := (*[2]uint64)(unsafe.Pointer(&c.mem[lin+va&0xfff]))
	for {
		old := [2]uint64{atomic.LoadUint64(&p[0]), atomic.LoadUint64(&p[1])}
		now := old
		switch {
		case exchange:
			if old == [2]uint64{r[gxRAX], r[gxRDX]} {
				now = [2]uint64{r[gxRBX], r[gxRCX]}
			}
		case !load:
			now = v.v[i.reg]
		}
		if !cas128(p, old[0], old[1], now[0], now[1]) {
			continue // or old is no value it had
		}
		switch {
		case exchange:
			c.nzcv &^= 1 << nzcvZ
			if old == [2]uint64{r[gxRAX], r[gxRDX]} {
				c.nzcv |= 1 << nzcvZ
			}
			c.st.misc[miscNZCV] = host.flags(c.nzcv)
			r[gxRAX], r[gxRDX] = old[0], old[1]
		case load:
			v.v[i.reg] = old
			if i.vex {
				v.upper[i.reg] = [2]uint64{}
			}
		}
		break
	}
	if !load {
		c.wroteGo(lin)
	}
	c.pc += uint64(i.len)
	return 0, true, true
}

// wroteGo is wrote after stores Go made for the guest, which kwemu does not
// know of either.
func (c *CPU) wroteGo(lin uint64) {
	if c.x86CodeIn(lin) {
		c.wrote(lin)
		if c.written != nil {
			c.written(lin)
		}
	}
	if c.reportsStores() {
		c.stored(lin)
	}
}
