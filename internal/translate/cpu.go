// Package translate runs the guest's aarch64 and x86-64 code on an arm64
// or amd64 host by translating it into host code (translate.go for arm64,
// x86translate.go for x86-64; x86-64 code is first lowered to instructions
// those take, guestx86_lower.go), in place of kwemu's interpreter, under
// kwemu's contract (unkernel's include/kw_emu.h): CPU.Run is kw_run,
// CPU.RunX86 is kw_x64_run, and the flush hooks follow kw_set_pgd, kw_flush_tlb_all and
// kw_flush_tlb_range. What it does not translate, kwemu runs, one
// instruction at a time.
package translate

import (
	"encoding/binary"
	"fmt"
	"hash/maphash"
	mathbits "math/bits"
	"slices"
	"sort"
	"sync/atomic"
	"unsafe"
)

// struct kw_cpu (the public fields) and struct kw_regs.
const (
	cpuPhysBase = 0
	cpuPGD      = 8
	cpuIRQ      = 16
	cpuBudget   = 24
	cpuICount   = 32
	cpuEvKind   = 40
	cpuEvAccess = 44
	cpuEvAddr   = 48
	cpuEvInsn   = 56

	regsSP    = 248
	regsPC    = 256
	regsNZCV  = 264
	regsTPIDR = 280
	regsV     = 288
	regsFPCR  = 268
	regsFPSR  = 272
)

// Event kinds (enum kw_event_kind).
const (
	evBudget    = 0
	evSyscall   = 1
	evFault     = 2
	evInterrupt = 6
)

// maxRun is the most instructions translated code runs before it
// returns to Go, so that the goroutine reaches Go code (preemption,
// yield) regularly.
const maxRun = 1 << 16

// CPU is one guest CPU of a kernel. It is not safe for concurrent use:
// the kernel calls a CPU from one task at a time. A guest with several
// CPUs has one each, made by a Shared (shared.go).
type CPU struct {
	st    *state
	arena *arena
	// features: the guest's optional features (ISAAES ...) kwemu was seen
	// to run an instruction of (kwemuRun), which are enabled: their
	// instructions alone of theirs are translated. kwemu, which the
	// kernel told which are (kw_set_isa: kw.isa= on its command line),
	// runs an instruction of each first, as it runs all code without a
	// translation, or raises it as illegal.
	features uint64
	// shared is what this CPU's translator shares with the other CPUs'
	// (nil: the guest has this CPU only), and seen how many of its
	// changed pages it has dropped the translations of.
	shared *Shared
	seen   uint64
	// Of x86-64 code (sharedx86.go): seenX86 is how much of the log of its
	// pages this CPU has followed, and at that plus one while it runs
	// translated code, 0 outside, for the others to wait for. unenrolled:
	// it counts in x86Code.others.
	seenX86    uint64
	at         atomic.Uint64
	unenrolled bool
	// x86: the guest code Run last ran, and the TLB and the jump cache are
	// of, was an x86-64 guest's (RunX86).
	x86 bool
	// written, unless nil, is told of pages that may have been stored in
	// outside kwemu (OnStores).
	written func(page uint64)
	// resv is what the load-exclusive that opened the monitor read, which
	// a store-exclusive compares with on several CPUs (exclusiveGo).
	resv [2]uint64
	// filled: the TLB sets setTLB wrote since the TLB was last emptied
	// (up to maxFilled, past which FlushAll clears every set), so that
	// FlushAll, which a guest does at every switch of address space,
	// costs what was filled rather than the table's size.
	filled []uint16
	// writable: of filled, the sets setTLB wrote a write half of since
	// Stores last emptied those (kept with stored only), so that Stores,
	// which runs at every return to the kernel, looks at no others.
	writable []uint16

	// mem is the kernel's memory as of the current Run.
	mem  []byte
	base uintptr

	blocks []block
	// freeBlocks: records whose slots may serve again: dropped records
	// without code, which no exit names (blockAt finds only records with
	// code), and the records of a chunk emptied (evict).
	freeBlocks []uint32
	// chunks: what each chunk of the arena holds (chunks.go).
	chunks []chunkMeta
	// budget: the bytes the translations may use, code and records
	// (used); past it the oldest chunks go (makeRoom).
	budget int
	// farLinked: the slots of links to another page than their block's
	// that are linked now, as far as Go has taken the unlinked stub's
	// notes (state.linked; drainLinked): unlinkPages undoes them.
	farLinked []uint32
	// metered: the metered translation of a block (meteredOf), by the
	// block's record; it goes when the block does (forget).
	metered map[uint32]uint32
	byPC    pcTable // the block of each pc
	// pages: the pages that hold translated code, by linear address.
	pages map[uint64]*codePage
	// vpages: the blocks of each virtual page number (those in byPC).
	vpages map[uint64][]uint32
	// kept: the translations of code a virtual page held before (retire).
	kept map[uint64][]keptCode
	// fetch remembers exec walks that found their page, between flushes
	// (flushes counts them).
	fetch   [fetchEntries]fetchWalk
	flushes uint64
	// gen counts flushes: a block of an older generation is checked
	// again (its page's content) before it runs. It starts at 1:
	// FlushRange marks the blocks it touches with 0.
	gen uint64

	pc, nzcv uint64

	stats Stats
}

// Stats counts what the CPU did.
type Stats struct {
	Translated  int // blocks translated
	GuestInsns  int // guest instructions in them
	CodeBytes   int // host code they took
	Refused     int // translations verify refused (a fault of the translator)
	Native      int // instructions retired by translated code
	Kwemu       int // instructions kwemu ran
	Misses      int // TLB misses
	Revalidated int // blocks checked again after a flush
	Revived     int // blocks kept from the same code before (retire)
	Dropped     int // pages whose translations a store dropped
	Resets      int // arena resets
	Evictions   int // chunks emptied to make room
	FlushAlls   int // FlushAll calls
	FlushRanges int // FlushRange calls
	Lookups     int // returns to Go to find a block
	JumpMisses  int // of them, to a valid block the jump cache lacked
}

// Add adds the counts of o, another CPU's, to s.
func (s *Stats) Add(o Stats) {
	s.Translated += o.Translated
	s.GuestInsns += o.GuestInsns
	s.CodeBytes += o.CodeBytes
	s.Refused += o.Refused
	s.Native += o.Native
	s.Kwemu += o.Kwemu
	s.Misses += o.Misses
	s.Revalidated += o.Revalidated
	s.Revived += o.Revived
	s.Dropped += o.Dropped
	s.Resets += o.Resets
	s.Evictions += o.Evictions
	s.FlushAlls += o.FlushAlls
	s.FlushRanges += o.FlushRanges
	s.Lookups += o.Lookups
	s.JumpMisses += o.JumpMisses
}

// codePage is a page that holds translated code: the pcs of the blocks
// translated from it, and a hash of its content as they were translated,
// against which the page is checked (once per flush generation) before
// its blocks run again after a flush. The hash is keyed with a seed of
// this process the guest cannot know; a guest that still made two
// contents collide would only run its old code, which verify proved as
// safe as any.
type codePage struct {
	ids     []uint32 // the blocks of its code, and of code that goes on in it (block.next)
	hash    uint64
	checked uint64 // the flush (CPU.flushes) it was last found the same after
	x86     bool   // the code run from it is x86-64 code
}

// pageSeed keys the hashes of code pages.
var pageSeed = maphash.MakeSeed()

const fetchEntries = 1024

type fetchWalk struct {
	vpn, lin, flushes uint64
}

// block is the record of the translation of the code at pc. Records
// hold no pointer and live in one slice (CPU.blocks), so that many of
// them cost little memory and nothing to the garbage collector.
type block struct {
	pc   uint64
	gen  uint64 // the flush generation it was checked in; dead: dropped
	addr uint32 // byte offset of its code in the arena
	page uint32 // linear page number of the code it translates
	// next is the linear page number of the code that follows, if the
	// block's last instruction (x86-64's) goes on there; else 0. The block
	// is of the ids of both pages, and holds only while the virtual page
	// after its own maps that one.
	next   uint32
	sites  uint32 // its accesses: CPU.sites[sites : sites+nsites]
	n      uint8  // guest instructions; 0: kwemu runs the first
	nsites uint8
	// metered: the metered translation (translateMetered) of the block
	// CPU.metered names it for, which runs only right after that block
	// was looked up and goes with it.
	metered bool
}

// chunkMeta is what a chunk of the arena holds.
type chunkMeta struct {
	// blocks: offset << 32 | record of each block placed in the chunk
	// since it was last emptied, in the order of their offsets (a block
	// dropped since stays here, with its record: a link a kernel's missed
	// flush left may still reach its code). Their records are given back
	// when the chunk is emptied (evict).
	blocks []uint64
	// sites: the blocks' accesses: position (isa.unit) << 8 |
	// instruction index (block.sites indexes them); after an x86-64 block's
	// come the marks (gxMark) of its instructions.
	sites []uint32
	// nlinks: the chunk's link slots taken (state.links, from
	// k*slotsPerChunk on).
	nlinks int
	// far says which of its slots are of links to another page than
	// their block's (a bit a slot).
	far []uint64
}

// New returns a CPU whose translations may use codeMemory bytes (code,
// block records, link slots and tables; DefaultCodeMemory if 0, rounded
// to chunks, between minChunks and maxChunks of them), or an error where
// translated code cannot run.
func New(codeMemory int64) (*CPU, error) {
	chunks := chunksFor(codeMemory)
	a, err := newArena(chunks)
	if err != nil {
		return nil, err
	}
	st, err := a.newState()
	if err != nil {
		a.release() //nolint:errcheck // the error above is the one to report
		return nil, err
	}
	c := &CPU{st: st, arena: a, pages: map[uint64]*codePage{}, vpages: map[uint64][]uint32{}, kept: map[uint64][]keptCode{}, metered: map[uint32]uint32{}, flushes: 1, gen: 1}
	c.chunks = make([]chunkMeta, chunks)
	c.budget = chunks * arenaChunk
	c.st.clearTLB()
	c.st.clearPageCaches()
	c.st.clearJump()
	c.st.misc[miscMXCSRSave] = mxcsrMasked
	return c, nil
}

// Close gives back the memory of the translated code and of the state.
// The CPU must not run again; its counters stay.
func (c *CPU) Close() error {
	if c.shared != nil {
		s := &c.shared.x86
		s.mu.Lock()
		s.cpus = slices.DeleteFunc(slices.Clone(s.cpus), func(o *CPU) bool { return o == c })
		s.mu.Unlock()
	}
	err := c.arena.release() // and the state's memory
	c.st = nil
	return err
}

// OnStores has c call stored with the linear address of each page it has
// stored in outside kwemu, after the stores, which kwemu does not see: as
// it loses track of the page, and for the others in Stores.
// Of an x86-64 guest's code it is also told of each page code is about to
// be run from that may have been stored in since kwemu last ran code of it.
func (c *CPU) OnStores(written func(page uint64)) { c.written = written }

// stored tells of a page this CPU stored in outside kwemu, or may have
// stored in through a write half of the TLB it loses: other CPUs may run
// code of it.
func (c *CPU) stored(page uint64) {
	if c.reportsStores() {
		c.written(page)
		if !c.x86 { // which has not looked for x86-64 code there before
			c.wrote(page)
		}
	}
}

func (c *CPU) reportsStores() bool {
	if c.shared == nil || c.written == nil {
		return false
	}
	if c.x86 {
		c.at.Add(0) // the stores before the load: a full barrier
		return c.shared.x86.others.Load() != 0
	}
	return true
}

// Stores calls OnStores' function for every page translated code may have
// stored in since the last call: those it has the write half of a TLB
// entry of. It empties them, so that the next call is told of the pages
// stored in from now on, not of all those in use.
func (c *CPU) Stores() {
	take := func(i uint16) {
		for w := range c.st.tlb[i] {
			if e := &c.st.tlb[i][w]; e[2] != invalidTag {
				c.stored(e[3] - uint64(c.base))
				e[2], e[3] = invalidTag, 0
			}
		}
	}
	if len(c.writable) <= maxFilled {
		for _, i := range c.writable {
			take(i)
		}
	} else {
		for i := range uint16(tlbSets) {
			take(i)
		}
	}
	c.writable = c.writable[:0]
	c.st.clearPageCaches()
}

// Stats returns the counters.
func (c *CPU) Stats() Stats { return c.stats }

// maxFilled is how many filled sets FlushAll clears one by one.
const maxFilled = tlbSets / 8

// FlushAll follows kw_set_pgd and kw_flush_tlb_all.
func (c *CPU) FlushAll() {
	c.flushAll()
	c.setUnenrolled(false)
}

func (c *CPU) flushAll() {
	if c.x86 && c.reportsStores() {
		c.Stores()
	}
	c.stats.FlushAlls++
	if len(c.filled) > maxFilled {
		c.st.clearTLB()
	} else {
		for _, i := range c.filled {
			c.st.clearSet(i)
		}
	}
	c.filled = c.filled[:0]
	c.writable = c.writable[:0]
	c.st.clearPageCaches()
	c.unlinkFar()
	c.st.newEpoch()
	c.gen++
	c.flushes++
	c.st.misc[miscResvAddr] = closedMonitor // kw_set_pgd closes it
}

// FlushRange follows kw_flush_tlb_range(start, end).
func (c *CPU) FlushRange(start, end uint64) {
	c.stats.FlushRanges++
	if end <= start {
		return
	}
	first, last := start>>12, (end-1)>>12
	if last-first >= tlbSets {
		c.FlushAll()
		return
	}
	c.st.clearPageCaches()
	for vpn := first; ; vpn++ {
		i := tlbIndex(vpn)
		for w := range c.st.tlb[i] {
			e := &c.st.tlb[i][w]
			if e[0] == vpn {
				e[0], e[1] = invalidTag, 0
			}
			if e[2] == vpn {
				e[2], e[3] = invalidTag, 0
			}
		}
		if vpn == last {
			break
		}
	}
	// The blocks of those pages are checked again before they run, their
	// code pages hashed again (lookup: gen 0): a page unmapped here may
	// be freed, filled again by the kernel and mapped again without a
	// flush. The links to them from other pages are undone: a link goes
	// only to a block of vpages (a block leaves vpages through forget,
	// after its page's links are undone), so none goes to a page without
	// one.
	//
	// So do the blocks of the page before, if one goes on in the first.
	for _, id := range c.vpages[first-1] {
		if c.blocks[id].next != 0 {
			first--
			break
		}
	}
	code := false
	for vpn := first; ; vpn++ {
		code = code || len(c.vpages[vpn]) != 0
		for _, id := range c.vpages[vpn] {
			c.blocks[id].gen = 0
			c.uncache(c.blocks[id].pc)
		}
		if vpn == last {
			break
		}
	}
	if code {
		c.unlinkPages(first, last)
	}
	c.flushes++
}

func (c *CPU) le64(a uint64) uint64 { return binary.LittleEndian.Uint64(c.mem[a:]) }
func (c *CPU) le32(a uint64) uint32 { return binary.LittleEndian.Uint32(c.mem[a:]) }
func (c *CPU) put64(a, v uint64)    { binary.LittleEndian.PutUint64(c.mem[a:], v) }
func (c *CPU) put32(a uint64, v uint32) {
	binary.LittleEndian.PutUint32(c.mem[a:], v)
}

// Run is kw_run(cpu, regs) on the kernel's memory mem: it runs guest
// code from regs until an event and returns its kind. kwemu runs kw_run
// of kwemu on the same cpu and regs (the instructions this package
// leaves to it); yield is called between stretches of translated code.
func (c *CPU) Run(mem []byte, cpu, regs uint64, kwemu func() uint32, yield func()) uint32 {
	c.enter(mem, false)
	if regs+regsV+512 > uint64(len(mem)) || regs&15 != 0 {
		panic(fmt.Sprintf("translate: struct kw_regs at %#x is outside the memory", regs))
	}
	// Entry reads the pc as a branch does, kwemu's also before it stops
	// at once for the budget or an interrupt: struct kw_regs never holds
	// a tagged pc after kw_run.
	if pc := c.le64(regs + regsPC); untag(pc) != pc {
		c.put64(regs+regsPC, untag(pc))
	}
	left := c.le64(cpu + cpuBudget)
	if left == 0 {
		return c.event(cpu, evBudget, left)
	}
	irq, pending := c.irqWord(cpu)
	if pending {
		return c.event(cpu, evInterrupt, left)
	}
	c.st.misc[miscIRQ] = uint64(irq)
	c.st.misc[miscVRegs] = uint64(c.base) + regs + regsV
	c.loadRegs(regs)
	// The kernel closes the exclusive monitor before it returns to the
	// guest (kw_clear_reservation), which the host cannot follow: no slot
	// of the kernel's function table calls it. Every entry closes it
	// instead, which the architecture allows (a store-exclusive may fail
	// for no reason) and LL/SC loops take as a retry. kwemu keeps its
	// monitor over one return: after a stop for an instruction sample of
	// its profiler (kw_prof), which the host does not turn on.
	c.st.misc[miscResvAddr] = closedMonitor
	return c.loop(cpu, regs, left, kwemu, yield)
}

// enter is what Run and RunX86 (x86) begin with: the kernel's memory, as it
// is now.
func (c *CPU) enter(mem []byte, x86 bool) {
	if len(mem) == 0 {
		panic("translate: no memory")
	}
	if b := uintptr(unsafe.Pointer(unsafe.SliceData(mem))); b != c.base || len(mem) != len(c.mem) || x86 != c.x86 {
		// TLB entries hold host addresses, and the page caches are of
		// other registers in the other guest code.
		c.flushAll()
		c.base = b
		c.x86 = x86
	}
	c.mem = mem
	// Code another CPU's guest said changed (shared.go).
	c.syncCode()
}

// loop runs guest code from the registers in the state, left instructions
// at most, until an event (Run).
func (c *CPU) loop(cpu, regs, left uint64, kwemu func() uint32, yield func()) uint32 {
	var lastMiss uint64 // the access whose TLB miss the last exit filled
	for {
		if left == 0 {
			c.storeRegs(regs)
			return c.event(cpu, evBudget, left)
		}
		if c.x86 && c.shared != nil && c.shared.x86.log.gen.Load() != c.seenX86 {
			c.followX86()
		}
		var b *block
		if !c.x86 || !c.untranslatedX86(regs) {
			b = c.lookup(cpu, c.pc)
		}
		if b == nil || b.n == 0 {
			run := c.cold
			if b != nil && c.x86 {
				// The instruction is one the lowering does not take, among
				// others it does: it alone is kwemu's.
				run = c.step
			}
			ev, ok := run(cpu, regs, &left, kwemu)
			if !ok {
				return ev
			}
			continue
		}
		lim := min(left, maxRun)
		if uint64(b.n) > lim {
			// The end of the budget falls in the block: its metered
			// translation stops there.
			if m := c.meteredOf(b); m != nil {
				b = m
			}
		}
		c.st.misc[miscCounter] = c.le64(cpu+cpuICount) + lim
		if !c.begin(cpu) {
			continue
		}
		rest := c.arena.run(c.code(b), c.st, int64(lim), c.x86)
		c.end()
		reason := c.st.misc[miscReason]
		pc := c.st.misc[miscPC]
		at := pc // for exitMiss, the access's host address
		c.nzcv = c.st.misc[miscNZCV]
		switch reason {
		case exitBudget, exitLoopIRQ, exitMiss, exitStep:
			// pc is a host address in a block: the block charged its
			// instructions on entry, and gives back those it did not
			// retire.
			hb := c.blockAt(uintptr(pc))
			n := int(hb.n)
			k := 0
			switch reason {
			case exitBudget: // before the block's first instruction
				if hb.metered {
					k = c.siteAt(hb, uintptr(pc)-c.code(hb)) // the meter of instruction k
				}
			case exitLoopIRQ:
				k = n
			case exitMiss, exitStep:
				k = c.siteAt(hb, uintptr(pc)-c.code(hb))
			}
			if hb.metered {
				// Charged an instruction at a time: all but the one it
				// left at, if it left at one.
				if reason != exitLoopIRQ {
					rest++
				}
			} else {
				rest += int64(n - k)
			}
			switch {
			case reason == exitLoopIRQ:
				pc = hb.pc
			case c.x86:
				pc = c.atInsnX86(hb, k)
			default:
				pc = hb.pc + 4*uint64(k)
			}
		}
		ran := lim - uint64(rest)
		left -= ran
		c.stats.Native += int(ran)
		c.put64(cpu+cpuICount, c.le64(cpu+cpuICount)+ran)
		c.pc = pc
		switch reason {
		case exitLookup:
			c.stats.Lookups++
		case exitBudget:
			if left == 0 {
				continue
			}
			if lim == left+ran {
				// The whole budget was given and the block at pc is longer
				// than what is left: its metered translation runs that
				// (the next round), or else kwemu, as it runs cold code (a
				// stretch at a time, each store's target checked).
				if b := c.lookup(cpu, c.pc); b == nil || b.n == 0 || c.meteredOf(b) == nil {
					if ev, ok := c.cold(cpu, regs, &left, kwemu); !ok {
						return ev
					}
				}
				continue
			}
			// Only maxRun was given: a breath of Go, then on.
			yield()
		case exitIRQ, exitLoopIRQ:
			if irq, pending := c.irqWord(cpu); !pending {
				// Stopped to follow another CPU's change of code.
				c.irqPointer().Store(uint64(irq))
				continue
			}
			c.storeRegs(regs)
			return c.event(cpu, evInterrupt, left)
		case exitSyscall:
			c.storeRegs(regs)
			return c.event(cpu, evSyscall, left)
		case exitMiss:
			c.stats.Misses++
			// fill reads the instruction from memory. The same access
			// missing again with nothing retired since it filled its entry
			// means the code changed under its translation (a write of
			// the kernel's, with no IC IVAU yet): kwemu runs what is there.
			again := ran == 0 && at == lastMiss
			lastMiss = 0
			if again || !c.fill(cpu) {
				ev, ok := c.step(cpu, regs, &left, kwemu)
				if !ok {
					return ev
				}
			} else {
				lastMiss = at
			}
		case exitStep:
			ev, ok := c.step(cpu, regs, &left, kwemu)
			if !ok {
				return ev
			}
		default:
			panic(fmt.Sprintf("translate: exit reason %d", c.st.misc[miscReason]))
		}
	}
}

// irqWord is the host address of *cpu->irq_pending (or of a zero word
// when there is none), and whether it is set.
func (c *CPU) irqWord(cpu uint64) (uintptr, bool) {
	p := c.le64(cpu + cpuIRQ)
	if p == 0 || p+4 > uint64(len(c.mem)) || p&3 != 0 {
		return uintptr(unsafe.Pointer(&c.st.misc[miscZero])), false
	}
	return c.base + uintptr(p), c.le32(p) != 0
}

func (c *CPU) event(cpu uint64, kind uint32, left uint64) uint32 {
	c.put64(cpu+cpuBudget, left)
	c.put32(cpu+cpuEvKind, kind)
	c.put32(cpu+cpuEvAccess, 0)
	c.put64(cpu+cpuEvAddr, 0)
	c.put64(cpu+cpuEvInsn, 0)
	return kind
}

// bytesOf is the memory of a register array, which on a little-endian
// host has the layout of struct kw_regs's.
func bytesOf[T any](p *T) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(p)), unsafe.Sizeof(*p))
}

func (c *CPU) loadRegs(regs uint64) {
	if c.x86 {
		c.loadRegsX86(regs)
		return
	}
	copy(bytesOf(&c.st.regs), c.mem[regs:]) // x0-x30, sp
	c.pc = c.le64(regs + regsPC)            // untagged on entry (Run)
	c.nzcv = uint64(c.le32(regs + regsNZCV))
	c.st.misc[miscNZCV] = c.nzcv
	c.st.misc[miscTPIDR] = c.le64(regs + regsTPIDR)
}

// untag is the address a branch to target reaches, as kwemu's BR, BLR,
// RET and kw_run's entry read it (include/kw_emu.h): Linux sets
// TCR_EL1.TBI0 and clears TBI1, so the top byte of an address whose bit
// 55 is clear reads as zero, and one whose bit 55 is set is kept whole.
func untag(target uint64) uint64 { return target & uint64(int64(target<<8)>>8) }

func (c *CPU) storeRegs(regs uint64) {
	if c.x86 {
		c.storeRegsX86(regs)
		return
	}
	copy(c.mem[regs:], bytesOf(&c.st.regs))
	c.put64(regs+regsPC, c.pc)
	c.put32(regs+regsNZCV, uint32(c.nzcv)&0xf0000000)
	c.put64(regs+regsTPIDR, c.st.misc[miscTPIDR])
}

// cold runs the code at pc, which has no translation, on kwemu: up to
// its first branch or SVC (at most maxBlock instructions), in stretches
// that end before each store (which may change translated code: the
// store's target is known only once the instructions before it ran).
// ok is false when that ended the run with an event (returned).
func (c *CPU) cold(cpu, regs uint64, left *uint64, kwemu func() uint32) (uint32, bool) {
	if c.x86 {
		return c.coldX86(cpu, regs, left, kwemu)
	}
	lin, ok := c.fetchPage(cpu, c.pc)
	if !ok || c.pc&3 != 0 {
		return c.kwemuRun(cpu, regs, left, kwemu, 1) // kwemu raises the event
	}
	// The block: up to its first branch or SVC, at most maxBlock
	// instructions and to the end of the page; the stretches end before
	// each instruction that may store.
	code := c.mem[lin+c.pc&0xfff : lin+pageSize]
	n := min(len(code)/4, maxBlock)
	k := 0
	for k < n {
		if w := binary.LittleEndian.Uint32(code[4*k:]); c.goRuns(w) {
			// Run here (against the translator's monitor, never kwemu's).
			if *left == 0 {
				return 0, true
			}
			if ev, ok := c.runGo(cpu, regs, left, w, kwemu); !ok {
				return ev, false
			}
			k++
			continue
		}
		j := k
		for {
			w := binary.LittleEndian.Uint32(code[4*j:])
			j++
			if j == n || branchOrSVC(w) {
				n = j
				break
			}
			if w := binary.LittleEndian.Uint32(code[4*j:]); c.mayStore(w) || c.goRuns(w) {
				break
			}
		}
		if ev, ok := c.kwemuRun(cpu, regs, left, kwemu, j-k); !ok {
			return ev, false
		}
		k = j
	}
	return 0, true
}

// closedMonitor is miscResvAddr of a closed exclusive monitor.
const closedMonitor = ^uint64(0)

// exclusiveWord says whether w is an instruction that works on the
// translator's exclusive monitor (isExclusive), with a cheap test first.
func exclusiveWord(w uint32) bool {
	return (w&0x3f000000 == 0x08000000 || w&0xfffff0ff == 0xd503305f) && isExclusive(w)
}

// step runs the instruction at pc outside translated code: in Go those
// goRuns says, any other on kwemu.
func (c *CPU) step(cpu, regs uint64, left *uint64, kwemu func() uint32) (uint32, bool) {
	if c.x86 {
		if i, ok := c.decodeAt(cpu, c.pc); ok {
			if ev, ran, ok := c.goX86(cpu, regs, left, &i); ran {
				return ev, ok
			}
			c.keepCodeX86(cpu, c.pc, i.len)
			return c.kwemuRunX86(cpu, regs, left, kwemu, c.x87After(cpu, &i), &i)
		}
		return c.kwemuRun(cpu, regs, left, kwemu, 1)
	}
	if lin, ok := c.fetchPage(cpu, c.pc); ok && c.pc&3 == 0 {
		if w := c.le32(lin + c.pc&0xfff); c.goRuns(w) {
			if *left == 0 {
				return 0, true
			}
			return c.runGo(cpu, regs, left, w, kwemu)
		}
	}
	return c.kwemuRun(cpu, regs, left, kwemu, 1)
}

// goRuns says whether Go runs instruction w where translated code does
// not, rather than kwemu: the exclusives (exclusiveGo), and on several
// CPUs, once the guest's LSE is known enabled, CASP of X registers
// (caspGo). kwemu does a 16-byte compare-and-swap as two 8-byte ones
// under a lock of its own, which the host's (translated code's, and
// cas128's) does not take: between the two another CPU's could see half
// of its store.
func (c *CPU) goRuns(w uint32) bool {
	return exclusiveWord(w) || c.shared != nil && c.features&ISALSE != 0 && isCASPX(w)
}

// runGo runs instruction w, of those goRuns says, at pc.
func (c *CPU) runGo(cpu, regs uint64, left *uint64, w uint32, kwemu func() uint32) (uint32, bool) {
	if isCASPX(w) {
		return c.caspGo(cpu, regs, left, w, kwemu)
	}
	return c.exclusiveGo(cpu, regs, left, decode(w), kwemu)
}

// isCASPX says whether w is CASP, CASPA, CASPL or CASPAL of X registers
// as kwemu runs it (Rs and Rt even).
func isCASPX(w uint32) bool { return w&0xffa07c00 == 0x48207c00 && w&(1<<16|1) == 0 }

// caspGo runs CASP of X registers w on several CPUs as kwemu does
// (lse.zig) but with the host's 16-byte compare-and-swap (cas128): if
// the 16 bytes at Xn (31: SP; aligned to 16, else kwemu raises
// KW_EV_MISALIGNED) hold Xs:Xs+1 (Xs at the lower address), they take
// Xt:Xt+1; Xs, Xs+1 take what they held, read as one access (31 is
// XZR). The page must be writable, as for every CASP; the faults are
// raised here as exclusiveGo raises them.
func (c *CPU) caspGo(cpu, regs uint64, left *uint64, w uint32, kwemu func() uint32) (uint32, bool) {
	x := func(g uint32) uint64 {
		if g == 31 {
			return 0
		}
		return c.st.regs[g]
	}
	rs, rn, rt := bits(w, 20, 16), bits(w, 9, 5), bits(w, 4, 0)
	va := c.st.regs[rn] // 31: sp
	if va&15 != 0 {
		return c.kwemuRun(cpu, regs, left, kwemu, 1) // KW_EV_MISALIGNED
	}
	lin, r := c.pageOf(cpu, va, accWrite)
	switch r {
	case walkKwemu:
		return c.kwemuRun(cpu, regs, left, kwemu, 1) // kwemu traps
	case walkOK:
	default:
		return c.fault(cpu, regs, *left, va, accWrite)
	}
	if c.pages[lin] != nil {
		c.dropPage(lin) // a store into translated code
	}
	p := (*[2]uint64)(unsafe.Pointer(&c.mem[lin+va&0xfff]))
	s0, s1, t0, t1 := x(rs), x(rs+1), x(rt), x(rt+1)
	var old [2]uint64
	for {
		cur := [2]uint64{atomic.LoadUint64(&p[0]), atomic.LoadUint64(&p[1])}
		if cur == [2]uint64{s0, s1} {
			if cas128(p, s0, s1, t0, t1) {
				old = cur
				break
			}
			continue
		}
		// Unequal: what it held, as one access (a store of the same).
		if cas128(p, cur[0], cur[1], cur[0], cur[1]) {
			old = cur
			break
		}
	}
	c.stored(lin)
	if rs != 31 {
		c.st.regs[rs] = old[0]
	}
	if rs+1 != 31 {
		c.st.regs[rs+1] = old[1]
	}
	c.pc += 4
	*left--
	c.put64(cpu+cpuICount, c.le64(cpu+cpuICount)+1)
	return 0, true
}

// exclusiveGo runs an exclusive instruction (opExclusive, opCLREX) as
// translated code does, against the translator's monitor. kwemu's own
// monitor must stay out of it, or a store kwemu ran after a load
// translated code ran would fail every time: kwemu runs one only when its
// address is not aligned, which it refuses (KW_EV_MISALIGNED) before it
// opens or reads its monitor. The faults are raised here, as kwemu would
// (its page walk needs the same bits as pageOf); where kwemu would trap
// on memory it has not, it runs the instruction, the translator's
// monitor closed.
func (c *CPU) exclusiveGo(cpu, regs uint64, left *uint64, i insn, kwemu func() uint32) (uint32, bool) {
	x := func(g uint32) uint64 {
		if g == 31 {
			return 0
		}
		return c.st.regs[g]
	}
	set := func(g uint32, v uint64) {
		if g != 31 {
			c.st.regs[g] = v
		}
	}
	if i.op == opCLREX {
		c.st.misc[miscResvAddr] = closedMonitor
	} else {
		va := c.st.regs[i.rn] // 31: sp
		bytes := uint64(1) << i.size
		if i.pair {
			bytes *= 2
		}
		if va&(bytes-1) != 0 {
			return c.kwemuRun(cpu, regs, left, kwemu, 1) // KW_EV_MISALIGNED
		}
		acc := accRead
		if !i.load {
			acc = accWrite
		}
		lin, r := c.pageOf(cpu, va, acc)
		if r == walkKwemu {
			c.st.misc[miscResvAddr] = closedMonitor
			return c.kwemuRun(cpu, regs, left, kwemu, 1)
		}
		ok := r == walkOK
		if i.load {
			if !ok {
				return c.fault(cpu, regs, *left, va, acc)
			}
			var b [16]byte
			c.loadExclusive(b[:bytes], lin+va&0xfff)
			v1, v2 := binary.LittleEndian.Uint64(b[:]), binary.LittleEndian.Uint64(b[8:])
			c.resv = [2]uint64{v1, v2}
			if i.pair && i.size == 2 { // a W pair: one word
				v1, v2 = v1&0xffffffff, v1>>32
			}
			set(i.rt, v1)
			if i.pair {
				set(i.rt2, v2) // Rt = Rt2 (CONSTRAINED UNPREDICTABLE): Rt2 wins, as in kwemu
			}
			c.st.misc[miscResvAddr], c.st.misc[miscResvSize] = va, bytes
		} else {
			status := uint64(1)
			if c.st.misc[miscResvAddr] == va && c.st.misc[miscResvSize] == bytes {
				if !ok {
					return c.fault(cpu, regs, *left, va, acc)
				}
				if c.pages[lin] != nil {
					c.dropPage(lin) // a store into translated code
				}
				v1, v2 := x(i.rt), x(i.rt2)
				if i.pair && i.size == 2 {
					v1 = v1&0xffffffff | v2<<32
				}
				if c.storeExclusive(lin+va&0xfff, bytes, v1, v2) {
					status = 0
					c.stored(lin)
				}
			}
			c.st.misc[miscResvAddr] = closedMonitor
			set(i.rm, status)
		}
	}
	c.pc += 4
	*left--
	c.put64(cpu+cpuICount, c.le64(cpu+cpuICount)+1)
	return 0, true
}

// loadExclusive reads the bytes of a load-exclusive at the linear address
// a into b: on several CPUs atomically, as far as one access can (a pair
// of X registers is two, which its store-exclusive's comparison covers).
func (c *CPU) loadExclusive(b []byte, a uint64) {
	if c.shared == nil {
		copy(b, c.mem[a:])
		return
	}
	p := unsafe.Pointer(&c.mem[a])
	switch len(b) {
	case 4:
		binary.LittleEndian.PutUint32(b, atomic.LoadUint32((*uint32)(p)))
	case 8:
		binary.LittleEndian.PutUint64(b, atomic.LoadUint64((*uint64)(p)))
	case 16:
		binary.LittleEndian.PutUint64(b, atomic.LoadUint64((*uint64)(p)))
		binary.LittleEndian.PutUint64(b[8:], atomic.LoadUint64((*uint64)(unsafe.Add(p, 8))))
	default:
		// A byte or a halfword: its lane of the aligned word that holds
		// it, read by an atomic load, which orders what follows after it
		// as an acquiring load-exclusive must, also when its
		// store-exclusive fails and stores nothing.
		word := atomic.LoadUint32((*uint32)(unsafe.Pointer(&c.mem[a&^3])))
		var w [4]byte
		binary.LittleEndian.PutUint32(w[:], word)
		copy(b, w[a&3:])
	}
}

// storeExclusive stores the bytes of a store-exclusive whose monitor
// holds, v1 then v2 (little-endian, the first n bytes), at the linear
// address a, and reports whether it did. On one CPU it always does. On
// several it is a compare-and-swap of what the load-exclusive read
// (c.resv): it fails if another CPU stored something else there since.
func (c *CPU) storeExclusive(a, n, v1, v2 uint64) bool {
	if c.shared == nil {
		var b [16]byte
		binary.LittleEndian.PutUint64(b[:], v1)
		binary.LittleEndian.PutUint64(b[8:], v2)
		copy(c.mem[a:], b[:n])
		return true
	}
	p := unsafe.Pointer(&c.mem[a])
	switch n {
	case 1, 2:
		// The lane of the aligned word that holds it.
		word := (*uint32)(unsafe.Pointer(&c.mem[a&^3]))
		shift := (a & 3) * 8
		mask := uint32(1)<<(8*n) - 1
		for {
			cur := atomic.LoadUint32(word)
			if cur>>shift&mask != uint32(c.resv[0])&mask {
				return false
			}
			if atomic.CompareAndSwapUint32(word, cur, cur&^(mask<<shift)|(uint32(v1)&mask)<<shift) {
				return true
			}
		}
	case 4:
		return atomic.CompareAndSwapUint32((*uint32)(p), uint32(c.resv[0]), uint32(v1))
	case 8:
		return atomic.CompareAndSwapUint64((*uint64)(p), c.resv[0], v1)
	default: // 16: a pair of X registers
		return cas128((*[2]uint64)(p), c.resv[0], c.resv[1], v1, v2)
	}
}

// fault raises KW_EV_FAULT of an access at va, at the instruction at pc.
func (c *CPU) fault(cpu, regs, left, va uint64, acc int) (uint32, bool) {
	c.storeRegs(regs)
	ev := c.event(cpu, evFault, left)
	c.put32(cpu+cpuEvAccess, uint32(acc))
	c.put64(cpu+cpuEvAddr, va)
	return ev, false
}

// branchOrSVC says whether w is a branch or SVC: an instruction that
// ends a block. Others that branch (kwemu runs them) only make a block
// longer, which is harmless here.
func branchOrSVC(w uint32) bool {
	switch {
	case w&0x7c000000 == 0x14000000, // B, BL
		w&0x7e000000 == 0x34000000, // CBZ, CBNZ
		w&0x7e000000 == 0x36000000, // TBZ, TBNZ
		w&0xff000000 == 0x54000000, // B.cond, BC.cond
		w&0xfe000000 == 0xd6000000, // branch (register)
		w&0xff000000 == 0xd4000000: // exception generation
		return true
	}
	return false
}

// mayStore says whether w writes memory (storeRange's instructions), or
// says code changed (IC IVAU), or, on several CPUs, takes the code other
// CPUs changed (ISB): what invalidateStoreTarget looks at.
func (c *CPU) mayStore(w uint32) bool {
	if isICIVAU(w) || c.shared != nil && isISB(w) {
		return true
	}
	if w&0x0a000000 != 0x08000000 && w&0xffffffe0 != 0xd50b7420 { // loads and stores; DC ZVA
		return false
	}
	_, _, ok := c.storeRange(w)
	return ok
}

// featureWords is the n instructions from pc kwemu is to run (in one
// page: kwemuRun's are up to a branch or one instruction), nil where
// none is of a feature not seen yet, or every feature was.
func (c *CPU) featureWords(cpu, pc uint64, n int) []uint32 {
	if c.x86 || c.features == ISAKwemu || pc&3 != 0 {
		return nil
	}
	lin, ok := c.fetchPage(cpu, pc)
	if !ok {
		return nil
	}
	var words []uint32
	for k := range uint64(n) {
		at := pc&0xfff + 4*k
		if at >= pageSize {
			break
		}
		words = append(words, c.le32(lin+at))
	}
	for _, w := range words {
		if needs(decode(w))&^c.features != 0 {
			return words
		}
	}
	return nil
}

// learnFeatures adds to the features enabled those of the instructions
// kwemu retired, the first n of words (featureWords), that are what it
// ran: their words the same before and after (a store of one of them may
// have changed the next).
func (c *CPU) learnFeatures(cpu, pc uint64, words []uint32, n uint64) {
	if len(words) == 0 || n == 0 {
		return
	}
	lin, ok := c.fetchPage(cpu, pc)
	if !ok {
		return
	}
	seen := uint64(0)
	for k, w := range words[:min(n, uint64(len(words)))] {
		if c.le32(lin+pc&0xfff+4*uint64(k)) != w {
			break
		}
		seen |= needs(decode(w))
	}
	if seen&^c.features == 0 {
		return
	}
	c.features |= seen
	// The blocks found untranslatable so far may be of an instruction of
	// it: forgotten, they are counted and translated afresh (they have no
	// code, so no link goes to them).
	for id := range c.blocks {
		if b := &c.blocks[id]; b.n == 0 && b.gen != dead {
			c.byPC.remove(c.blocks, b.pc)
			c.forget(uint32(id))
		}
	}
}

// kwemuRun has kwemu run n instructions from pc (fewer if the budget
// ends first). Only the first may be a store. ok is false when that
// ended the run with an event (returned).
func (c *CPU) kwemuRun(cpu, regs uint64, left *uint64, kwemu func() uint32, n int) (uint32, bool) {
	var stored [2]uint64
	return c.kwemuRunStoring(cpu, regs, left, kwemu, n, c.invalidateStoreTarget(cpu, stored[:0]))
}

// kwemuRunStoring is kwemuRun, stored what invalidateStoreTarget returned.
func (c *CPU) kwemuRunStoring(cpu, regs uint64, left *uint64, kwemu func() uint32, n int, stored []uint64) (uint32, bool) {
	n = int(min(uint64(n), *left))
	if n == 0 {
		return 0, true // Run returns the budget's end
	}
	pc := c.pc
	words := c.featureWords(cpu, pc, n)
	c.storeRegs(regs)
	c.put64(cpu+cpuBudget, uint64(n))
	ev, ran := c.kwemuFollowed(cpu, kwemu)
	if !ran {
		c.put64(cpu+cpuBudget, *left)
		return 0, true
	}
	for _, page := range stored {
		if page != everyPage {
			c.wrote(page)
		} else if ev != evFault {
			c.wroteAnywhere()
		}
	}
	retired := uint64(n) - c.le64(cpu+cpuBudget)
	*left -= retired
	c.stats.Kwemu += int(retired)
	c.learnFeatures(cpu, pc, words, retired)
	if ev != evBudget || retired != uint64(n) {
		c.put64(cpu+cpuBudget, *left)
		return ev, false
	}
	if c.x86 && c.compatX86(regs) {
		return c.kwemuRest(cpu, left, kwemu), false
	}
	c.loadRegs(regs)
	// kwemu reads and writes memory through its own TLB; a store it made
	// into translated code is caught by invalidateStoreTarget.
	return 0, true
}

// ---- page tables -------------------------------------------------------

// Sv48-format PTE bits (include/kw_emu.h).
const (
	pteV = 1 << 0
	pteR = 1 << 1
	pteW = 1 << 2
	pteX = 1 << 3
	pteU = 1 << 4
	pteA = 1 << 6
	pteD = 1 << 7
)

const (
	accRead = iota
	accWrite
	accExec
)

// walk translates the virtual address va for an access as kwemu's
// page walker does, and returns the linear address of its page. false:
// kwemu would fault (or the tables are outside memory, which kwemu
// would trap on), or the page is not on a page boundary, of the linear
// addresses or of the host's (a phys_base that is not; then no page
// is): the caller leaves the access to kwemu.
func (c *CPU) walk(cpu, va uint64, access int) (uint64, bool) {
	lin, r := c.pageOf(cpu, va, access)
	if r != walkOK || (uint64(c.base)|lin)&(pageSize-1) != 0 {
		// Not on a page boundary (a phys_base that is not): the TLB
		// inserts an access's offset into its page's address (BFXIL), and
		// block records name pages by number. kwemu runs what is there.
		return 0, false
	}
	return lin, true
}

// walkResult is what a page walk (pageOf) found.
type walkResult uint8

const (
	walkOK    walkResult = iota // a page in memory
	walkFault                   // kwemu would raise KW_EV_FAULT
	walkKwemu                   // the tables or the page outside memory: kwemu would trap
)

// pageOf translates the virtual address va for an access as kwemu's
// page walker does, and returns the linear address of its page, on a
// page boundary or not.
func (c *CPU) pageOf(cpu, va uint64, access int) (uint64, walkResult) {
	if va>>48 != 0 {
		return 0, walkFault
	}
	physBase := c.le64(cpu + cpuPhysBase)
	table := c.le64(cpu + cpuPGD)
	var pte uint64
	for level := 3; ; level-- {
		idx := va >> (12 + 9*uint(level)) & 511
		a := physBase + table + idx*8
		if a < physBase || uint64(len(c.mem)) < 8 || a > uint64(len(c.mem))-8 {
			return 0, walkKwemu
		}
		e := c.le64(a)
		if e&pteV == 0 {
			return 0, walkFault
		}
		if e&(pteR|pteW|pteX) != 0 {
			if level != 0 {
				return 0, walkFault
			}
			pte = e
			break
		}
		if level == 0 {
			return 0, walkFault
		}
		table = (e >> 10 & (1<<44 - 1)) << 12
	}
	var need uint64
	switch access {
	case accRead:
		need = pteR | pteU | pteA
	case accWrite:
		need = pteW | pteU | pteA | pteD
	case accExec:
		need = pteX | pteU | pteA
	}
	if pte&need != need || pte&(pteW|pteR) == pteW {
		return 0, walkFault
	}
	lin := physBase + (pte>>10&(1<<44-1))<<12
	if lin < physBase || uint64(len(c.mem)) < pageSize || lin > uint64(len(c.mem))-pageSize {
		return 0, walkKwemu
	}
	return lin, walkOK
}

// fill handles a TLB miss of the load or store at pc: it fills the
// entry if the access is within one page and allowed, and the page of a
// store holds no translated code. false: kwemu runs the instruction.
func (c *CPU) fill(cpu uint64) bool {
	if c.x86 {
		return c.fillX86(cpu)
	}
	lin, ok := c.walk(cpu, c.pc, accExec)
	if !ok {
		return false
	}
	i := decode(c.le32(lin + c.pc&0xfff))
	var va, total uint64
	switch i.op {
	case opLoadStore:
		va, total = c.address(i)
	case opVecStruct:
		s, _ := decodeVecStruct(i.word)
		va, total = c.st.regs[i.rn], uint64(s.bytes())
	case opDCZVA:
		i.load = false
		if i.rt != 31 {
			va = c.st.regs[i.rt] &^ 63
		}
		total = 64
	case opExclusive:
		va, total = c.st.regs[i.rn], 1<<i.size
		if i.pair {
			total *= 2
		}
	case opAtomic: // a store for the TLB (lse.zig)
		va, total = c.st.regs[i.rn], 1<<i.size
		if i.pair {
			total *= 2
		}
	default:
		return false
	}
	if va&0xfff+total > pageSize {
		return false
	}
	acc := accRead
	if !i.load {
		acc = accWrite
	}
	page, ok := c.walk(cpu, va, acc)
	if !ok {
		return false
	}
	if acc == accWrite && c.pages[page] != nil {
		// A store into translated code: drop the translations, and let
		// kwemu make the store (step); the code that follows is
		// translated again from what it wrote.
		c.dropPage(page)
		return false
	}
	vpn := va >> 12
	c.setTLB(vpn, uint64(c.base)+page, acc == accWrite)
	return true
}

// setTLB puts the read or write half of vpn's entry, the host address of
// its page, in its set: the first way, whose old content moves to the
// second.
func (c *CPU) setTLB(vpn, page uint64, write bool) {
	i := tlbIndex(vpn)
	h := 0
	if write {
		h = 2
	}
	if len(c.filled) <= maxFilled {
		c.filled = append(c.filled, uint16(i))
	}
	if write && c.shared != nil && len(c.writable) <= maxFilled {
		c.writable = append(c.writable, uint16(i))
	}
	first, second := &c.st.tlb[i][0], &c.st.tlb[i][1]
	if first[h] != invalidTag && first[h] != vpn {
		if write && second[h] != invalidTag && c.reportsStores() {
			// Stores no longer finds this page, nor may a page cache's
			// copy of the entry take more stores to it.
			c.stored(second[h+1] - uint64(c.base))
			c.st.clearPageCaches()
		}
		second[h], second[h+1] = first[h], first[h+1]
	}
	first[h], first[h+1] = vpn, page
}

// address is the virtual address of a load's or store's first byte, and
// the bytes it accesses, from the current registers.
func (c *CPU) address(i insn) (uint64, uint64) {
	total := uint64(1) << i.size
	if i.pair {
		total *= 2
	}
	x := func(g uint32) uint64 {
		if g == 31 {
			return 0
		}
		return c.st.regs[g]
	}
	switch i.mode {
	case modeLiteral:
		return c.pc + uint64(i.off), total
	case modeReg:
		return c.st.regs[i.rn] + extendReg(x(i.rm), i.option, i.amount), total
	case modePost:
		return c.st.regs[i.rn], total
	default:
		return c.st.regs[i.rn] + uint64(i.imm), total
	}
}

// extendReg is the architecture's ExtendReg for the register-offset
// options (UXTW, LSL, SXTW, SXTX).
func extendReg(v uint64, option, shift uint32) uint64 {
	switch option {
	case 2: // UXTW
		v = uint64(uint32(v))
	case 6: // SXTW
		v = uint64(int64(int32(v)))
	}
	return v << shift
}

// ---- blocks ------------------------------------------------------------

// lookup returns the translation of the code at pc, translating it if
// needed, or nil when the fetch would fault (kwemu raises the fault).
// The pointer is into c.blocks: it holds until the next lookup.
func (c *CPU) lookup(cpu, pc uint64) *block {
	id, known := c.byPC.get(c.blocks, pc)
	if known && c.blocks[id].gen == c.gen {
		b := &c.blocks[id]
		if b.n > 0 {
			c.stats.JumpMisses++
		}
		c.cache(b)
		return b
	}
	if pc&3 != 0 && !c.x86 {
		return nil
	}
	lin, ok := c.fetchPage(cpu, pc)
	if !ok {
		return nil
	}
	if known && uint64(c.blocks[id].page)<<12 == lin && c.unchanged(lin) && c.nextUnchanged(cpu, pc, lin) {
		// The page is as it was translated: all its blocks mapped at
		// this virtual page may run again. Only the one asked for goes
		// into the jump cache: a page holds dozens, and all of them there
		// after every switch of address space evicted the blocks in use.
		for _, o := range c.vpages[pc>>12] {
			if b := &c.blocks[o]; b.gen != c.gen && uint64(b.page)<<12 == lin {
				c.stats.Revalidated++
				b.gen = c.gen
			}
		}
		b := &c.blocks[id]
		c.cache(b)
		return b
	}
	revived := c.revive(cpu, pc, lin)
	// unchanged and nextUnchanged may have dropped the record.
	id, known = c.byPC.get(c.blocks, pc)
	if revived && known {
		b := &c.blocks[id]
		c.cache(b)
		return b
	}
	if c.used() > c.budget {
		c.makeRoom()
		id, known = c.byPC.get(c.blocks, pc)
	}
	next := uint64(0)
	if c.x86 && pc&0xfff > pageSize-maxBlock*gxMaxLen {
		next, _ = c.fetchPage(cpu, pc+pageSize)
	}
	if c.x86 { // before code is read
		c.keepX86(lin)
		if next != 0 {
			c.keepX86(next)
		}
	}
	t, crosses := c.translation(pc, lin, next, maxBlock, false)
	if t.n > 0 && !c.arena.ring.fits(t.size()) {
		// The current chunk is full: the next one, emptied first, before
		// the block takes link slots in it.
		c.nextChunk()
		id, known = c.byPC.get(c.blocks, pc)
	}
	if t.n > 0 && !c.linkSlots(&t) {
		// The slots' memory could not be had: kwemu runs the code.
		t = translation{}
	}
	if t.n > 0 {
		k := c.arena.ring.cur
		m := &c.chunks[k]
		mark := m.nlinks - len(t.links)
		if err := host.verify(pc, t, k*slotsPerChunk, k*slotsPerChunk+m.nlinks, false); err != nil {
			// A fault of the translator: kwemu runs the instruction.
			c.stats.Refused++
			m.nlinks = mark
			t = translation{}
		} else {
			c.noteFarLinks(pc, t, k, mark)
		}
	}
	nb := block{pc: pc, page: uint32(lin >> 12), n: uint8(t.n), gen: c.gen}
	if t.n > 0 {
		addr, err := c.arena.place(t)
		if err != nil {
			panic(fmt.Sprintf("translate: writing a block's code: %v", err))
		}
		nb.addr = uint32(addr - c.arena.base)
		if crosses {
			nb.next = uint32(next >> 12)
			if c.pages[next] == nil || !c.unchanged(next) {
				c.keepPage(next)
			}
			_, known = c.byPC.get(c.blocks, pc) // unchanged may have dropped it
		}
		m := &c.chunks[c.arena.ring.cur]
		nb.sites = uint32(len(m.sites))
		nb.nsites = uint8(len(t.sites))
		m.sites = append(append(m.sites, t.sites...), t.marks...)
		p := c.pages[lin]
		// The block joins the page's record only if the page still holds
		// what the record's hash is of.
		if p != nil && !c.unchanged(lin) {
			p = nil // unchanged dropped the translations of code that is gone
			_, known = c.byPC.get(c.blocks, pc)
		}
		if p == nil {
			c.keepPage(lin)
		}
		c.stats.Translated++
		c.stats.GuestInsns += t.n
		c.stats.CodeBytes += t.size()
	}
	if known {
		// The record is of another linear page this virtual page mapped.
		c.dropVPage(pc>>12, uint64(c.blocks[id].page)<<12)
	}
	id = c.newBlock(nb)
	if nb.n > 0 {
		m := &c.chunks[nb.addr/arenaChunk]
		m.blocks = append(m.blocks, uint64(nb.addr)<<32|uint64(id))
		p := c.pages[lin]
		p.ids = append(p.ids, id)
		if nb.next != 0 {
			if c.pages[next] == nil { // dropped with lin
				c.keepPage(next)
			}
			p := c.pages[next]
			p.ids = append(p.ids, id)
		}
	}
	c.vpages[pc>>12] = append(c.vpages[pc>>12], id)
	c.byPC.set(c.blocks, id)
	b := &c.blocks[id]
	c.cache(b)
	return b
}

// nextUnchanged is unchanged of the code the blocks of virtual page pc's,
// of linear page lin, go on to in the next page, which must also be the one
// mapped there; if not, they are dropped, all of them (dropVPage).
func (c *CPU) nextUnchanged(cpu, pc, lin uint64) bool {
	for _, id := range c.vpages[pc>>12] {
		b := &c.blocks[id]
		if b.next == 0 || b.gen == c.gen || uint64(b.page)<<12 != lin {
			continue
		}
		next := uint64(b.next) << 12
		if now, ok := c.fetchPage(cpu, pc+pageSize); !ok || now != next || !c.unchanged(next) {
			c.dropVPage(pc>>12, lin)
			return false
		}
	}
	return true
}

// translation translates the code at pc, in linear page lin: at most n
// instructions, up to one a block starts at already, or (metered) charged
// an instruction at a time. An x86-64 block's last instruction may go on in
// linear page next (crosses), if that is not 0.
func (c *CPU) translation(pc, lin, next uint64, n int, metered bool) (t translation, crosses bool) {
	code := c.mem[lin+pc&0xfff : lin+pageSize]
	start := func(p uint64) bool {
		id, ok := c.byPC.get(c.blocks, p)
		return ok && c.blocks[id].n > 0 && c.blocks[id].gen == c.gen
	}
	if metered {
		start = nil
	}
	if c.x86 {
		here := len(code)
		if next != 0 {
			code = append(append(make([]byte, 0, here+gxMaxLen), code...), c.mem[next:next+gxMaxLen]...)
		}
		g := lowerGX(pc, code, here, n, metered, start)
		return host.build(pc, g, metered), g.n() > 0 && g.pcs[g.n()] > pc+uint64(here)
	}
	words := make([]uint32, min(len(code)/4, n))
	for k := range words {
		words[k] = binary.LittleEndian.Uint32(code[4*k:])
	}
	if metered {
		return host.translateMetered(pc, words, c.features, c.shared != nil), false
	}
	return host.translateUpTo(pc, words, c.features, c.shared != nil, start), false
}

// keepPage makes lin one of c.pages: code is about to be translated from
// it, or (x86-64 code) to be run from it.
func (c *CPU) keepPage(lin uint64) {
	if c.x86 {
		c.enroll(lin)
	}
	c.protect(lin) // which may tell of stores into it, and so drop its record
	c.pages[lin] = &codePage{hash: maphash.Bytes(pageSeed, c.mem[lin:lin+pageSize]), checked: c.flushes, x86: c.x86}
	if c.x86 && c.written != nil {
		c.written(lin)
	}
}

// noMetered in CPU.metered: the block's metered translation could not
// be made (the arena full, or verify refused it); kwemu runs the
// budget's ends there.
const noMetered = ^uint32(0)

// meteredOf returns the metered translation of block b, which lookup
// just returned (its code page holds what b was translated from), made
// the first time it is asked for; nil if it cannot be made, where Run
// falls back to kwemu for the budget's end.
func (c *CPU) meteredOf(b *block) *block {
	id, ok := c.byPC.get(c.blocks, b.pc)
	if !ok || &c.blocks[id] != b {
		return nil
	}
	if m, ok := c.metered[id]; ok {
		if m == noMetered {
			return nil
		}
		return &c.blocks[m]
	}
	c.metered[id] = noMetered // until it is made
	t, _ := c.translation(b.pc, uint64(b.page)<<12, uint64(b.next)<<12, int(b.n), true)
	if t.n != int(b.n) {
		return nil
	}
	// The current chunk, if it fits there (making room could empty b's);
	// else asked for again next time.
	if !c.arena.ring.fits(t.size()) {
		delete(c.metered, id)
		return nil
	}
	if !c.linkSlots(&t) {
		return nil
	}
	k := c.arena.ring.cur
	cm := &c.chunks[k]
	mark := cm.nlinks - len(t.links)
	if err := host.verify(b.pc, t, k*slotsPerChunk, k*slotsPerChunk+cm.nlinks, true); err != nil {
		c.stats.Refused++
		cm.nlinks = mark
		return nil
	}
	addr, err := c.arena.place(t)
	if err != nil {
		cm.nlinks = mark
		return nil
	}
	c.noteFarLinks(b.pc, t, k, mark)
	mb := block{pc: b.pc, page: b.page, next: b.next, n: b.n, gen: c.gen, metered: true}
	mb.addr = uint32(addr - c.arena.base)
	mb.sites = uint32(len(cm.sites))
	mb.nsites = uint8(len(t.sites))
	cm.sites = append(append(cm.sites, t.sites...), t.marks...)
	c.stats.CodeBytes += t.size()
	// b may move as blocks grows: id names it.
	m := c.newBlock(mb)
	cm.blocks = append(cm.blocks, uint64(mb.addr)<<32|uint64(m))
	c.metered[id] = m
	return &c.blocks[m]
}

// noteFarLinks marks which links of t, the block at pc, go to another
// page: they took slots of chunk k first, its first-th on, in order
// (linkSlots).
func (c *CPU) noteFarLinks(pc uint64, t translation, k, first int) {
	far := c.chunks[k].far
	for j, l := range t.links {
		s := uint32(first + j)
		if l.pc>>12 != pc>>12 {
			far[s/64] |= 1 << (s % 64)
		} else {
			far[s/64] &^= 1 << (s % 64)
		}
	}
}

// unlinkPages undoes the links to virtual pages first to last from
// other pages: their slots go back to the unlinked stub, which looks their
// pcs up again (in the jump cache, which a flush empties as well) and
// links them again, noting them (drainLinked). A link to another page is
// not checked again with its block, as one to the block's own page is.
func (c *CPU) unlinkPages(first, last uint64) {
	c.drainLinked()
	unlinked := uint64(c.arena.stubs[stubUnlinked])
	k := 0
	for _, s := range c.farLinked {
		if vpn := c.st.links[s][1] >> 12; vpn >= first && vpn <= last {
			c.st.links[s][0] = unlinked
		} else {
			c.farLinked[k] = s
			k++
		}
	}
	c.farLinked = c.farLinked[:k]
}

// unlinkFar undoes, for FlushAll, every link to another page.
func (c *CPU) unlinkFar() {
	c.drainLinked()
	unlinked := uint64(c.arena.stubs[stubUnlinked])
	for _, s := range c.farLinked {
		c.st.links[s][0] = unlinked
	}
	c.farLinked = c.farLinked[:0]
}

// drainLinked takes the unlinked stub's notes of the slots it linked
// (state.linked) into farLinked, those of links to another page. Past
// linkedRing notes, the stub noted no more: every link to another page is
// undone then, so that none is left linked and unknown. A slot is in
// farLinked once at most: the stub links only a slot that is unlinked,
// and a slot leaves farLinked when it is unlinked.
func (c *CPU) drainLinked() {
	n := c.st.misc[miscLinked]
	if n == 0 {
		return
	}
	c.st.misc[miscLinked] = 0
	if n >= linkedRing {
		unlinked := uint64(c.arena.stubs[stubUnlinked])
		for k := range c.chunks {
			m := &c.chunks[k]
			for w, bits := range m.far[:(m.nlinks+63)/64] {
				for ; bits != 0; bits &= bits - 1 {
					if s := w*64 + mathbits.TrailingZeros64(bits); s < m.nlinks {
						c.st.links[k*slotsPerChunk+s][0] = unlinked
					}
				}
			}
		}
		c.farLinked = c.farLinked[:0]
		return
	}
	base := uintptr(unsafe.Pointer(&c.st.links[0]))
	for _, a := range c.st.linked[:n] {
		s := (uintptr(a) - base) / 16
		k, l := int(s/slotsPerChunk), int(s%slotsPerChunk)
		if k < len(c.chunks) && l < c.chunks[k].nlinks && c.chunks[k].far[l/64]&(1<<(l%64)) != 0 {
			c.farLinked = append(c.farLinked, uint32(s))
		}
	}
}

// linkSlots gives each of t's links a slot of the current chunk,
// unlinked, and writes its
// number into the link's code (host.patchLink); false, taking none, if the
// slots' memory cannot be opened.
func (c *CPU) linkSlots(t *translation) bool {
	if len(t.links) == 0 {
		return true
	}
	k := c.arena.ring.cur
	m := &c.chunks[k]
	if m.nlinks+len(t.links) > slotsPerChunk {
		panic("translate: link slots full before their chunk") // slotsPerChunk
	}
	if c.arena.openLinks(k, m.nlinks+len(t.links)) != nil {
		return false
	}
	t.copyCode()
	unlinked := uint64(c.arena.stubs[stubUnlinked])
	for _, l := range t.links {
		slot := uint32(k*slotsPerChunk + m.nlinks)
		m.nlinks++
		if len(m.far)*64 < m.nlinks {
			m.far = append(m.far, 0)
		}
		c.st.links[slot] = [2]uint64{unlinked, l.pc}
		host.patchLink(t, l.at, linkIndex(slot))
	}
	return true
}

// newBlock stores a block record. A record with code lives as long as
// its code, until its chunk is emptied: an exit from the code of a block
// dropped since (reached through a link a kernel's missed flush left)
// still finds its record (blockAt). A dropped record without code leaves
// its slot to the next one.
func (c *CPU) newBlock(b block) uint32 {
	if n := len(c.freeBlocks); n > 0 {
		id := c.freeBlocks[n-1]
		c.freeBlocks = c.freeBlocks[:n-1]
		c.blocks[id] = b
		return id
	}
	c.blocks = append(c.blocks, b)
	return uint32(len(c.blocks) - 1)
}

// code is the host address of a block's code.
func (c *CPU) code(b *block) uintptr { return c.arena.base + uintptr(b.addr) }

// fetchPage is walk(pc, exec), remembered until the next flush.
func (c *CPU) fetchPage(cpu, pc uint64) (uint64, bool) {
	vpn := pc >> 12
	f := &c.fetch[vpn&(fetchEntries-1)]
	if f.flushes == c.flushes && f.vpn == vpn {
		return f.lin, true
	}
	lin, ok := c.walk(cpu, pc, accExec)
	if ok {
		// Only walks that found the page: a page not mapped yet is
		// mapped at its fault without a flush.
		*f = fetchWalk{vpn: vpn, lin: lin, flushes: c.flushes}
	}
	return lin, ok
}

// unchanged says whether code page lin holds what its translations
// were made from; if not, they are dropped. It hashes the page once after
// each flush: a flush (of a range, or of all) may have unmapped the page
// from its last address, which frees it to be filled again and mapped
// at a fault, with no flush.
func (c *CPU) unchanged(lin uint64) bool {
	p := c.pages[lin]
	if p == nil {
		return false
	}
	if p.checked == c.flushes {
		return true
	}
	if p.x86 != c.x86 || maphash.Bytes(pageSeed, c.mem[lin:lin+pageSize]) != p.hash {
		c.dropPage(lin)
		return false
	}
	p.checked = c.flushes
	return true
}

// cache puts a block with code in the jump cache.
func (c *CPU) cache(b *block) {
	if b.n == 0 {
		return
	}
	i := jumpIndex(b.pc)
	first, second := &c.st.jump[i], &c.st.jump[i^jumpWay]
	tag := c.st.jumpTag(b.pc)
	addr := uint64(c.code(b))
	switch {
	case first[0] == tag || second[0] == tag:
	case !c.st.current(first[0]):
		first[0], first[1] = tag, addr
	case !c.st.current(second[0]):
		second[0], second[1] = tag, addr
	default:
		*second = *first
		first[0], first[1] = tag, addr
	}
}

// protect drops the write-TLB entries of a page that now holds
// translated code, so that stores into it take the slow path.
func (c *CPU) protect(lin uint64) {
	c.dropWritable(map[uint64]bool{uint64(c.base) + lin: true})
}

// dropWritable drops the write-TLB entries of the pages at the host
// addresses hosts.
func (c *CPU) dropWritable(hosts map[uint64]bool) {
	c.st.clearPageCaches() // a cache may hold a page writable
	for i := range c.st.tlb {
		for w := range c.st.tlb[i] {
			e := &c.st.tlb[i][w]
			if e[2] != invalidTag && hosts[e[3]] {
				lin := e[3] - uint64(c.base)
				e[2], e[3] = invalidTag, 0
				c.stored(lin) // Stores no longer finds it
			}
		}
	}
}

// dropPage has the translations of code in page lin run no more (retire):
// those of every virtual page that maps lin, with their jump cache entries
// and the links to them from other pages. The rest of the jump cache stays:
// an entry leads only to a block of byPC, cached under that block's pc.
func (c *CPU) dropPage(lin uint64) {
	vpns := map[uint64]bool{}
	c.dropPageOf(lin, vpns)
	c.unlinkVPages(vpns)
}

// dropPageOf is dropPage, the links to the dropped blocks' virtual pages
// from other pages left for the caller to undo (unlinkVPages): it adds
// those pages to vpns.
func (c *CPU) dropPageOf(lin uint64, vpns map[uint64]bool) {
	if c.pages[lin] == nil {
		return
	}
	// A block that goes on in the page from another: that one's blocks go
	// too, as links within it join them.
	lins := []uint64{lin}
	for k := 0; k < len(lins); k++ {
		c.stats.Dropped++
		for _, id := range c.pages[lins[k]].ids {
			if from := uint64(c.blocks[id].page) << 12; !slices.Contains(lins, from) {
				lins = append(lins, from)
			}
		}
	}
	for _, lin := range lins {
		of := map[uint64]bool{}
		for _, id := range c.pages[lin].ids {
			if b := &c.blocks[id]; uint64(b.page)<<12 == lin {
				of[b.pc>>12] = true
			}
		}
		for vpn := range of {
			vpns[vpn] = true
			c.retire(vpn, lin)
		}
	}
	for _, lin := range lins {
		delete(c.pages, lin)
	}
}

// unlinkVPages is unlinkPages of every virtual page of vpns, in one pass
// over the links.
func (c *CPU) unlinkVPages(vpns map[uint64]bool) {
	if len(vpns) == 0 {
		return
	}
	c.drainLinked()
	unlinked := uint64(c.arena.stubs[stubUnlinked])
	k := 0
	for _, s := range c.farLinked {
		if vpns[c.st.links[s][1]>>12] {
			c.st.links[s][0] = unlinked
		} else {
			c.farLinked[k] = s
			k++
		}
	}
	c.farLinked = c.farLinked[:k]
}

// dropVPage is dropPage of the blocks of virtual page vpn alone.
func (c *CPU) dropVPage(vpn, lin uint64) {
	c.unlinkPages(vpn, vpn)
	c.retire(vpn, lin)
}

// keptCode is the translations of the code of a virtual page that is no
// longer mapped there, or was changed: they run again (revive) when the
// virtual page holds the same code again, in whatever page of memory. A
// program that is started again, or that maps its own copy of a library,
// has the code of the one before at the same addresses.
type keptCode struct {
	hash uint64 // codePage.hash of the page
	// next is that of the page after it, if blocks go on there (goesOn).
	next   uint64
	goesOn bool
	x86    bool
	ids    []uint32
}

// retire takes the blocks of virtual page vpn translated from linear page
// lin out of use, and keeps those with code (kept). Links within a page
// (translate.go, linkRef) join blocks of one virtual page and one linear
// page and are never undone, so those blocks go, and come back, together.
// The caller undoes the links to them from other pages, before or after.
func (c *CPU) retire(vpn, lin uint64) {
	var g keptCode
	next, same := uint32(0), true
	left := c.vpages[vpn][:0]
	for _, id := range c.vpages[vpn] {
		b := &c.blocks[id]
		if uint64(b.page)<<12 != lin {
			left = append(left, id)
			continue
		}
		c.byPC.remove(c.blocks, b.pc)
		c.uncache(b.pc)
		if b.n == 0 {
			b.gen = dead
			c.freeBlocks = append(c.freeBlocks, id)
			continue
		}
		b.gen = retired
		g.ids = append(g.ids, id)
		if b.next != 0 {
			same = same && (next == 0 || next == b.next)
			next = b.next
			if p := c.pages[uint64(next)<<12]; p != nil {
				g.next = p.hash
				p.ids = slices.DeleteFunc(p.ids, func(o uint32) bool { return o == id })
			}
		}
	}
	if len(left) == 0 {
		delete(c.vpages, vpn)
	} else {
		c.vpages[vpn] = left
	}
	if len(g.ids) == 0 {
		return
	}
	p := c.pages[lin]
	p.ids = slices.DeleteFunc(p.ids, func(id uint32) bool { return c.blocks[id].gen == retired })
	g.hash, g.goesOn, g.x86 = p.hash, next != 0, p.x86
	if !same {
		// The page after was mapped anew between two of the blocks, which
		// no content brings back together.
		c.bury(g.ids)
		return
	}
	for k := range c.kept[vpn] {
		if o := &c.kept[vpn][k]; o.hash == g.hash && o.next == g.next && o.goesOn == g.goesOn && o.x86 == g.x86 {
			c.bury(o.ids)
			*o = g
			return
		}
	}
	c.kept[vpn] = append(c.kept[vpn], g)
}

// bury marks retired blocks dropped for good. Their records stay (newBlock).
func (c *CPU) bury(ids []uint32) {
	for _, id := range ids {
		c.dropMetered(id)
		c.blocks[id].gen = dead
	}
}

// revive puts the blocks kept of the code that virtual page pc's holds in
// linear page lin, where none of the page's is in use, back into use. false:
// none were kept.
func (c *CPU) revive(cpu, pc, lin uint64) bool {
	vpn := pc >> 12
	// The blocks of pages the virtual page mapped before may be of the same
	// code: kept first.
	for k := 0; k < len(c.vpages[vpn]); {
		b := &c.blocks[c.vpages[vpn][k]]
		if from := uint64(b.page) << 12; from != lin {
			c.dropVPage(vpn, from)
			k = 0
			continue
		}
		if b.n > 0 {
			return false
		}
		k++
	}
	if len(c.kept[vpn]) == 0 {
		return false
	}
	if !c.unchanged(lin) {
		c.keepPage(lin)
	}
	is := func(g keptCode) bool { return g.hash == c.pages[lin].hash && g.x86 == c.x86 }
	next := uint64(0)
	if slices.ContainsFunc(c.kept[vpn], func(g keptCode) bool { return is(g) && g.goesOn }) {
		if at, ok := c.fetchPage(cpu, pc+pageSize); ok {
			if !c.unchanged(at) {
				c.keepPage(at)
			}
			if c.pages[lin] == nil { // it went as the page after it was looked at
				return false
			}
			next = at
		}
	}
	k := slices.IndexFunc(c.kept[vpn], func(g keptCode) bool {
		return is(g) && (!g.goesOn || next != 0 && c.pages[next].hash == g.next)
	})
	if k < 0 {
		return false
	}
	g := c.kept[vpn][k]
	c.kept[vpn] = slices.Delete(c.kept[vpn], k, k+1)
	c.retire(vpn, lin) // records without code
	p := c.pages[lin]
	for _, id := range g.ids {
		b := &c.blocks[id]
		b.page, b.gen = uint32(lin>>12), c.gen
		p.ids = append(p.ids, id)
		if b.next != 0 {
			b.next = uint32(next >> 12)
			np := c.pages[next]
			np.ids = append(np.ids, id)
		}
		c.byPC.set(c.blocks, id)
	}
	c.vpages[vpn] = g.ids
	c.stats.Revived += len(g.ids)
	return true
}

// uncache empties the jump cache's entry of pc, if it has one of the
// epoch.
func (c *CPU) uncache(pc uint64) {
	i := jumpIndex(pc)
	for _, e := range []*[2]uint64{&c.st.jump[i], &c.st.jump[i^jumpWay]} {
		if e[0] == c.st.jumpTag(pc) {
			e[0] = invalidTag
		}
	}
}

// The generations of blocks out of use, never current ones: a dropped
// block's, and that of one kept for its code to come back (CPU.kept).
const (
	dead    = ^uint64(0)
	retired = dead - 1
)

// dropMetered drops block id's metered translation.
func (c *CPU) dropMetered(id uint32) {
	if m, ok := c.metered[id]; ok {
		if m != noMetered {
			c.blocks[m].gen = dead
		}
		delete(c.metered, id)
	}
}

// forget marks block id dropped, which has left byPC, and takes it out
// of vpages. Its record stays if it has code (newBlock). The links to its
// page from other pages must be undone first (unlinkPages): a link goes
// only to a block of vpages (FlushRange).
func (c *CPU) forget(id uint32) {
	c.dropMetered(id)
	b := &c.blocks[id]
	vpn := b.pc >> 12
	l := c.vpages[vpn]
	for i, o := range l {
		if o == id {
			l[i] = l[len(l)-1]
			l = l[:len(l)-1]
			break
		}
	}
	if len(l) == 0 {
		delete(c.vpages, vpn)
	} else {
		c.vpages[vpn] = l
	}
	for _, page := range []uint32{b.page, b.next} {
		p := c.pages[uint64(page)<<12]
		if p == nil || b.n == 0 || page == 0 {
			continue
		}
		for i, o := range p.ids {
			if o == id {
				p.ids[i] = p.ids[len(p.ids)-1]
				p.ids = p.ids[:len(p.ids)-1]
				break
			}
		}
	}
	b.gen = dead
	if b.n == 0 {
		c.freeBlocks = append(c.freeBlocks, id)
	}
}

func (c *CPU) resetArena() {
	c.arena.ring.reset()
	// The jump cache's addresses point into code the arena now reuses:
	// none may lead a mispredicted tag check into the middle of a block
	// (an access whose x17 and x24 are no TLB page and offset there).
	// Entries of the old epoch never match; their addresses go to 0.
	for i := range c.st.jump {
		c.st.jump[i][1] = 0
	}
	c.stats.Resets++
	c.blocks = c.blocks[:0]
	c.freeBlocks = c.freeBlocks[:0]
	for k := range c.chunks {
		c.chunks[k].empty()
	}
	c.farLinked = c.farLinked[:0]
	c.st.misc[miscLinked] = 0
	clear(c.metered)
	c.byPC.clear()
	clear(c.pages)
	clear(c.vpages)
	clear(c.kept)
	c.st.newEpoch()
}

// empty forgets what the chunk held.
func (m *chunkMeta) empty() {
	m.blocks = m.blocks[:0]
	m.sites = m.sites[:0]
	m.nlinks = 0
	clear(m.far)
}

// recordBytes is what a block record costs: its own bytes, its place in
// byPC (at most half full), in its chunk's list and in its page's.
const recordBytes = int(unsafe.Sizeof(block{})) + 8 + 8 + 4

// used is the bytes the translations take: the chunks' code, the block
// records and their tables, the link slots taken and the sites, and the
// records of the pages that hold code.
func (c *CPU) used() int {
	n := c.arena.ring.used() + len(c.blocks)*recordBytes + 4*len(c.freeBlocks)
	for k := range c.chunks {
		m := &c.chunks[k]
		n += 16*m.nlinks + 4*len(m.sites) + 8*len(m.far)
	}
	return n + 128*len(c.pages) + 64*len(c.vpages) + 128*len(c.kept)
}

// makeRoom brings used under the budget: it empties the oldest chunks
// (those after the current one, in the ring's order), and if that is
// not enough, as when records without code are many, resets the arena.
func (c *CPU) makeRoom() {
	r := &c.arena.ring
	for c.used() > c.budget {
		k := r.next()
		for k != r.cur && r.empty(k) {
			k = (k + 1) % r.n
		}
		if k == r.cur {
			c.resetArena()
			return
		}
		c.evict(k)
	}
}

// nextChunk makes the next chunk current, emptied first if it holds
// blocks (the oldest of the arena's).
func (c *CPU) nextChunk() {
	r := &c.arena.ring
	if k := r.next(); !r.empty(k) {
		c.evict(k)
	}
	r.advance()
}

// evict empties chunk k, which is not the current one: the translations
// in it go, and nothing leads into it any more.
//
//   - The pages its blocks translate go, with every block of theirs in
//     any chunk (dropPage): links within a page join blocks that are
//     dropped together, and the links to them from other pages are undone.
//   - Every link slot whose link goes into the chunk, a dropped block's
//     or a live one's, goes back to the unlinked stub; the jump cache
//     starts a new epoch, with no address into the chunk: a mispredicted
//     check leads into no code the chunk will hold next.
//   - Its blocks' records, their metered translations' and its link slots
//     are given back.
func (c *CPU) evict(k int) {
	c.drainLinked()
	m := &c.chunks[k]
	vpns := map[uint64]bool{}
	for _, e := range m.blocks {
		if b := &c.blocks[uint32(e)]; b.gen < retired && !b.metered && c.pages[uint64(b.page)<<12] != nil {
			c.dropPageOf(uint64(b.page)<<12, vpns)
		}
	}
	for vpn, l := range c.kept {
		l = slices.DeleteFunc(l, func(g keptCode) bool {
			in := slices.ContainsFunc(g.ids, func(id uint32) bool { return int(c.blocks[id].addr/arenaChunk) == k })
			if in {
				c.bury(g.ids)
			}
			return in
		})
		if len(l) == 0 {
			delete(c.kept, vpn)
		} else {
			c.kept[vpn] = l
		}
	}
	for _, e := range m.blocks {
		id := uint32(e)
		b := &c.blocks[id]
		if got, ok := c.byPC.get(c.blocks, b.pc); ok && got == id {
			vpns[b.pc>>12] = true
			c.byPC.remove(c.blocks, b.pc)
			c.uncache(b.pc)
			c.forget(id)
		}
	}
	c.unlinkVPages(vpns)
	for base, mt := range c.metered {
		if mt != noMetered && int(c.blocks[mt].addr/arenaChunk) == k {
			delete(c.metered, base)
		}
	}
	lo, hi := uint64(c.arena.base)+uint64(k*arenaChunk), uint64(c.arena.base)+uint64((k+1)*arenaChunk)
	unlinked := uint64(c.arena.stubs[stubUnlinked])
	for j := range c.chunks {
		for s := range c.chunks[j].nlinks {
			if l := &c.st.links[j*slotsPerChunk+s]; l[0] >= lo && l[0] < hi {
				l[0] = unlinked
			}
		}
	}
	far := c.farLinked[:0]
	for _, s := range c.farLinked {
		if int(s)/slotsPerChunk != k && c.st.links[s][0] != unlinked {
			far = append(far, s)
		}
	}
	c.farLinked = far
	c.st.newEpoch()
	for i := range c.st.jump {
		if a := c.st.jump[i][1]; a >= lo && a < hi {
			c.st.jump[i][1] = 0
		}
	}
	for _, e := range m.blocks {
		id := uint32(e)
		c.blocks[id] = block{gen: dead}
		c.freeBlocks = append(c.freeBlocks, id)
	}
	m.empty()
	c.arena.ring.clear(k)
	c.arena.decommit(k) // the memory of its code and slots back to the system
	c.stats.Evictions++
}

// blockAt is the block whose code holds the host address a. A chunk's
// list is in the order of its code; a record with code keeps its slot
// until its chunk is emptied (newBlock), so the block is the one that
// code is of, dropped or not.
func (c *CPU) blockAt(a uintptr) *block {
	off := uint64(a - c.arena.base)
	m := &c.chunks[off/arenaChunk]
	i := sort.Search(len(m.blocks), func(i int) bool { return m.blocks[i]>>32 > off }) - 1
	if i < 0 {
		panic(fmt.Sprintf("translate: no block at %#x", a))
	}
	return &c.blocks[uint32(m.blocks[i])]
}

// siteAt is the instruction of the access at byte offset off of the
// block's code.
func (c *CPU) siteAt(b *block, off uintptr) int {
	for _, s := range c.chunks[b.addr/arenaChunk].sites[b.sites : b.sites+uint32(b.nsites)] {
		if uintptr(s>>8)*uintptr(host.unit) == off {
			return int(s & 0xff)
		}
	}
	panic(fmt.Sprintf("translate: no access at %#x of the block at %#x", off, b.pc))
}

// invalidateStoreTarget drops the translations a store kwemu is about to
// make could change: for an instruction of the loads-and-stores group,
// or DC ZVA, the pages of every address it may write; for IC IVAU, the
// page of its address. On several CPUs it appends those pages to stored:
// the other CPUs are told after the store (wrote).
func (c *CPU) invalidateStoreTarget(cpu uint64, stored []uint64) []uint64 {
	if len(c.pages) == 0 && c.shared == nil {
		return stored
	}
	if c.x86 {
		i, _ := c.decodeAt(cpu, c.pc) // not decoded: it stores nothing
		return c.invalidateStoreTargetX86(cpu, &i, stored)
	}
	lin, ok := c.fetchPage(cpu, c.pc)
	if !ok {
		return stored
	}
	w := c.le32(lin + c.pc&0xfff)
	if isICIVAU(w) {
		// Code at Xt changed, maybe by the kernel (read() into it),
		// which no store of the guest showed: its page's translations go,
		// on every CPU (shared.go).
		g := bits(w, 4, 0)
		if g == 31 {
			return stored
		}
		page, ok := c.walk(cpu, c.st.regs[g], accRead)
		if !ok {
			page, ok = c.walk(cpu, c.st.regs[g], accExec) // an execute-only page
		}
		if !ok {
			return stored
		}
		if c.shared != nil {
			c.shared.changed(page)
		}
		if c.pages[page] != nil {
			c.dropPage(page)
		}
		return stored
	}
	if c.shared != nil && isISB(w) {
		c.syncCode()
		return stored
	}
	if len(c.pages) == 0 && c.shared == nil {
		return stored
	}
	lo, hi, ok := c.storeRange(w)
	if !ok {
		return stored
	}
	for va := lo &^ 0xfff; va < hi; va += pageSize {
		if page, ok := c.walk(cpu, va, accWrite); ok {
			stored = c.target(page, stored)
		}
		if va+pageSize < va {
			break
		}
	}
	return stored
}

// target is invalidateStoreTarget of one page.
func (c *CPU) target(page uint64, stored []uint64) []uint64 {
	if c.pages[page] != nil {
		c.dropPage(page)
	}
	if c.shared != nil {
		stored = append(stored, page)
	}
	return stored
}

// isICIVAU says whether w is IC IVAU, Xt, which a program runs after it
// changed code (a store, or the kernel's write) and before it runs it.
func isICIVAU(w uint32) bool { return w&0xffffffe0 == 0xd50b7520 }

// isISB says whether w is ISB.
func isISB(w uint32) bool { return w&0xfffff0ff == 0xd50330df }

// isBarrier says whether w is DMB or DSB (of any domain and kind).
func isBarrier(w uint32) bool { return w&0xfffff0ff == 0xd50330bf || w&0xfffff0ff == 0xd503309f }

// storeRange is the range of guest virtual addresses the instruction w
// (which kwemu is about to run) may write, from the current registers:
// stores of the loads-and-stores group and DC ZVA. Loads write nothing.
func (c *CPU) storeRange(w uint32) (lo, hi uint64, ok bool) {
	xsp := func(g uint32) uint64 { return c.st.regs[g] } // 31 is sp
	x := func(g uint32) uint64 {
		if g == 31 {
			return 0
		}
		return c.st.regs[g]
	}
	if w&0xffffffe0 == 0xd50b7420 { // DC ZVA, Xt
		a := x(bits(w, 4, 0)) &^ 63
		return a, a + 64, true
	}
	if w&0x0a000000 != 0x08000000 {
		return 0, 0, false
	}
	base := xsp(bits(w, 9, 5))
	simd := bits(w, 26, 26) == 1
	switch {
	case w&0x3f000000 == 0x08000000: // exclusive and ordered (incl. CAS, CASP)
		if bits(w, 22, 22) == 1 && bits(w, 21, 21) == 0 && bits(w, 23, 23) == 0 {
			return 0, 0, false // LDXR, LDXP and their acquiring forms
		}
		return base, base + 16, true
	case w&0xbe000000 == 0x0c000000: // AdvSIMD structures
		if bits(w, 22, 22) == 1 {
			return 0, 0, false
		}
		return base, base + 64, true
	case w&0x3b000000 == 0x18000000: // literal: loads only
		return 0, 0, false
	case w&0x38000000 == 0x28000000: // pairs
		if bits(w, 22, 22) == 1 {
			return 0, 0, false
		}
		opc := bits(w, 31, 30)
		scale := uint32(2)
		if simd {
			scale = 2 + opc
		} else if opc == 2 {
			scale = 3
		}
		off := uint64(sext(uint64(bits(w, 21, 15)), 7) << scale)
		va := base + off
		if bits(w, 25, 23) == 1 {
			va = base
		}
		return va, va + 2<<scale, true
	case w&0x38000000 == 0x38000000: // single register, atomics
		if bits(w, 24, 24) == 0 && bits(w, 21, 21) == 1 && bits(w, 11, 10) == 0 {
			return base, base + 8, true // atomic memory operations, SWP
		}
		size := bits(w, 31, 30)
		opc := bits(w, 23, 22)
		scale := size
		if simd {
			if opc&1 == 1 {
				return 0, 0, false
			}
			if opc >= 2 {
				scale = 4
			}
		} else if opc != 0 {
			return 0, 0, false
		}
		var va uint64
		switch {
		case bits(w, 24, 24) == 1:
			va = base + uint64(bits(w, 21, 10))<<scale
		case bits(w, 21, 21) == 1:
			amount := uint32(0)
			if bits(w, 12, 12) == 1 {
				amount = scale
			}
			va = base + extendReg(x(bits(w, 20, 16)), bits(w, 15, 13), amount)
		case bits(w, 11, 10) == 1: // post-index
			va = base
		default:
			va = base + uint64(sext(uint64(bits(w, 20, 12)), 9))
		}
		return va, va + 1<<scale, true
	}
	return 0, 0, false
}

// mxcsrMasked is an MXCSR with every exception masked, rounding to
// nearest (Go's), the first value of the state's miscMXCSRSave.
const mxcsrMasked = 0x1f80
