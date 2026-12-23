package translate

import (
	"sync"
	"sync/atomic"
)

// Shared is what the translators of a guest's CPUs share, one CPU each
// (NewCPU): the guest's code that changed under them.
//
// A translator made by New serves a guest with one CPU, and so do its
// translations. Those of a Shared's translators run beside other CPUs
// that use the same memory, which takes three things more:
//
//   - The guest's barriers (DMB, DSB) are barriers of the host's (DMB
//     ISH), as kwemu's own are on several CPUs: translated loads and
//     stores are the host's own, and without them another CPU could see
//     them out of the order the guest asks for.
//   - The exclusives (LDXR and STXR, and their pairs) run in Go, and a
//     store-exclusive is a compare-and-swap of what its load-exclusive
//     read, as kwemu's are on several CPUs: so that a store of another
//     CPU between the two fails it. (Like kwemu's, it does not see a store
//     of the value that was there: the ABA case that such a monitor
//     allows.)
//   - Code a guest wrote on one CPU and runs on another: the architecture
//     has the writer say which code changed (IC IVAU of its lines) and the
//     CPU that runs it synchronize its instruction stream (ISB) first. A
//     translator records the page of each IC IVAU here, and each drops its
//     translations of the pages recorded since it last looked at its next
//     ISB and at each entry to kw_run. Code the kernel writes reaches each
//     CPU's translator as on one CPU, through the flushes of the kernel's
//     TLB maintenance, which runs on every CPU that maps it.
type Shared struct {
	// gen counts the pages recorded; page g is at pages[g%sharedPages]
	// while g is among the last sharedPages (mu).
	gen   atomic.Uint64
	mu    sync.Mutex
	pages [sharedPages]uint64
}

// sharedPages is how many recorded pages a translator can catch up on:
// one that has missed more drops every translation it has.
const sharedPages = 256

// NewShared returns the Shared of a guest with several CPUs.
func NewShared() *Shared { return &Shared{} }

// NewCPU returns the translator of one of s's CPUs, with codeMemory as
// New takes it, or an error where translated code cannot run.
func (s *Shared) NewCPU(codeMemory int64) (*CPU, error) {
	c, err := New(codeMemory)
	if err != nil {
		return nil, err
	}
	c.shared = s
	c.seen = s.gen.Load()
	return c, nil
}

// changed records that the code on the linear page lin changed. Each IC
// IVAU records its page, the same page again too: a CPU may have dropped
// and translated it again since the last record.
func (s *Shared) changed(lin uint64) {
	s.mu.Lock()
	g := s.gen.Load()
	s.pages[g%sharedPages] = lin
	s.gen.Store(g + 1)
	s.mu.Unlock()
}

// syncCode drops the translations of the pages whose code another CPU's
// guest (or this one's) said changed since c last looked: what ISB and
// the entry to kw_run see.
func (c *CPU) syncCode() {
	s := c.shared
	if s == nil || s.gen.Load() == c.seen {
		return
	}
	s.mu.Lock()
	g := s.gen.Load()
	var pages []uint64
	all := g-c.seen > sharedPages
	if !all {
		pages = make([]uint64, 0, g-c.seen)
		for x := c.seen; x < g; x++ {
			pages = append(pages, s.pages[x%sharedPages])
		}
	}
	s.mu.Unlock()
	c.seen = g
	if all {
		for lin := range c.pages {
			c.dropPage(lin)
		}
		return
	}
	for _, lin := range pages {
		if c.pages[lin] != nil {
			c.dropPage(lin)
		}
	}
}
