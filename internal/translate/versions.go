package translate

import "slices"

// Translations are kept by the content of the page of code they are of. A
// virtual page maps other pages of memory in other processes, and pages
// are filled anew; but the code at an address is mostly one the address had
// before: a library that every process maps, a program that is started
// again. A version is the translations of one content of a virtual page,
// whichever page of memory holds it. It has a copy of that content, which a
// page is compared with, byte for byte: the translations one process of the
// guest caused run in another, so a hash that a program could make collide
// would not do.
//
// Each version has an epoch, a number that the tags of its blocks' entries
// in the jump cache hold, and state.epochs has the epochs of the versions
// that the virtual pages hold now, as looked at since the last flush. So a
// switch to another process empties state.epochs alone, and a page of code
// is looked at once after it, with one return to Go: the entries of all its
// blocks are valid again with its epoch, and those of the versions the page
// does not hold are not, without being touched.
//
// Links within a page (translate.go, linkRef) join blocks of one version
// and are never undone. Those to another page are undone when that one
// may hold another version (unlinkFar, unlinkPages).

// version is the translations of one content of a virtual page.
type version struct {
	vpn   uint64
	epoch uint64 // in bits 48-63; the epoch of no other version
	code  *pageCode
	x86   bool // x86-64 code
	// goesOn says that a block's last instruction goes on in the page after,
	// whose first bytes were nextStart.
	goesOn    bool
	nextStart [gxMaxLen]byte
	ids       []uint32 // its blocks
	cold      uint8    // the run at which a block of it is translated (block.cold)

	// While it is the one its virtual page holds (vpage.now): the linear
	// pages of its code and (goesOn) of the page after, and the flush
	// (CPU.gen) it was last found to be that after.
	lin, next uint64
	gen       uint64
}

// vpage is what a CPU has of a virtual page of code: the versions it had,
// the one used last at the end, and the one it was last found to hold (nil:
// not known).
type vpage struct {
	now      *version
	versions []*version
}

// maxVersions is how many versions of a virtual page are kept: code that
// is written again and again leaves one behind each time.
const maxVersions = 64

// The epochs of versions are the numbers from 1 to epochCount. The others
// are no version's: 0 and noEpoch are those of virtual pages whose version
// is not known, and the tags of 0xffff could be invalidTag.
const (
	epochCount = 0xfffd
	noEpoch    = 0xfffe << 48 // in state.epochs: known since the last flush, no more
)

// epochIndex is the entry of state.epochs of a virtual page number. Pages
// that share one take turns, which costs a return to Go, but never use each
// other's: no tag of the one's pcs has the epoch of the other's version.
func epochIndex(vpn uint64) uint64 { return vpn & (epochEntries - 1) }

// setEpoch makes v the version translated code finds at its virtual page.
func (c *CPU) setEpoch(v *version) {
	i := epochIndex(v.vpn)
	if c.st.epochs[i] == 0 {
		c.epochsSet = append(c.epochsSet, uint32(i))
	}
	c.st.epochs[i] = v.epoch
}

// unsetEpoch undoes setEpoch.
func (c *CPU) unsetEpoch(v *version) {
	if i := epochIndex(v.vpn); c.st.epochs[i] == v.epoch {
		c.st.epochs[i] = noEpoch // and not 0: the entry is in epochsSet
	}
}

// known is the version that virtual page vpn holds, if the CPU has looked at
// it since the last flush of the page; else nil. Links from other pages and
// state.epochs lead only to known versions.
func (c *CPU) known(vpn uint64) *version {
	if p := c.vpages[vpn]; p != nil && p.now != nil && p.now.gen == c.gen {
		return p.now
	}
	return nil
}

// clearEpochs makes every virtual page's version unknown to translated
// code.
func (c *CPU) clearEpochs() {
	for _, i := range c.epochsSet {
		c.st.epochs[i] = 0
	}
	c.epochsSet = c.epochsSet[:0]
}

// versionAt returns the version that virtual page vpn, which maps linear
// page lin, holds, a new one if its content is new, and makes it known, which
// none was; nil if the page changed meanwhile.
func (c *CPU) versionAt(cpu, vpn, lin uint64) *version {
	if p := c.vpages[vpn]; p != nil && p.now != nil {
		// Looking at the pages drops it if they changed.
		if v := p.now; v.lin == lin && c.unchanged(lin) && c.nextHolds(cpu, v) && p.now == v {
			c.stats.Revalidated++
			v.gen = c.gen
			return v
		}
		if p.now != nil {
			c.deactivate(p.now) // no link leads to it since the flush
		}
	}
	epoch := c.takeEpoch() // which may drop versions, and pages with them
	if !c.unchanged(lin) {
		c.keepPage(vpn, lin)
	}
	p := c.vpages[vpn]
	if p == nil {
		p = &vpage{}
		c.vpages[vpn] = p
	}
	next := uint64(0)
	code := c.pages[lin].code
	if slices.ContainsFunc(p.versions, func(v *version) bool { return v.goesOn && v.x86 == c.x86 && *v.code == *code }) {
		if at, ok := c.fetchPage(cpu, (vpn+1)<<12); ok {
			if !c.unchanged(at) {
				c.keepPage(vpn+1, at)
			}
			if c.pages[lin] == nil { // it went as the page after it was looked at
				c.freeEpochs = append(c.freeEpochs, epoch)
				return nil
			}
			next = at
		}
	}
	v := p.find(code, c.x86, c.pages[next])
	if v != nil {
		c.freeEpochs = append(c.freeEpochs, epoch)
		p.versions = slices.DeleteFunc(p.versions, func(o *version) bool { return o == v })
		c.stats.Revived += len(v.ids)
	} else {
		if len(p.versions) == maxVersions {
			c.dropVersion(p.versions[0])
		}
		// The blocks of a page whose content changes all the time (code
		// beside data it writes) would be translated for nothing at each:
		// the more contents it had, the later those of a new one are.
		v = &version{vpn: vpn, epoch: epoch, code: code, x86: c.x86, cold: uint8(host.coldRuns + len(p.versions)/4)}
	}
	p.versions = append(p.versions, v)
	p.now = v
	v.lin, v.next, v.gen = lin, 0, c.gen
	c.pages[lin].users = append(c.pages[lin].users, v)
	if v.goesOn {
		c.setNext(v, next)
	}
	return v
}

// find returns the version of a content of the page, code, that may run
// before the page next (nil: none, or not known), or nil: one with
// blocks that go on there rather than one without.
func (p *vpage) find(code *pageCode, x86 bool, next *codePage) *version {
	var found *version
	for _, v := range p.versions {
		if v.x86 != x86 || *v.code != *code {
			continue
		}
		if !v.goesOn {
			found = v
		} else if next != nil && v.nextStart == [gxMaxLen]byte(next.code[:]) {
			return v
		}
	}
	return found
}

// nextHolds says whether the page after v's, if code of v goes on there, is
// the one it was, of the same content.
func (c *CPU) nextHolds(cpu uint64, v *version) bool {
	if !v.goesOn {
		return true
	}
	next, ok := c.fetchPage(cpu, (v.vpn+1)<<12)
	return ok && next == v.next && c.unchanged(next)
}

// setNext says that code of v goes on in linear page next, one of c.pages.
func (c *CPU) setNext(v *version, next uint64) {
	p := c.pages[next]
	v.goesOn, v.next, v.nextStart = true, next, [gxMaxLen]byte(p.code[:])
	p.users = append(p.users, v)
}

// deactivate says that v is no longer what its virtual page was last found
// to hold. The caller undoes the links to the page from others, if v was
// known.
func (c *CPU) deactivate(v *version) {
	c.vpages[v.vpn].now = nil
	c.unsetEpoch(v)
	is := func(o *version) bool { return o == v }
	if p := c.pages[v.lin]; p != nil {
		p.users = slices.DeleteFunc(p.users, is)
	}
	if p := c.pages[v.next]; v.goesOn && p != nil {
		p.users = slices.DeleteFunc(p.users, is)
	}
}

// inUse says whether v is what its virtual page was last found to hold.
func (c *CPU) inUse(v *version) bool {
	p := c.vpages[v.vpn]
	return p != nil && p.now == v
}

// versionOf is the version block b is of; nil if that was dropped.
func (c *CPU) versionOf(b *block) *version {
	p := c.vpages[b.pc()>>12]
	if p == nil {
		return nil
	}
	k := slices.IndexFunc(p.versions, func(v *version) bool { return v.epoch == b.tag&^(1<<48-1) })
	if k < 0 {
		return nil
	}
	return p.versions[k]
}

// dropVersion drops v and its blocks for good. Its epoch may be taken again
// once no entry of the jump cache has it (takeEpoch). The caller undoes the
// links to its page from others, if it was known.
func (c *CPU) dropVersion(v *version) {
	p := c.vpages[v.vpn]
	if p.now == v {
		c.deactivate(v)
	}
	for _, id := range v.ids {
		c.byPC.remove(c.blocks, c.blocks[id].tag)
		delete(c.metered, id)
		if c.blocks[id].n == 0 {
			c.freeBlocks = append(c.freeBlocks, id)
		}
	}
	p.versions = slices.DeleteFunc(p.versions, func(o *version) bool { return o == v })
	if len(p.versions) == 0 {
		delete(c.vpages, v.vpn)
	}
	if len(v.ids) == 0 {
		c.freeEpochs = append(c.freeEpochs, v.epoch) // never in the jump cache
	} else {
		c.spentEpochs = append(c.spentEpochs, v.epoch)
	}
}

// takeEpoch takes an epoch no entry of the jump cache has.
func (c *CPU) takeEpoch() uint64 {
	for {
		if n := len(c.freeEpochs); n > 0 {
			e := c.freeEpochs[n-1]
			c.freeEpochs = c.freeEpochs[:n-1]
			return e
		}
		if c.lastEpoch < epochCount {
			c.lastEpoch++
			return c.lastEpoch << 48
		}
		if len(c.spentEpochs) == 0 {
			c.evictOldest()
			continue
		}
		var spent [1 << 16 / 64]uint64
		for _, e := range c.spentEpochs {
			spent[e>>54] |= 1 << (e >> 48 & 63)
		}
		for i := range c.st.jump {
			if t := c.st.jump[i][0]; spent[t>>54]&(1<<(t>>48&63)) != 0 {
				c.st.jump[i][0] = invalidTag
			}
		}
		c.freeEpochs, c.spentEpochs = c.spentEpochs, c.freeEpochs
	}
}
