package translate

// pcTable maps the tag of a guest pc in a version of its page (block.tag)
// to its block in CPU.blocks: an open-addressing hash table of block indexes
// plus one (0 is an empty slot), whose keys are the blocks' own tags. It
// costs 4 bytes a slot, where a Go map of the same costs several times that.
type pcTable struct {
	slots []uint32
	n     int // entries
}

// tagHash spreads both the pc and the epoch above it, which one product
// leaves in its top bits. Its bits 32 and up are used.
func tagHash(tag uint64) uint64 {
	const m = 0x9e3779b97f4a7c15
	h := tag * m
	return (h ^ h>>32) * m
}

// find returns the slot of tag, which holds its block or is empty.
func (t *pcTable) find(blocks []block, tag uint64) int {
	mask := uint64(len(t.slots) - 1)
	i := tagHash(tag) >> 32 & mask
	for {
		s := t.slots[i]
		if s == 0 || blocks[s-1].tag == tag {
			return int(i)
		}
		i = (i + 1) & mask
	}
}

// get returns the block of tag.
func (t *pcTable) get(blocks []block, tag uint64) (uint32, bool) {
	if t.n == 0 {
		return 0, false
	}
	s := t.slots[t.find(blocks, tag)]
	return s - 1, s != 0
}

// set makes id the block of its tag (blocks[id].tag).
func (t *pcTable) set(blocks []block, id uint32) {
	if 4*(t.n+1) > 3*len(t.slots) {
		t.grow(blocks)
	}
	i := t.find(blocks, blocks[id].tag)
	if t.slots[i] == 0 {
		t.n++
	}
	t.slots[i] = id + 1
}

// remove forgets the block of tag, keeping every other entry reachable
// from its home slot (backward-shift deletion).
func (t *pcTable) remove(blocks []block, tag uint64) {
	if t.n == 0 {
		return
	}
	mask := uint64(len(t.slots) - 1)
	i := uint64(t.find(blocks, tag))
	if t.slots[i] == 0 {
		return
	}
	t.slots[i] = 0
	t.n--
	j := i
	for {
		j = (j + 1) & mask
		s := t.slots[j]
		if s == 0 {
			return
		}
		home := tagHash(blocks[s-1].tag) >> 32 & mask
		// Move s into the hole at i unless its home lies cyclically in
		// (i, j].
		if (j > i && (home <= i || home > j)) || (j < i && home <= i && home > j) {
			t.slots[i] = s
			t.slots[j] = 0
			i = j
		}
	}
}

func (t *pcTable) grow(blocks []block) {
	old := t.slots
	size := max(2*len(old), 1024)
	t.slots = make([]uint32, size)
	t.n = 0
	for _, s := range old {
		if s != 0 {
			t.set(blocks, s-1)
		}
	}
}

func (t *pcTable) clear() {
	clear(t.slots)
	t.n = 0
}
