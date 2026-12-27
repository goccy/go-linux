package translate

// The arena of translated code is a ring of chunks (arenaChunk bytes
// each), each starting with a copy of the stubs: blocks go into the
// current chunk one after the other; when it is full, the next chunk in
// the ring becomes current, emptied first if it held blocks (CPU.evict:
// the oldest translations go, as Valgrind's translation table recycles
// its oldest sector, rather than all of them). How many chunks a CPU
// has follows from the memory it may use for translations (New).

const (
	arenaChunk = 32 << 20
	// maxChunks bounds the arena: 1 GiB.
	maxChunks = 32
	minChunks = 2
	// DefaultCodeMemory is the memory a CPU's translations may use when
	// none is given: code, block records, link slots, tables and copies of
	// the code's pages.
	DefaultCodeMemory = 256 << 20
	// slotsPerChunk: a link takes at least linkCodeBytes of its chunk
	// (state.go), so that a chunk's slots are never full first.
	slotsPerChunk = arenaChunk / linkCodeBytes
)

// ring is the placement of blocks in an arena's chunks.
type ring struct {
	n     int   // chunks
	start int   // where blocks begin in a chunk: after its stubs
	fill  []int // where the next block goes in each chunk (start: empty)
	cur   int   // the chunk blocks go into
}

// fits says whether n bytes of code fit the current chunk.
func (r *ring) fits(n int) bool { return r.fill[r.cur]+n <= arenaChunk }

// next is the chunk after the current one, which advance makes current.
func (r *ring) next() int { return (r.cur + 1) % r.n }

// advance makes the next chunk current, empty (CPU.evict emptied it).
func (r *ring) advance() {
	r.cur = r.next()
	r.fill[r.cur] = r.start
}

// empty says whether chunk k holds no block.
func (r *ring) empty(k int) bool { return r.fill[k] == r.start }

// clear empties chunk k.
func (r *ring) clear(k int) { r.fill[k] = r.start }

// reset empties every chunk: blocks go into the first again.
func (r *ring) reset() {
	for k := range r.fill {
		r.fill[k] = r.start
	}
	r.cur = 0
}

// used is the bytes of code the chunks hold, their stubs with them.
func (r *ring) used() int {
	n := 0
	for k := range r.fill {
		if !r.empty(k) {
			n += r.fill[k]
		}
	}
	return n
}

// chunksFor is how many chunks a CPU whose translations may use bytes
// has: what fits, between minChunks and maxChunks.
func chunksFor(bytes int64) int {
	if bytes <= 0 {
		bytes = DefaultCodeMemory
	}
	return int(min(max(bytes/arenaChunk, minChunks), maxChunks))
}
