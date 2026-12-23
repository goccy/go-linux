package translate

import "testing"

// LDAR, STLR and LDAPR are the host's own LDAR and STLR at the access's
// host address on an arm64 host, so that a guest with several CPUs keeps
// their ordering; the verifier holds them to a checked, aligned address.
func TestVerifyRefusesOrderedAccesses(t *testing.T) {
	// ldar x1, [x3]; stlr w2, [x7]; ldaprh w5, [x6]
	guestWords := []uint32{0xc8dffc61, 0x889ffce2, 0x78bfc0c5}
	const pc = 0x401000
	base := translateBlock(pc, guestWords)
	if base.n != len(guestWords) {
		t.Fatalf("translated %d of %d instructions", base.n, len(guestWords))
	}
	if err := verify(pc, base, len(base.links)); err != nil {
		t.Fatalf("the unchanged block: %v", err)
	}
	isOrdered := func(w uint32) bool { return w&0x3ffffc00 == 0x08dffc00 || w&0x3ffffc00 == 0x089ffc00 }
	find := func(tr translation, nth int, match func(uint32) bool) int {
		for i, w := range tr.words {
			if match(w) {
				if nth == 0 {
					return i
				}
				nth--
			}
		}
		t.Fatal("no such word")
		return -1
	}
	n := 0
	for _, w := range base.words {
		if isOrdered(w) {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("%d ordered accesses of the host's, want 3", n)
	}
	var a asm
	enc := func(f func(*asm)) uint32 {
		a.w = a.w[:0]
		f(&a)
		return a.w[0]
	}
	ldpRead := enc(func(a *asm) { a.ldpX(t3, t1, t1, tlbOffset) })
	ldpWrite := enc(func(a *asm) { a.ldpX(t3, t1, t1, tlbOffset+16) })
	for _, c := range []struct {
		name   string
		change func(tr *translation)
	}{
		{"an LDAR through the guest's address", func(tr *translation) {
			i := find(*tr, 0, isOrdered)
			tr.words[i] = tr.words[i]&^(31<<5) | uint32(t0)<<5
		}},
		{"an STLR through the read half", func(tr *translation) {
			tr.words[find(*tr, 0, func(w uint32) bool { return w == ldpWrite })] = ldpRead
		}},
		{"an LDAR wider than its check", func(tr *translation) {
			i := find(*tr, 2, isOrdered) // LDAPRH's: two bytes checked
			tr.words[i] |= 3 << 30
		}},
		{"an LDAR without its page's host address", func(tr *translation) {
			tr.words[find(*tr, 0, func(w uint32) bool { return w == wHostAddr })] = enc(func(a *asm) { a.movReg(0, 0) })
		}},
		{"an LDAR writing x28", func(tr *translation) {
			i := find(*tr, 0, isOrdered)
			tr.words[i] = tr.words[i]&^31 | 28
		}},
		{"an STLR of the state pointer", func(tr *translation) {
			i := find(*tr, 1, isOrdered)
			tr.words[i] = tr.words[i]&^31 | uint32(regS)
		}},
		{"an LDAR without its alignment test", func(tr *translation) {
			i := find(*tr, 0, func(w uint32) bool { return w == wAlign[3] })
			tr.words[i+1] = enc(func(a *asm) { a.movReg(0, 0) })
		}},
		{"an LDAR tested for less alignment than its bytes", func(tr *translation) {
			i := find(*tr, 0, func(w uint32) bool { return w == wAlign[3] })
			tr.words[i] = wAlign[2]
		}},
	} {
		tr := base
		tr.words = append([]uint32(nil), base.words...)
		c.change(&tr)
		if err := verify(pc, tr, len(base.links)); err == nil {
			t.Errorf("%s: accepted", c.name)
		} else {
			t.Logf("%s: %v", c.name, err)
		}
	}
	// Through a page cache's register (x19, SP): the cache's page, the
	// alignment still tested.
	// ldar x1, [x19]; stlrh w2, [sp]; ldaprb w5, [x19]
	cached := []uint32{0xc8dffe61, 0x489fffe2, 0x38bfc265}
	tr := translateBlock(pc, cached)
	if tr.n != len(cached) {
		t.Fatalf("translated %d of %d instructions through page caches", tr.n, len(cached))
	}
	if err := verify(pc, tr, len(tr.links)); err != nil {
		t.Fatalf("through page caches: %v", err)
	}
	i := find(tr, 0, func(w uint32) bool { return w == wAlign[3] })
	tr.words[i] = wAlign[2]
	if err := verify(pc, tr, len(tr.links)); err == nil {
		t.Error("an LDAR through a page cache tested for less alignment than its bytes: accepted")
	}
}
