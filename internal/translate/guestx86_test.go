package translate

import (
	"fmt"
	"testing"
)

// gxForms calls f with an encoding of every opcode of the 0F, 0F38 and
// 0F3A maps and the one-byte map, with each prefix, legacy and VEX, of
// registers and of memory.
func gxForms(f func(name string, code []byte)) {
	tail := []byte{0x1b, 0, 0, 0, 0, 0, 0, 0} // an immediate
	for _, modrm := range [][]byte{{0xca}, {0x4a, 0x10}, {0x8c, 0x8a, 0, 1, 0, 0}} {
		for ext := range byte(8) {
			modrm := append([]byte(nil), modrm...)
			modrm[0] = modrm[0]&^0x38 | ext<<3
			for op := range 256 {
				rest := append(append([]byte{byte(op)}, modrm...), tail...)
				for m, esc := range [][]byte{{}, {0x0f}, {0x0f, 0x38}, {0x0f, 0x3a}} {
					for _, prefix := range [][]byte{{}, {0x66}, {0xf3}, {0xf2}, {0xf0}} {
						for _, rex := range [][]byte{{}, {0x4d}} {
							code := append(append(append(append([]byte(nil), prefix...), rex...), esc...), rest...)
							f(fmt.Sprintf("% x", code), code)
						}
					}
					if m == 0 {
						continue
					}
					for pp := range byte(8) {
						for w := range byte(2) {
							code := append([]byte{0xc4, 0xe0 | byte(m), w<<7 | 0x58 | pp}, rest...)
							f(fmt.Sprintf("% x", code), code)
						}
					}
				}
			}
		}
	}
}

// Every x86 instruction the lowering takes makes a block the verifier
// accepts, metered or not, whose accesses Go knows (fillX86).
func TestEveryLoweredX86InstructionVerifies(t *testing.T) {
	const pc = 0x401000
	taken, failed := 0, 0
	// Whether the host has the optional instructions that forms need.
	const optional = ISAAES | ISAPMULL | ISASHA1 | ISASHA2 | ISACRC32 | ISALSE
	everyForm := hostISA&optional == optional
	if host.unit == amd64ISA.unit {
		everyForm = x86FMA
	}
	gxForms(func(name string, code []byte) {
		i, ok := decodeGX(code)
		if !ok || failed > 20 {
			return
		}
		e, ok := i.effect()
		if !ok || i.jumps() {
			return
		}
		taken++
		fail := func(format string, args ...any) {
			failed++
			t.Errorf("%s (map %d op %#x/%d): %s", name, i.m, i.op, i.ext(), fmt.Sprintf(format, args...))
		}
		for _, metered := range []bool{false, true} {
			g := lowerGX(pc, code, len(code), 1, metered, nil)
			if g.n() != 1 {
				if everyForm {
					fail("not lowered")
				}
				return
			}
			exits, accesses := 0, 0
			for _, o := range g.ops {
				switch o.op {
				case opLoadStore, opAtomic:
					exits++
					accesses++
					if o.aligned {
						exits++
					}
				case opStep:
					exits++
				}
			}
			if exits > gxMaxExits || exits > 0 && !e.exits {
				fail("%d exits, effect says %t", exits, e.exits)
			}
			if i.isMem && accesses > 0 {
				if size, read, write := i.operandAccess(); size == 0 || !read && !write {
					fail("no access known")
				}
			}
			tr := host.build(pc, g, metered)
			if err := host.verify(pc, tr, 0, len(tr.links), metered); err != nil {
				fail("%v", err)
				return
			}
		}
	})
	t.Logf("%d encodings taken", taken)
	if taken < 1000 {
		t.Errorf("only %d encodings taken", taken)
	}
}

// Encodings an x86 processor refuses, for a reserved field of the VEX prefix
// or a LOCK of what cannot be locked, are left to kwemu, which refuses them;
// their valid neighbors are taken.
func TestReservedX86EncodingsAreKwemus(t *testing.T) {
	s := NewShared()
	c := &CPU{shared: s, x86: true}
	for _, e := range []struct {
		name  string
		code  []byte
		taken bool
	}{
		{"vmovaps ymm2, ymm3", []byte{0xc5, 0xfc, 0x28, 0xd3}, true},
		{"vmovaps, vvvv", []byte{0xc5, 0xf4, 0x28, 0xd3}, false},
		{"vucomiss, vvvv", []byte{0xc5, 0xf0, 0x2e, 0xd3}, false},
		{"vsqrtss with a second source", []byte{0xc5, 0xf2, 0x51, 0xd3}, true},
		{"vsqrtps, vvvv", []byte{0xc5, 0xf0, 0x51, 0xd3}, false},
		{"vpermq ymm2, ymm3, 1", []byte{0xc4, 0xe3, 0xfd, 0x00, 0xd3, 1}, true},
		{"vpermq, W0", []byte{0xc4, 0xe3, 0x7d, 0x00, 0xd3, 1}, false},
		{"vpermd, W0", []byte{0xc4, 0xe2, 0x75, 0x36, 0xd3}, true},
		{"vpermd, W1", []byte{0xc4, 0xe2, 0xf5, 0x36, 0xd3}, false},
		{"vaesenc of 256 bits", []byte{0xc4, 0xe2, 0x7d, 0xdc, 0xd1}, false},
		{"vpclmulqdq of 256 bits", []byte{0xc4, 0xe3, 0x7d, 0x44, 0xd1, 0}, false},
		{"rorx eax, ebx, 3", []byte{0xc4, 0xe3, 0x7b, 0xf0, 0xc3, 3}, true},
		{"rorx, vvvv", []byte{0xc4, 0xe3, 0x73, 0xf0, 0xc3, 3}, false},
		{"lock movaps", []byte{0xf0, 0x0f, 0x28, 0x53, 0x40}, false},
		{"lock cmpxchg16b", []byte{0xf0, 0x48, 0x0f, 0xc7, 0x4b, 0x40}, true},
		{"cmpxchg16b with a VEX prefix", []byte{0xc4, 0xe1, 0xf8, 0xc7, 0x4b, 0x40}, false},
	} {
		i, ok := decodeGX(append(e.code, make([]byte, 8)...))
		if !ok {
			if e.taken {
				t.Errorf("%s: not decoded", e.name)
			}
			continue
		}
		_, lowered := i.effect()
		inGo := c.whole16(&i)
		if (lowered || inGo) != e.taken {
			t.Errorf("%s: lowered %v, run in Go %v; want taken %v", e.name, lowered, inGo, e.taken)
		}
	}
}
