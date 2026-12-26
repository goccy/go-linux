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
				if x86FMA || host.unit != amd64ISA.unit {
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
