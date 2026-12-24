package translate

import (
	"encoding/binary"
	mathbits "math/bits"
	"math/rand/v2"
	"testing"
)

// The SHA256 instructions (SHA256H, SHA256H2, SHA256SU0, SHA256SU1), as
// the architecture's pseudocode has them.
func sha256Ref(op cryptoOp, d, n, m [4]uint32) [4]uint32 {
	rotr := mathbits.RotateLeft32
	ror := func(x uint32, k int) uint32 { return rotr(x, -k) }
	switch op {
	case crSHA256H, crSHA256H2:
		x, y := d, n
		if op == crSHA256H2 {
			x, y = n, d
		}
		for e := range 4 {
			ch := y[0]&y[1] ^ ^y[0]&y[2]
			maj := x[0]&x[1] | (x[0]|x[1])&x[2]
			t := y[3] + (ror(y[0], 6) ^ ror(y[0], 11) ^ ror(y[0], 25)) + ch + m[e]
			x[3] += t
			y[3] = t + (ror(x[0], 2) ^ ror(x[0], 13) ^ ror(x[0], 22)) + maj
			x, y = [4]uint32{y[3], x[0], x[1], x[2]}, [4]uint32{x[3], y[0], y[1], y[2]}
		}
		if op == crSHA256H {
			return x
		}
		return y
	case crSHA256SU0:
		t := [4]uint32{d[1], d[2], d[3], n[0]}
		var r [4]uint32
		for e := range 4 {
			r[e] = d[e] + (ror(t[e], 7) ^ ror(t[e], 18) ^ t[e]>>3)
		}
		return r
	default: // crSHA256SU1
		sigma1 := func(x uint32) uint32 { return ror(x, 17) ^ ror(x, 19) ^ x>>10 }
		t0 := [4]uint32{n[1], n[2], n[3], m[0]}
		var r [4]uint32
		r[0] = sigma1(m[2]) + d[0] + t0[0]
		r[1] = sigma1(m[3]) + d[1] + t0[1]
		r[2] = sigma1(r[0]) + d[2] + t0[2]
		r[3] = sigma1(r[1]) + d[3] + t0[3]
		return r
	}
}

// sha256Program is SHA256 instructions on V0-V7, some with a register
// named twice, and what each is.
var sha256Program = []struct {
	word    uint32
	op      cryptoOp
	d, n, m uint32
}{
	{0x5e024020, crSHA256H, 0, 1, 2},   // sha256h q0, q1, v2.4s
	{0x5e025061, crSHA256H2, 1, 3, 2},  // sha256h2 q1, q3, v2.4s
	{0x5e044084, crSHA256H, 4, 4, 4},   // sha256h q4, q4, v4.4s
	{0x5e0650a5, crSHA256H2, 5, 5, 6},  // sha256h2 q5, q5, v6.4s
	{0x5e2828c6, crSHA256SU0, 6, 6, 0}, // sha256su0 v6.4s, v6.4s
	{0x5e2828e5, crSHA256SU0, 5, 7, 0}, // sha256su0 v5.4s, v7.4s
	{0x5e0760e3, crSHA256SU1, 3, 7, 7}, // sha256su1 v3.4s, v7.4s, v7.4s
	{0x5e026022, crSHA256SU1, 2, 1, 2}, // sha256su1 v2.4s, v1.4s, v2.4s
}

// The SHA256 instructions give the architecture's values: on an arm64
// host the processor's own, on an amd64 host in general registers and,
// where the host has them, with the SHA extensions.
func TestSHA256Instructions(t *testing.T) {
	ways := []bool{false}
	if host.unit != arm64ISA.unit && x86SHA {
		ways = append(ways, true)
	}
	shaHost := x86SHA
	defer func() { x86SHA = shaHost }()
	le := binary.LittleEndian
	const va = 0x400000
	rng := rand.New(rand.NewPCG(5, 6))
	for _, sha := range ways {
		x86SHA = sha
		for round := range 20 {
			var v [8][4]uint32
			for r := range v {
				for k := range v[r] {
					v[r][k] = rng.Uint32()
				}
			}
			m := newMachine(t)
			for r := range v {
				for k := range v[r] {
					le.PutUint32(m.mem[testRegs+regsV+16*r+4*k:], v[r][k])
				}
			}
			p := m.page()
			var words []uint32
			want := v
			for _, i := range sha256Program {
				words = append(words, i.word)
				want[i.d] = sha256Ref(i.op, want[i.d], want[i.n], want[i.m])
			}
			m.put(p, append(words, 0xd4000001)...) // svc #0
			m.mapPage(va, p, pteR|pteX)
			m.hot(va)
			if ev := m.run(va); ev != evSyscall {
				t.Fatalf("SHA extensions %v, round %d: event %d", sha, round, ev)
			}
			if st := m.cpu.Stats(); st.Kwemu != 0 || st.Refused != 0 {
				t.Fatalf("SHA extensions %v: %+v", sha, st)
			}
			for r := range v {
				var got [4]uint32
				for k := range got {
					got[k] = le.Uint32(m.mem[testRegs+regsV+16*r+4*k:])
				}
				if got != want[r] {
					t.Errorf("SHA extensions %v, round %d: v%d = %#x, want %#x", sha, round, r, got, want[r])
				}
			}
		}
	}
}

// The translations with the SHA extensions verify, on any host
// (translating and verifying runs none of them).
func TestX86SHA256TranslationsVerify(t *testing.T) {
	sha, ssse3, sse41, isa := x86SHA, x86SSSE3, x86SSE41, hostISA
	defer func() { x86SHA, x86SSSE3, x86SSE41, hostISA = sha, ssse3, sse41, isa }()
	// SHA2 among the host's features too: an arm64 host's may not have
	// it (Windows reports no such feature).
	x86SHA, x86SSSE3, x86SSE41, hostISA = true, true, true, hostISA|ISASHA2
	var words []uint32
	for _, i := range sha256Program {
		words = append(words, i.word)
	}
	words = append(words, 0xd4000001)
	const pc = 0x401000
	for _, metered := range []bool{false, true} {
		var tr translation
		if metered {
			tr = x86TranslateMetered(pc, words, ISAKwemu, false)
		} else {
			tr = x86TranslateUpTo(pc, words, ISAKwemu, false, nil)
		}
		if tr.n != len(words) {
			t.Fatalf("metered %v: translated %d of %d instructions", metered, tr.n, len(words))
		}
		if err := x86Verify(pc, tr, len(tr.links), metered); err != nil {
			t.Fatalf("metered %v: %v", metered, err)
		}
		// Every SHA256RNDS2, SHA256MSG1 and SHA256MSG2 there.
		seen := map[byte]bool{}
		for p := 0; p < len(tr.code); {
			i, ok := decodeX86(tr.code, p)
			if !ok {
				t.Fatalf("undecodable at %d", p)
			}
			if p+4 <= len(tr.code) && tr.code[p] == 0x0f && tr.code[p+1] == 0x38 {
				seen[tr.code[p+2]] = true
			}
			p += i.len
		}
		for _, op := range []byte{shaRNDS2, shaMSG1, shaMSG2} {
			if !seen[op] {
				t.Errorf("metered %v: no 0F 38 %#x", metered, op)
			}
		}
	}
}

// The SHA extensions' instructions and the shuffles decode with the XMM
// registers they read and write (SHA256RNDS2 also XMM0), only where the
// host has them, on registers only, and with no MXCSR of the guest's.
func TestX86DecodeSHA256(t *testing.T) {
	sha, ssse3, sse41 := x86SHA, x86SSSE3, x86SSE41
	defer func() { x86SHA, x86SSSE3, x86SSE41 = sha, ssse3, sse41 }()
	cases := []struct {
		name        string
		emit        func(a *xasm)
		read, write uint8
		needs       *bool
	}{
		{"sha256rnds2 xmm2, xmm4", func(a *xasm) { a.sha(shaRNDS2, 2, 4) }, 1<<2 | 1<<4 | 1, 1 << 2, &x86SHA},
		{"sha256msg1 xmm1, xmm2", func(a *xasm) { a.sha(shaMSG1, 1, 2) }, 1<<1 | 1<<2, 1 << 1, &x86SHA},
		{"sha256msg2 xmm0, xmm3", func(a *xasm) { a.sha(shaMSG2, 0, 3) }, 1<<0 | 1<<3, 1 << 0, &x86SHA},
		{"pshufd xmm3, xmm1, 0xb1", func(a *xasm) { a.pshufd(3, 1, 0xb1) }, 1 << 1, 1 << 3, nil},
		{"palignr xmm4, xmm2, 8", func(a *xasm) { a.palignr(4, 2, 8) }, 1<<4 | 1<<2, 1 << 4, &x86SSSE3},
		{"pblendw xmm2, xmm3, 0xf0", func(a *xasm) { a.pblendw(2, 3, 0xf0) }, 1<<2 | 1<<3, 1 << 2, &x86SSE41},
	}
	for _, c := range cases {
		x86SHA, x86SSSE3, x86SSE41 = true, true, true
		var a xasm
		c.emit(&a)
		i, ok := decodeX86(a.b, 0)
		if !ok || i.op != xSSE || i.len != len(a.b) || i.mxcsr || i.xread != c.read || i.xwrite != c.write {
			t.Errorf("%s: decoded %v %+v", c.name, ok, i)
		}
		if c.needs != nil {
			*c.needs = false
			if _, ok := decodeX86(a.b, 0); ok {
				t.Errorf("%s: decoded without its feature", c.name)
			}
		}
	}
	x86SHA = true
	for name, b := range map[string][]byte{
		"sha256rnds2 xmm2, [rax]": {0x0f, 0x38, 0xcb, 0x10},
		"sha256msg1 with REX.B":   {0x41, 0x0f, 0x38, 0xcc, 0xca},
		"66 0F 38 CB":             {0x66, 0x0f, 0x38, 0xcb, 0xd4},
		"0F 38 CE":                {0x0f, 0x38, 0xce, 0xd4},
		"pshufd xmm3, [rcx], 0":   {0x66, 0x0f, 0x70, 0x19, 0x00},
	} {
		if _, ok := decodeX86(b, 0); ok {
			t.Errorf("%s: decoded", name)
		}
	}
}
