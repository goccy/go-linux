package kernel_test

import (
	"encoding/binary"
	"flag"
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/goccy/go-linux/internal/kernel"
	"github.com/goccy/go-linux/internal/session"
	"github.com/goccy/go-linux/internal/translate"
)

var x86Seed = flag.Uint64("x86seed", 1, "the seed of TestTranslatedX86CodeMatchesKwemu's program")

// The registers of the programs x86Program makes: r14 is where a snippet
// writes its results, r15 the data its memory operands are in, rsi a small
// number to index it with, and rsp the stack. The others are the
// instructions' to change.
var x86Free = []int{0, 1, 2, 3, 5, 7, 8, 9, 10, 11, 12, 13}

const (
	x86Snippets = 3500
	// x86VecSnippets is the snippets of a program of vector instructions.
	x86VecSnippets = 1200
	// x86Rounds is how often the program runs its snippets. kwemu runs code
	// the first few times, and what follows an instruction that is always
	// its own is counted only once the code before that is translated.
	x86Rounds = 100
	// x86RecordBytes is what a snippet writes: its flags, and x86Free.
	x86RecordBytes = 8 * 13
	// x86VecRecordBytes: and MXCSR and YMM0-YMM15.
	x86VecRecordBytes = x86RecordBytes + 8 + 16*32
	x86DataBytes      = 4096
	// x86NoNaNs is where a program of vector instructions has a mask of
	// what no NaN is without, singles and doubles.
	x86NoNaNs = x86DataBytes - 32

	x86Base = 0x400000
	x86Data = 0x10000000 // the values of the registers, the data, the results
)

// x86Asm makes x86-64 code.
type x86Asm struct {
	b   []byte
	rng *rand.Rand
}

func (a *x86Asm) emit(b ...byte) { a.b = append(a.b, b...) }

func (a *x86Asm) imm(v int64, bytes int) {
	for range bytes {
		a.b = append(a.b, byte(v))
		v >>= 8
	}
}

// operand is a ModRM operand: a register, or memory at r15 + disp, with
// rsi << scale if index.
type operand struct {
	reg   int
	mem   bool
	index bool
	scale byte
	disp  int32
}

func (a *x86Asm) free() int { return x86Free[a.rng.IntN(len(x86Free))] }

// rm is a random operand of size bits.
func (a *x86Asm) rm() operand {
	if a.rng.IntN(3) != 0 {
		return operand{reg: a.free()}
	}
	return a.memory()
}

func (a *x86Asm) memory() operand {
	o := operand{mem: true, index: a.rng.IntN(2) == 0, scale: byte(a.rng.IntN(4))}
	switch a.rng.IntN(3) {
	case 0:
		o.disp = int32(a.rng.IntN(100))
	case 1:
		o.disp = int32(a.rng.IntN(x86DataBytes - 600))
	}
	return o
}

// op emits an instruction with a ModRM byte: prefixes, opcode (its map's
// bytes first), of size bits (8 to 64), its reg field and operand.
func (a *x86Asm) op(size int, opcode []byte, reg int, rm operand) {
	if size == 16 {
		a.emit(0x66)
	}
	rex := byte(0)
	if size == 64 {
		rex |= 8
	}
	if reg >= 8 {
		rex |= 4
	}
	if rm.mem {
		rex |= 1
	} else if rm.reg >= 8 {
		rex |= 1
	}
	// Without it, half of the time, the byte registers 4 to 7 are AH to BH.
	if rex != 0 || size == 8 && a.rng.IntN(2) == 0 {
		a.emit(0x40 | rex)
	}
	a.emit(opcode...)
	r := byte(reg&7) << 3
	switch {
	case !rm.mem:
		a.emit(0xc0 | r | byte(rm.reg&7))
	case rm.index:
		a.emit(0x84|r, rm.scale<<6|6<<3|7)
		a.imm(int64(rm.disp), 4)
	default:
		a.emit(0x87 | r)
		a.imm(int64(rm.disp), 4)
	}
}

func (a *x86Asm) size() int { return []int{8, 16, 32, 32, 64, 64}[a.rng.IntN(6)] }

func wide(size int) byte {
	if size == 8 {
		return 0
	}
	return 1
}

// value is a number of up to size bits, often one at the edge of a range.
func (a *x86Asm) value() int64 {
	switch a.rng.IntN(4) {
	case 0:
		return []int64{0, 1, -1, 0x7f, 0x80, -0x80, 0x7fff, 0x8000, 0x7fffffff, 0x80000000, -0x80000000, 1 << 62, -1 << 63, 1<<63 - 1}[a.rng.IntN(14)]
	case 1:
		return int64(a.rng.IntN(256))
	case 2:
		return int64(int32(a.rng.Uint32()))
	}
	return int64(a.rng.Uint64())
}

// x86Kind makes the instructions of a kind.
type x86Kind struct {
	name string
	emit func(a *x86Asm)
}

// x86Kinds make the instructions, one each call, by what they are called.
var x86Kinds = []x86Kind{
	{"alu rm, r", func(a *x86Asm) {
		s := a.size()
		a.op(s, []byte{byte(a.rng.IntN(8))<<3 | wide(s)}, a.free(), a.rm())
	}},
	{"alu r, rm", func(a *x86Asm) {
		s := a.size()
		a.op(s, []byte{byte(a.rng.IntN(8))<<3 | 2 | wide(s)}, a.free(), a.rm())
	}},
	{"alu rm, imm", func(a *x86Asm) {
		s := a.size()
		k := a.rng.IntN(8)
		if s != 8 && a.rng.IntN(2) == 0 {
			a.op(s, []byte{0x83}, k, a.rm())
			a.imm(a.value(), 1)
			return
		}
		a.op(s, []byte{0x80 | wide(s)}, k, a.rm())
		a.imm(a.value(), min(s, 32)/8)
	}},
	{"alu rax, imm", func(a *x86Asm) {
		a.emit(byte(a.rng.IntN(8))<<3 | 5)
		a.imm(a.value(), 4)
	}},
	{"test", func(a *x86Asm) {
		s := a.size()
		if a.rng.IntN(2) == 0 {
			r := a.free()
			a.op(s, []byte{0x84 | wide(s)}, r, operand{reg: r})
			return
		}
		a.op(s, []byte{0x84 | wide(s)}, a.free(), a.rm())
	}},
	{"xor r, r", func(a *x86Asm) {
		r := a.free()
		a.op(32, []byte{0x31}, r, operand{reg: r})
	}},
	{"mov", func(a *x86Asm) {
		s := a.size()
		a.op(s, []byte{0x88 | byte(a.rng.IntN(2))<<1 | wide(s)}, a.free(), a.rm())
	}},
	{"mov rm, imm", func(a *x86Asm) {
		s := a.size()
		a.op(s, []byte{0xc6 | wide(s)}, 0, a.rm())
		a.imm(a.value(), min(s, 32)/8)
	}},
	{"mov r, imm64", func(a *x86Asm) {
		r := a.free()
		a.emit(0x48|byte(r>>3), 0xb8|byte(r&7))
		a.imm(a.value(), 8)
	}},
	{"movzx, movsx", func(a *x86Asm) {
		a.op([]int{16, 32, 64}[a.rng.IntN(3)], []byte{0x0f, []byte{0xb6, 0xb7, 0xbe, 0xbf}[a.rng.IntN(4)]}, a.free(), a.rm())
	}},
	{"movsxd", func(a *x86Asm) { a.op(64, []byte{0x63}, a.free(), a.rm()) }},
	{"lea", func(a *x86Asm) {
		a.op([]int{16, 32, 64}[a.rng.IntN(3)], []byte{0x8d}, []int{0, 1, 2, 3}[a.rng.IntN(4)], a.memory())
	}},
	{"xchg", func(a *x86Asm) {
		s := a.size()
		a.op(s, []byte{0x86 | wide(s)}, a.free(), operand{reg: a.free()})
	}},
	{"inc, dec", func(a *x86Asm) {
		s := a.size()
		a.op(s, []byte{0xfe | wide(s)}, a.rng.IntN(2), a.rm())
	}},
	{"not, neg", func(a *x86Asm) {
		s := a.size()
		a.op(s, []byte{0xf6 | wide(s)}, 2+a.rng.IntN(2), a.rm())
	}},
	{"mul, imul", func(a *x86Asm) {
		s := a.size()
		a.op(s, []byte{0xf6 | wide(s)}, 4+a.rng.IntN(2), a.rm())
	}},
	{"div, idiv", func(a *x86Asm) {
		// Of a dividend that fits: rdx its sign or 0, the divisor made odd
		// and not -1.
		s := []int{32, 64}[a.rng.IntN(2)]
		r := []int{3, 7, 9, 12}[a.rng.IntN(4)]
		k := a.rng.IntN(2)
		a.op(s, []byte{0x83}, 1, operand{reg: r}) // or r, 1
		a.imm(1, 1)
		a.op(s, []byte{0x83}, 4, operand{reg: r}) // and r, 0x7f...
		a.imm(0x7f, 1)
		if k == 0 {
			a.emit(0x31, 0xd2) // xor edx, edx
		} else if s == 64 {
			a.emit(0x48, 0x99) // cqo
		} else {
			a.emit(0x99) // cdq
		}
		a.op(s, []byte{0xf7}, 6+k, operand{reg: r})
	}},
	{"imul r, rm", func(a *x86Asm) {
		s := []int{16, 32, 64}[a.rng.IntN(3)]
		switch a.rng.IntN(3) {
		case 0:
			a.op(s, []byte{0x0f, 0xaf}, a.free(), a.rm())
		case 1:
			a.op(s, []byte{0x6b}, a.free(), a.rm())
			a.imm(a.value(), 1)
		default:
			a.op(s, []byte{0x69}, a.free(), a.rm())
			a.imm(a.value(), min(s, 32)/8)
		}
	}},
	{"shift by imm", func(a *x86Asm) {
		s := a.size()
		k := a.rng.IntN(8)
		switch a.rng.IntN(3) {
		case 0:
			a.op(s, []byte{0xd0 | wide(s)}, k, a.rm())
		default:
			a.op(s, []byte{0xc0 | wide(s)}, k, a.rm())
			a.imm(int64(a.rng.IntN(70)), 1)
		}
	}},
	{"shift by cl", func(a *x86Asm) {
		s := a.size()
		if a.rng.IntN(2) == 0 {
			a.op(32, []byte{0x83}, 4, operand{reg: 1}) // and ecx, small
			a.imm([]int64{0, 1, 3, 0x20, 0x21}[a.rng.IntN(5)], 1)
		}
		a.op(s, []byte{0xd2 | wide(s)}, a.rng.IntN(8), a.rm())
	}},
	{"shld, shrd", func(a *x86Asm) {
		op := []byte{0xa4, 0xac}[a.rng.IntN(2)]
		a.op([]int{16, 32, 64}[a.rng.IntN(3)], []byte{0x0f, op}, a.free(), a.rm())
		a.imm(int64([]int{0, 1, a.rng.IntN(70)}[a.rng.IntN(3)]), 1)
	}},
	{"bt ... btc", func(a *x86Asm) {
		s := []int{16, 32, 64}[a.rng.IntN(3)]
		if a.rng.IntN(2) == 0 {
			a.op(s, []byte{0x0f, 0xa3 | byte(a.rng.IntN(4))<<3}, a.free(), operand{reg: a.free()})
			return
		}
		a.op(s, []byte{0x0f, 0xba}, 4+a.rng.IntN(4), a.rm())
		a.imm(int64(a.rng.IntN(256)), 1)
	}},
	{"bsf, bsr", func(a *x86Asm) {
		a.op([]int{16, 32, 64}[a.rng.IntN(3)], []byte{0x0f, 0xbc | byte(a.rng.IntN(2))}, a.free(), a.rm())
	}},
	{"bswap", func(a *x86Asm) {
		r := a.free()
		a.emit(0x40|byte(a.rng.IntN(2))<<3|byte(r>>3), 0x0f, 0xc8|byte(r&7))
	}},
	{"cbw ... cqo", func(a *x86Asm) {
		a.emit([][]byte{{0x66}, {}, {0x48}}[a.rng.IntN(3)]...)
		a.emit(0x98 | byte(a.rng.IntN(2)))
	}},
	{"setcc", func(a *x86Asm) { a.op(8, []byte{0x0f, 0x90 | byte(a.rng.IntN(16))}, 0, a.rm()) }},
	{"cmovcc", func(a *x86Asm) {
		a.op([]int{16, 32, 64}[a.rng.IntN(3)], []byte{0x0f, 0x40 | byte(a.rng.IntN(16))}, a.free(), a.rm())
	}},
	{"jcc", func(a *x86Asm) {
		// Over an instruction of three bytes.
		a.emit(0x70|byte(a.rng.IntN(16)), 3)
		r := a.free()
		a.emit(0x48|byte(r>>3), 0xf7, 0xd0|byte(r&7)) // not r
	}},
	{"loop, jrcxz", func(a *x86Asm) {
		a.emit(0xe2|byte(a.rng.IntN(2)), 3)
		a.emit(0x48, 0xf7, 0xd0) // not rax
	}},
	{"clc, stc, cmc", func(a *x86Asm) { a.emit([]byte{0xf8, 0xf9, 0xf5}[a.rng.IntN(3)]) }},
	{"push, pop", func(a *x86Asm) {
		r, s := a.free(), a.free()
		if r >= 8 {
			a.emit(0x41)
		}
		a.emit(0x50 | byte(r&7))
		if s >= 8 {
			a.emit(0x41)
		}
		a.emit(0x58 | byte(s&7))
	}},
	{"push rm, imm", func(a *x86Asm) {
		a.op(32, []byte{0xff}, 6, a.memory())
		a.emit(0x68)
		a.imm(a.value(), 4)
		a.emit(0x58, 0x5a) // pop rax; pop rdx
	}},
	{"call, ret", func(a *x86Asm) {
		// call 1f; jmp 2f; 1: not rax; ret; 2:
		a.emit(0xe8, 2, 0, 0, 0, 0xeb, 4, 0x48, 0xf7, 0xd0, 0xc3)
	}},
	{"call rm", func(a *x86Asm) {
		// lea rax, [rip+4]; call rax; jmp 2f; 1: neg rbx; ret; 2:
		a.emit(0x48, 0x8d, 0x05, 4, 0, 0, 0, 0xff, 0xd0, 0xeb, 4, 0x48, 0xf7, 0xdb, 0xc3)
	}},
	{"enter frame, leave", func(a *x86Asm) {
		// push rbp; mov rbp, rsp; push rax; leave
		a.emit(0x55, 0x48, 0x89, 0xe5, 0x50, 0xc9)
	}},
	{"string", func(a *x86Asm) {
		// mov edi, r15d + n; an instruction on [rsi], [rdi], with rsi in
		// the data too, and its small value again after it.
		a.emit(0x56, 0x4d, 0x8d, 0x9f) // push rsi; lea r11, [r15 + n]
		a.imm(int64(a.rng.IntN(x86DataBytes-600)), 4)
		a.emit(0x4c, 0x89, 0xdf)       // mov rdi, r11
		a.emit(0x4c, 0x01, 0xfe)       // add rsi, r15
		if n := a.rng.IntN(3); n > 0 { // a repeat, of a count in ecx
			a.emit(0xb9)
			a.imm(int64(a.rng.IntN(40)), 4)
			a.emit([]byte{0xf2, 0xf3}[n-1])
		}
		a.emit([][]byte{{0x66}, {}, {0x48}}[a.rng.IntN(3)]...)
		a.emit([]byte{0xa4, 0xa6, 0xaa, 0xac, 0xae}[a.rng.IntN(5)] | byte(a.rng.IntN(2)))
		a.emit(0x5e) // pop rsi
	}},
	{"rip-relative", func(a *x86Asm) {
		// mov eax, [rip - 7]
		a.emit(0x8b, 0x05)
		a.imm(-6, 4)
	}},
	{"32-bit address", func(a *x86Asm) {
		a.emit(0x67, 0x41, 0x8b, 0x47, byte(a.rng.IntN(100))) // mov eax, [r15d + n]
	}},
}

// x86Program is a program that runs a number of snippets of random
// instructions of kinds x86Rounds times and writes their results, of record
// bytes each, and its data; names says which kinds each snippet has. vec:
// they work on the vector registers too.
func x86Program(seed uint64, kinds []x86Kind, snippets int, vec bool) (elf []byte, names []string, record int) {
	a := &x86Asm{rng: rand.New(rand.NewPCG(seed, 0))}
	record = x86RecordBytes
	if vec {
		record = x86VecRecordBytes
	}
	const (
		values  = x86Data
		data    = x86Data + 8*16*64
		results = data + x86DataBytes
	)
	stack := int64(results + (snippets+16)*record)
	total := int(stack) + 0x10000 - x86Data
	le := binary.LittleEndian
	init := make([]byte, results-x86Data)
	for i := 0; i < len(init); i += 8 {
		if vec {
			le.PutUint64(init[i:], a.vecValue())
		} else {
			le.PutUint64(init[i:], uint64(a.value()))
		}
	}
	// The last 16 bytes: an MXCSR of each rounding, every exception masked.
	const mxcsrs = x86DataBytes - 16
	if vec {
		for i := range 2 {
			le.PutUint64(init[data-values+x86NoNaNs+8*i:], 0xbfffffff_bfffffff)
		}
	}
	for rc := range uint32(4) {
		if vec {
			le.PutUint32(init[data-values+mxcsrs+4*int(rc):], 0x1f80|rc<<13)
		}
	}
	// The count of rounds is on the stack.
	a.movabs(4, stack+0x8000)
	a.emit(0x6a, x86Rounds)
	round := len(a.b)
	a.movabs(15, data)
	a.movabs(14, results)
	for range snippets {
		// The registers of one of 64 sets, the flags of another's value.
		a.movabs(4, stack+0x8000-8)
		a.movabs(6, int64(values+a.rng.IntN(64)*128))
		for k, r := range x86Free {
			a.emit(0x48|byte(r>>3)<<2, 0x8b, 0x40|byte(r&7)<<3|6, byte(8*k)) // mov r, [rsi + 8k]
		}
		if vec {
			for r := range 16 { // vmovdqu ymm, [r15 + disp32]
				a.emit(0xc4, 0x41|byte(^r>>3&1)<<7, 0x7e, 0x6f, 0x87|byte(r&7)<<3)
				a.imm(int64(a.rng.IntN((x86DataBytes-600)/8)*8), 4)
			}
			a.emit(0x41, 0x0f, 0xae, 0x97) // ldmxcsr [r15 + disp32]
			a.imm(int64(mxcsrs+4*(a.rng.IntN(8)/2&^a.rng.IntN(4))), 4)
		}
		a.emit(0x40, 0x80, 0xc6, 0) // add sil, 0
		a.emit(0xbe)
		a.imm(int64(a.rng.IntN(64)), 4) // mov esi, small
		var name []string
		for range 1 + a.rng.IntN(5) {
			k := kinds[a.rng.IntN(len(kinds))]
			at := len(a.b)
			k.emit(a)
			name = append(name, fmt.Sprintf("%s [% x]", k.name, a.b[at:]))
		}
		names = append(names, strings.Join(name, "; "))
		a.emit(0x9c, 0x41, 0x8f, 0x06) // pushfq; pop [r14]
		for k, r := range x86Free {
			a.emit(0x49|byte(r>>3)<<2, 0x89, 0x46|byte(r&7)<<3, byte(8*k+8)) // mov [r14 + 8k + 8], r
		}
		if vec {
			a.emit(0x41, 0x0f, 0xae, 0x5e, x86RecordBytes) // stmxcsr [r14 + ...]
			for r := range 16 {                            // vmovdqu [r14 + disp32], ymm
				a.emit(0xc4, 0x41|byte(^r>>3&1)<<7, 0x7e, 0x7f, 0x86|byte(r&7)<<3)
				a.imm(int64(x86RecordBytes+8+32*r), 4)
			}
		}
		a.emit(0x49, 0x81, 0xc6) // add r14, record
		a.imm(int64(record), 4)
	}
	a.movabs(4, stack+0x8000-8)
	a.emit(0x48, 0xff, 0x0c, 0x24, 0x0f, 0x85) // dec [rsp]; jnz round
	a.imm(int64(round-len(a.b)-4), 4)
	// data goes after the results.
	n := int64(snippets*record + x86DataBytes)
	a.movabs(6, data)
	a.movabs(7, int64(results+snippets*record))
	a.movabs(1, x86DataBytes)
	a.emit(0xfc, 0xf3, 0xa4) // cld; rep movsb
	a.exitWith(results, n)
	return x86ELF(a.b, init, total), names, record
}

// movabs is mov r, imm64.
func (a *x86Asm) movabs(r int, v int64) {
	a.emit(0x48|byte(r>>3), 0xb8|byte(r&7))
	a.imm(v, 8)
}

// exitWith writes the n bytes at from to the standard output and exits.
func (a *x86Asm) exitWith(from, n int64) {
	a.movabs(6, from)
	a.movabs(2, n)
	again := len(a.b)
	a.emit(0xb8, 1, 0, 0, 0, 0xbf, 1, 0, 0, 0, 0x0f, 0x05)     // write(1, rsi, rdx)
	a.emit(0x48, 0x85, 0xc0, 0x7e, 10)                         // test rax, rax; jle out
	a.emit(0x48, 0x01, 0xc6, 0x48, 0x29, 0xc2, 0x75)           // add rsi, rax; sub rdx, rax; jnz again
	a.emit(byte(again-len(a.b)-1), 0x90, 0x90)                 //
	a.emit(0xb8, 60, 0, 0, 0, 0x89, 0xd7, 0x0f, 0x05, 0xcc, 0) // exit(edx)
}

// x86ELF is a program of code, at x86Base, and total bytes of data at
// x86Data, which start with init.
func x86ELF(text, init []byte, total int) []byte {
	le := binary.LittleEndian
	const headers = 64 + 2*56
	h := make([]byte, headers)
	copy(h, "\x7fELF\x02\x01\x01")
	le.PutUint16(h[16:], 2)
	le.PutUint16(h[18:], 62)
	le.PutUint32(h[20:], 1)
	le.PutUint64(h[24:], x86Base+headers)
	le.PutUint64(h[32:], 64)
	le.PutUint16(h[52:], 64)
	le.PutUint16(h[54:], 56)
	le.PutUint16(h[56:], 2)
	code := append(h, text...)
	for len(code)%4096 != 0 {
		code = append(code, 0)
	}
	for i, s := range []struct{ flags, off, va, file, mem int }{
		{5, 0, x86Base, len(code), len(code)},
		{6, len(code), x86Data, len(init), total},
	} {
		p := code[64+56*i:]
		le.PutUint32(p, 1)
		le.PutUint32(p[4:], uint32(s.flags))
		le.PutUint64(p[8:], uint64(s.off))
		le.PutUint64(p[16:], uint64(s.va))
		le.PutUint64(p[24:], uint64(s.va))
		le.PutUint64(p[32:], uint64(s.file))
		le.PutUint64(p[40:], uint64(s.mem))
		le.PutUint64(p[48:], 4096)
	}
	return append(code, init...)
}

// TestTranslatedX86CodeMatchesKwemu runs x86-64 programs of random
// instructions on kwemu and translated, and compares the registers and
// flags after each snippet, and the memory after all.
func TestTranslatedX86CodeMatchesKwemu(t *testing.T) {
	t.Run("general", func(t *testing.T) { matchKwemu(t, slices.Concat(x86Kinds, x86IntKinds), x86Snippets, false) })
	t.Run("vector", func(t *testing.T) { matchKwemu(t, x86VecKinds, x86VecSnippets, true) })
}

func matchKwemu(t *testing.T, kinds []x86Kind, snippets int, vec bool) {
	t.Parallel()
	prog, names, record := x86Program(*x86Seed, kinds, snippets, vec)
	want, got := runX86(t, prog)
	compareX86(t, want, got, names, snippets, record)
}

// runX86 returns what prog writes run by kwemu and translated.
func runX86(t *testing.T, prog []byte) (kwemu, translated string) {
	if err := translate.Available(); err != nil {
		if runtime.GOARCH == "arm64" && (runtime.GOOS == "linux" || runtime.GOOS == "darwin") {
			t.Fatalf("the translator does not run here: %v", err)
		}
		t.Skip(err)
	}
	out := map[bool]string{}
	for _, tr := range []bool{false, true} {
		k := start(t, kernel.Config{BasicBlockJIT: tr})
		stdout, stderr, status := run(t, k, session.Command{
			Args: []string{"sh", "-c", "cat > /tmp/insns && chmod +x /tmp/insns && /tmp/insns"},
			User: "root",
		}, string(prog))
		if status.Code != 0 || status.Signaled {
			t.Fatalf("translate=%v: status %+v, stderr %q", tr, status, stderr)
		}
		out[tr] = stdout
		if err := k.Close(); err != nil {
			t.Fatal(err)
		}
		st := k.TranslateStats()
		if tr {
			t.Logf("%+v", st)
		}
		if tr && (st.Native < st.Kwemu || st.Refused != 0) {
			t.Errorf("translated code retired less than kwemu ran, or verify refused a translation: %+v", st)
		}
	}
	return out[false], out[true]
}

func compareX86(t *testing.T, want, got string, names []string, snippets, record int) {
	if len(want) != snippets*record+x86DataBytes || len(got) != len(want) {
		t.Fatalf("%d bytes from kwemu, %d translated", len(want), len(got))
	}
	shown := 0
	for i := 0; i < len(want) && shown < 12; i += 8 {
		if got[i:i+8] == want[i:i+8] {
			continue
		}
		where := fmt.Sprintf("data + %d", i-snippets*record)
		if n := i / record; n < snippets {
			field := "rflags"
			switch k := i % record / 8; {
			case k > 13:
				field = fmt.Sprintf("ymm%d.%d", (k-14)/4, (k-14)%4)
			case k == 13:
				// DE is not kept (guestx86_vec.go).
				if (le64(got[i:])^le64(want[i:]))&^2 == 0 {
					continue
				}
				field = "mxcsr"
			case k > 0:
				field = fmt.Sprintf("register %d", x86Free[k-1])
			}
			where = fmt.Sprintf("snippet %d (%s), %s", n, names[n], field)
		}
		shown++
		t.Errorf("%s: translated %#x, kwemu %#x", where, le64(got[i:]), le64(want[i:]))
	}
}
