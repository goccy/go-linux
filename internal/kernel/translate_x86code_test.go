package kernel_test

import "testing"

// TestTranslatedX86CodeAcrossPages runs an instruction that goes on in the
// next page, by itself and from a block of its own page that jumps to it,
// while that next page changes: by a store into it, by another page mapped
// in its place, and by one moved there with its contents.
func TestTranslatedX86CodeAcrossPages(t *testing.T) {
	const (
		code    = 0x20000000
		spare   = 0x20010000
		insn    = code + 0xffd // mov eax, imm32, of which two bytes are in the next page
		jump    = code + 0xf00 // jmp insn
		next    = code + 0x1000
		results = x86Data
		rounds  = 200
	)
	a := &x86Asm{}
	syscall := func(n int64, args ...int64) {
		for i, v := range args {
			a.movabs([]int{7, 6, 2, 10, 8, 9}[i], v)
		}
		a.movabs(0, n)
		a.emit(0x0f, 0x05)
	}
	store := func(at int64, b ...byte) {
		a.movabs(7, at)
		for i, v := range b {
			a.emit(0xc6, 0x47, byte(i), v) // mov byte [rdi + i], v
		}
	}
	a.movabs(4, results+0x8000) // the stack
	a.movabs(14, results)
	// run adds what the code returns, called rounds times both ways, and
	// keeps the sum.
	phases := 0
	run := func() {
		a.movabs(3, insn)
		a.movabs(5, jump)
		a.emit(0x31, 0xc9, 0x45, 0x31, 0xe4) // xor ecx, ecx; xor r12d, r12d
		loop := len(a.b)
		a.emit(0xff, 0xd3, 0x49, 0x01, 0xc4)                // call rbx; add r12, rax
		a.emit(0xff, 0xd5, 0x49, 0x01, 0xc4)                // call rbp; add r12, rax
		a.emit(0xff, 0xc1, 0x81, 0xf9)                      // inc ecx; cmp ecx, rounds
		a.imm(rounds, 4)                                    //
		a.emit(0x75, byte(loop-len(a.b)-2))                 // jnz loop
		a.emit(0x4d, 0x89, 0x26, 0x49, 0x83, 0xc6, 8, 0x90) // mov [r14], r12; add r14, 8
		phases++
	}
	const rwx, fixed = 7, 0x32 // MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS
	syscall(9, code, 0x2000, rwx, fixed, -1, 0)
	store(insn, 0xb8, 0x01, 0x02, 0x03, 0x04, 0xc3)
	store(jump, 0xe9, 0xf8, 0, 0, 0)
	run()
	store(next+1, 0x11)
	run()
	syscall(9, next, 0x1000, rwx, fixed, -1, 0)
	store(next, 0x22, 0x22, 0xc3)
	run()
	syscall(9, spare, 0x1000, rwx, fixed, -1, 0)
	store(spare, 0x33, 0x33, 0xc3)
	syscall(25, spare, 0x1000, 0x1000, 3, next) // mremap: MAYMOVE | FIXED
	run()
	syscall(10, code, 0x1000, 5) // mprotect: PROT_READ | PROT_EXEC
	run()
	a.exitWith(results, int64(8*phases))

	kwemu, translated := runX86(t, x86ELF(a.b, nil, 0x10000))
	for i, eax := range []uint64{0x04030201, 0x11030201, 0x22220201, 0x33330201, 0x33330201} {
		want := eax * rounds * 2
		if len(kwemu) != 8*phases || len(translated) != 8*phases {
			t.Fatalf("%d bytes from kwemu, %d translated", len(kwemu), len(translated))
		}
		if k, tr := le64(kwemu[8*i:]), le64(translated[8*i:]); k != want || tr != want {
			t.Errorf("phase %d: the sum is %#x, kwemu %#x, want %#x", i, tr, k, want)
		}
	}
}
