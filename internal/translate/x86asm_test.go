package translate

import (
	"encoding/hex"
	"testing"
)

// x86Cases are encodings of the x86 assembler against the bytes an
// independent assembler (clang, from the Intel syntax given) makes for
// them: want was checked against it once, and stays as the test's.
var x86Cases = []struct {
	intel string
	emit  func(a *xasm)
	want  string
}{
	{"mov rax, rbx", func(a *xasm) { a.movRR(true, rax, rbx) }, "4889d8"},
	{"mov r9d, r12d", func(a *xasm) { a.movRR(false, r9, r12) }, "4589e1"},
	{"mov rcx, qword ptr [r15 - 128]", func(a *xasm) { a.load(true, rcx, memOf(r15, -128)) }, "498b4f80"},
	{"mov r11, qword ptr [r15 + 4096]", func(a *xasm) { a.load(true, r11, memOf(r15, 4096)) }, "4d8b9f00100000"},
	{"mov qword ptr [r15 + 8], rax", func(a *xasm) { a.store(true, memOf(r15, 8), rax) }, "49894708"},
	{"mov eax, dword ptr [rcx + rdx]", func(a *xasm) { a.load(false, rax, memIdx(rcx, rdx, 0)) }, "8b0411"},
	{"mov rax, qword ptr [r13 + r12]", func(a *xasm) { a.load(true, rax, memIdx(r13, r12, 0)) }, "4b8b442500"},
	{"mov rax, qword ptr [rsp + 8]", func(a *xasm) { a.load(true, rax, memOf(rsp, 8)) }, "488b442408"},
	{"mov rax, qword ptr [r12]", func(a *xasm) { a.load(true, rax, memOf(r12, 0)) }, "498b0424"},
	{"mov rax, qword ptr [rbp]", func(a *xasm) { a.load(true, rax, memOf(rbp, 0)) }, "488b4500"},
	{"movzx eax, byte ptr [rcx + rdx]", func(a *xasm) { a.loadZX8(rax, memIdx(rcx, rdx, 0)) }, "0fb60411"},
	{"movzx r10d, word ptr [rcx + rdx]", func(a *xasm) { a.loadZX16(r10, memIdx(rcx, rdx, 0)) }, "440fb71411"},
	{"movsx rax, byte ptr [rcx + rdx]", func(a *xasm) { a.loadSX8(true, rax, memIdx(rcx, rdx, 0)) }, "480fbe0411"},
	{"movsx eax, word ptr [rcx + rdx]", func(a *xasm) { a.loadSX16(false, rax, memIdx(rcx, rdx, 0)) }, "0fbf0411"},
	{"movsxd rax, dword ptr [rcx + rdx]", func(a *xasm) { a.loadSX32(rax, memIdx(rcx, rdx, 0)) }, "48630411"},
	{"mov byte ptr [rcx + rdx], sil", func(a *xasm) { a.store8(memIdx(rcx, rdx, 0), rsi) }, "40883411"},
	{"mov byte ptr [rcx + rdx], al", func(a *xasm) { a.store8(memIdx(rcx, rdx, 0), rax) }, "880411"},
	{"mov word ptr [rcx + rdx], r9w", func(a *xasm) { a.store16(memIdx(rcx, rdx, 0), r9) }, "6644890c11"},
	{"xor eax, eax", func(a *xasm) { a.movImm(rax, 0) }, "31c0"},
	{"mov r8d, 305419896", func(a *xasm) { a.movImm(r8, 0x12345678) }, "41b878563412"},
	{"mov rax, -2", func(a *xasm) { a.movImm(rax, ^uint64(1)) }, "48c7c0feffffff"},
	{"movabs r11, 0x123456789abcdef0", func(a *xasm) { a.movImm(r11, 0x123456789abcdef0) }, "49bbf0debc9a78563412"},
	{"mov ecx, 0", func(a *xasm) { a.movImmKeepFlags(rcx, 0) }, "b900000000"},
	{"movzx eax, sil", func(a *xasm) { a.movzx8(rax, rsi) }, "400fb6c6"},
	{"mfence", func(a *xasm) { a.mfence() }, "0faef0"},
	{"lock xadd qword ptr [rdi + r8], rdx", func(a *xasm) { a.lockXadd(3, memIdx(rdi, r8, 0), rdx) }, "f04a0fc11407"},
	{"lock xadd word ptr [rdi + r8], dx", func(a *xasm) { a.lockXadd(1, memIdx(rdi, r8, 0), rdx) }, "66f0420fc11407"},
	{"lock xadd byte ptr [rdi + r8], dl", func(a *xasm) { a.lockXadd(0, memIdx(rdi, r8, 0), rdx) }, "f0420fc01407"},
	{"lock xadd byte ptr [rdi + r8], sil", func(a *xasm) { a.lockXadd(0, memIdx(rdi, r8, 0), rsi) }, "f0420fc03407"},
	{"xchg qword ptr [rdi + r8], rdx", func(a *xasm) { a.xchgM(3, memIdx(rdi, r8, 0), rdx) }, "4a871407"},
	{"xchg word ptr [rdi + r8], dx", func(a *xasm) { a.xchgM(1, memIdx(rdi, r8, 0), rdx) }, "6642871407"},
	{"xchg byte ptr [rdi + r8], dl", func(a *xasm) { a.xchgM(0, memIdx(rdi, r8, 0), rdx) }, "42861407"},
	{"lock cmpxchg qword ptr [rdi + r8], rcx", func(a *xasm) { a.lockCmpxchg(3, memIdx(rdi, r8, 0), rcx) }, "f04a0fb10c07"},
	{"lock cmpxchg dword ptr [rdi + r8], r9d", func(a *xasm) { a.lockCmpxchg(2, memIdx(rdi, r8, 0), r9) }, "f0460fb10c07"},
	{"lock cmpxchg word ptr [rdi + r8], cx", func(a *xasm) { a.lockCmpxchg(1, memIdx(rdi, r8, 0), rcx) }, "66f0420fb10c07"},
	{"lock cmpxchg byte ptr [rdi + r8], cl", func(a *xasm) { a.lockCmpxchg(0, memIdx(rdi, r8, 0), rcx) }, "f0420fb00c07"},
	{"lock cmpxchg16b xmmword ptr [rdi + r8]", func(a *xasm) { a.lockCmpxchg16b(memIdx(rdi, r8, 0)) }, "f04a0fc70c07"},
	{"movzx eax, r9w", func(a *xasm) { a.movzx16(rax, r9) }, "410fb7c1"},
	{"movsx rax, dil", func(a *xasm) { a.movsx8(true, rax, rdi) }, "480fbec7"},
	{"movsx rdx, cx", func(a *xasm) { a.movsx16(true, rdx, rcx) }, "480fbfd1"},
	{"movsxd rax, r10d", func(a *xasm) { a.movsx32(rax, r10) }, "4963c2"},
	{"lea rax, [rcx + 16]", func(a *xasm) { a.lea(rax, memOf(rcx, 16)) }, "488d4110"},
	{"add rax, rcx", func(a *xasm) { a.aluRR(true, aluAdd, rax, rcx) }, "4801c8"},
	{"sub r10d, r11d", func(a *xasm) { a.aluRR(false, aluSub, r10, r11) }, "4529da"},
	{"cmp rax, 100", func(a *xasm) { a.aluRI(true, aluCmp, rax, 100) }, "4883f864"},
	{"and ecx, 4096", func(a *xasm) { a.aluRI(false, aluAnd, rcx, 4096) }, "81e100100000"},
	{"adc rdx, qword ptr [r15 + 16]", func(a *xasm) { a.aluRM(true, aluAdc, rdx, memOf(r15, 16)) }, "49135710"},
	{"test rax, rcx", func(a *xasm) { a.testRR(true, rax, rcx) }, "4885c8"},
	{"test ecx, 255", func(a *xasm) { a.testRI(false, rcx, 255) }, "f7c1ff000000"},
	{"shl rax, 3", func(a *xasm) { a.shiftRI(true, shShl, rax, 3) }, "48c1e003"},
	{"sar r9d, 7", func(a *xasm) { a.shiftRI(false, shSar, r9, 7) }, "41c1f907"},
	{"ror rdx, cl", func(a *xasm) { a.shiftRCL(true, shRor, rdx) }, "48d3ca"},
	{"neg rax", func(a *xasm) { a.unary(true, unNeg, rax) }, "48f7d8"},
	{"mul rcx", func(a *xasm) { a.unary(true, unMul, rcx) }, "48f7e1"},
	{"idiv r8d", func(a *xasm) { a.unary(false, unIdiv, r8) }, "41f7f8"},
	{"imul rax, r11", func(a *xasm) { a.imulRR(true, rax, r11) }, "490fafc3"},
	{"cqo", func(a *xasm) { a.cqo(true) }, "4899"},
	{"cdq", func(a *xasm) { a.cqo(false) }, "99"},
	{"bswap r12", func(a *xasm) { a.bswap(true, r12) }, "490fcc"},
	{"bswap eax", func(a *xasm) { a.bswap(false, rax) }, "0fc8"},
	{"bsr rax, rcx", func(a *xasm) { a.bsr(true, rax, rcx) }, "480fbdc1"},
	{"shrd rax, rcx, 5", func(a *xasm) { a.shrdRI(true, rax, rcx, 5) }, "480facc805"},
	{"setb sil", func(a *xasm) { a.setcc(ccB, rsi) }, "400f92c6"},
	{"sete r10b", func(a *xasm) { a.setcc(ccE, r10) }, "410f94c2"},
	{"cmovl rax, rcx", func(a *xasm) { a.cmov(true, ccL, rax, rcx) }, "480f4cc1"},
	{"lahf", func(a *xasm) { a.lahf() }, "9f"},
	{"sahf", func(a *xasm) { a.sahf() }, "9e"},
	{"cmc", func(a *xasm) { a.cmc() }, "f5"},
	{"add al, 127", func(a *xasm) { a.addAL(0x7f) }, "047f"},
	{"bt rax, 63", func(a *xasm) { a.btRI(rax, 63) }, "480fbae03f"},
	{"jmp rax", func(a *xasm) { a.jmpR(rax) }, "ffe0"},
	{"jmp r11", func(a *xasm) { a.jmpR(r11) }, "41ffe3"},
	{"jmp qword ptr [r15 + rax + 8]", func(a *xasm) { a.jmpM(memIdx(r15, rax, 8)) }, "41ff640708"},
	{"ret", func(a *xasm) { a.ret() }, "c3"},
	{"movq xmm0, rax", func(a *xasm) { a.movqToX(true, 0, rax) }, "66480f6ec0"},
	{"movd xmm3, r10d", func(a *xasm) { a.movqToX(false, 3, r10) }, "66410f6eda"},
	{"movq rdx, xmm1", func(a *xasm) { a.movqFromX(true, rdx, 1) }, "66480f7eca"},
	{"movd eax, xmm8", func(a *xasm) { a.movqFromX(false, rax, 8) }, "66440f7ec0"},
	{"addsd xmm0, xmm1", func(a *xasm) { a.arithS(true, sseAdd, 0, 1) }, "f20f58c1"},
	{"mulss xmm2, xmm3", func(a *xasm) { a.arithS(false, sseMul, 2, 3) }, "f30f59d3"},
	{"divsd xmm0, xmm9", func(a *xasm) { a.arithS(true, sseDiv, 0, 9) }, "f2410f5ec1"},
	{"sqrtss xmm1, xmm1", func(a *xasm) { a.arithS(false, sseSqrt, 1, 1) }, "f30f51c9"},
	{"cvtsd2ss xmm0, xmm1", func(a *xasm) { a.arithS(true, sseCvt, 0, 1) }, "f20f5ac1"},
	{"ucomisd xmm0, xmm1", func(a *xasm) { a.ucomis(true, false, 0, 1) }, "660f2ec1"},
	{"comiss xmm2, xmm3", func(a *xasm) { a.ucomis(false, true, 2, 3) }, "0f2fd3"},
	{"cvtsi2sd xmm0, rax", func(a *xasm) { a.cvtsi2s(true, true, 0, rax) }, "f2480f2ac0"},
	{"cvtsi2ss xmm1, ecx", func(a *xasm) { a.cvtsi2s(false, false, 1, rcx) }, "f30f2ac9"},
	{"cvttsd2si rax, xmm0", func(a *xasm) { a.cvtts2si(true, true, rax, 0) }, "f2480f2cc0"},
	{"cvttss2si edx, xmm1", func(a *xasm) { a.cvtts2si(false, false, rdx, 1) }, "f30f2cd1"},
	{"roundsd xmm0, xmm1, 11", func(a *xasm) { a.rounds(true, 0, 1, 11) }, "660f3a0bc10b"},
	{"roundss xmm2, xmm2, 4", func(a *xasm) { a.rounds(false, 2, 2, 4) }, "660f3a0ad204"},
	{"ldmxcsr dword ptr [r15 + 8*rdx + 152]", func(a *xasm) { a.ldmxcsr(mem{base: r15, index: rdx, scale: 8, disp: 152}) }, "410fae94d798000000"},
	{"stmxcsr dword ptr [r15 + 160]", func(a *xasm) { a.stmxcsr(memOf(r15, 160)) }, "410fae9fa0000000"},
	{"movdqu xmm0, xmmword ptr [r9 + 16]", func(a *xasm) { a.movdquLoad(0, memOf(r9, 16)) }, "f3410f6f4110"},
	{"movdqu xmm3, xmmword ptr [r9]", func(a *xasm) { a.movdquLoad(3, memOf(r9, 0)) }, "f3410f6f19"},
	{"movdqu xmm0, xmmword ptr [rdi + r8]", func(a *xasm) { a.movdquLoad(0, memIdx(rdi, r8, 0)) }, "f3420f6f0407"},
	{"movdqa xmm0, xmmword ptr [rdi + r8 + 16]", func(a *xasm) { a.movdqaLoad(0, memIdx(rdi, r8, 16)) }, "66420f6f440710"},
	{"movdqa xmmword ptr [rdi + r8], xmm0", func(a *xasm) { a.movdqaStore(memIdx(rdi, r8, 0), 0) }, "66420f7f0407"},
	{"movdqu xmmword ptr [r9 + 496], xmm2", func(a *xasm) { a.movdquStore(memOf(r9, 496), 2) }, "f3410f7f91f0010000"},
	{"movdqa xmm1, xmm2", func(a *xasm) { a.movdqa(1, 2) }, "660f6fca"},
	{"paddb xmm0, xmm1", func(a *xasm) { a.p(pADDB, 0, 1) }, "660ffcc1"},
	{"psubusw xmm2, xmm3", func(a *xasm) { a.p(pSUBUSW, 2, 3) }, "660fd9d3"},
	{"pcmpgtd xmm1, xmm0", func(a *xasm) { a.p(pCMPGTD, 1, 0) }, "660f66c8"},
	{"punpcklqdq xmm3, xmm4", func(a *xasm) { a.p(pUNPCKLQDQ, 3, 4) }, "660f6cdc"},
	{"pshufb xmm0, xmm3", func(a *xasm) { a.p38(pSHUFB, 0, 3) }, "660f3800c3"},
	{"aesenc xmm0, xmm2", func(a *xasm) { a.p38(aesENC, 0, 2) }, "660f38dcc2"},
	{"aesenclast xmm0, xmm2", func(a *xasm) { a.p38(aesENCLAST, 0, 2) }, "660f38ddc2"},
	{"aesdeclast xmm0, xmm2", func(a *xasm) { a.p38(aesDECLAST, 0, 2) }, "660f38dfc2"},
	{"aesimc xmm0, xmm1", func(a *xasm) { a.p38(aesIMC, 0, 1) }, "660f38dbc1"},
	{"pclmulqdq xmm0, xmm1, 0x11", func(a *xasm) { a.pclmulqdq(0, 1, 0x11) }, "660f3a44c111"},
	{"sha256rnds2 xmm2, xmm4", func(a *xasm) { a.sha(shaRNDS2, 2, 4) }, "0f38cbd4"},
	{"sha256msg1 xmm1, xmm2", func(a *xasm) { a.sha(shaMSG1, 1, 2) }, "0f38ccca"},
	{"sha256msg2 xmm0, xmm3", func(a *xasm) { a.sha(shaMSG2, 0, 3) }, "0f38cdc3"},
	{"pshufd xmm3, xmm1, 0xb1", func(a *xasm) { a.pshufd(3, 1, 0xb1) }, "660f70d9b1"},
	{"palignr xmm4, xmm2, 8", func(a *xasm) { a.palignr(4, 2, 8) }, "660f3a0fe208"},
	{"pblendw xmm2, xmm3, 0xf0", func(a *xasm) { a.pblendw(2, 3, 0xf0) }, "660f3a0ed3f0"},
	{"pmaxsb xmm0, xmm1", func(a *xasm) { a.p38(pMAXSB, 0, 1) }, "660f383cc1"},
	{"pmulld xmm0, xmm1", func(a *xasm) { a.p38(pMULLD, 0, 1) }, "660f3840c1"},
	{"psrlw xmm2, 1", func(a *xasm) { a.pShift(0x71, 2, 2, 1) }, "660f71d201"},
	{"psllw xmm2, 8", func(a *xasm) { a.pShift(0x71, 6, 2, 8) }, "660f71f208"},
	{"psrldq xmm1, 8", func(a *xasm) { a.pShift(0x73, 3, 1, 8) }, "660f73d908"},
	{"pmovmskb eax, xmm2", func(a *xasm) { a.pmovmskb(rax, 2) }, "660fd7c2"},
	{"pmovmskb r10d, xmm2", func(a *xasm) { a.pmovmskb(r10, 2) }, "66440fd7d2"},
	{"vfmadd231sd xmm0, xmm1, xmm2", func(a *xasm) { a.fma231(true, fmaAdd, 0, 1, 2) }, "c4e2f1b9c2"},
	{"vfnmadd231ss xmm9, xmm10, xmm11", func(a *xasm) { a.fma231(false, fmaNAdd, 9, 10, 11) }, "c44229bdcb"},
	{"vfmsub231sd xmm0, xmm12, xmm3", func(a *xasm) { a.fma231(true, fmaSub, 0, 12, 3) }, "c4e299bbc3"},
}

func TestX86Encodings(t *testing.T) {
	for _, c := range x86Cases {
		var a xasm
		c.emit(&a)
		if got := hex.EncodeToString(a.b); got != c.want {
			t.Errorf("%s: %s, want %s", c.intel, got, c.want)
		}
	}
}

// Branches and RIP-relative addresses reach their targets.
func TestX86Patches(t *testing.T) {
	var a xasm
	j := a.jcc(ccNE) // 0f 85 rel32 at 0
	a.byte1(0x90)
	k := a.jmp() // e9 rel32 at 7
	a.patch32(j, 0)
	a.patch32(k, a.pos())
	l := a.leaRIP(rax, 0) // 48 8d 05 rel32 at 15: -19
	want := "0f85faffffff" + "90" + "e900000000" + "488d05" + "edffffff"
	if got := hex.EncodeToString(a.b); got != want || l != 15 {
		t.Errorf("%s (rel32 of the LEA at %d), want %s", got, l, want)
	}
}
