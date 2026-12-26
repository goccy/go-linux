#include "textflag.h"

// func storePlain(p *uint32, v uint32)
TEXT ·storePlain(SB), NOSPLIT, $0-12
	MOVQ p+0(FP), DI
	MOVL v+8(FP), AX
	MOVL AX, (DI)
	RET

// func storeLocked(p *uint32, v uint32)
TEXT ·storeLocked(SB), NOSPLIT, $0-12
	MOVQ p+0(FP), DI
	MOVL v+8(FP), AX
	XCHGL AX, (DI)
	RET

// func storeRepeated(p *uint32, v uint32)
TEXT ·storeRepeated(SB), NOSPLIT, $0-12
	MOVQ p+0(FP), DI
	MOVL v+8(FP), AX
	MOVL $1, CX
	CLD
	REP; STOSL
	RET

// func storeVector(p *uint32, v uint32)
TEXT ·storeVector(SB), NOSPLIT, $0-12
	MOVQ p+0(FP), DI
	MOVSS v+8(FP), X0
	MOVSS X0, (DI)
	RET

// func storeAligned(p *uint32, v uint32)
TEXT ·storeAligned(SB), NOSPLIT, $8-12
	MOVQ   p+0(FP), DI
	MOVL   v+8(FP), AX
	PUSHFQ
	POPQ   DX
	MOVQ   DX, CX
	ORQ    $0x40000, CX
	PUSHQ  CX
	POPFQ
	MOVL   AX, (DI)
	PUSHQ  DX
	POPFQ
	RET

// func add16(p unsafe.Pointer)
TEXT ·add16(SB), NOSPLIT, $0-8
	MOVQ p+0(FP), DI
	XORL AX, AX
	XORL DX, DX

add:
	LEAQ 1(AX), BX
	LEAQ 1(DX), CX
	LOCK
	CMPXCHG16B (DI)
	JNE  add
	RET

// func callWhile(code unsafe.Pointer, version, stop *uint32) (got, want uint32)
TEXT ·callWhile(SB), NOSPLIT, $8-32
	MOVQ code+0(FP), BX
	MOVQ version+8(FP), SI
	MOVQ stop+16(FP), DI

next:
	MOVL (SI), DX
	CALL BX
	CMPL AX, DX
	JCS  less
	CMPL (DI), $0
	JEQ  next

less:
	MOVL AX, got+24(FP)
	MOVL DX, want+28(FP)
	RET

// func bodies() (code, end unsafe.Pointer)
TEXT ·bodies(SB), NOSPLIT, $0-16
	LEAQ ·accessAll(SB), AX
	MOVQ AX, code+0(FP)
	LEAQ ·accessEnd(SB), AX
	MOVQ AX, end+8(FP)
	RET

// func call(code unsafe.Pointer, b *block, x uint64)
TEXT ·call(SB), NOSPLIT, $8-24
	MOVQ code+0(FP), R9
	MOVQ b+8(FP), DI
	MOVQ x+16(FP), SI
	CALL R9
	RET

// accessAll makes every access of the block at DI once: it runs wherever it
// is copied to.
TEXT ·accessAll(SB), NOSPLIT|NOFRAME, $0
	// Both halves of 16 bytes stored at once, and loaded at once.
	MOVQ   SI, X0
	PUNPCKLQDQ X0, X0
	MOVO   X0, 16(DI)
	MOVO   16(DI), X1
	PSHUFD $0x4e, X1, X2
	PCMPEQL X1, X2
	PMOVMSKB X2, AX
	CMPL   AX, $0xffff
	JEQ    whole
	LOCK
	INCQ   56(DI)

whole:
	// One added to both halves of pair.
	MOVO   (DI), X1
	MOVQ   X1, AX
	PSHUFD $0x4e, X1, X2
	MOVQ   X2, DX

again:
	CMPQ   AX, DX
	JEQ    equal
	LOCK
	INCQ   64(DI)

equal:
	LEAQ   1(AX), BX
	LEAQ   1(DX), CX
	LOCK
	CMPXCHG16B (DI)
	JNE    again

	MOVL   $1, AX
	LOCK
	XADDQ  AX, 32(DI)
	LOCK
	INCQ   43(DI)
	RET

TEXT ·accessEnd(SB), NOSPLIT|NOFRAME, $0
	RET
