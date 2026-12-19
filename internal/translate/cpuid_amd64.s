#include "textflag.h"

// func cpuid(leaf, sub uint32) (eax, ebx, ecx, edx uint32)
TEXT ·cpuid(SB), NOSPLIT, $0-24
	MOVL	leaf+0(FP), AX
	MOVL	sub+4(FP), CX
	CPUID
	MOVL	AX, eax+8(FP)
	MOVL	BX, ebx+12(FP)
	MOVL	CX, ecx+16(FP)
	MOVL	DX, edx+20(FP)
	RET

// func xgetbv0() uint32
//
// XGETBV of XCR0: the register states the system saves (bits 1 and 2:
// SSE and AVX). Call it only where CPUID says OSXSAVE.
TEXT ·xgetbv0(SB), NOSPLIT, $0-4
	MOVL	$0, CX
	BYTE	$0x0f; BYTE $0x01; BYTE $0xd0 // XGETBV
	MOVL	AX, ret+0(FP)
	RET
