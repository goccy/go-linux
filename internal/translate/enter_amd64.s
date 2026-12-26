//go:build (darwin && !ios) || linux

#include "textflag.h"

// func enter(entry, target, s uintptr, budget int64) int64
//
// Runs translated code: the entry stub branches to target with S in R15
// and the budget in R14; the exit stub returns here with the budget left
// in R14. Translated code never touches RSP or RBP; every other general
// register is scratch, which Go assembly may clobber (R14 and R15 are
// set up again by the ABI wrapper that called this).
//
// The registers that hold the guest's (x86pins.go) are cleared first,
// though the entry stub loads them: a block may read them at its start, and
// were the processor to predict the CALL to go to one, it would run there
// on what Go had in them.
TEXT ·enter(SB), NOSPLIT, $0-40
	MOVQ	entry+0(FP), DX
	MOVQ	target+8(FP), AX
	MOVQ	s+16(FP), R15
	MOVQ	budget+24(FP), R14
	XORL	BX, BX
	XORL	R10, R10
	XORL	R11, R11
	XORL	R12, R12
	XORL	R13, R13
	PUSHQ	BP
	CALL	DX
	POPQ	BP
	MOVQ	R14, ret+32(FP)
	RET
