//go:build darwin || linux

#include "textflag.h"

// func fjcvtzsFlushedZ() bool
TEXT ·fjcvtzsFlushedZ(SB), NOSPLIT, $0-1
	MRS	FPCR, R1
	MRS	FPSR, R2
	ORR	$(1<<24), R1, R3	// FZ
	MSR	R3, FPCR
	MOVD	$1, R4	// the smallest positive denormal
	FMOVD	R4, F0
	MSR	ZR, NZCV
	WORD	$0x1e7e0000	// FJCVTZS W0, D0
	MRS	NZCV, R5
	MSR	R1, FPCR
	MSR	R2, FPSR
	UBFX	$30, R5, $1, R5	// Z
	MOVB	R5, ret+0(FP)
	RET
