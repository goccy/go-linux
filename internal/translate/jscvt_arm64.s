//go:build darwin || linux

#include "textflag.h"

// func fjcvtzsFlushed() (nzcv, fpsr uint64)
TEXT ·fjcvtzsFlushed(SB), NOSPLIT, $0-16
	MRS	FPCR, R1
	MRS	FPSR, R2
	ORR	$(1<<24), R1, R3	// FZ
	MSR	R3, FPCR
	MSR	ZR, FPSR
	MOVD	$1, R4	// the smallest positive denormal
	FMOVD	R4, F0
	WORD	$0x1e7e0000	// FJCVTZS W0, D0
	MRS	NZCV, R5
	MRS	FPSR, R6
	MSR	R1, FPCR
	MSR	R2, FPSR
	MOVD	R5, nzcv+0(FP)
	MOVD	R6, fpsr+8(FP)
	RET
