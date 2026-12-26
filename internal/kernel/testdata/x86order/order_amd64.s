#include "textflag.h"

// func write(w *words, n uint64)
TEXT ·write(SB), NOSPLIT, $0-16
	MOVQ w+0(FP), AX
	MOVQ n+8(FP), CX
	MOVQ $1, DX

next:
	MOVQ DX, 0(AX)
	MOVQ DX, 128(AX)
	INCQ DX
	CMPQ DX, CX
	JLS  next
	RET

// func read(w *words, n uint64) (older uint64)
TEXT ·read(SB), NOSPLIT, $0-24
	MOVQ w+0(FP), AX
	MOVQ n+8(FP), CX
	XORQ R8, R8

next:
	MOVQ 128(AX), DX
	MOVQ 0(AX), BX
	CMPQ BX, DX
	JCC  newer
	INCQ R8

newer:
	CMPQ DX, CX
	JCS  next
	MOVQ R8, older+16(FP)
	RET
