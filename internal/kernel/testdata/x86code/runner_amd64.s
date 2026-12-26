#include "textflag.h"

// func callUntil(code unsafe.Pointer, got, stop *uint32)
TEXT ·callUntil(SB), NOSPLIT, $8-24
	MOVQ code+0(FP), BX
	MOVQ got+8(FP), SI
	MOVQ stop+16(FP), DI

next:
	CALL BX
	MOVL AX, (SI)
	CMPL (DI), $0
	JEQ  next
	RET
