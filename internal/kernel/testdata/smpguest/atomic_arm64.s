#include "textflag.h"

// func xadd64(p *uint64, d uint64)
TEXT ·xadd64(SB), NOSPLIT, $0-16
	MOVD	p+0(FP), R0
	MOVD	d+8(FP), R1
loop:
	LDAXR	(R0), R2
	ADD	R1, R2, R2
	STLXR	R2, (R0), R3
	CBNZ	R3, loop
	RET

// func xadd32(p *uint32, d uint32)
TEXT ·xadd32(SB), NOSPLIT, $0-12
	MOVD	p+0(FP), R0
	MOVWU	d+8(FP), R1
loop:
	LDAXRW	(R0), R2
	ADDW	R1, R2, R2
	STLXRW	R2, (R0), R3
	CBNZ	R3, loop
	RET

// func xadd16(p *uint16, d uint16)
TEXT ·xadd16(SB), NOSPLIT, $0-10
	MOVD	p+0(FP), R0
	MOVHU	d+8(FP), R1
loop:
	LDAXRH	(R0), R2
	ADDW	R1, R2, R2
	STLXRH	R2, (R0), R3
	CBNZ	R3, loop
	RET

// func xadd8(p *uint8, d uint8)
TEXT ·xadd8(SB), NOSPLIT, $0-9
	MOVD	p+0(FP), R0
	MOVBU	d+8(FP), R1
loop:
	LDAXRB	(R0), R2
	ADDW	R1, R2, R2
	STLXRB	R2, (R0), R3
	CBNZ	R3, loop
	RET

// func xaddPair(p *[2]uint64, d uint64): both words of a pair, as one.
TEXT ·xaddPair(SB), NOSPLIT, $0-16
	MOVD	p+0(FP), R0
	MOVD	d+8(FP), R1
loop:
	LDAXP	(R0), (R2, R3)
	ADD	R1, R2, R2
	ADD	R1, R3, R3
	STLXP	(R2, R3), (R0), R4
	CBNZ	R4, loop
	RET

// func publish(data, flag *uint64, v uint64): the data, a barrier, the flag.
TEXT ·publish(SB), NOSPLIT, $0-24
	MOVD	data+0(FP), R0
	MOVD	flag+8(FP), R1
	MOVD	v+16(FP), R2
	MOVD	R2, (R0)
	DMB	$0xb
	MOVD	R2, (R1)
	RET

// func observe(data, flag *uint64) (f, d uint64): the flag, a barrier, the data.
TEXT ·observe(SB), NOSPLIT, $0-32
	MOVD	data+0(FP), R0
	MOVD	flag+8(FP), R1
	MOVD	(R1), R2
	DMB	$0xb
	MOVD	(R0), R3
	MOVD	R2, f+16(FP)
	MOVD	R3, d+24(FP)
	RET

// func callCode(code uintptr) uint64: synchronize the instruction stream,
// then call the code.
TEXT ·callCode(SB), NOSPLIT, $16-16
	MOVD	code+0(FP), R1
	ISB	$15
	CALL	(R1)
	MOVD	R0, ret+8(FP)
	RET

// func codeChanged(code uintptr): the line of code changed, for every
// CPU (the architecture's sequence for code another CPU runs).
TEXT ·codeChanged(SB), NOSPLIT, $0-8
	MOVD	code+0(FP), R0
	WORD	$0xd50b7b20	// DC CVAU, X0
	DSB	$0xb
	WORD	$0xd50b7520	// IC IVAU, X0
	DSB	$0xb
	ISB	$15
	RET
