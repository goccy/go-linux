// A guest program for the differential test of the translator
// (TestTranslatedCodeMatchesKwemu): it runs instructions of every kind
// the translators handle, some they leave to kwemu, and random integer
// instructions of every form (random.inc, which gen.go writes), and
// writes to
// standard output a record of the registers (dump: x0-x30, sp, NZCV,
// q0-q31) at checkpoints, followed by its data area. Run on kwemu and
// translated, the outputs must be the same bytes. The body runs
// `rounds` times: code is translated only once it has run a few times
// (translate's threshold), so the later rounds run translated.
//
// Built with gen.go: clang --target=aarch64-linux-gnu assembles it
// (no relocations: adr, not adrp, finds the data), and the code is
// wrapped as a static ELF of one RWX segment, loaded at 0x401000.

	.equ	rounds, 6

	.text
	// The optional features kwemu implements (its KW_ISA_*), all enabled.
	.arch_extension crc
	.arch_extension aes
	.arch_extension sha2
	.arch_extension sha3
	.globl _start

.macro DUMP
	bl	dump
.endm

// FPOPS runs floating-point operations under FPCR = x20 and dumps the
// registers: results in d/s and x registers, FPSR's flags in x17.
.macro FPOPS
	msr	fpcr, x20
	msr	fpsr, xzr
	movz	x0, #0x3ff0, lsl #48		// 1.0
	movz	x1, #0x4008, lsl #48		// 3.0
	movz	x2, #0x7ff4, lsl #48		// a signalling NaN
	movz	x3, #0x7ff8, lsl #48
	movk	x3, #0x0123			// a quiet NaN with a payload
	mov	x4, #1				// the smallest subnormal
	mov	x5, #0x7fefffffffffffff		// the largest double
	movz	x6, #0xbff8, lsl #48		// -1.5
	movz	x7, #0x3fe0, lsl #48		// 0.5
	movz	w8, #0x3fc0, lsl #16		// 1.5f
	movz	w9, #0x7f80, lsl #16
	movk	w9, #0x0001			// a signalling NaN (single)
	fmov	d0, x0
	fmov	d1, x1
	fmov	d2, x2
	fmov	d3, x3
	fmov	d4, x4
	fmov	d5, x5
	fmov	d6, x6
	fmov	d7, x7
	fmov	s8, w8
	fmov	s9, w9
	fdiv	d16, d0, d1			// inexact
	fadd	d17, d5, d5			// overflow
	fmul	d18, d4, d7			// underflow
	fdiv	d19, d0, d10			// d10 = 0: divide by zero after fmov below
	fmov	d10, xzr
	fdiv	d19, d0, d10
	fsub	d20, d2, d1			// invalid: a signalling NaN
	fadd	d21, d3, d1			// a quiet NaN propagates
	fmax	d22, d3, d1
	fmaxnm	d23, d3, d1
	fmin	d24, d6, d0
	fminnm	d25, d6, d3
	fnmul	d26, d6, d1
	fmadd	d27, d0, d1, d6
	fmsub	d28, d6, d6, d4
	fnmadd	d29, d7, d1, d0
	fnmsub	d30, d16, d1, d0
	fsqrt	d31, d1
	fabs	d11, d6
	fneg	d12, d0
	fcvt	s13, d16
	fcvt	d14, s8
	fadd	s15, s8, s9			// single, signalling NaN
	frintn	d0, d6
	frintp	d1, d6
	frintm	d2, d6
	frintz	d3, d6
	frinta	d4, d6
	frintx	d5, d16
	frinti	d7, d16
	fcvtzs	x21, d6
	fcvtzu	x22, d6
	fcvtns	x23, d27
	fcvtps	w24, d16
	fcvtms	x25, d6
	fcvtas	x26, d6
	fcvtau	w27, d16
	fcvtzs	w28, d17			// out of range: saturates, invalid
	scvtf	d8, x6
	ucvtf	s9, w6
	fmov	x10, d16
	fmov	w11, s8
	fmov	x12, v16.d[1]
	fmov	v20.d[1], x0
	fcmp	d16, d0
	cset	x13, mi
	fcmpe	d21, d0				// invalid: a NaN
	cset	x14, vs
	fcmp	d6, #0.0
	cset	x15, lt
	fccmp	d0, d1, #0x4, ne
	cset	x16, eq
	fcsel	d6, d0, d1, ge
	fmov	d10, #-2.5
	and	v0.16b, v16.16b, v17.16b
	orr	v1.16b, v16.16b, v17.16b
	eor	v2.16b, v16.16b, v17.16b
	bic	v3.16b, v16.16b, v17.16b
	orn	v4.8b, v16.8b, v17.8b
	mov	v5.16b, v16.16b
	bsl	v7.16b, v16.16b, v17.16b
	bit	v8.16b, v16.16b, v17.16b
	bif	v9.16b, v16.16b, v17.16b
	mrs	x17, fpsr
	mrs	x18, fpcr
	DUMP
.endm

_start:
	adr	x0, out
	msr	tpidr_el0, x0
body:
	mov	x29, sp
	// Distinct values in every register.
	movz	x0, #0x1111
	movk	x0, #0x2222, lsl #16
	movk	x0, #0x3333, lsl #32
	movk	x0, #0x8444, lsl #48
	mov	x1, #-7
	movz	x2, #0xfffe, lsl #48
	mov	x3, #0x7fffffff
	movz	x4, #0x8000, lsl #16
	mov	x5, #3
	mov	x6, #-1
	movz	x7, #0x1234
	mov	x8, #0x5555555555555555
	mov	x9, #0x0f0f0f0f0f0f0f0f
	mov	x10, #10
	mov	x11, #0x7f
	mov	x12, #0xff00
	mov	x13, #1
	mov	x14, #64
	mov	x15, #0x8000000000000000
	mov	x16, #0x1616
	mov	x17, #0x1717
	mov	x18, #0x1818
	mov	x19, #0x1919
	mov	x20, #-0x2020
	mov	x21, #0x2121
	mov	x22, #0x2222
	mov	x23, #0x2323
	mov	x24, #0x2424
	movz	x25, #0xabcd, lsl #16
	mov	x26, #-26
	mov	x27, #0x2727
	mov	x28, #0x2828
	DUMP

	// ---- integer data processing, homed and spilled registers ----
	add	x16, x17, x18
	sub	x24, x25, #0xfff
	add	x25, x24, #1, lsl #12
	adds	x26, x27, x28
	subs	x27, x26, x0
	add	w28, w16, w17, lsl #3
	sub	x29, x29, #0
	add	x0, x24, x25, asr #7
	add	x1, x26, w27, sxtw #2
	add	x2, x28, w16, uxth #1
	adds	x3, x3, #1
	adc	x4, x16, x17
	sbcs	x5, x24, x25
	and	x16, x8, #0xff00ff00ff00ff00
	orr	x17, x9, #0x8000000000000001
	eor	x18, x16, #0x7
	ands	x24, x8, #0x6
	bic	x25, x9, x16, lsl #4
	orn	x26, x24, x25, ror #3
	eon	w27, w16, w17
	ubfx	x6, x8, #3, #17
	sbfx	x7, x25, #40, #20
	bfi	x16, x9, #12, #8
	bfxil	x17, x24, #5, #11
	lsl	x18, x24, #13
	lsr	w24, w25, #9
	asr	x25, x26, #63
	extr	x26, x16, x17, #23
	ror	w27, w18, #5
	movk	x28, #0xbeef, lsl #32
	DUMP
	cmp	x16, x17
	csel	x0, x16, x17, lt
	csinc	x1, x24, x25, ge
	csinv	x2, x26, x27, eq
	csneg	x3, x28, x18, ne
	cset	x4, hi
	ccmp	x24, #5, #4, ne
	cset	x5, eq
	ccmn	x25, x26, #2, ge
	cset	x6, cs
	mul	x16, x17, x18
	madd	x24, x25, x26, x27
	msub	x7, x16, x24, x28
	smull	x25, w26, w27
	umulh	x26, x8, x9
	smulh	x27, x15, x1
	umaddl	x28, w8, w9, x16
	udiv	x16, x17, x10
	sdiv	x17, x15, x6
	sdiv	x18, x24, xzr
	udiv	w24, w25, w13
	lslv	x25, x26, x5
	lsrv	w26, w27, w14
	asrv	x27, x15, x10
	rorv	x28, x8, x24
	rbit	x16, x17
	rev	x17, x18
	rev16	w18, w24
	rev32	x24, x25
	clz	x25, x26
	cls	w26, w27
	DUMP

	// ---- loads and stores ----
	adr	x24, data
	mov	x19, x24
	str	x8, [x24]
	str	w9, [x24, #8]
	strh	w12, [x24, #12]
	strb	w11, [x24, #14]
	stur	x15, [x24, #17]
	ldr	x0, [x24]
	ldr	w1, [x24, #8]
	ldrh	w2, [x24, #12]
	ldrb	w3, [x24, #14]
	ldrsb	x4, [x24, #14]
	ldrsh	w5, [x24, #12]
	ldrsw	x6, [x19, #4]
	ldur	x7, [x24, #17]
	ldur	x16, [x24, #1]
	str	x27, [x24, #32]!
	ldr	x25, [x24], #-16
	str	x26, [x19, x10, lsl #3]
	ldr	x17, [x19, w10, uxtw #3]
	mov	x18, #-8
	ldr	x18, [x19, x18, sxtx]
	ldr	w28, [x19, w13, sxtw]
	stp	x16, x17, [x24, #64]
	ldp	x26, x27, [x24, #64]
	stp	w5, w6, [x24, #-8]!
	ldpsw	x16, x17, [x24], #24
	ldp	w18, w28, [x19]
	ldr	x20, lit
	ldr	w21, lit
	ldrsw	x22, lit
	prfm	pldl1keep, [x19]
	// sp as base, pre/post index
	sub	sp, sp, #64
	stp	x0, x1, [sp, #16]
	str	x2, [sp, #-16]!
	ldp	x23, x3, [sp, #32]
	ldr	x4, [sp], #16
	add	sp, sp, #64
	DUMP
	// SIMD and FP loads and stores, DUP, MOVI
	dup	v0.2d, x8
	dup	v1.4s, w9
	dup	v2.16b, w11
	movi	v3.2d, #0xff00ff00ff00ff00
	movi	v4.4s, #0x7f, lsl #8
	mvni	v5.8h, #0x12
	str	q0, [x19, #128]
	str	q1, [x19, #144]
	stur	q2, [x19, #161]
	str	d3, [x19, #192]
	str	s4, [x19, #200]
	stp	q1, q2, [x19, #224]
	ldr	q6, [x19, #128]
	ldur	q7, [x19, #161]
	ldr	d8, [x19, #192]
	ldr	s9, [x19, #200]
	ldp	q10, q11, [x19, #224]
	ldp	d12, d13, [x19, #128]
	ldr	q14, [x19, x14]
	ldr	q15, litq
	ldr	d16, lit
	stp	q5, q4, [x24, #32]!
	ldp	s17, s18, [x24], #-8
	DUMP
	// DC ZVA zeroes 64 bytes
	add	x0, x19, #320
	dc	zva, x0
	ldp	x1, x2, [x19, #320]
	ldp	x3, x4, [x19, #376]
	mov	x9, #-1				// an address inside the 64 bytes: rounded down
	stp	x9, x9, [x19, #256]
	stp	x9, x9, [x19, #272]
	stp	x9, x9, [x19, #288]
	stp	x9, x9, [x19, #304]
	add	x0, x19, #296
	dc	zva, x0
	ldp	x10, x11, [x19, #256]
	ldp	x12, x13, [x19, #288]
	// An access across a page boundary (kwemu does it)
	adr	x5, page2
	str	x8, [x5, #-4]
	ldr	x6, [x5, #-4]
	ldr	w7, [x5, #-2]
	// Flags live across loads and stores
	cmp	x8, x8
	ldr	x9, [x19]
	str	x9, [x19, #8]
	cset	x10, eq
	DUMP

	// ---- branches ----
	mov	x0, #0
	mov	x1, #100
1:	add	x0, x0, x1
	subs	x1, x1, #1
	b.ne	1b
	mov	x2, #0
	mov	x24, #37
2:	tbz	x24, #0, 3f
	add	x2, x2, #1
3:	lsr	x24, x24, #1
	cbnz	x24, 2b
	mov	x3, #0
	mov	x25, #5
4:	add	x3, x3, x25
	sub	x25, x25, #1
	cbz	x25, 5f
	b	4b
5:	bl	leaf
	mov	x4, x0
	adr	x26, leaf
	blr	x26
	mov	x5, x0
	adr	x27, 6f
	br	x27
	mov	x5, #0xbad
6:	mov	x6, #0
	mov	x16, #8
7:	tbnz	x16, #3, 8f
	add	x6, x6, #1
8:	sub	x16, x16, #1
	cbnz	x16, 7b
	.inst	0x90000009              // adrp x9, . (this page)
	.inst	0xb000000a              // adrp x10, . + 4096
	.inst	0xf0fffffb              // adrp x27, . - 4096 (x27 is homeless)
	mov	x8, #174                // getuid: 0 for root, the same in both runs
	svc	#0
	mov	x7, #1
	DUMP

	// ---- NZCV and TPIDR by MRS and MSR ----
	mov	x0, #0x60000000
	msr	nzcv, x0
	mrs	x1, nzcv
	cset	x2, eq
	cset	x3, cs
	mrs	x16, tpidr_el0
	mov	x17, #0x1234
	msr	tpidr_el0, x17
	mrs	x18, tpidr_el0
	msr	tpidr_el0, x16
	mrs	x24, ctr_el0
	mrs	x25, dczid_el0
	DUMP

	// ---- the system registers kwemu gives EL0 a fixed value of ----
	mrs	x0, tpidrro_el0
	mrs	x1, cntfrq_el0
	mrs	x2, midr_el1
	mrs	x3, mpidr_el1
	mrs	x4, revidr_el1
	mrs	x5, id_aa64pfr0_el1
	mrs	x6, id_aa64dfr0_el1
	mrs	x7, id_aa64mmfr0_el1
	mrs	x8, id_aa64isar1_el1		// kwemu's: JSCVT where enabled
	mrs	x9, S3_0_C0_C4_4		// ID_AA64ZFR0_EL1
	mrs	x10, S3_0_C0_C7_2		// ID_AA64MMFR2_EL1
	mrs	x11, S3_0_C0_C15_7		// the ID space's last
	mrs	x12, id_aa64isar0_el1		// kwemu's: the features enabled
	DUMP

	// ---- CNTVCT_EL0: the instructions retired between two reads ----
	// The count itself differs from run to run; what retired between
	// reads does not.
	mrs	x0, cntvct_el0
	nop
	mrs	x1, cntvct_el0		// in the same block
	cbz	xzr, 1f
	nop
1:	mrs	x24, cntvct_el0		// past a branch within the block, homeless
	b	2f
	nop
2:	mrs	x2, cntvct_el0		// in another block
	mov	x16, #4
3:	mrs	x3, cntvct_el0		// in a loop
	subs	x16, x16, #1
	b.ne	3b
	mrs	x26, cntvct_el0
	sub	x1, x1, x0
	sub	x24, x24, x0
	sub	x2, x2, x0
	sub	x3, x3, x0
	sub	x26, x26, x0
	mov	x0, #0
	DUMP

	// ---- FPCR and FPSR by MRS and MSR: only the bits kwemu keeps ----
	mrs	x19, fpcr
	mrs	x20, fpsr
	mov	x0, #-1
	msr	fpcr, x0
	mrs	x1, fpcr
	msr	fpsr, x0
	mrs	x2, fpsr
	movz	x26, #0x00c0, lsl #16	// RMode = RZ, a spilled register
	msr	fpcr, x26
	mrs	x24, fpcr		// into a spilled register
	movz	x3, #0x9f
	movk	x3, #0x0800, lsl #16
	msr	fpsr, x3
	mrs	x4, fpsr
	msr	fpcr, x19
	msr	fpsr, x20
	mrs	x5, fpcr
	mrs	x6, fpsr
	DUMP

	// ---- exclusive loads and stores of one register, and CLREX ----
	// A store-exclusive may fail with nothing in the way (an interrupt
	// between it and its load closes the monitor, in kwemu as in
	// translated code, at times that differ): those that pass retry, up
	// to RETRY times (x28 counts), from the same state.
	.equ	RETRY, 1000
	adr	x0, data
	add	x0, x0, #256
	movz	x1, #0x1122
	add	x6, x0, #8
	mov	x28, #RETRY
1:	str	x1, [x0]
	ldaxr	x2, [x0]
	add	x2, x2, #1
	stlxr	w3, x2, [x0]		// passes: w3 = 0
	cbz	w3, 2f
	subs	x28, x28, #1
	b.ne	1b
2:	ldxr	w4, [x0]
	stxr	w5, w1, [x6]		// another address: fails
	stxr	w7, w1, [x0]		// the monitor closed by the failure: fails
	ldxrh	w8, [x0]
	stxrb	w9, w8, [x0]		// another size: fails
	ldxrb	w10, [x0]
	clrex
	stxrb	w11, w10, [x0]		// closed by CLREX: fails
	mov	x28, #RETRY
1:	ldxr	x12, [x0]
	stxr	w13, xzr, [x0]		// passes: stores 0
	cbz	w13, 2f
	subs	x28, x28, #1
	b.ne	1b
2:	ldr	x14, [x0]
	mov	x28, #RETRY
1:	ldaxrh	w15, [x6]
	stlxrh	w16, w1, [x6]		// passes
	cbz	w16, 2f
	subs	x28, x28, #1
	b.ne	1b
2:	ldr	x17, [x6]
	mov	x28, #RETRY
1:	mov	x20, x0
	ldxr	x20, [x20]		// Rt = Rn: the monitor keeps the address
	stxr	w21, x1, [x0]		// passes
	cbz	w21, 2f
	subs	x28, x28, #1
	b.ne	1b
2:	DUMP

	// ---- ordered loads and stores (LDAR, STLR), every size ----
	adr	x0, data
	add	x0, x0, #256
	movz	x1, #0x99aa
	movk	x1, #0xbbcc, lsl #16
	movk	x1, #0xddee, lsl #32
	movk	x1, #0xff11, lsl #48
	stlr	x1, [x0]
	ldar	x2, [x0]
	ldar	w3, [x0]
	ldarh	w4, [x0]
	ldarb	w5, [x0]
	add	x6, x0, #8
	stlr	w1, [x6]
	stlrh	w1, [x6, #0]
	add	x7, x6, #3
	stlrb	w1, [x7]		// a byte: any address
	ldarb	w8, [x7]
	ldar	x9, [x6]
	mov	x10, sp
	sub	sp, sp, #16
	stlr	x1, [sp]		// sp as the base
	ldar	x11, [sp]
	mov	sp, x10
	mov	x28, #RETRY
1:	ldxr	x12, [x0]		// an ordered store leaves the monitor open
	stlr	xzr, [x6]
	stxr	w13, x1, [x0]		// passes
	cbz	w13, 2f
	subs	x28, x28, #1
	b.ne	1b
2:	ldar	x14, [x6]
	// LDAPR, which kwemu runs as LDAR (of every size; no feature)
	.inst	0xf8bfc00f		// ldapr x15, [x0]
	.inst	0xb8bfc010		// ldapr w16, [x0]
	.inst	0x78bfc0d1		// ldaprh w17, [x6]
	.inst	0x38bfc0f2		// ldaprb w18, [x7]
	DUMP

	// pairs, and mixed sizes
	adr	x0, data
	add	x0, x0, #512
	movz	x1, #0x3344
	movk	x1, #0x5566, lsl #48
	mov	x28, #RETRY
1:	stp	x1, x1, [x0]
	ldxp	x2, x3, [x0]
	add	x2, x2, #1
	stxp	w4, x3, x2, [x0]	// passes
	cbz	w4, 2f
	subs	x28, x28, #1
	b.ne	1b
2:	mov	x28, #RETRY
1:	ldaxp	w5, w6, [x0]
	stlxp	w7, w6, w5, [x0]	// passes: one word
	cbz	w7, 2f
	subs	x28, x28, #1
	b.ne	1b
2:	mov	x28, #RETRY
1:	ldxr	x8, [x0]
	stxp	w9, w1, w8, [x0]	// the same 8 bytes: passes
	cbz	w9, 2f
	subs	x28, x28, #1
	b.ne	1b
2:	mov	x28, #RETRY
1:	ldxp	w10, w11, [x0]
	stxr	w12, x1, [x0]		// the same 8 bytes: passes
	cbz	w12, 2f
	subs	x28, x28, #1
	b.ne	1b
2:	mov	x28, #RETRY
1:	ldxp	x13, x14, [x0]
	stxp	w15, w1, w1, [x0, #0]	// 16 bytes: passes
	cbz	w15, 2f
	subs	x28, x28, #1
	b.ne	1b
2:	ldxr	w16, [x0]
	stxp	w17, w1, w1, [x0]	// another size: fails
	ldxp	x19, x19, [x0]		// Rt = Rt2: Rt2 wins
	ldp	x20, x21, [x0]
	ldr	x22, [x0, #8]
	DUMP
	mov	x6, sp
	sub	sp, sp, #32
	stp	x1, x1, [sp]
	mov	x28, #RETRY
1:	ldxr	x1, [sp]
	add	x1, x1, #2
	stxr	w2, x1, [sp]
	cbz	w2, 2f
	subs	x28, x28, #1
	b.ne	1b
2:	mov	x28, #RETRY
1:	ldaxp	x3, x4, [sp]
	stlxp	w5, x4, x3, [sp]
	cbz	w5, 2f
	subs	x28, x28, #1
	b.ne	1b
2:	ldp	x7, x8, [sp]
	mov	sp, x6
	DUMP

	// ---- scalar floating point and vector logic: the same operations
	// under four FPCR settings (default; FZ and DN; RMode RP; RMode RM),
	// with FPSR's flags read after each set ----
	mrs	x19, fpcr
	mov	x20, #0
	FPOPS
	movz	x20, #0x0300, lsl #16		// FZ, DN
	FPOPS
	movz	x20, #0x0040, lsl #16		// RP
	FPOPS
	movz	x20, #0x0080, lsl #16		// RM
	FPOPS
	msr	fpcr, x19
	msr	fpsr, xzr

	// ---- self-modifying code ----
	adr	x0, smc
	ldr	w1, movz42
	str	w1, [x0]
	dc	cvau, x0
	dsb	ish
	ic	ivau, x0
	dsb	ish
	isb
	bl	smc
	mov	x2, x0
	adr	x0, smc
	ldr	w1, movz43
	str	w1, [x0]
	dc	cvau, x0
	dsb	ish
	ic	ivau, x0
	dsb	ish
	isb
	bl	smc
	mov	x3, x0
	DUMP

	// ---- LSE atomics: translated on a host with LSE ----
	.arch_extension lse
	adr	x0, data
	add	x0, x0, #1024
	movz	x1, #0x1234
	movk	x1, #0x8000, lsl #48
	str	x1, [x0]
	str	x1, [x0, #8]
	mov	x2, #5
	ldadd	x2, x3, [x0]		// x3 = the old value
	ldaddal	x2, x4, [x0]
	ldclr	x2, x5, [x0]
	ldeor	x1, x6, [x0]
	ldset	x2, x7, [x0]
	mov	x8, #-1
	ldsmax	x8, x9, [x0]
	ldsmin	x8, x10, [x0]
	ldumax	x2, x11, [x0]
	ldumin	x8, x12, [x0]
	swpl	x1, x13, [x0]
	stadd	x2, [x0]		// Rt = XZR
	add	x6, x0, #8
	ldaddb	w2, w14, [x6]
	ldaddh	w8, w15, [x6]
	ldsmaxh	w2, w16, [x6]
	lduminb	w8, w17, [x6]
	ldeoral	w1, w19, [x6]
	mov	x24, #7
	ldadd	x24, x25, [x0]		// registers that live in the state
	swp	x26, x26, [x0]		// Rs = Rt
	ldr	x27, [x0]
	cas	x27, x24, [x0]		// passes: [x0] = 7, x27 = the old value
	cas	x3, x20, [x0]		// fails: x3 = 7
	ldr	x21, [x0]
	casb	w21, w2, [x6]		// another byte: fails
	ldrb	w22, [x6]
	casalh	w22, w8, [x6]		// passes
	ldr	x23, [x6]
	mov	x10, sp
	sub	sp, sp, #16
	str	x1, [sp]
	ldadd	x2, x9, [sp]		// sp as the base
	ldr	x11, [sp]
	mov	sp, x10
	ldar	x12, [x0]
	ldarb	w13, [x6]
	mov	x28, #RETRY
1:	str	x12, [x0]
	// An atomic store of the same value leaves the monitor open. (One
	// that changes it is IMPLEMENTATION DEFINED: kwemu's store-exclusive
	// compares what its load-exclusive read, translated code's only the
	// address, and both are the architecture's.)
	ldxr	x14, [x0]
	stadd	xzr, [x0]
	stxr	w15, x1, [x0]		// passes
	cbz	w15, 2f
	subs	x28, x28, #1
	b.ne	1b
2:	ldr	x16, [x0]
	DUMP

	// ---- CASP: X and W pairs, in homes or not, x30 with XZR ----
	adr	x0, data
	add	x0, x0, #1536
	movz	x2, #0x11
	movz	x3, #0x22
	stp	x2, x3, [x0]
	stp	x2, x3, [x0, #16]
	movz	x4, #0x33
	movz	x5, #0x44
	casp	x2, x3, x4, x5, [x0]		// passes: x2, x3 = 0x11, 0x22
	mov	x20, x0				// the base as a value: as it was
	ldp	x6, x7, [x0]
	casp	x2, x3, x4, x5, [x0]		// fails: x2, x3 = 0x33, 0x44
	mov	x16, x4
	mov	x17, x5
	movz	x24, #0x55
	movz	x25, #0x66
	caspal	x16, x17, x24, x25, [x0]	// passes, of registers in the state
	ldp	x8, x9, [x0]
	add	x10, x0, #16
	movz	w12, #0x77
	movz	w13, #0x88
	movz	x14, #0x11
	movk	x14, #0xffff, lsl #48		// bits a W compare ignores
	movz	x15, #0x8000, lsl #32		// low word 0: the 0x11 doubleword's upper half
	caspa	w14, w15, w12, w13, [x10]	// passes: the low two words
	ldr	x11, [x10]
	mov	x30, #0x55
	casp	x30, xzr, x2, x3, [x0]		// fails (0x66 is no 0): x30 = 0x55
	mov	x19, x30
	mov	x21, sp
	sub	sp, sp, #16
	stp	x6, x7, [sp]
	caspl	x6, x7, x4, x5, [sp]		// sp as the base: passes
	ldp	x22, x23, [sp]
	mov	sp, x21
	DUMP

	// ---- FJCVTZS (JSCVT): kwemu's own cases, under FPCR 0 and FZ ----
	// Each case's result in the low word of x0-x15, its NZCV (from N, C,
	// V set before) shifted to bits 32-35, its FPSR (from DZC) to 40 on.
.macro JS d, k
	ldr	d31, [x23, #8*\k]
	msr	nzcv, x26
	msr	fpsr, x27
	.inst	0x1e7e03e0 + \d		// fjcvtzs w\d, d31
	mrs	x24, nzcv
	mrs	x25, fpsr
	orr	x\d, x\d, x24, lsl #4
	orr	x\d, x\d, x25, lsl #40
.endm
.macro JSALL
	JS	0, 0
	JS	1, 1
	JS	2, 2
	JS	3, 3
	JS	4, 4
	JS	5, 5
	JS	6, 6
	JS	7, 7
	JS	8, 8
	JS	9, 9
	JS	10, 10
	JS	11, 11
	JS	12, 12
	JS	13, 13
	JS	14, 14
	JS	15, 15
.endm
	adr	x23, jsvals
	movz	x26, #0xb000, lsl #16		// N, C, V
	mov	x27, #2				// DZC
	msr	fpcr, xzr
	JSALL
	DUMP
	movz	x20, #0x100, lsl #16		// FZ
	msr	fpcr, x20
	JSALL
	.inst	0x1e7e03ff			// fjcvtzs wzr, d31: NZCV and FPSR only
	mrs	x16, nzcv
	mrs	x17, fpsr
	msr	fpcr, xzr
	msr	fpsr, xzr
	DUMP

	// ---- SDOT, UDOT (DOTPROD): bytes at their edges, accumulators at
	// the wrap, vector and by element (Vm past v15) ----
	.arch_extension dotprod
	adr	x0, data
	add	x0, x0, #2048
	movi	v0.16b, #0x80
	movi	v1.16b, #0xff
	movz	x1, #0x7f81
	movk	x1, #0x01fe, lsl #16
	movk	x1, #0x80ff, lsl #32
	movk	x1, #0x407f, lsl #48
	fmov	d2, x1
	fmov	v2.d[1], x1
	movz	x2, #0xffff, lsl #16		// 0xffff0000
	movz	x3, #0x8000, lsl #16		// 0x80000000
	mov	x4, #0x7fffffff
	mov	x5, #-1
	stp	w4, w5, [x0]
	stp	w3, w2, [x0, #8]
	ldr	q3, [x0]			// the accumulators
	mov	v20.16b, v3.16b
	sdot	v20.4s, v0.16b, v0.16b
	mov	v21.16b, v3.16b
	udot	v21.2s, v1.8b, v1.8b		// the upper half cleared
	mov	v22.16b, v3.16b
	sdot	v22.4s, v2.16b, v1.16b
	mov	v23.16b, v3.16b
	udot	v23.4s, v2.16b, v0.16b
	mov	v31.16b, v2.16b
	mov	v24.16b, v3.16b
	sdot	v24.4s, v1.16b, v31.4b[3]
	mov	v25.16b, v3.16b
	udot	v25.2s, v2.8b, v31.4b[1]
	mov	v17.16b, v0.16b
	mov	v26.16b, v3.16b
	sdot	v26.4s, v2.16b, v17.4b[0]
	mov	v27.16b, v3.16b
	udot	v27.4s, v27.16b, v2.4b[2]	// Vd as an operand
	DUMP

	// ---- SIMD&FP loads and stores of every size and mode ----
	adr	x0, data
	add	x0, x0, #1536
	movi	v0.16b, #0xff
	movz	x1, #0xcdef
	movk	x1, #0x89ab, lsl #16
	movk	x1, #0x4567, lsl #32
	movk	x1, #0x0123, lsl #48
	movz	x2, #0x1100
	movk	x2, #0x3322, lsl #16
	movk	x2, #0x5544, lsl #32
	movk	x2, #0x7766, lsl #48
	stp	x1, x2, [x0]
	stp	x2, x1, [x0, #16]
	ldr	q1, [x0]
	ldr	d2, [x0, #8]
	ldr	s3, [x0, #4]
	ldr	h4, [x0, #2]
	ldr	b5, [x0, #3]
	mov	v6.16b, v0.16b
	ldur	d6, [x0, #3]			// the upper half of v6 cleared
	mov	x3, #2
	ldr	s7, [x0, x3, lsl #2]
	lsl	x11, x3, #3
	ldr	q8, [x0, x11]			// 16 bytes at 16
	ldp	q9, q10, [x0]
	ldp	d11, d12, [x0, #8]
	ldp	s13, s14, [x0, #4]
	mov	x4, x0
	ldr	q15, [x4, #16]!
	ldr	d16, [x4], #-8
	ldr	q17, litq
	str	q1, [x0, #64]
	str	d2, [x0, #80]
	str	s3, [x0, #88]
	str	h4, [x0, #92]
	str	b5, [x0, #94]
	stp	q9, q10, [x0, #96]
	stp	d11, d12, [x0, #128]
	stp	s13, s14, [x0, #144]
	str	q15, [x4, #200]!
	str	d16, [x4], #8
	ldp	x5, x6, [x0, #64]
	ldp	x7, x8, [x0, #96]
	ldr	x9, [x0, #144]
	sub	x10, x4, x0
	DUMP

	// ---- SIMD&FP moves, immediates, logic and selects ----
	movz	x1, #0xbff8, lsl #48		// -1.5
	movz	x2, #0x1234
	movk	x2, #0x8765, lsl #16
	fmov	d0, x1
	fneg	d1, d0
	fabs	d2, d0
	fmov	s3, w2
	fneg	s4, s3
	fabs	s5, s3
	fmov	d6, d0
	dup	v7.16b, w2
	dup	v8.8h, w2
	dup	v9.4s, w2
	dup	v10.2d, x1
	dup	v11.8b, w2
	movi	v12.4s, #0xab, lsl #8
	movi	v13.8h, #0xcd, lsl #8
	movi	v14.2d, #0xff00ff0000ff00ff
	movi	v15.4s, #0x12, msl #16
	mvni	v29.4s, #0x9a, msl #8
	mvni	v16.4s, #0x34, lsl #24
	mvni	v17.4h, #0x56
	mov	v18.16b, v7.16b
	orr	v18.4s, #0x80, lsl #16
	mov	v19.16b, v7.16b
	bic	v19.8h, #0x12
	fmov	v20.4s, #-0.5
	fmov	v21.2d, #3.0
	movi	d22, #0xff00ff00ff00ff00
	mov	v23.16b, v14.16b
	fmov	v23.d[1], x1
	fmov	x24, v10.d[1]
	cmp	x2, #0
	fcsel	d25, d0, d1, lt
	fcsel	s26, s3, s4, ge
	eor	v27.8b, v7.8b, v14.8b
	orn	v28.16b, v8.16b, v13.16b
	DUMP

	// ---- random integer instructions (random.inc, from gen.go) ----
	.include "random.inc"

	// ---- the next round ----
	adr	x0, round
	ldr	x1, [x0]
	add	x1, x1, #1
	str	x1, [x0]
	cmp	x1, #rounds
	b.ne	body

	// ---- write the record and the data area, exit ----
	mrs	x2, tpidr_el0
	adr	x1, out
	sub	x2, x2, x1
	mov	x0, #1
	mov	x8, #64                 // write
	svc	#0
	adr	x1, data
	mov	x2, #512
	mov	x0, #1
	mov	x8, #64
	svc	#0
	mov	x0, #0
	mov	x8, #93                 // exit
	svc	#0

leaf:
	mov	x0, #77
	ret

smc:
	movz	x0, #1
	ret

	.balign 4
movz42:	movz	x0, #42
movz43:	movz	x0, #43
	.balign 16
litq:	.quad	0x0123456789abcdef, 0xfedcba9876543210
	// FJCVTZS's operands: kwemu's own cases (src/a64/fp.zig)
jsvals:
	.quad	0x0
	.quad	0x8000000000000000
	.quad	0x41dfffffffc00000
	.quad	0xc1e0000000000000
	.quad	0xc1e0000000180000
	.quad	0x41f0000000180000
	.quad	0xc1f0000000100000
	.quad	0x43e0000000000000
	.quad	0xc3e0000000000000
	.quad	0x4530000000000000
	.quad	0x4520000000000001
	.quad	0x7fefffffffffffff
	.quad	0x7ff0000000000000
	.quad	0x7ff0000000000001
	.quad	0x7ff8000000000001
	.quad	0x1
lit:	.quad	0x8899aabbccddeeff

// dump: append x0-x30, sp (as the caller had it), NZCV and q0-q31 to
// the record at TPIDR_EL0 (800 bytes), and move it on. Clobbers x30
// (the BL) only.
dump:
	str	x0, [sp, #-16]!
	mrs	x0, tpidr_el0
	stp	x1, x2, [x0, #8]
	stp	x3, x4, [x0, #24]
	stp	x5, x6, [x0, #40]
	stp	x7, x8, [x0, #56]
	stp	x9, x10, [x0, #72]
	stp	x11, x12, [x0, #88]
	stp	x13, x14, [x0, #104]
	stp	x15, x16, [x0, #120]
	stp	x17, x18, [x0, #136]
	stp	x19, x20, [x0, #152]
	stp	x21, x22, [x0, #168]
	stp	x23, x24, [x0, #184]
	stp	x25, x26, [x0, #200]
	stp	x27, x28, [x0, #216]
	stp	x29, x30, [x0, #232]
	ldr	x1, [sp]
	str	x1, [x0]
	add	x1, sp, #16
	str	x1, [x0, #248]
	mrs	x1, nzcv
	str	x1, [x0, #256]
	add	x1, x0, #272
	stp	q0, q1, [x1, #0]
	stp	q2, q3, [x1, #32]
	stp	q4, q5, [x1, #64]
	stp	q6, q7, [x1, #96]
	stp	q8, q9, [x1, #128]
	stp	q10, q11, [x1, #160]
	stp	q12, q13, [x1, #192]
	stp	q14, q15, [x1, #224]
	stp	q16, q17, [x1, #256]
	stp	q18, q19, [x1, #288]
	stp	q20, q21, [x1, #320]
	stp	q22, q23, [x1, #352]
	stp	q24, q25, [x1, #384]
	stp	q26, q27, [x1, #416]
	stp	q28, q29, [x1, #448]
	stp	q30, q31, [x1, #480]
	ldr	x1, [x0, #8]
	add	x0, x0, #800
	msr	tpidr_el0, x0
	ldr	x0, [sp], #16
	ret

	.balign 8
round:	.quad	0

	.balign 4096
data:	.skip	4096
page2:	.skip	4096
out:	// the records: gen.go gives the segment outBytes of memory past the file
