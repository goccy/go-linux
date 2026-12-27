package translate

// The runtime stubs of the amd64 translator, at the start of its arena
// (x86translate.go has the registers; state.go the layout). What Go reads
// of the guest's registers and NZCV is in the state whenever a block runs,
// so that the exits move nothing but their reason and pc.
//
// The two entries (from enter: rax = the block, r15 = S, r14 = budget), of
// an arm64 guest's code and of an x86-64 guest's: load the guest's
// registers that its blocks have in the host's (x86pins.go) and branch to
// the block. The other stubs leave those as they are.
//
// exit (rax = reason, rcx = pc): store them in the state and return to
// enter.
//
// dispatch (rcx = guest pc): exit with exitIRQ if the interrupt word is
// set; branch to pc's translation if pc is below 2^48 and the jump cache
// has it with the epoch of its page's version (state.epochs), else exit
// with exitLookup.
//
// unlinked (rcx = a link slot's index, linkIndex): dispatch to the
// slot's pc, and on a hit link the slot to the translation and note it
// for Go (state.linked, miscLinked), as the arm64 stub does.
//
// budget, loopIRQ, miss, step (rcx = a block's or an access's host
// address): exit with exitBudget, exitLoopIRQ, exitMiss, exitStep.
//
// The guest's floating point (x86fp.go) runs under an MXCSR of the
// guest's: its FPCR's rounding, every exception masked, and flags that
// gather the guest's FPSR flags since it was loaded. fpLoad (rdx = the
// address to return to) loads it, keeping the host's in the state
// unless it was loaded already (miscFPState); exit folds its flags into
// the guest's FPSR in struct kw_regs and puts the host's back. fpSave,
// fpRoundZero and fpDone (rdx = the address to return to; nothing when
// the guest's is not loaded) are for an instruction that must have its
// own flags: fpSave keeps MXCSR (miscMXCSRSave) and clears its flags,
// fpRoundZero has it round toward zero, and fpDone (eax = x86 flags)
// puts the kept one back with eax's flags added. fpFlags (rdx the same)
// gives MXCSR's flags in eax, 0 when the guest's is not loaded. Blocks
// touch MXCSR through these only, and no MXCSR they load unmasks an
// exception: blocks write no part of the state they load it from.
// The five use rax, rcx and the flags.
//
// cas16 (rdx = the address to return to) is CASP of X registers: LOCK
// CMPXCHG16B at rdi + r8 of rax:r10 (the low eight bytes first) with
// r9:r11; rax:rdx take what the 16 bytes held. CMPXCHG16B stores
// rcx:rbx, and rbx, a guest register's, is as it was when it returns; it
// leaves the flags of a TEST of rax (CMPXCHG16B's ZF alone would keep the
// rest of the block's). It uses rcx, rsi, r10 and the flags.

// x86StubCode returns the stubs' code, the offsets of the entries (of an
// arm64 guest's code, of an x86-64 guest's), and the offset of each stub.
func x86StubCode() (code []byte, entries [2]int, offs [numStubs]int) {
	var a xasm
	for k := range entries {
		entries[k] = a.pos()
		for _, p := range x86Pins(k == 1) {
			a.load(true, p.r, gmem(p.g))
		}
		a.jmpR(rax)
	}

	offs[stubExit] = a.pos()
	a.load(true, rdx, memOf(xS, 8*miscFPState))
	a.testRR(true, rdx, rdx)
	hostFP := a.jcc(ccE)
	a.stmxcsr(memOf(xS, 8*miscMXCSRTmp))
	a.load(false, rdx, memOf(xS, 8*miscMXCSRTmp))
	x86FPSRFlags(&a, rdx, rsi)
	a.load(true, rdi, memOf(xS, 8*miscVRegs))
	a.load(false, rsi, memOf(rdi, regsFPSR-regsV))
	a.aluRR(false, aluOr, rsi, rdx)
	a.store(false, memOf(rdi, regsFPSR-regsV), rsi)
	a.ldmxcsr(memOf(xS, 8*miscHostFPCR))
	a.movImm(rdx, 0)
	a.store(true, memOf(xS, 8*miscFPState), rdx)
	a.patch32(hostFP, a.pos())
	a.store(true, memOf(xS, 8*miscReason), rax)
	a.store(true, memOf(xS, 8*miscPC), rcx)
	a.ret()

	toExit := func(reason uint32) {
		a.movImm(rax, uint64(reason))
		p := a.jmp()
		a.patch32(p, offs[stubExit])
	}
	for _, s := range []struct {
		stub   int
		reason uint32
	}{{stubBudget, exitBudget}, {stubLoopIRQ, exitLoopIRQ}, {stubMiss, exitMiss}, {stubStep, exitStep}} {
		offs[s.stub] = a.pos()
		toExit(s.reason)
	}

	// dispatch and unlinked: link says whether to link the slot whose
	// address is at miscLinkSlot.
	dispatch := func(link bool) {
		a.load(true, rax, memOf(xS, 8*miscIRQ))
		a.load(false, rax, memOf(rax, 0))
		a.testRR(false, rax, rax)
		irq := a.jcc(ccNE)
		// A pc of 2^48 or more has no translation.
		lookup := a.pos()
		a.movRR(true, rax, rcx)
		a.shiftRI(true, shShr, rax, 48)
		high := a.jcc(ccNE)
		// rdx = the tag pc has; rsi = its entry's offset in a way.
		a.movRR(true, rdx, rcx)
		a.shiftRI(true, shShr, rdx, 12)
		a.aluRI(false, aluAnd, rdx, epochEntries-1)
		a.load(true, rdx, mem{base: xS, index: rdx, scale: 8, disp: epochsOffset})
		a.aluRR(true, aluXor, rdx, rcx)
		a.movRR(true, rsi, rcx)
		a.shiftRI(true, shShr, rsi, jumpFold)
		a.aluRR(true, aluXor, rsi, rcx)
		a.shiftRI(true, shShr, rsi, 2)
		a.aluRI(false, aluAnd, rsi, jumpEntries-1)
		a.shiftRI(false, shShl, rsi, 4)
		var hits []int
		for way := range 2 {
			if way == 1 {
				a.aluRI(false, aluXor, rsi, jumpWay*16)
			}
			a.aluRM(true, aluCmp, rdx, memIdx(xS, rsi, jumpOffset))
			hits = append(hits, a.jcc(ccE))
		}
		miss := a.jmp()
		hit := a.pos()
		for _, h := range hits {
			a.patch32(h, hit)
		}
		a.load(true, rax, memIdx(xS, rsi, jumpOffset+8))
		if link {
			// Link the slot, and note it for Go past linkedRing no more.
			a.load(true, rdx, memOf(xS, 8*miscLinkSlot))
			a.store(true, memOf(rdx, 0), rax)
			a.load(true, rsi, memOf(xS, 8*miscLinked))
			a.aluRI(true, aluCmp, rsi, linkedRing)
			full := a.jcc(ccAE)
			a.store(true, mem{base: xS, index: rsi, scale: 8, disp: linkedOffset}, rdx)
			a.aluRI(true, aluAdd, rsi, 1)
			a.store(true, memOf(xS, 8*miscLinked), rsi)
			a.patch32(full, a.pos())
		}
		a.jmpR(rax)
		// Such a pc is the address a branch reaches untagged (untag: a top
		// byte under a clear bit 55 reads as zero, as kwemu's BR, BLR and
		// RET read it); a tagged one is looked up again untagged, any
		// other exits.
		a.patch32(high, a.pos())
		x86Untag(&a, rax, rcx, rax)
		a.aluRR(true, aluCmp, rax, rcx)
		same := a.jcc(ccE)
		a.movRR(true, rcx, rax)
		a.patch32(a.jmp(), lookup)
		a.patch32(same, a.pos())
		a.patch32(miss, a.pos())
		toExit(exitLookup)
		a.patch32(irq, a.pos())
		x86Untag(&a, rcx, rcx, rax)
		toExit(exitIRQ)
	}
	offs[stubDispatch] = a.pos()
	dispatch(false)

	offs[stubUnlinked] = a.pos()
	// rcx = the slot's index: its address is S + 8*rcx, its pc 8 on.
	a.lea(rdx, mem{base: xS, index: rcx, scale: 8})
	a.store(true, memOf(xS, 8*miscLinkSlot), rdx)
	a.load(true, rcx, memOf(rdx, 8))
	dispatch(true)

	tmp := memOf(xS, 8*miscMXCSRTmp)
	// ifLoaded emits body for when the guest's MXCSR is loaded, with r.
	ifLoaded := func(r xreg, body func()) {
		a.load(true, r, memOf(xS, 8*miscFPState))
		a.testRR(true, r, r)
		p := a.jcc(ccE)
		body()
		a.patch32(p, a.pos())
		a.jmpR(rdx)
	}

	offs[stubFPLoad] = a.pos()
	a.load(true, rax, memOf(xS, 8*miscFPState))
	a.testRR(true, rax, rax)
	loaded := a.jcc(ccNE)
	a.stmxcsr(memOf(xS, 8*miscHostFPCR))
	a.patch32(loaded, a.pos())
	// RC (bits 13-14) of FPCR's RMode (bits 22-23), whose up and down
	// are x86's down and up.
	a.load(true, rax, memOf(xS, 8*miscVRegs))
	a.load(false, rax, memOf(rax, regsFPCR-regsV))
	a.shiftRI(false, shShr, rax, 22)
	a.aluRI(false, aluAnd, rax, 3)
	a.movRR(false, rcx, rax)
	a.shiftRI(false, shShr, rcx, 1)
	a.aluRI(false, aluAnd, rax, 1)
	a.aluRR(false, aluAdd, rax, rax)
	a.aluRR(false, aluOr, rax, rcx)
	a.shiftRI(false, shShl, rax, 13)
	a.aluRI(false, aluOr, rax, mxcsrMasked)
	a.store(false, tmp, rax)
	a.ldmxcsr(tmp)
	a.movImm(rax, 1)
	a.store(true, memOf(xS, 8*miscFPState), rax)
	a.jmpR(rdx)

	offs[stubFPSave] = a.pos()
	ifLoaded(rax, func() {
		a.stmxcsr(memOf(xS, 8*miscMXCSRSave))
		a.load(false, rax, memOf(xS, 8*miscMXCSRSave))
		a.aluRI(false, aluAnd, rax, ^0x3f)
		a.store(false, tmp, rax)
		a.ldmxcsr(tmp)
	})

	offs[stubFPRoundZero] = a.pos()
	ifLoaded(rcx, func() {
		a.stmxcsr(tmp)
		a.load(false, rcx, tmp)
		a.aluRI(false, aluOr, rcx, 3<<13)
		a.store(false, tmp, rcx)
		a.ldmxcsr(tmp)
	})

	offs[stubCAS16] = a.pos()
	a.movRR(true, rsi, rdx)
	a.movRR(true, rdx, r10)
	a.movRR(true, rcx, r11)
	a.movRR(true, r10, rbx)
	a.movRR(true, rbx, r9)
	a.lockCmpxchg16b(memIdx(rdi, r8, 0))
	a.movRR(true, rbx, r10)
	a.testRR(true, rax, rax) // flags of a guest value alone
	a.jmpR(rsi)

	offs[stubFPFlags] = a.pos()
	a.load(true, rcx, memOf(xS, 8*miscFPState))
	a.movImm(rax, 0)
	a.testRR(true, rcx, rcx)
	none := a.jcc(ccE)
	a.stmxcsr(tmp)
	a.load(false, rax, tmp)
	a.aluRI(false, aluAnd, rax, 0x3f)
	a.patch32(none, a.pos())
	a.jmpR(rdx)

	offs[stubFPDone] = a.pos()
	ifLoaded(rcx, func() {
		a.aluRI(false, aluAnd, rax, 0x3f)
		a.load(false, rcx, memOf(xS, 8*miscMXCSRSave))
		a.aluRR(false, aluOr, rax, rcx)
		a.store(false, tmp, rax)
		a.ldmxcsr(tmp)
	})
	return a.b, entries, offs
}

// x86FPSRFlags turns MXCSR's flags in f into the FPSR flags they are:
// IE, ZE, OE, UE, PE (bits 0, 2-5) are IOC, DZC, OFC, UFC, IXC (bits
// 0-4); DE (bit 1) is none (FPSR's IDC is set where FZ flushes an
// operand, x86fp.go). Uses t.
func x86FPSRFlags(a *xasm, f, t xreg) {
	a.movRR(false, t, f)
	a.aluRI(false, aluAnd, t, 1)
	a.shiftRI(false, shShr, f, 1)
	a.aluRI(false, aluAnd, f, 0x1e)
	a.aluRR(false, aluOr, f, t)
}

// x86Untag sets d to the address a branch to n reaches (untag), with t
// (which may be d, not n) to work in; it changes the flags.
func x86Untag(a *xasm, d, n, t xreg) {
	// n & (n << 8 >> 8, arithmetic): bits 56-63 are bit 55's.
	a.movRR(true, t, n)
	a.shiftRI(true, shShl, t, 8)
	a.shiftRI(true, shSar, t, 8)
	a.aluRR(true, aluAnd, t, n)
	if d != t {
		a.movRR(true, d, t)
	}
}
