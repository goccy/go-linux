package translate

// The runtime stubs of the amd64 translator, at the start of its arena
// (x86translate.go has the registers; state.go the layout). The guest's
// registers and NZCV are in the state whenever a block runs, so that the
// stubs move nothing but the exit's reason and pc.
//
// entry (from enter: rax = the block, r15 = S, r14 = budget): branch to
// the block.
//
// exit (rax = reason, rcx = pc): store them in the state and return to
// enter.
//
// dispatch (rcx = guest pc): exit with exitIRQ if the interrupt word is
// set; branch to pc's translation if pc is word-aligned and below 2^48
// and the jump cache has it in the current epoch, else exit with
// exitLookup.
//
// unlinked (rcx = a link slot's index, linkIndex): dispatch to the
// slot's pc, and on a hit link the slot to the translation and note it
// for Go (state.linked, miscLinked), as the arm64 stub does.
//
// budget, loopIRQ, miss, step (rcx = a block's or an access's host
// address): exit with exitBudget, exitLoopIRQ, exitMiss, exitStep.

// x86StubCode returns the stubs' code, the offset of entry, and the
// offset of each stub.
func x86StubCode() (code []byte, entry int, offs [numStubs]int) {
	var a xasm
	entry = a.pos()
	a.jmpR(rax)

	offs[stubExit] = a.pos()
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
		// A pc of 2^48 or more, or not word-aligned, has no translation.
		a.movRR(true, rax, rcx)
		a.shiftRI(true, shShr, rax, 48)
		high := a.jcc(ccNE)
		a.testRI(false, rcx, 3)
		unaligned := a.jcc(ccNE)
		// rdx = the tag pc has; rsi = its entry's offset in a way.
		a.load(true, rdx, memOf(xS, 8*miscEpoch))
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
		miss := []int{high, unaligned}
		missJ := a.jmp()
		miss = append(miss, missJ)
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
		for _, m := range miss {
			a.patch32(m, a.pos())
		}
		toExit(exitLookup)
		a.patch32(irq, a.pos())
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
	return a.b, entry, offs
}
