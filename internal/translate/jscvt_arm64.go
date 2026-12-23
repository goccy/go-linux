//go:build darwin || linux

package translate

// fjcvtzsFlushed runs the host's FJCVTZS of the smallest positive
// denormal under FPCR.FZ, FPSR cleared first, and returns the NZCV and
// FPSR it left. The calling thread's FPCR and FPSR are put back. Only
// for a host with FEAT_JSCVT.
func fjcvtzsFlushed() (nzcv, fpsr uint64)

// fjcvtzsArchitectural says whether the host's FJCVTZS of a denormal
// under FZ is the architecture's, as kwemu's is: Z clear (FPToFixedJS: a
// nonzero operand flushed to zero is not exact) and IDC the only
// exception flag. Some processors set Z there.
func fjcvtzsArchitectural() bool {
	const z, exceptions, idc = 1 << 30, 0x9f, 1 << 7
	nzcv, fpsr := fjcvtzsFlushed()
	return nzcv&z == 0 && fpsr&exceptions == idc
}

// hostJSCVT is ISAJSCVT if the host has FEAT_JSCVT (has) and its FJCVTZS
// is the architecture's, which a copy needs; else 0, and kwemu runs
// FJCVTZS.
func hostJSCVT(has bool) uint64 {
	if !has || !fjcvtzsArchitectural() {
		return 0
	}
	return ISAJSCVT
}
