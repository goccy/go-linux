//go:build darwin || linux

package translate

// fjcvtzsFlushedZ runs the host's FJCVTZS of the smallest positive
// denormal under FPCR.FZ and says whether it set Z. The architecture
// clears Z there (FPToFixedJS: a nonzero operand flushed to zero is not
// exact), as kwemu does; some processors set it. The guest's FPCR and
// FPSR are put back. Only for a host with FEAT_JSCVT.
func fjcvtzsFlushedZ() bool

// hostJSCVT is ISAJSCVT if the host has FEAT_JSCVT (has) and its FJCVTZS
// is the architecture's, which a copy needs; else 0, and kwemu runs
// FJCVTZS.
func hostJSCVT(has bool) uint64 {
	if !has || fjcvtzsFlushedZ() {
		return 0
	}
	return ISAJSCVT
}
