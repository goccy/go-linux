//go:build darwin || linux

package translate

import "testing"

// FJCVTZS is copied exactly where the host has it and its own is the
// architecture's, and probing it leaves the thread's FPCR as it was.
func TestHostJSCVT(t *testing.T) {
	if !hostHasJSCVT() {
		t.Skip("the host has no FEAT_JSCVT")
	}
	arch := fjcvtzsArchitectural()
	if copied := hostISA&ISAJSCVT != 0; copied != arch {
		t.Errorf("FJCVTZS copied %v on a host whose FJCVTZS is the architecture's: %v", copied, arch)
	}
	nzcv, fpsr := fjcvtzsFlushed()
	t.Logf("FJCVTZS of a denormal under FZ: NZCV %#x, FPSR %#x", nzcv, fpsr)
	// A denormal still reads as itself: FZ is off again.
	if denormal*2 == 0 {
		t.Error("FPCR.FZ left set")
	}
}

// denormal is the smallest positive denormal, read at run time.
var denormal = 5e-324
