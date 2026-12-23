//go:build darwin || linux

package translate

import "testing"

// FJCVTZS is copied only on a host whose own is the architecture's
// (fjcvtzsFlushedZ), and probing it leaves the floating-point state as
// it was.
func TestHostJSCVT(t *testing.T) {
	if hostISA&ISAJSCVT == 0 {
		t.Skip("the host's FJCVTZS is not copied")
	}
	if fjcvtzsFlushedZ() {
		t.Error("FJCVTZS copied on a host whose FJCVTZS sets Z for a flushed denormal")
	}
	// A denormal still reads as itself: FZ is off again.
	if denormal*2 == 0 {
		t.Error("FPCR.FZ left set")
	}
}

// denormal is the smallest positive denormal, read at run time.
var denormal = 5e-324
