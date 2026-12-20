package translate

import "testing"

// An instruction of a feature the guest turned off (kw.isa=) ends a
// translation before it, on either host's translator: kwemu raises it
// as illegal.
func TestFeaturesTurnedOffAreNotTranslated(t *testing.T) {
	withLSE(t)
	// add x0, x0, #1; ldadd x1, x2, [x3]; svc #0
	words := []uint32{0x91000400, 0xf8210062, 0xd4000001}
	for _, h := range []struct {
		name string
		isa  isa
	}{{"arm64", arm64ISA}, {"amd64", amd64ISA}} {
		if n := h.isa.translateUpTo(0x401000, words, ISAKwemu, nil).n; n != 3 {
			t.Errorf("%s with LSE: translated %d instructions, want 3", h.name, n)
		}
		if n := h.isa.translateUpTo(0x401000, words, ISAKwemu&^ISALSE, nil).n; n != 1 {
			t.Errorf("%s without LSE: translated %d instructions, want 1", h.name, n)
		}
	}
}
