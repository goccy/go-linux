package linux

import (
	"testing"
	"time"
)

// A guest that takes a minute to come up is dialed some hundred times, not
// tens of thousands, and one that comes up is noticed within 2 ms or a
// hundredth of the time it took.
func TestSlowGuestIsDialedLessOften(t *testing.T) {
	dials := 0
	for waited := time.Duration(0); waited < time.Minute; dials++ {
		again := redialAfter(waited)
		if again < 2*time.Millisecond || again > max(2*time.Millisecond, waited/100) {
			t.Fatalf("after %v the guest is dialed again in %v", waited, again)
		}
		waited += again
	}
	if dials > 1000 {
		t.Errorf("a guest that came up in a minute was dialed %d times", dials)
	}
}
