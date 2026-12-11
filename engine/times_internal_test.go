package engine

import (
	"testing"
	"time"
)

// Two events within one tick of the host's clock have times in their
// order all the same: a later one is a nanosecond after an earlier one
// whose time it shares, or whose time is after its own.
func TestLaterThanOrdersEventsOfOneTick(t *testing.T) {
	now := time.Now()
	for name, c := range map[string]struct{ t, earlier, want time.Time }{
		"a time after the earlier one":  {now.Add(time.Second), now, now.Add(time.Second)},
		"the same time":                 {now, now, now.Add(time.Nanosecond)},
		"a time before the earlier one": {now, now.Add(time.Second), now.Add(time.Second + time.Nanosecond)},
	} {
		if got := laterThan(c.t, c.earlier); !got.Equal(c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
