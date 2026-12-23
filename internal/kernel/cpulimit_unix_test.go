//go:build unix

package kernel_test

import (
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/goccy/go-linux/internal/kernel"
	"github.com/goccy/go-linux/internal/translate"
)

// processTime is the processor time this process has used.
func processTime(t *testing.T) time.Duration {
	t.Helper()
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		t.Fatal(err)
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}

// The CPUs of a guest with more to run than its limit allows use no more of
// the host than the limit, in every way of running the guest's code, and in
// a kernel restored from a snapshot. (A slow or busy host only has the guest
// use less. The loops use the two CPUs' whole time without the limit; what
// the host does beside the guest, the garbage collector's work among it, has
// the room between a half and one processor.)
func TestCPULimitBoundsTheHostsTime(t *testing.T) {
	const cpus, limit, bound = 2, 0.5, 1.0
	busy := func(t *testing.T, k *kernel.Kernel, loops int) {
		t.Helper()
		start, before := time.Now(), processTime(t)
		if got := root(t, k, `for j in 1 2 3; do (i=0; while [ $i -lt `+strconv.Itoa(loops)+` ]; do i=$((i+1)); done) & done; wait; nproc`); got != "2\n" {
			t.Fatalf("the guest printed %q, want its 2 CPUs", got)
		}
		elapsed, used := time.Since(start), processTime(t)-before
		t.Logf("%v of processor time in %v", used, elapsed)
		if used > time.Duration(bound*float64(elapsed)) {
			t.Errorf("a guest limited to %g CPUs used %v of processor time in %v", limit, used, elapsed)
		}
	}
	for name, c := range map[string]struct {
		cfg   kernel.Config
		loops int
	}{
		"interpreter":   {kernel.Config{}, 4000},
		"JIT":           {kernel.Config{JIT: true}, 6000},
		"BasicBlockJIT": {kernel.Config{BasicBlockJIT: true}, 60000},
	} {
		t.Run(name, func(t *testing.T) {
			// The interpreter, which runs the guest then, has its own case.
			if err := translate.Available(); c.cfg.BasicBlockJIT && err != nil {
				t.Skip(err)
			}
			c.cfg.CPUs, c.cfg.CPULimit = cpus, limit
			k := start(t, c.cfg)
			busy(t, k, c.loops)
			restored := c.cfg
			restored.CPUs = 0
			busy(t, restore(t, restored, snapshot(t, k)), c.loops)
		})
	}
}
