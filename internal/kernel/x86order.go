package kernel

import (
	"runtime"
	"time"

	"github.com/goccy/linuxwasm2go/base"
)

// x86 programs count on the order x86 processors keep between a CPU's
// loads and its stores as the other CPUs see them (total store order).
// kwemu runs each as a plain load or store of the host's, which an x86
// host keeps in that order and others, arm64 among them, do not: a flag
// written after its data could be seen before it. On those hosts only one
// CPU at a time runs x86 user code. The turn passes through a channel,
// whose operations order everything the CPU before did before everything
// the next one does, so the CPUs see each other's x86 code run whole
// stretches in turn. arm64 programs, and the kernel, keep running on
// every CPU at once, so the order does not hold between an x86 program
// and an arm64 one that share memory.

// hostKeepsX86Order is whether the host's processor orders loads and
// stores as x86's do.
const hostKeepsX86Order = runtime.GOARCH == "amd64" || runtime.GOARCH == "386"

// inTurn is run, kw_x64_run of c's instance, held to one CPU at a time. A
// CPU whose turn does not come before an interrupt is pending for it, or
// within limitPeriod, returns to the kernel for that or for its timers,
// without having run anything.
func inTurn(c *vcpu, run kwRunFunc) kwRunFunc {
	turn := c.k.x86Turn
	return func(m *base.Module, cpu, regs int64) int32 {
		select {
		case turn <- struct{}{}:
		default:
			notified, withdraw := c.awaitInterrupt(m, uint64(cpu))
			if notified == nil {
				return kwEvInterrupt
			}
			defer withdraw()
			timer := time.NewTimer(limitPeriod)
			defer timer.Stop()
			select {
			case turn <- struct{}{}:
			case <-notified:
				return kwEvInterrupt
			case <-timer.C:
				return kwEvBudget
			case <-c.k.done:
				panic(stackDropped{})
			}
		}
		defer func() { <-turn }()
		return run(m, cpu, regs)
	}
}
