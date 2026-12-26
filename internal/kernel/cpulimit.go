package kernel

import (
	"encoding/binary"
	"fmt"
	"math"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/goccy/linuxwasm2go"
	"github.com/goccy/linuxwasm2go/base"
)

// The limit of the CPUs' time (Config.CPULimit) is held by the host. A CPU's
// goroutine stays on one thread of the host then, and what the CPU uses is
// that thread's processor time (threadTime): time it waits, for the guest,
// for another CPU or for a core of the host, is not used.
//
// A guest that has used more than it may owes the rest, and its CPUs stop
// until that is made up for, so that over a while it keeps to the limit. A
// CPU stops where the kernel is about to run user code on it (kw_run,
// limitUserCode). It holds no lock there, and it goes on taking interrupts:
// the stop ends for one, kw_run returns without having run anything, and the
// kernel takes the interrupt and comes back. Other CPUs, which wait for the
// answers to theirs, are not held up, and neither are the kernel's timers,
// for which a stop also ends once in a while.
//
// A CPU that runs kernel code only (a kernel thread, softirqs, one interrupt
// after another) is not held there. After it has used limitPeriod so, it
// stops where it reads the clock (limitedWASI), for limitPeriod at most each
// time: it may hold a lock there, or be waited for, and takes no interrupt
// while it is stopped.

const (
	// limitPeriod is how long an unused allowance is kept: as Linux's CFS
	// bandwidth control does by default, the limit lets a guest that was
	// idle use what it may in 100 ms at once.
	limitPeriod = 100 * time.Millisecond
	// chargeEvery is how long a CPU runs between two readings of its
	// thread's time, and so between two stops. Shorter runs waste the
	// limit: macOS slows a thread that runs for 5 ms at a time so much that
	// the same work took 2.5 times the processor time.
	chargeEvery = 20 * time.Millisecond
)

// What kw_run returns when it has run the budget of instructions it was
// given, which is where the kernel looks at its timers, and when an interrupt
// is pending (unkernel's kw_emu.h).
const (
	kwEvBudget    = 0
	kwEvInterrupt = 6
)

// kwCPUIRQPending is where struct kw_cpu has the address of the CPU's word of
// pending interrupts.
const kwCPUIRQPending = 16

// cpuLimit is the processor time the guest's CPUs may use together. It has
// no lock: every CPU asks it before each entry to user code.
type cpuLimit struct {
	// cpus is how much processor time they may use per time on the clock.
	cpus  float64
	start time.Time
	// paid is when what was used so far is made up for, in nanoseconds
	// since start: later than now, the guest owes time.
	paid atomic.Int64
}

func newCPULimit(cpus float64) *cpuLimit {
	l := &cpuLimit{cpus: cpus, start: time.Now()}
	l.paid.Store(-int64(limitPeriod))
	return l
}

// use takes the processor time used and returns how long it takes from now
// until nothing is owed, if no more is used: zero when nothing is.
func (l *cpuLimit) use(now time.Time, used time.Duration) time.Duration {
	at := int64(now.Sub(l.start))
	for {
		paid := l.paid.Load()
		if used == 0 {
			return time.Duration(max(paid-at, 0))
		}
		next := max(paid, at-int64(limitPeriod)) + int64(math.Ceil(float64(used)/l.cpus))
		if l.paid.CompareAndSwap(paid, next) {
			return time.Duration(max(next-at, 0))
		}
	}
}

// cpuUse is what a CPU has used, with a limit. Only its goroutine touches it.
type cpuUse struct {
	// thread is the processor time of the CPU's thread that is charged to
	// the limit, and at when it was read last.
	thread time.Duration
	at     time.Time
	// kernel is the time used since the CPU last ran user code.
	kernel time.Duration
}

// charge charges what the CPU has used to the limit, unless it did a moment
// ago, and returns how long the guest has to stop, as cpuLimit.use.
func (c *vcpu) charge() time.Duration {
	now := time.Now()
	if !c.use.at.IsZero() && now.Sub(c.use.at) < chargeEvery {
		return c.k.limit.use(now, 0)
	}
	thread, err := threadTime()
	if err != nil {
		c.k.fail(fmt.Errorf("kernel: the processor time of CPU %d: %w", c.n, err))
		panic(stackDropped{})
	}
	var used time.Duration
	if !c.use.at.IsZero() {
		used = thread - c.use.thread
	}
	c.use.thread, c.use.at = thread, now
	c.use.kernel += used
	return c.k.limit.use(now, used)
}

// limitUserCode has kw_run and kw_x64_run of c's instance, whichever are
// in their slots (newGuestCPU), stop the CPU instead of running user code
// while the guest owes processor time.
func limitUserCode(c *vcpu) error {
	for name, slot := range map[string]int{"kw_run": linuxwasm2go.KWRunSlot, "kw_x64_run": linuxwasm2go.KWX64RunSlot} {
		run, err := slotFunc[kwRunFunc](c.mod, slot, name)
		if err != nil {
			return err
		}
		c.mod.T0[slot] = limited(c, run)
	}
	return nil
}

// limited is run, which runs user code on c, with the stops of
// limitUserCode.
func limited(c *vcpu, run kwRunFunc) kwRunFunc {
	return kwRunFunc(func(m *base.Module, cpu, regs int64) int32 {
		if wait := c.charge(); wait > 0 {
			// c.use.kernel goes on: a CPU that is interrupted again and
			// again, and runs no user code between, is stopped as one
			// that runs kernel code only.
			return c.stop(m, uint64(cpu), wait)
		}
		c.use.kernel = 0
		return run(m, cpu, regs)
	})
}

// stop has the CPU, whose struct kw_cpu is at cpu, wait before it runs user
// code, until an interrupt is pending for it, and at most for wait or
// limitPeriod. It returns kw_run's event.
func (c *vcpu) stop(m *base.Module, cpu uint64, wait time.Duration) int32 {
	notified, withdraw := c.awaitInterrupt(m, cpu)
	if notified == nil {
		return kwEvInterrupt
	}
	defer withdraw()
	timer := time.NewTimer(min(wait, limitPeriod))
	defer timer.Stop()
	select {
	case <-timer.C:
		return kwEvBudget
	case <-notified:
		return kwEvInterrupt
	case <-c.k.done:
		panic(stackDropped{})
	}
}

// awaitInterrupt parks a wait for the next interrupt of the CPU, whose
// struct kw_cpu is at cpu: notified is closed once one is pending, and
// withdraw takes the wait back. notified is nil when one is pending
// already.
func (c *vcpu) awaitInterrupt(m *base.Module, cpu uint64) (notified <-chan struct{}, withdraw func() bool) {
	field, ok := guestBytes(m.Memory, cpu+kwCPUIRQPending, 8)
	if !ok {
		panic(fmt.Sprintf("struct kw_cpu at %#x is outside the memory", cpu))
	}
	addr := binary.LittleEndian.Uint64(field)
	word, ok := guestBytes(m.Memory, addr, 4)
	if !ok || addr%4 != 0 {
		panic(fmt.Sprintf("the word of pending interrupts is at %#x", addr))
	}
	// Parked before the word is read, so that a notify after the read ends
	// the wait.
	notified, withdraw = base.WaitNotify(m, addr)
	if atomic.LoadUint32((*uint32)(unsafe.Pointer(&word[0]))) != 0 {
		withdraw()
		return nil, nil
	}
	return notified, withdraw
}

// limitedWASI is what CPU c imports of WASI with a limit: its clock also
// stops the CPU (limitKernelCode).
type limitedWASI struct {
	*wasi
	c *vcpu
}

// wasiImports is what c imports of WASI.
func (c *vcpu) wasiImports() base.Wasi_snapshot_preview1Imports {
	if c.k.limit == nil {
		return c.k.wasi
	}
	return limitedWASI{c.k.wasi, c}
}

func (w limitedWASI) Clock_time_get(m *base.Module, id int32, precision int64, out int32) int32 {
	w.c.limitKernelCode()
	return w.wasi.Clock_time_get(m, id, precision, out)
}

// limitKernelCode stops a CPU that has run kernel code for long while the
// guest owes processor time.
func (c *vcpu) limitKernelCode() {
	wait := c.charge()
	if wait == 0 || c.use.kernel < limitPeriod {
		return
	}
	timer := time.NewTimer(min(wait, limitPeriod))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-c.k.done:
		panic(stackDropped{})
	}
}
