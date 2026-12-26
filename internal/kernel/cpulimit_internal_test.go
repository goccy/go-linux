package kernel

import (
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/goccy/linuxwasm2go"
	"github.com/goccy/linuxwasm2go/base"
)

// CPUs that are always busy use the limit's time together over a while: no
// more than what they may use at once, and what each runs before it stops,
// beyond it, and no less.
func TestBusyCPUsUseTheLimitTogether(t *testing.T) {
	const span = 100 * time.Second
	for _, c := range []struct {
		n    int
		cpus float64
	}{{1, 0.01}, {1, 0.5}, {2, 1.5}, {4, 1.5}, {16, 0.1}} {
		synctest.Test(t, func(t *testing.T) {
			limit := newCPULimit(c.cpus)
			start := time.Now()
			var used atomic.Int64
			var running sync.WaitGroup
			for range c.n {
				running.Go(func() {
					for time.Since(start) < span {
						time.Sleep(chargeEvery) // the time it runs
						used.Add(int64(chargeEvery))
						for wait := limit.use(time.Now(), chargeEvery); wait > 0; wait = limit.use(time.Now(), 0) {
							time.Sleep(wait)
						}
					}
				})
			}
			running.Wait()
			// The last stop ends after span: what was used is of all of it.
			allowed := time.Duration(c.cpus * float64(time.Since(start)))
			most := allowed + time.Duration(c.cpus*float64(limitPeriod)) + time.Duration(c.n)*chargeEvery
			least := allowed - time.Duration(c.n)*chargeEvery
			if got := time.Duration(used.Load()); got > most || got < least {
				t.Errorf("%d CPUs limited to %g used %v in %v, want %v to %v", c.n, c.cpus, got, time.Since(start), least, most)
			}
		})
	}
}

// What the limit allows a guest that does not use it is kept for one period
// only, however long the guest is idle or the host stands still.
func TestUnusedAllowanceIsKeptForOnePeriod(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limit := newCPULimit(0.5)
		for range 3 {
			time.Sleep(time.Hour)
			if wait := limit.use(time.Now(), limitPeriod/2); wait != 0 {
				t.Fatalf("a guest that used what it may stops for %v", wait)
			}
			if wait := limit.use(time.Now(), 10*time.Millisecond); wait != 20*time.Millisecond {
				t.Fatalf("a guest that owes 10ms stops for %v, want 20ms", wait)
			}
		}
	})
}

// limitedKernel returns a kernel that is not run, whose guest owes the time
// of an hour, and the address of a struct kw_cpu in its memory whose word of
// pending interrupts is at word.
func limitedKernel(t *testing.T) (k *Kernel, cpu, word uint64) {
	t.Helper()
	k, err := New(Config{MemoryBytes: 128 << 20, CPULimit: 0.5})
	if errors.Is(err, errors.ErrUnsupported) {
		t.Skip(err)
	} else if err != nil {
		t.Fatal(err)
	}
	cpu = uint64(len(k.mod.Memory)) - pageSize
	word = cpu + 64
	binary.LittleEndian.PutUint64(k.mod.Memory[cpu+kwCPUIRQPending:], word)
	return k, cpu, word
}

// A CPU that is stopped before user code goes on for an interrupt at once,
// so that no other CPU waits for its answer, and else after one period, for
// the kernel's timers.
func TestStoppedCPUTakesInterrupts(t *testing.T) {
	k, cpu, word := limitedKernel(t)
	outside := k.done
	defer func() {
		k.done = outside
		k.Close() //nolint:errcheck // Close reports no error
	}()
	pending := (*uint32)(unsafe.Pointer(&k.mod.Memory[word]))
	synctest.Test(t, func(t *testing.T) {
		// Time stands still in the bubble while one waits for a channel
		// that was made outside.
		k.done = make(chan struct{})
		stopped := func(interrupt func()) (event int32, after time.Duration) {
			start := time.Now()
			ended := make(chan int32, 1)
			go func() { ended <- k.cpus[0].stop(k.mod, cpu, time.Hour) }()
			synctest.Wait()
			interrupt()
			return <-ended, time.Since(start)
		}
		if event, after := stopped(func() {}); event != kwEvBudget || after != limitPeriod {
			t.Errorf("without an interrupt the stop ended with %d after %v, want %d after %v", event, after, kwEvBudget, limitPeriod)
		}
		raise := func() {
			atomic.StoreUint32(pending, 1)
			base.Notify(k.mod, word, -1)
		}
		if event, after := stopped(raise); event != kwEvInterrupt || after != 0 {
			t.Errorf("an interrupt ended the stop with %d after %v, want %d at once", event, after, kwEvInterrupt)
		}
		// It is still pending.
		if event, after := stopped(func() {}); event != kwEvInterrupt || after != 0 {
			t.Errorf("a pending interrupt ended the stop with %d after %v, want %d at once", event, after, kwEvInterrupt)
		}
	})
}

// Kernel code is stopped once it has run for a period since the CPU last ran
// user code, for one period at a time.
func TestLongKernelCodeIsStopped(t *testing.T) {
	k, _, word := limitedKernel(t)
	outside := k.done
	defer func() {
		k.done = outside
		k.Close() //nolint:errcheck // Close reports no error
	}()
	synctest.Test(t, func(t *testing.T) {
		k.done = make(chan struct{})
		k.limit = newCPULimit(0.5)
		k.limit.use(time.Now(), time.Hour)
		c := k.cpus[0]
		for _, kernel := range []time.Duration{0, limitPeriod - 1, limitPeriod, time.Minute} {
			start := time.Now()
			// Read just now, the thread's time is not read again.
			c.use = cpuUse{at: start, kernel: kernel}
			if errno := c.wasiImports().Clock_time_get(k.mod, clockRealtime, 0, int32(word)); errno != errnoSuccess {
				t.Fatalf("reading the clock failed: %d", errno)
			}
			var want time.Duration
			if kernel >= limitPeriod {
				want = limitPeriod
			}
			if got := time.Since(start); got != want {
				t.Errorf("kernel code that ran for %v was stopped for %v, want %v", kernel, got, want)
			}
		}
	})
}

// Only user code that runs begins the time of kernel code anew: a CPU whose
// stops all end at once, for one interrupt after another, is held by its
// clock like one that never comes to user code.
func TestAStopIsNoUserCode(t *testing.T) {
	k, cpu, word := limitedKernel(t)
	defer k.Close() //nolint:errcheck // Close reports no error
	const ran = 99
	c, slot := k.cpus[0], &k.mod.T0[linuxwasm2go.KWRunSlot]
	*slot = kwRunFunc(func(*base.Module, int64, int64) int32 { return ran })
	if err := limitUserCode(c); err != nil {
		t.Fatal(err)
	}
	run := (*slot).(kwRunFunc)
	atomic.StoreUint32((*uint32)(unsafe.Pointer(&k.mod.Memory[word])), 1)

	for _, step := range []struct {
		owed          time.Duration
		event         int32
		kernel, after time.Duration
	}{
		{0, ran, limitPeriod, 0},
		{time.Hour, kwEvInterrupt, limitPeriod, limitPeriod},
	} {
		k.limit = newCPULimit(0.5)
		k.limit.use(time.Now(), step.owed)
		c.use = cpuUse{at: time.Now().Add(time.Hour), kernel: step.kernel}
		if event := run(k.mod, int64(cpu), 0); event != step.event || c.use.kernel != step.after {
			t.Errorf("a guest that owes %v: kw_run returned %d with %v of kernel code, want %d with %v", step.owed, event, c.use.kernel, step.event, step.after)
		}
	}
}

// The end of the kernel ends a CPU's stop, and unwinds its stack.
func TestTheEndOfTheKernelEndsAStop(t *testing.T) {
	k, cpu, _ := limitedKernel(t)
	outside := k.done
	defer func() {
		k.done = outside
		k.Close() //nolint:errcheck // Close reports no error
	}()
	c := k.cpus[0]
	k.limit.use(time.Now(), time.Hour)
	for name, stop := range map[string]func(){
		"user code": func() { c.stop(k.mod, cpu, time.Hour) },
		"kernel code": func() {
			c.use = cpuUse{at: time.Now(), kernel: limitPeriod}
			c.limitKernelCode()
		},
	} {
		synctest.Test(t, func(t *testing.T) {
			k.done = make(chan struct{})
			ended := make(chan any, 1)
			go func() {
				defer func() { ended <- recover() }()
				stop()
			}()
			synctest.Wait()
			close(k.done)
			start := time.Now()
			if r := <-ended; r != (stackDropped{}) || time.Since(start) != 0 {
				t.Errorf("%s: the stop ended with %v after %v, want the stack unwound at once", name, r, time.Since(start))
			}
		})
	}
}

// A thread's processor time grows while the thread runs.
func TestThreadTimeGrowsWhileTheThreadRuns(t *testing.T) {
	limited := &Kernel{limit: newCPULimit(1), done: make(chan struct{})}
	ran := make(chan error, 1)
	tasks := newTasks(limited)
	tasks.spawn(func() {
		before, err := threadTime()
		for now := before; err == nil && now <= before; {
			now, err = threadTime()
		}
		ran <- err
	})
	if err := <-ran; errors.Is(err, errors.ErrUnsupported) {
		t.Skip(err)
	} else if err != nil {
		t.Error(err)
	}
	limited.running.Wait()
}
