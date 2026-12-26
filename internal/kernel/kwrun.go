package kernel

import (
	"fmt"

	"github.com/goccy/go-linux/internal/translate"
	"github.com/goccy/linuxwasm2go"
	"github.com/goccy/linuxwasm2go/base"
)

// The guest CPU's functions kw_run, kw_set_pgd, kw_flush_tlb_all and
// kw_flush_tlb_range call through entries of the kernel's function
// table (linuxwasm2go.KWRunSlot and the others), which the bundle's
// builder adds (linux-wasm's cmd/kwslots) and fills with kwemu's own.
// The host takes those entries: with Config.BasicBlockJIT (where package
// translate runs) kw_run runs the guest's code translated to host code,
// and the flushes reach the translator's TLB; otherwise every call goes
// to kwemu. Each CPU has its instance's table, its own struct kw_cpu, and
// so its own guestCPU.

// The types of the functions in the table: each takes the CPU's struct
// kw_cpu.
type (
	kwRunFunc        = func(m *base.Module, cpu, regs int64) int32
	kwSetPgdFunc     = func(m *base.Module, cpu, pgd int64)
	kwFlushAllFunc   = func(m *base.Module, cpu int64)
	kwFlushRangeFunc = func(m *base.Module, cpu, start, end int64)
)

// guestCPU is the host's side of one CPU's guest CPU functions.
type guestCPU struct {
	k          *Kernel
	tr         *translate.CPU
	run        kwRunFunc
	setPgd     kwSetPgdFunc
	flushAll   kwFlushAllFunc
	flushRange kwFlushRangeFunc
	x86        x86Code
}

// slotFunc returns the function in slot of m's table as a T.
func slotFunc[T any](m *base.Module, slot int, name string) (T, error) {
	var zero T
	if slot >= len(m.T0) {
		return zero, fmt.Errorf("kernel: %s's slot %d is past the function table (%d entries)", name, slot, len(m.T0))
	}
	f, ok := m.T0[slot].(T)
	if !ok {
		return zero, fmt.Errorf("kernel: table entry %d holds %T, not %s", slot, m.T0[slot], name)
	}
	return f, nil
}

// takeGuestCPU puts the host's functions into the slots of the table of
// c's instance.
func takeGuestCPU(c *vcpu) (*guestCPU, error) {
	g, err := newGuestCPU(c)
	if err == nil && !hostKeepsX86Order && len(c.k.cpus) > 1 {
		var run kwRunFunc
		if run, err = slotFunc[kwRunFunc](c.mod, linuxwasm2go.KWX64RunSlot, "kw_x64_run"); err == nil {
			c.mod.T0[linuxwasm2go.KWX64RunSlot] = inTurn(c, run)
		}
	}
	if err == nil && c.k.limit != nil {
		err = limitUserCode(c)
	}
	return g, err
}

func newGuestCPU(c *vcpu) (*guestCPU, error) {
	k, m := c.k, c.mod
	g := &guestCPU{k: k}
	var err error
	if g.run, err = slotFunc[kwRunFunc](m, linuxwasm2go.KWRunSlot, "kw_run"); err != nil {
		return nil, err
	}
	if g.setPgd, err = slotFunc[kwSetPgdFunc](m, linuxwasm2go.KWSetPgdSlot, "kw_set_pgd"); err != nil {
		return nil, err
	}
	if g.flushAll, err = slotFunc[kwFlushAllFunc](m, linuxwasm2go.KWFlushTLBAllSlot, "kw_flush_tlb_all"); err != nil {
		return nil, err
	}
	if g.flushRange, err = slotFunc[kwFlushRangeFunc](m, linuxwasm2go.KWFlushTLBRangeSlot, "kw_flush_tlb_range"); err != nil {
		return nil, err
	}
	if k.cfg.BasicBlockJIT {
		// The translators of several CPUs share what keeps their
		// translations right beside each other (translate.Shared); one
		// CPU's translates for one CPU.
		newCPU := translate.New
		if k.translators != nil {
			newCPU = k.translators.NewCPU
		}
		if tr, err := newCPU(k.cfg.CodeMemoryBytes); err == nil {
			g.tr = tr
		}
	}
	if g.tr == nil {
		// kwemu does it all.
		return g, nil
	}
	if len(k.cpus) > 1 {
		if err := g.trackX86Code(m); err != nil {
			return nil, err
		}
	}
	m.T0[linuxwasm2go.KWRunSlot] = kwRunFunc(func(m *base.Module, cpu, regs int64) int32 {
		g.x86.cpu = cpu
		ev := int32(g.tr.Run(memory(m), uint64(cpu), uint64(regs), func() uint32 {
			return uint32(g.run(m, cpu, regs))
		}, g.yield))
		if len(k.cpus) > 1 && g.x86CodeAnywhere() {
			g.tr.Stores()
		}
		return ev
	})
	if len(k.cpus) == 1 {
		if err := g.takeX86Code(m); err != nil {
			return nil, err
		}
	}
	m.T0[linuxwasm2go.KWSetPgdSlot] = kwSetPgdFunc(func(m *base.Module, cpu, pgd int64) {
		g.setPgd(m, cpu, pgd)
		g.dropX86Code()
		g.tr.FlushAll()
	})
	m.T0[linuxwasm2go.KWFlushTLBAllSlot] = kwFlushAllFunc(func(m *base.Module, cpu int64) {
		g.flushAll(m, cpu)
		g.dropX86Code()
		g.tr.FlushAll()
	})
	m.T0[linuxwasm2go.KWFlushTLBRangeSlot] = kwFlushRangeFunc(func(m *base.Module, cpu, start, end int64) {
		g.flushRange(m, cpu, start, end)
		g.tr.FlushRange(uint64(start), uint64(end))
	})
	return g, nil
}

// release gives back the translator's code memory, once no task runs.
func (g *guestCPU) release() {
	if g != nil && g.tr != nil {
		g.tr.Close() //nolint:errcheck // an unmap that fails leaves address space, nothing to do about it
	}
}

// yield runs between stretches of translated code: a kernel that has
// ended (Close) unwinds the stack here.
func (g *guestCPU) yield() {
	if g.k.exited() {
		panic(stackDropped{})
	}
}

// TranslateStats returns the translators' counters, every CPU's together
// (zero without them). The kernel's tasks update them while it runs: read
// them after Close.
func (k *Kernel) TranslateStats() translate.Stats {
	var sum translate.Stats
	for _, c := range k.startedCPUs() {
		if c.guest != nil && c.guest.tr != nil {
			sum.Add(c.guest.tr.Stats())
		}
	}
	return sum
}
