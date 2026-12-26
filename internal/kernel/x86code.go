package kernel

import (
	"sync/atomic"

	"github.com/goccy/linuxwasm2go"
	"github.com/goccy/linuxwasm2go/base"
)

// An x86 processor runs changed code without being told of the change, so
// kwemu tracks the stores into memory it has decoded x86 code from. It
// does not see those of translated arm64 code (package translate), which
// may share that memory with an x86 program. On the CPU that makes them
// they need no more: it runs x86 code only after a switch to another
// address space, after which kwemu looks at all its decoded code again.
// For the others, the pages stored in go to kw_x64_code_written when
// translated code returns to the kernel, which is when kwemu, too, tells
// the other CPUs of the last stores of its arm64 code (kw_x64_sync).

type kwCodeWrittenFunc = func(m *base.Module, cpu, host, n int64)

// x86Code is a guestCPU's part in that.
type x86Code struct {
	cpu int64 // the CPU's struct kw_cpu, in translated code
	// held: this CPU counts in Kernel.x86CPUs. It ran x86 code since
	// kwemu last dropped its TLB, without which kwemu trusts none.
	held bool
	// fence is written for the order alone (x86CodeAnywhere). It is this
	// CPU's own, since every return to the kernel writes it: an addition
	// to x86CPUs itself would pass that word from CPU to CPU each time.
	fence atomic.Uint32
}

// trackX86Code puts the two halves of it in place for g's CPU, whose
// instance is m: x86 code it runs counts in Kernel.x86CPUs, and the pages
// its translator stores in go to kw_x64_code_written.
func (g *guestCPU) trackX86Code(m *base.Module) error {
	run, err := slotFunc[kwRunFunc](m, linuxwasm2go.KWX64RunSlot, "kw_x64_run")
	if err != nil {
		return err
	}
	written, err := slotFunc[kwCodeWrittenFunc](m, linuxwasm2go.KWX64CodeWrittenSlot, "kw_x64_code_written")
	if err != nil {
		return err
	}
	m.T0[linuxwasm2go.KWX64RunSlot] = kwRunFunc(func(m *base.Module, cpu, regs int64) int32 {
		if !g.x86.held {
			g.x86.held = true
			g.k.x86CPUs.Add(1)
		}
		return run(m, cpu, regs)
	})
	const pageSize = 4096
	g.tr.OnStores(func(page uint64) {
		if g.x86CodeAnywhere() {
			written(m, g.x86.cpu, int64(page), pageSize)
		}
	})
	return nil
}

// x86CodeAnywhere says whether a CPU may hold x86 code decoded before
// this CPU's last stores: if not, one that decodes some later reads what
// they stored. The atomic addition orders the stores before the load, as
// the one in trackX86Code orders the count before the decoding.
func (g *guestCPU) x86CodeAnywhere() bool {
	g.x86.fence.Add(1)
	return g.k.x86CPUs.Load() != 0
}

// dropX86Code follows kwemu's dropping g's CPU's TLB.
func (g *guestCPU) dropX86Code() {
	if g.x86.held {
		g.x86.held = false
		g.k.x86CPUs.Add(-1)
	}
}

// takeX86Code has g's translator run x86 code, and see what the kernel
// writes into the pages it runs code from.
func (g *guestCPU) takeX86Code(m *base.Module) error {
	run, err := slotFunc[kwRunFunc](m, linuxwasm2go.KWX64RunSlot, "kw_x64_run")
	if err != nil {
		return err
	}
	written, err := slotFunc[kwCodeWrittenFunc](m, linuxwasm2go.KWX64CodeWrittenSlot, "kw_x64_code_written")
	if err != nil {
		return err
	}
	const pageSize = 4096
	g.tr.OnStores(func(page uint64) { written(m, g.x86.cpu, int64(page), pageSize) })
	m.T0[linuxwasm2go.KWX64RunSlot] = kwRunFunc(func(m *base.Module, cpu, regs int64) int32 {
		g.x86.cpu = cpu
		return int32(g.tr.RunX86(memory(m), uint64(cpu), uint64(regs), func() uint32 {
			return uint32(run(m, cpu, regs))
		}, g.yield))
	})
	m.T0[linuxwasm2go.KWX64CodeWrittenSlot] = kwCodeWrittenFunc(func(m *base.Module, cpu, host, n int64) {
		written(m, cpu, host, n)
		g.tr.CodeWritten(uint64(host), uint64(n))
	})
	return nil
}
