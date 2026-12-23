package kernel

import (
	"fmt"
	"sync/atomic"
	"unsafe"

	"github.com/goccy/linuxwasm2go"
	"github.com/goccy/linuxwasm2go/base"
)

// The kernel is unkernel's SMP kernel (CONFIG_SMP; unkernel's
// .agents/kernel/smp.md): one instance of the kernel module per CPU, all
// on the kernel's memory, which the module declares shared. CPU 0 is the
// instance New makes: it boots the kernel and serves every device. The
// kernel brings the other CPUs up itself (wasm_cpu_start), after boot,
// each an instance of its own with its own globals (the stack pointer,
// current, the interrupt flag) and its own function table (where kwemu's
// JIT puts what it compiles for that CPU), joined to CPU 0's
// (base.JoinAgent) so that their atomic waits and notifies reach each
// other, and run on a goroutine of its own. A CPU that has nothing to
// run waits in the kernel, for its word of pending interrupts
// (memory.atomic.wait32), except CPU 0, which waits in Poll_oneoff, as
// the host's devices need it to.

// MaxCPUs is the most CPUs the kernel runs on: NR_CPUS of unkernel's
// arch/wasm/configs/kw_smp.config.
const MaxCPUs = 16

// enosys is what wasm_cpu_start answers for a CPU the host does not start.
const enosys = -38

// initFlagDone is what __wasm_init_memory_flag holds once the memory's
// passive data segments are in place: an instance that runs the start
// function on that memory leaves them alone.
const initFlagDone = 2

// vcpu is one CPU of the guest: its instance of the kernel module, the
// tasks it runs, and its side of the guest CPU's functions and of kwemu's
// JIT (each in its instance's function table).
type vcpu struct {
	k     *Kernel
	n     int
	mod   *base.Module
	tasks *tasks
	jit   *jitHost
	guest *guestCPU
	use   cpuUse
}

func newVCPU(k *Kernel, n int) *vcpu {
	c := &vcpu{k: k, n: n}
	c.tasks = newTasks(k)
	c.jit = newJITHost(k)
	return c
}

// cpu returns CPU n, or nil when it has not started.
func (k *Kernel) cpu(n int) *vcpu {
	k.cpusMu.Lock()
	defer k.cpusMu.Unlock()
	return k.cpus[n]
}

// startedCPUs returns the CPUs that have started.
func (k *Kernel) startedCPUs() []*vcpu {
	k.cpusMu.Lock()
	defer k.cpusMu.Unlock()
	started := make([]*vcpu, 0, len(k.cpus))
	for _, c := range k.cpus {
		if c != nil {
			started = append(started, c)
		}
	}
	return started
}

// Wasm_cpu_count is how many CPUs the kernel may bring up.
func (d *devices) Wasm_cpu_count(*base.Module) int32 { return int32(len(d.k.cpus)) }

// Wasm_init_flag is the address of __wasm_init_memory_flag, which the
// kernel keeps out of the memory it hands out.
func (d *devices) Wasm_init_flag(m *base.Module) int64 {
	return linuxwasm2go.WasmInitMemoryFlag(m)
}

// Wasm_cpu_start starts CPU cpu on its idle task idle. Only CPU 0 starts
// CPUs.
func (d *devices) Wasm_cpu_start(m *base.Module, cpu int32, idle int64) int32 {
	if d.c.n != 0 {
		return enosys
	}
	return d.k.startCPU(int(cpu), idle)
}

// Wasm_stack_drop: the kernel has started task afresh on another CPU, so
// its stack on this one never runs again.
func (d *devices) Wasm_stack_drop(_ *base.Module, task int64) {
	d.c.tasks.drop(task)
}

// startCPU makes the instance of CPU n on the kernel's memory and runs it
// from idle, its idle task: kw_secondary_entry brings the CPU up, and in a
// kernel restored from a snapshot kw_secondary_resume runs the CPU's idle
// task on from where it was saved. It runs on CPU 0's goroutine.
func (k *Kernel) startCPU(n int, idle int64) int32 {
	if n < 1 || n >= len(k.cpus) || k.exited() || k.cpu(n) != nil {
		return enosys
	}
	// The start function of a module on a shared memory leaves the memory
	// alone once this reads initFlagDone; NewWithMemory does not run it,
	// so this guards against a kernel whose memory is not yet laid out.
	mem := k.mod.Memory
	if flag := uint64(linuxwasm2go.WasmInitMemoryFlag(k.mod)); flag+4 > uint64(len(mem)) || flag&3 != 0 ||
		atomic.LoadUint32((*uint32)(unsafe.Pointer(&mem[flag]))) != initFlagDone {
		k.fail(fmt.Errorf("%w: CPU %d asked for before the memory's data segments are in place", errTrap, n))
		return enosys
	}
	c := newVCPU(k, n)
	mod, err := instantiateCPU(k, c)
	if err != nil {
		k.fail(fmt.Errorf("kernel: CPU %d: %w", n, err))
		return enosys
	}
	c.mod = mod
	if c.guest, err = takeGuestCPU(c); err != nil {
		k.fail(fmt.Errorf("kernel: CPU %d: %w", n, err))
		return enosys
	}
	// The exit stops the CPUs registered here (stopCPUs, after done is
	// closed), so a CPU registers only while the kernel has not exited:
	// either stopCPUs sees it, or it sees the exit and never runs.
	k.cpusMu.Lock()
	if k.exited() {
		k.cpusMu.Unlock()
		c.guest.release()
		return enosys
	}
	k.cpus[n] = c
	k.cpusMu.Unlock()
	entry := k.secondaryEntry
	c.tasks.spawn(func() { entry(mod, idle) })
	return 0
}

// instantiateCPU makes the instance of a CPU other than CPU 0 on the
// kernel's memory, joined to CPU 0's.
func instantiateCPU(k *Kernel, c *vcpu) (mod *base.Module, err error) {
	defer func() {
		if r := recover(); r != nil {
			mod, err = nil, fmt.Errorf("cannot make the CPU's instance: %v", r)
		}
	}()
	mod = linuxwasm2go.NewWithMemory(c.wasiImports(), env{}, &devices{k: k, c: c}, k.mod.Memory, k.mod.MemSize.Load())
	mod.MaxMem = k.mod.MaxMem
	base.JoinAgent(k.mod, mod)
	return mod, nil
}

// cpu0Only ends the kernel when a CPU other than CPU 0 calls a device's
// import: the kernel calls them on CPU 0 only (it hands what another CPU
// asks of a device to CPU 0), and their host state is CPU 0's alone.
func (d *devices) cpu0Only(name string) {
	if d.c.n != 0 {
		panic(fmt.Sprintf("kernel called %s on CPU %d: the devices are CPU 0's", name, d.c.n))
	}
}
