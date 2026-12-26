// Package kernel hosts the Linux kernel that linuxwasm2go carries: it
// provides every import the kernel module declares (a WASI preview 1
// subset, task switching, and the device hooks) and drives the boot.
package kernel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/goccy/go-linux/internal/translate"
	"github.com/goccy/linuxwasm2go"
	"github.com/goccy/linuxwasm2go/base"
)

const pageSize = 65536

// Config describes one kernel instance.
type Config struct {
	// MemoryBytes is the guest RAM size, rounded up to the wasm page
	// size. The kernel image itself lives in this memory.
	MemoryBytes uint64
	// Cmdline is the kernel command line. Empty selects the one the
	// kernel bundle was built with.
	Cmdline string
	// RandomizeAddresses has the base initramfs's init turn the
	// guest's address space layout randomization on, which it otherwise
	// turns off (kw.aslr=1 on the command line). Restore does not use
	// it: the kernel has booted.
	RandomizeAddresses bool
	// Initrd is the initramfs (a cpio archive). Nil selects the base
	// initramfs of the kernel bundle.
	Initrd []byte
	// Disks are the guest's block devices, /dev/wda onwards. The base
	// initramfs boots the one whose volume is labelled kwroot as the
	// distro image, under an overlay kept in memory.
	Disks []Disk
	// Console receives everything the guest writes to its console. Nil
	// discards it.
	Console io.Writer
	// Network makes the host's end of the guest's network device; it
	// is given the function that queues an Ethernet frame for the
	// guest. Nil leaves the guest without a network device.
	Network func(deliver func(frame []byte)) Network
	// JIT lets the guest CPU compile regions of its hot code to native
	// code (see jit.go). It takes effect only where package jit runs:
	// arm64 on Linux and macOS, in a process that may map memory
	// executable.
	JIT bool
	// BasicBlockJIT runs the guest's code translated, a basic block at
	// a time, to host code (package translate, kwrun.go) in place of
	// kwemu's interpreter; kwemu's own JIT is then off (JIT does not take
	// effect). It takes effect only where package translate runs: amd64
	// and arm64 on Linux and macOS.
	BasicBlockJIT bool
	// CodeMemoryBytes is what BasicBlockJIT's translations may use on
	// each CPU: their code, block records, link slots and tables
	// (translate.New; 0: translate.DefaultCodeMemory). Past it the oldest
	// go.
	CodeMemoryBytes int64
	// CPUs is how many CPUs the guest has, at most MaxCPUs; 0 is one. The
	// kernel brings them up itself, after boot.
	CPUs int
	// CPULimit is how much of the host's processor time the CPUs may use
	// together, per time on the clock: 1.5 is one and a half processors'
	// worth. Zero, or CPUs or more, is no limit (cpulimit.go).
	CPULimit float64
}

// ExitKind says how a kernel run ended.
type ExitKind int

const (
	// ExitHalt is an orderly end: power off, halt or restart.
	ExitHalt ExitKind = iota
	// ExitPanic is a kernel panic; Result.Message has its text.
	ExitPanic
	// ExitStopped is a stop requested by the host (context cancellation).
	ExitStopped
)

// Result is how a kernel run ended.
type Result struct {
	Kind ExitKind
	// Code is the kernel's exit code for ExitHalt and ExitPanic
	// (0 power off, 1 halt, 2 restart, 253 panic).
	Code int32
	// Message is the panic text for ExitPanic.
	Message string
}

// Kernel is one booted (or bootable) kernel instance.
type Kernel struct {
	cfg Config
	// mod is CPU 0's instance, whose memory is the kernel's (smp.go).
	mod *base.Module
	// entry is where CPU 0 starts running: the kernel's boot, or the
	// resumption of a snapshot; secondaryEntry is where every other CPU
	// starts, from its idle task.
	entry          func(*base.Module)
	secondaryEntry func(*base.Module, int64)
	// start is the host time of the kernel's monotonic clock's zero.
	start time.Time

	wasi  *wasi
	vsock *vsockDevice
	net   *netDevice

	// cpus are the guest's CPUs by number, as many as the kernel may bring
	// up; a CPU's entry is set once it has started (cpusMu). CPU 0's is set
	// by New.
	cpusMu sync.Mutex
	cpus   []*vcpu
	// running counts the goroutines that may still run or resume guest
	// code, every CPU's; Close waits for it.
	running sync.WaitGroup

	// translators is what the CPUs' translators share with
	// Config.BasicBlockJIT and several CPUs (nil otherwise).
	translators *translate.Shared

	// limit is the CPUs' limit of time (nil without one).
	limit *cpuLimit

	// x86Turn holds an entry while a CPU runs x86 user code, where only
	// one may at a time (x86order.go).
	x86Turn chan struct{}
	// x86CPUs is how many CPUs may hold decoded x86 code (x86code.go).
	x86CPUs atomic.Int32

	// irqWord is CPU 0's word of pending interrupts, which raiseIRQs sets,
	// until the memory goes (irqMu).
	irqMu   sync.RWMutex
	irqWord *uint32

	// done is closed once the kernel has exited or was stopped. Every
	// suspension point of the kernel watches it and unwinds its stack.
	done    chan struct{}
	started atomic.Bool
	// starting is held while Run starts the first task, so that Close
	// waits for the tasks only once that task is among them.
	starting sync.Mutex
	exitOnce sync.Once
	result   Result
	fault    error

	// wake ends an idle wait early (console input, a stop).
	wake chan struct{}

	// release gives the guest's memory back once, however many
	// callers close the kernel.
	release sync.Once

	// mappedMem, when non-nil, is a base.MapMemory reservation owned by
	// this Kernel (used by Restore to skip initial data/BSS setup),
	// released via base.UnmapMemory instead of linuxwasm2go.ReleaseMemory.
	mappedMem        []byte
	mappedMemCleanup runtime.Cleanup

	// snapshots holds the Snapshot call that waits for the kernel's
	// snapshot point; it has room for one.
	snapshots chan *snapshotRequest

	inputMu sync.Mutex
	input   []byte

	// consoleMu keeps the console writes of the CPUs, and the panic text,
	// whole.
	consoleMu sync.Mutex
}

// New instantiates the kernel without running it.
func New(cfg Config) (*Kernel, error) {
	k, size, err := newKernelBase(cfg)
	if err != nil {
		return nil, err
	}
	// The kernel imports its memory: the host decides its size, and the
	// kernel sizes its RAM from memory.size at boot. The instance starts
	// with the kernel image's pages and is grown to the configured size
	// before anything runs; MaxMem then keeps the guest from growing it.
	c := k.cpus[0]
	mod, err := instantiate(k, c, size)
	if err != nil {
		return nil, err
	}
	mod.MaxMem = size
	c.mod = mod
	if c.guest, err = takeGuestCPU(c); err != nil {
		return nil, err
	}
	if grow := (size - linuxwasm2go.InitialMemoryBytes) / pageSize; linuxwasm2go.GrowMemory(mod, int64(grow)) < 0 {
		c.guest.release()
		return nil, fmt.Errorf("kernel: cannot give the guest %d bytes of memory", size)
	}
	k.mod = mod
	k.takeIRQWord(mod)
	k.raiseQueued()
	return k, nil
}

// maxMemoryBytes is the most memory the kernel can be given: the maximum
// its memory declares (64 GiB, which linux-wasm's build sets in place of
// the 16 GiB unkernel's link gives a wasm64 kernel), which the module
// states only once made (base.Module.MaxMem,
// checked by a test). Asked for more, New refuses before it makes the
// module, whose memory a host without a guarded reservation (Windows)
// would allocate at the size asked.
const maxMemoryBytes = 64 << 30

// hostMemoryBytes is the most memory the kernel can be given on this
// host: maxMemoryBytes, or, where an int has 32 bits, the whole pages an
// int counts, as the memory is a Go slice.
const hostMemoryBytes = min(maxMemoryBytes, math.MaxInt&^(pageSize-1))

func newKernelBase(cfg Config) (*Kernel, uint64, error) {
	if cfg.MemoryBytes < linuxwasm2go.InitialMemoryBytes {
		return nil, 0, fmt.Errorf("kernel: MemoryBytes %d is below the kernel image size %d", cfg.MemoryBytes, uint64(linuxwasm2go.InitialMemoryBytes))
	}
	if cfg.MemoryBytes > hostMemoryBytes {
		return nil, 0, fmt.Errorf("kernel: MemoryBytes %d is more than the kernel's memory can have on this host, %d", cfg.MemoryBytes, uint64(hostMemoryBytes))
	}
	size := (cfg.MemoryBytes + pageSize - 1) / pageSize * pageSize
	if len(cfg.Disks) > maxDisks {
		return nil, 0, fmt.Errorf("kernel: %d disks given, the kernel takes at most %d", len(cfg.Disks), maxDisks)
	}
	for i, disk := range cfg.Disks {
		if disk.Reader == nil || disk.Size <= 0 || disk.Size%blockSectorSize != 0 {
			return nil, 0, fmt.Errorf("kernel: disk %d needs a Reader and a size that is a positive multiple of %d bytes", i, blockSectorSize)
		}
	}
	if cfg.CPUs < 0 || cfg.CPUs > MaxCPUs {
		return nil, 0, fmt.Errorf("kernel: %d CPUs asked for, the kernel runs on 1 to %d", cfg.CPUs, MaxCPUs)
	}
	if cfg.CPUs == 0 {
		cfg.CPUs = 1
	}
	if cfg.Cmdline == "" {
		cfg.Cmdline = linuxwasm2go.Cmdline
	}
	if cfg.RandomizeAddresses {
		// The base initramfs's /init reads kw.aslr from the command line
		// and writes kernel.randomize_va_space from it: 2 for 1, else 0.
		cfg.Cmdline += " kw.aslr=1"
	}
	if cfg.Initrd == nil {
		cfg.Initrd = linuxwasm2go.Initrd
	}
	if cfg.Console == nil {
		cfg.Console = io.Discard
	}
	k := &Kernel{
		cfg:            cfg,
		entry:          linuxwasm2go.Start,
		secondaryEntry: linuxwasm2go.KwSecondaryEntry,
		start:          time.Now(),
		done:           make(chan struct{}),
		wake:           make(chan struct{}, 1),
		snapshots:      make(chan *snapshotRequest, 1),
		x86Turn:        make(chan struct{}, 1),
		cpus:           make([]*vcpu, cfg.CPUs),
	}
	if cfg.BasicBlockJIT && cfg.CPUs > 1 {
		k.translators = translate.NewShared()
	}
	if cfg.CPULimit > 0 && cfg.CPULimit < float64(cfg.CPUs) {
		if _, err := threadTime(); err != nil {
			return nil, 0, fmt.Errorf("kernel: a limit of the CPUs' time needs the processor time of a thread: %w", err)
		}
		k.limit = newCPULimit(cfg.CPULimit)
	}
	k.wasi = newWASI(k)
	k.cpus[0] = newVCPU(k, 0)
	k.vsock = newVsockDevice(k)
	if cfg.Network != nil {
		k.net = &netDevice{k: k}
		k.net.attach(cfg.Network(k.net.deliver))
	}
	return k, size, nil
}

// instantiate makes CPU 0's instance, c's, with room for size bytes of
// memory. The generated constructor panics when the host has no address
// space left for the memory; that is the caller's error to handle, not
// the end of the process.
func instantiate(k *Kernel, c *vcpu, size uint64) (mod *base.Module, err error) {
	defer func() {
		if r := recover(); r != nil {
			mod, err = nil, fmt.Errorf("kernel: cannot make the guest's memory: %v", r)
		}
	}()
	return linuxwasm2go.NewWithWASIReserve(c.wasiImports(), env{}, &devices{k: k, c: c}, int(size)), nil
}

func instantiateFromSnapshot(k *Kernel, c *vcpu, mem []byte, size uint64) (mod *base.Module, err error) {
	defer func() {
		if r := recover(); r != nil {
			mod, err = nil, fmt.Errorf("kernel: cannot adopt the guest's memory: %v", r)
		}
	}()
	return linuxwasm2go.NewFromSnapshot(c.wasiImports(), env{}, &devices{k: k, c: c}, mem, size, nil), nil
}

func unmapKernelMemory(mem []byte) {
	base.UnmapMemory(mem) //nolint:errcheck // GC cleanup has nowhere to report an unmap error
}

// Run boots the kernel, or resumes the snapshot it was restored from,
// and returns when it exits, panics, is closed or ctx ends. A kernel
// runs once: a second Run reports an error.
func (k *Kernel) Run(ctx context.Context) (Result, error) {
	if !k.started.CompareAndSwap(false, true) {
		return Result{}, errors.New("kernel: Run called more than once")
	}
	stop := context.AfterFunc(ctx, func() {
		k.exit(Result{Kind: ExitStopped})
	})
	defer stop()
	k.starting.Lock()
	if !k.exited() {
		mod, entry := k.mod, k.entry
		k.cpus[0].tasks.spawn(func() { entry(mod) })
	}
	k.starting.Unlock()
	<-k.done
	if k.fault != nil {
		return Result{}, k.fault
	}
	return k.result, nil
}

// Close stops the kernel if it still runs, waits until every kernel
// task of every CPU has left guest code, after which nothing touches the
// guest memory any more, and gives the memory back. A running task
// leaves at its next entry into the host (a task switch, the idle wait,
// a yield or a clock read), at its wait for another CPU, or where the
// kernel's code next takes a slice of steps, within 65536 steps
// (base.Module.Interrupt): a kernel that runs a loop without entering
// the host, as one whose memory a guest program corrupted might, is
// stopped there too.
func (k *Kernel) Close() error {
	k.exit(Result{Kind: ExitStopped})
	// Once: every call returns when the first has given everything
	// back, and the module is not touched after that.
	k.release.Do(func() {
		// A Run that is starting has started its first task or seen the
		// exit before the tasks are waited for.
		k.starting.Lock()
		k.starting.Unlock() //nolint:staticcheck // empty on purpose (SA2001): it waits for a Run that is starting
		// The exit stopped every CPU (stopCPUs); none starts after it
		// (startCPU).
		k.running.Wait()
		k.dropIRQWord()
		// Where the guest's memory is address space reserved for its
		// largest size plus guard pages (Unix), it goes back now rather
		// than when the garbage collector gets to the instance.
		if k.mappedMem != nil {
			k.mappedMemCleanup.Stop()
			base.UnmapMemory(k.mappedMem) //nolint:errcheck // kernel is closing
			k.mappedMem = nil
			k.mod.Memory = nil
			k.mod.M = nil
		} else {
			linuxwasm2go.ReleaseMemory(k.mod)
		}
		for _, c := range k.startedCPUs() {
			c.jit.release()
			c.guest.release()
			// Every CPU's instance goes with CPU 0's: none runs again.
			c.mod = nil
		}
		// Elsewhere the memory is the Go heap's, which the collector
		// frees once the instance is unreachable: a closed kernel that
		// is kept holds it no longer.
		k.mod = nil
	})
	return nil
}

// Done is closed once the kernel has exited, panicked or was stopped.
func (k *Kernel) Done() <-chan struct{} { return k.done }

// Input queues console input for the guest.
func (k *Kernel) Input(p []byte) {
	k.inputMu.Lock()
	k.input = append(k.input, p...)
	k.inputMu.Unlock()
	k.wakeIdle()
}

func (k *Kernel) wakeIdle() {
	select {
	case k.wake <- struct{}{}:
	default:
	}
}

// exit records how the kernel ended. Only the first call counts.
func (k *Kernel) exit(r Result) {
	k.exitOnce.Do(func() {
		k.result = r
		close(k.done)
		k.closeDevices()
		k.stopCPUs()
	})
}

// stopCPUs has every CPU leave guest code: a CPU that waits in the kernel
// for another one (memory.atomic.wait) or for an interrupt stops waiting
// and unwinds its stack, and one that runs stops where its code next takes
// a slice of steps. Every other entry into the host unwinds once the
// kernel has ended.
func (k *Kernel) stopCPUs() {
	for _, c := range k.startedCPUs() {
		c.mod.Interrupt()
	}
	base.EndAgents(k.mod, stackDropped{})
}

// closeDevices ends the host's side of the devices that hold
// connections.
func (k *Kernel) closeDevices() {
	k.vsock.host.Close()
	if k.net != nil {
		k.net.host.Close()
	}
}

// fail records a host-side failure (a trap in the kernel or a broken
// host invariant) as the outcome of the run.
func (k *Kernel) fail(err error) {
	k.exitOnce.Do(func() {
		k.fault = err
		close(k.done)
		k.closeDevices()
		k.stopCPUs()
	})
}

func (k *Kernel) exited() bool {
	select {
	case <-k.done:
		return true
	default:
		return false
	}
}

// monotonicNs is the kernel's monotonic clock: nanoseconds since the
// instance was made.
func (k *Kernel) monotonicNs() uint64 {
	return uint64(time.Since(k.start))
}

var errTrap = errors.New("kernel: trap")

type env struct{}
