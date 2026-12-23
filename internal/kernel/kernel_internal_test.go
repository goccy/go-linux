package kernel

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/goccy/linuxwasm2go"
	"github.com/goccy/linuxwasm2go/base"
)

// New refuses disks the kernel cannot take: more than it has device
// names for, one without content, one of no size or a size that is not
// whole sectors.
func TestNewRefusesDisksTheKernelCannotTake(t *testing.T) {
	disk := Disk{Reader: bytes.NewReader(make([]byte, 1024)), Size: 1024}
	for name, disks := range map[string][]Disk{
		"too many disks":      make([]Disk, maxDisks+1),
		"a disk without data": {{Size: 1024}},
		"a disk of no size":   {{Reader: disk.Reader}},
		"a partial sector":    {disk, {Reader: disk.Reader, Size: 1000}},
	} {
		if k, err := New(Config{MemoryBytes: 128 << 20, Disks: disks}); err == nil {
			if err := k.Close(); err != nil {
				t.Error(err)
			}
			t.Errorf("New accepted %s", name)
		}
	}
}

// A trap in the kernel's code, which the generated code raises as a
// panic, ends Run with the trap as its error.
func TestTrapEndsRunWithAnError(t *testing.T) {
	k := newKernel(t, Config{})
	trap := errors.New("integer divide by zero")
	k.entry = func(*base.Module) { panic(trap) }
	_, err := k.Run(context.Background())
	if !errors.Is(err, errTrap) || !errors.Is(err, trap) {
		t.Fatalf("Run = %v, want the trap", err)
	}
}

// A switch to a task the host has no stack for is a trap: the stacks
// that wait are unwound, and the kernel ends with the fault.
func TestSwitchToAnUnknownTaskIsATrap(t *testing.T) {
	k := newKernel(t, Config{})
	unwound := false
	k.cpus[0].tasks.spawn(func() {
		defer func() {
			if r := recover(); r != nil {
				_, unwound = r.(stackDropped)
				panic(r)
			}
		}()
		k.cpus[0].tasks.switchTo(k.mod, 0x1000, 0x2000, false, false)
	})
	k.running.Wait()
	if !errors.Is(k.fault, errTrap) {
		t.Errorf("fault %v, want a trap naming the task", k.fault)
	}
	if !unwound {
		t.Error("the stack that switched away was not unwound")
	}
}

// A task that switches after the kernel has ended unwinds its stack
// there, and the kernel's end stays an orderly one.
func TestSwitchAfterTheEndUnwinds(t *testing.T) {
	k := newKernel(t, Config{})
	k.exit(Result{Kind: ExitHalt})
	k.cpus[0].tasks.spawn(func() {
		k.cpus[0].tasks.switchTo(k.mod, 0x1000, 0x2000, false, false)
		panic("switchTo returned in an ended kernel")
	})
	k.running.Wait()
	if k.fault != nil || k.result.Kind != ExitHalt {
		t.Errorf("fault %v, result %+v; want no fault and the halt", k.fault, k.result)
	}
}

// maxMemoryBytes is the maximum the module's memory declares, which an
// instance on a longer memory states; a machine's instance has its memory
// size as its limit, and reserves address space for no more. The longer
// memory is a mapping, which takes address space only: a constructor that
// allocates would commit the whole maximum, as the memory is shared, and
// Linux refuses that on a host with less RAM.
func TestMaxMemoryBytesIsTheModules(t *testing.T) {
	k, size, err := newKernelBase(Config{MemoryBytes: 128 << 20})
	if err != nil {
		t.Fatal(err)
	}
	mod, err := instantiate(k, k.cpus[0], size)
	if err != nil {
		t.Fatal(err)
	}
	defer linuxwasm2go.ReleaseMemory(mod)
	if mod.MaxMem != size {
		t.Errorf("the machine's memory may grow to %d bytes, want its size, %d", mod.MaxMem, size)
	}
	if strconv.IntSize < 64 {
		t.Skip("this host has no address space for the module's maximum")
	}
	longer := uint64(maxMemoryBytes + pageSize)
	mem, err := base.MapMemory(int(longer))
	if errors.Is(err, errors.ErrUnsupported) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := base.UnmapMemory(mem); err != nil {
			t.Error(err)
		}
	}()
	whole := linuxwasm2go.NewWithMemory(k.wasi, env{}, &devices{k: k, c: k.cpus[0]}, mem, linuxwasm2go.InitialMemoryBytes)
	if whole.MaxMem != maxMemoryBytes {
		t.Errorf("the module's memory may grow to %d bytes; maxMemoryBytes is %d", whole.MaxMem, uint64(maxMemoryBytes))
	}
}

// More memory than the module's may have, or than this host's slices
// hold, is refused before anything is allocated (where memory is
// allocated at the size asked, Windows and 32-bit hosts, the module could
// not refuse it before).
func TestNewKernelBaseRefusesMoreThanTheMaximum(t *testing.T) {
	if _, _, err := newKernelBase(Config{MemoryBytes: hostMemoryBytes + 1}); err == nil {
		t.Errorf("newKernelBase accepted %d bytes of memory", uint64(hostMemoryBytes+1))
	}
	if _, _, err := newKernelBase(Config{MemoryBytes: hostMemoryBytes}); err != nil {
		t.Errorf("newKernelBase refused %d bytes of memory: %v", uint64(hostMemoryBytes), err)
	}
	if strconv.IntSize == 64 && hostMemoryBytes != maxMemoryBytes {
		t.Errorf("a 64-bit host takes %d bytes of memory at most; the module's memory may have %d", uint64(hostMemoryBytes), uint64(maxMemoryBytes))
	}
}

// The kernel's stack trace buffer is cleared where it is, at a 64-bit
// address; one past the memory is left alone.
func TestDumpStacktraceAddress(t *testing.T) {
	mem := bytes.Repeat([]byte{0xff}, 16)
	m := &base.Module{Memory: mem}
	var d devices
	d.Wasm_dump_stacktrace(m, 1<<32+8, 64)
	if mem[8] != 0xff {
		t.Errorf("a buffer at 4 GiB + 8 cleared byte 8 of the memory")
	}
	d.Wasm_dump_stacktrace(m, 8, 64)
	if mem[8] != 0 {
		t.Errorf("the buffer at 8 was not cleared")
	}
}
