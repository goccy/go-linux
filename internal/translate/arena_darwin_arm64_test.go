package translate

import (
	"runtime"
	"runtime/debug"
	"testing"
)

// While the translator's thread may write the arena, no other thread
// may: a store from another faults, and that thread can still run the
// code.
func TestOnlyTheWritingThreadMayWrite(t *testing.T) {
	a, err := newArena()
	if err != nil {
		t.Skip(err)
	}
	defer a.release() //nolint:errcheck // the test's result is the fault
	if err := writable(nil); err != nil {
		t.Fatal(err)
	}
	faulted := make(chan bool)
	go func() {
		runtime.LockOSThread() // another thread than the writer's, locked too
		defer runtime.UnlockOSThread()
		defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
		defer func() { faulted <- recover() != nil }()
		a.mem[a.start] = 0
	}()
	f := <-faulted
	a.mem[a.start+4] = 0 // the writer may
	if err := executable(nil); err != nil {
		t.Fatal(err)
	}
	if !f {
		t.Error("another thread stored into the arena while the translator wrote it")
	}
}
