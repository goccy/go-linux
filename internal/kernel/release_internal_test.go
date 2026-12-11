package kernel

import (
	"context"
	"runtime"
	"sync"
	"testing"
	"weak"
)

// started is a console that tells when the guest first writes to it:
// the kernel has run, and has switched between its stacks.
type started struct {
	once sync.Once
	ran  chan struct{}
}

func (s *started) Write(p []byte) (int, error) {
	s.once.Do(func() { close(s.ran) })
	return len(p), nil
}

// A closed kernel holds its module no longer, whether it ran or not:
// where the guest's memory is the Go heap's, the module is what holds
// it, and a program may keep a closed machine.
func TestClosedKernelLetsGoOfItsModule(t *testing.T) {
	for name, run := range map[string]bool{"never run": false, "run": true} {
		t.Run(name, func(t *testing.T) {
			console := &started{ran: make(chan struct{})}
			k, err := New(Config{MemoryBytes: 128 << 20, Console: console})
			if err != nil {
				t.Fatal(err)
			}
			mod := weak.Make(k.mod)
			ended := make(chan error, 1)
			if run {
				go func() {
					_, err := k.Run(context.Background())
					ended <- err
				}()
				<-console.ran
			}
			if err := k.Close(); err != nil {
				t.Fatal(err)
			}
			if run {
				if err := <-ended; err != nil {
					t.Fatal(err)
				}
			}
			// A weak pointer is cleared by the collection that finds its
			// value unreachable.
			runtime.GC()
			runtime.GC()
			if mod.Value() != nil {
				t.Error("the module of a closed kernel is still reachable")
			}
			runtime.KeepAlive(k)
		})
	}
}
