package kernel

import (
	"bytes"
	"context"
	"runtime"
	"sync"
	"testing"
	"weak"
)

// marked is a console that tells when the guest has written a mark.
type marked struct {
	mark []byte
	mu   sync.Mutex
	out  []byte
	once sync.Once
	seen chan struct{}
}

func (c *marked) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.out = append(c.out, p...)
	if bytes.Contains(c.out, c.mark) {
		c.once.Do(func() { close(c.seen) })
	}
	return len(p), nil
}

// A closed kernel holds its module no longer, whether it ran or not:
// where the guest's memory is the Go heap's, the module is what holds
// it, and a program may keep a closed machine. The kernel that runs is
// closed with tasks of the guest waiting, each on a stack of its own: a
// shell's, and a sleep's it started.
func TestClosedKernelLetsGoOfItsModule(t *testing.T) {
	for name, run := range map[string]bool{"never run": false, "closed with tasks waiting": true} {
		t.Run(name, func(t *testing.T) {
			// The mark is computed, so that the echo of the typed line
			// is not taken for it.
			console := &marked{mark: []byte("waiting-2"), seen: make(chan struct{})}
			k, err := New(Config{MemoryBytes: 128 << 20, Console: console})
			if err != nil {
				t.Fatal(err)
			}
			mod := weak.Make(k.mod)
			ended := make(chan error, 1)
			if run {
				k.Input([]byte("sleep 100 & echo waiting-$((1+1))\n"))
				go func() {
					_, err := k.Run(context.Background())
					ended <- err
				}()
				received(t, console.seen)
			}
			if err := k.Close(); err != nil {
				t.Fatal(err)
			}
			if run {
				if err := received(t, ended); err != nil {
					t.Fatal(err)
				}
			}
			// A weak pointer is cleared by the collection that finds its
			// value unreachable.
			runtime.GC()
			if mod.Value() != nil {
				t.Error("the module of a closed kernel is still reachable")
			}
			runtime.KeepAlive(k)
		})
	}
}
