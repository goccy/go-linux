package kernel_test

import (
	"testing"

	"github.com/goccy/go-linux/internal/kernel"
	"github.com/goccy/go-linux/internal/session"
)

// TestX86StoresAreSeenInOrder runs testdata/x86order, an x86-64 program,
// on several CPUs, with each way the guest's code runs: a CPU sees
// another's stores in the order they were made in, whatever the host.
func TestX86StoresAreSeenInOrder(t *testing.T) {
	prog := guestProgram(t, "testdata/x86order", "amd64")
	for name, cfg := range map[string]kernel.Config{
		"NoJIT":         {CPUs: 2},
		"RegionJIT":     {CPUs: 2, JIT: true},
		"BasicBlockJIT": {CPUs: 2, BasicBlockJIT: true},
		"a CPU limit":   {CPUs: 2, CPULimit: 1.5},
	} {
		t.Run(name, func(t *testing.T) {
			stdout, stderr, status := run(t, start(t, cfg), session.Command{
				Args: []string{"sh", "-c", "cat > /tmp/x86order && chmod +x /tmp/x86order && /tmp/x86order"},
				User: "root",
			}, string(prog))
			if status.Code != 0 || status.Signaled || stdout != "ok\n" {
				t.Fatalf("status %+v, stdout %q, stderr %q", status, stdout, stderr)
			}
		})
	}
}
