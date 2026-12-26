package kernel_test

import (
	"testing"

	"github.com/goccy/go-linux/internal/kernel"
	"github.com/goccy/go-linux/internal/session"
)

// TestX86ThreadsShareCodeAndMemory runs testdata/x86smp, an x86-64 program,
// on four CPUs, with each way the guest's code runs: its threads run the
// code the others wrote, and their locked instructions are one access.
func TestX86ThreadsShareCodeAndMemory(t *testing.T) {
	prog := guestProgram(t, "testdata/x86smp", "amd64")
	for name, cfg := range map[string]kernel.Config{
		"NoJIT":         {CPUs: 4},
		"RegionJIT":     {CPUs: 4, JIT: true},
		"BasicBlockJIT": {CPUs: 4, BasicBlockJIT: true},
	} {
		t.Run(name, func(t *testing.T) {
			k := start(t, cfg)
			stdout, stderr, status := run(t, k, session.Command{
				Args: []string{"sh", "-c", "cat > /tmp/x86smp && chmod +x /tmp/x86smp && /tmp/x86smp"},
				User: "root",
			}, string(prog))
			if status.Code != 0 || status.Signaled || stdout != "ok\n" {
				t.Fatalf("status %+v, stdout %q, stderr %q", status, stdout, stderr)
			}
		})
	}
}

// TestCodeInPagesOfTheOtherArchitecture runs testdata/codereuse for amd64,
// arm64 and amd64 again in one machine: each gets pages the one before ran
// its code in.
func TestCodeInPagesOfTheOtherArchitecture(t *testing.T) {
	k := start(t, kernel.Config{CPUs: 2, BasicBlockJIT: true})
	for _, arch := range []string{"amd64", "arm64", "amd64"} {
		prog := guestProgram(t, "testdata/codereuse", arch)
		stdout, stderr, status := run(t, k, session.Command{
			Args: []string{"sh", "-c", "cat > /tmp/p && chmod +x /tmp/p && /tmp/p; rm /tmp/p"},
			User: "root",
		}, string(prog))
		if stdout != "ok\n" {
			t.Fatalf("%s: status %+v, stdout %q, stderr %q", arch, status, stdout, stderr)
		}
	}
}
