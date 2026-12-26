package kernel_test

import (
	"archive/tar"
	"bytes"
	"testing"

	"github.com/goccy/go-linux/internal/kernel"
	"github.com/goccy/go-linux/internal/session"
)

// TestX86CodeChangedByAnARM64Program runs testdata/x86code, an arm64 and an
// x86-64 program that share memory, with each way the guest's code runs:
// the x86 program runs its code as the arm64 one last wrote it. Each has a
// CPU to itself: one that switches between the two looks at its code again
// anyway.
func TestX86CodeChangedByAnARM64Program(t *testing.T) {
	var programs bytes.Buffer
	w := tar.NewWriter(&programs)
	for name, arch := range map[string]string{"writer": "arm64", "runner": "amd64"} {
		prog := guestProgram(t, "testdata/x86code", arch)
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(prog))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(prog); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	const script = `cd /tmp && tar x && dd if=/dev/zero of=shared bs=4096 count=2 2>/dev/null || exit
GODEBUG=asyncpreemptoff=1 ./runner 1 shared &
./writer 0 shared && wait $!`
	for name, cfg := range map[string]kernel.Config{
		"NoJIT":         {CPUs: 2},
		"RegionJIT":     {CPUs: 2, JIT: true},
		"BasicBlockJIT": {CPUs: 2, BasicBlockJIT: true},
	} {
		t.Run(name, func(t *testing.T) {
			stdout, stderr, status := run(t, start(t, cfg), session.Command{
				Args: []string{"sh", "-c", script},
				User: "root",
			}, programs.String())
			if status.Code != 0 || status.Signaled || stdout != "ok\n" {
				t.Fatalf("status %+v, stdout %q, stderr %q", status, stdout, stderr)
			}
		})
	}
}
