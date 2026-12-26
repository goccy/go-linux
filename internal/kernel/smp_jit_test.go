package kernel_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/goccy/go-linux/internal/kernel"
	"github.com/goccy/go-linux/internal/session"
	"github.com/goccy/go-linux/internal/translate"
)

// guestProgram builds the Go program in dir for the guest, a static one
// of the architecture arch, and returns it.
func guestProgram(t *testing.T, dir, arch string) []byte {
	t.Helper()
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command to build the guest's program")
	}
	out := filepath.Join(t.TempDir(), "prog")
	cmd := exec.Command(gobin, "build", "-trimpath", "-ldflags=-s -w", "-o", out, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0", "GOFLAGS=")
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", dir, err, msg)
	}
	prog, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return prog
}

// TestCrossCPUInstructionsHold runs testdata/smpguest on four CPUs, with
// each way the guest's code runs: load and store-exclusive increments of
// every size, made from every CPU at once, all arrive, and a barrier
// keeps a message from being seen before its data.
func TestCrossCPUInstructionsHold(t *testing.T) {
	prog := guestProgram(t, "testdata/smpguest", "arm64")
	for name, cfg := range map[string]kernel.Config{
		"NoJIT":         {CPUs: 4},
		"RegionJIT":     {CPUs: 4, JIT: true},
		"BasicBlockJIT": {CPUs: 4, BasicBlockJIT: true},
	} {
		t.Run(name, func(t *testing.T) {
			if cfg.BasicBlockJIT {
				if err := translate.Available(); err != nil {
					if runtime.GOARCH == "arm64" && (runtime.GOOS == "linux" || runtime.GOOS == "darwin") {
						t.Fatalf("the translator does not run here: %v", err)
					}
					t.Skip(err)
				}
			}
			k := start(t, cfg)
			stdout, stderr, status := run(t, k, session.Command{
				Args: []string{"sh", "-c", "cat > /tmp/smpguest && chmod +x /tmp/smpguest && /tmp/smpguest"},
				User: "root",
			}, string(prog))
			if status.Code != 0 || status.Signaled || stdout != "ok 4\n" {
				t.Fatalf("status %+v, stdout %q, stderr %q", status, stdout, stderr)
			}
			if !cfg.BasicBlockJIT {
				return
			}
			// The counters are read after Close; the test's cleanup closes
			// k again, which a kernel allows.
			if err := k.Close(); err != nil {
				t.Fatal(err)
			}
			if st := k.TranslateStats(); st.Native == 0 || st.Refused != 0 {
				t.Errorf("no code ran translated, or verify refused a translation: %+v", st)
			}
		})
	}
}
