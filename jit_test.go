package linux_test

import (
	"context"
	"runtime"
	"testing"
	"time"

	linux "github.com/goccy/go-linux"
	"github.com/goccy/go-linux/internal/jit"
	"github.com/goccy/go-linux/internal/translate"
)

// guestWorkloads are programs whose output depends only on themselves:
// a machine with either JIT must print exactly what one without prints.
var guestWorkloads = []struct{ name, script string }{
	{"shell arithmetic", `i=0; s=0; while [ $i -lt 20000 ]; do s=$(( (s * 31 + i) % 1000003 )); i=$((i+1)); done; echo $s`},
	{"sort", `seq 1 30000 | awk '{ print ($1 * 7919) % 100003 }' | sort -n | md5sum`},
	{"sha256", `dd if=/dev/zero bs=64k count=64 2>/dev/null | tr '\0' 'a' | sha256sum`},
	{"awk", `awk 'BEGIN { s = 0; for (i = 0; i < 100000; i++) { s = (s + i * i) % 2147483647; if (i % 10 == 0) x = x i % 10 } print s, length(x) }'`},
	{"gzip", `seq 1 50000 | gzip -c | gzip -dc | md5sum; seq 1 50000 | gzip -c | wc -c`},
	{"text", `seq 1 20000 | sed 's/1/one/g' | grep -c one; seq 1 5000 | tr '0-9' 'a-j' | sort -r | head -3 | od -c | md5sum`},
	{"files", `mkdir -p /tmp/d && i=0; while [ $i -lt 200 ]; do echo $i > /tmp/d/f$i; i=$((i+1)); done; cat /tmp/d/* | sort -n | tail -1; ls /tmp/d | wc -l; rm -r /tmp/d`},
}

// nativeCode skips a test of a JIT on a platform it has no code
// generator for, and fails it where it has one (arm64 on Linux and
// macOS) and does not run: there a JIT that broke is no skip.
func nativeCode(t testing.TB, kind linux.JIT) {
	t.Helper()
	var err error
	switch kind {
	case linux.RegionJIT:
		err = jit.Available()
	case linux.BasicBlockJIT:
		err = translate.Available()
	default:
		t.Fatalf("nativeCode of %v", kind)
	}
	if err == nil {
		return
	}
	if runtime.GOARCH != "arm64" || (runtime.GOOS != "linux" && runtime.GOOS != "darwin") {
		t.Skipf("no native code on %s/%s: %v", runtime.GOOS, runtime.GOARCH, err)
	}
	t.Fatalf("%v does not run on %s/%s, which it is built for: %v", kind, runtime.GOOS, runtime.GOARCH, err)
}

// TestGuestJITMatchesInterpreter runs the workloads on a machine
// without a JIT and on one with each JIT, and compares what they print.
func TestGuestJITMatchesInterpreter(t *testing.T) {
	run := func(t *testing.T, kind linux.JIT) []linux.Result {
		vm, err := linux.New(linux.Config{CPU: linux.CPUConfig{JIT: kind}})
		if err != nil {
			t.Fatal(err)
		}
		defer closeNow(t, vm)
		var out []linux.Result
		for _, w := range guestWorkloads {
			start := time.Now()
			res, err := vm.Exec(context.Background(), "sh", "-c", w.script)
			if err != nil {
				t.Fatalf("%s: %v", w.name, err)
			}
			t.Logf("%s (%v): %v", w.name, kind, time.Since(start))
			out = append(out, res)
		}
		return out
	}
	want := run(t, linux.NoJIT)
	for i, w := range guestWorkloads {
		if want[i].ExitCode != 0 || want[i].Stdout == "" {
			t.Errorf("%s: %+v", w.name, want[i])
		}
	}
	for _, kind := range []linux.JIT{linux.RegionJIT, linux.BasicBlockJIT} {
		t.Run(kind.String(), func(t *testing.T) {
			nativeCode(t, kind)
			got := run(t, kind)
			for i, w := range guestWorkloads {
				if want[i] != got[i] {
					t.Errorf("%s: without a JIT %+v, with %v %+v", w.name, want[i], kind, got[i])
				}
			}
		})
	}
}

// An unknown JIT is refused.
func TestUnknownJITIsRefused(t *testing.T) {
	if vm, err := linux.New(linux.Config{CPU: linux.CPUConfig{JIT: linux.BasicBlockJIT + 1}}); err == nil {
		closeNow(t, vm)
		t.Fatal("New accepted JIT(3)")
	}
}

// CodeMemoryBytes outside 0 to 1 GiB is refused; a small one runs the
// guest's code all the same, its oldest translations dropped as it
// goes.
func TestCodeMemoryBytes(t *testing.T) {
	for _, b := range []int64{-1, 1<<30 + 1} {
		if vm, err := linux.New(linux.Config{CPU: linux.CPUConfig{JIT: linux.BasicBlockJIT, CodeMemoryBytes: b}}); err == nil {
			closeNow(t, vm)
			t.Errorf("New accepted CodeMemoryBytes %d", b)
		}
	}
	vm, err := linux.New(linux.Config{CPU: linux.CPUConfig{JIT: linux.BasicBlockJIT, CodeMemoryBytes: 64 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeNow(t, vm)
	res, err := vm.Exec(context.Background(), "sh", "-c", "i=0; while [ $i -lt 2000 ]; do i=$((i+1)); done; echo $i")
	if err != nil || string(res.Stdout) != "2000\n" {
		t.Errorf("Exec: %+v, %v", res, err)
	}
}
