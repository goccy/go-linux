package kernel_test

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/goccy/go-linux/internal/kernel"
)

// busyEveryCPU runs as many busy processes as k has CPUs and returns the
// user time each CPU spent while they ran (in /proc/stat's ticks), so that
// a test sees which CPUs ran them. The guest's scheduler spreads busy
// processes over idle CPUs.
func busyEveryCPU(t *testing.T, k *kernel.Kernel, cpus int) []int {
	t.Helper()
	script := `stat() { grep '^cpu[0-9]' /proc/stat | while read -r cpu user rest; do echo "$user"; done; }
		before=$(stat)
		for j in $(seq ` + strconv.Itoa(cpus) + `); do (i=0; while [ $i -lt 10000 ]; do i=$((i+1)); done) & done; wait
		after=$(stat)
		echo $before
		echo $after`
	lines := strings.Split(strings.TrimSpace(root(t, k, script)), "\n")
	if len(lines) != 2 {
		t.Fatalf("the CPUs' user times: %q", lines)
	}
	before, after := strings.Fields(lines[0]), strings.Fields(lines[1])
	if len(before) != cpus || len(after) != cpus {
		t.Fatalf("/proc/stat lists %d and %d CPUs, want %d", len(before), len(after), cpus)
	}
	spent := make([]int, cpus)
	for i := range spent {
		b, err1 := strconv.Atoi(before[i])
		a, err2 := strconv.Atoi(after[i])
		if err1 != nil || err2 != nil {
			t.Fatalf("the CPUs' user times: %q, %q", before, after)
		}
		spent[i] = a - b
	}
	return spent
}

func TestSeveralCPUsRunProcessesAtOnce(t *testing.T) {
	const cpus = 4
	k := start(t, kernel.Config{CPUs: cpus})
	// The guest's session service listens once every CPU is up.
	if got := root(t, k, "nproc; cat /sys/devices/system/cpu/online"); got != "4\n0-3\n" {
		t.Fatalf("the guest has %q CPUs online, want 4 (0-3)", got)
	}
	for cpu, ticks := range busyEveryCPU(t, k, cpus) {
		if ticks <= 0 {
			t.Errorf("CPU %d ran no user code while %d busy processes ran", cpu, cpus)
		}
	}
}

func TestOneCPUIsTheDefault(t *testing.T) {
	k := start(t, kernel.Config{})
	if got := root(t, k, "nproc"); got != "1\n" {
		t.Errorf("the guest has %q CPUs, want 1", got)
	}
}

func TestCPUCountOutOfRangeIsRefused(t *testing.T) {
	for _, n := range []int{-1, 17} {
		if _, err := kernel.New(kernel.Config{MemoryBytes: 128 << 20, CPUs: n}); err == nil {
			t.Errorf("New accepted %d CPUs", n)
		}
	}
}

func TestSnapshotOfSeveralCPUsResumesOnAsMany(t *testing.T) {
	const cpus = 2
	k := start(t, kernel.Config{CPUs: cpus})
	root(t, k, "echo saved > /tmp/state")
	snap := snapshot(t, k)
	if snap.CPUs != cpus {
		t.Fatalf("the snapshot records %d CPUs, want %d", snap.CPUs, cpus)
	}
	if _, err := kernel.Restore(kernel.Config{CPUs: 1}, snap); err == nil {
		t.Error("Restore accepted fewer CPUs than the snapshot's")
	}
	r := restore(t, kernel.Config{}, snap)
	if got := root(t, r, "cat /tmp/state; nproc"); got != "saved\n2\n" {
		t.Fatalf("the restored kernel shows %q, want its file and 2 CPUs", got)
	}
	for cpu, ticks := range busyEveryCPU(t, r, cpus) {
		if ticks <= 0 {
			t.Errorf("CPU %d of the restored kernel ran no user code while %d busy processes ran", cpu, cpus)
		}
	}
}

// Close stops every CPU, busy ones too, and returns.
func TestCloseStopsEveryCPU(t *testing.T) {
	out := &console{}
	k, err := kernel.New(kernel.Config{MemoryBytes: 128 << 20, CPUs: 4, Console: out})
	if err != nil {
		t.Fatal(err)
	}
	k.Input([]byte("for j in 1 2 3 4; do (while :; do :; done) & done; echo spinning\n"))
	ran := make(chan error, 1)
	go func() {
		_, err := k.Run(context.Background())
		ran <- err
	}()
	// The CPUs come up after boot: wait until the loops run on them.
	deadline := time.Now().Add(time.Minute)
	for !strings.Contains(out.String(), "spinning") {
		if time.Now().After(deadline) {
			t.Fatalf("the loops did not start\nconsole:\n%s", out.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := k.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-ran; err != nil {
		t.Fatalf("run: %v", err)
	}
}
