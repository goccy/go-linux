package linux_test

import (
	"math"
	"testing"

	linux "github.com/goccy/go-linux"
)

// A machine has as many processors as CPU.Count says, or else as many as
// the processor time of Limits.CPUs takes, or else one.
func TestProcessorsOfAMachine(t *testing.T) {
	for _, c := range []struct {
		count int
		cpus  float64
		want  string
	}{
		{0, 0, "1\n"},
		{2, 0, "2\n"},
		{0, 0.5, "1\n"},
		{0, 1.5, "2\n"},
		{0, 2, "2\n"},
		{3, 1.5, "3\n"},
		{1, 1.5, "1\n"},
	} {
		vm := boot(t, linux.Config{CPU: linux.CPUConfig{Count: c.count}, Limits: linux.Limits{CPUs: c.cpus}})
		if got := output(t, vm, "nproc"); got != c.want {
			t.Errorf("Count %d, Limits.CPUs %g: %q processors, want %q", c.count, c.cpus, got, c.want)
		}
	}
}

func TestProcessorsOutOfRangeAreRefused(t *testing.T) {
	for _, config := range []linux.Config{
		{CPU: linux.CPUConfig{Count: -1}},
		{CPU: linux.CPUConfig{Count: linux.MaxCPUs + 1}},
		{Limits: linux.Limits{CPUs: -1}},
		{Limits: linux.Limits{CPUs: linux.MinCPUs / 2}},
		{Limits: linux.Limits{CPUs: linux.MaxCPUs + 0.5}},
		{Limits: linux.Limits{CPUs: math.NaN()}},
		{Limits: linux.Limits{CPUs: math.Inf(1)}},
	} {
		if vm, err := linux.New(config); err == nil {
			closeAtEnd(t, vm)
			t.Errorf("New accepted Count %d, Limits.CPUs %g", config.CPU.Count, config.Limits.CPUs)
		}
	}
}

// A restored machine has its snapshot's processors and a limit of its own.
func TestRestoredMachineHasALimitOfItsOwn(t *testing.T) {
	snap := snapshot(t, boot(t, linux.Config{Limits: linux.Limits{CPUs: 1.5}}))
	for _, cpus := range []float64{0, 0.5, 4} {
		if got := output(t, restore(t, snap, linux.Config{Limits: linux.Limits{CPUs: cpus}}), "nproc"); got != "2\n" {
			t.Errorf("restored with Limits.CPUs %g: %q processors, want the snapshot's 2", cpus, got)
		}
	}
}
