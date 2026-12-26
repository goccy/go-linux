package oci_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	linux "github.com/goccy/go-linux"
	"github.com/goccy/go-linux/internal/ocitest"
	"github.com/goccy/go-linux/oci"
)

// guestImage is the image of testdata/guest, built for the architecture
// of config: the program alone, with a directory for its files.
func guestImage(t *testing.T, config ocitest.Config) *oci.Image {
	t.Helper()
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command to build the image's program")
	}
	out := filepath.Join(t.TempDir(), "guest")
	cmd := exec.Command(gobin, "build", "-trimpath", "-ldflags=-s -w", "-o", out, ".")
	cmd.Dir = "testdata/guest"
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+config.Architecture, "CGO_ENABLED=0", "GOFLAGS=")
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build testdata/guest for %s: %v\n%s", config.Architecture, err, msg)
	}
	program, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	config.Config.Entrypoint = []string{"/guest"}
	image := ocitest.Build(t, config, ocitest.Layer(t, ocitest.File("guest", string(program), 0o755), ocitest.Dir("tmp/", 0o777)))
	return load(t, ocitest.Layout(t, map[string]*built{"linux/" + config.Architecture: image}), options(t))
}

// A program of an amd64 image does what the same program of an arm64
// image does, on one processor and on several, whichever way the
// guest's code runs.
func TestProgramOfAnAMD64Image(t *testing.T) {
	arm64, amd64 := guestImage(t, ocitest.ARM64), guestImage(t, ocitest.AMD64)
	output := func(t *testing.T, image *oci.Image, config linux.Config) (processors, rest string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		program := boot(t, image, config).Entrypoint()
		program.Stdout, program.Stderr = &stdout, &stderr
		if err := program.Run(context.Background()); err != nil {
			t.Fatalf("the program: %v\nstdout %q\nstderr %q", err, stdout.String(), stderr.String())
		}
		processors, rest, _ = strings.Cut(stdout.String(), "\n")
		return processors, rest
	}
	processors, want := output(t, arm64, linux.Config{})
	if processors != "arm64 aarch64" || !strings.Contains(want, "json ") {
		t.Fatalf("the arm64 program: %q, then %q", processors, want)
	}
	for name, config := range map[string]linux.Config{
		"NoJIT":                {},
		"NoJIT/4 CPUs":         {Limits: linux.Limits{CPUs: 4}},
		"RegionJIT":            {CPU: linux.CPUConfig{JIT: linux.RegionJIT}},
		"BasicBlockJIT":        {CPU: linux.CPUConfig{JIT: linux.BasicBlockJIT}},
		"BasicBlockJIT/4 CPUs": {CPU: linux.CPUConfig{JIT: linux.BasicBlockJIT}, Limits: linux.Limits{CPUs: 4}},
	} {
		t.Run(name, func(t *testing.T) {
			processors, got := output(t, amd64, config)
			if processors != "amd64 x86_64" {
				t.Errorf("the processors the program sees: %q", processors)
			}
			if got != want {
				t.Errorf("the amd64 program:\n%s\nthe arm64 program:\n%s", got, want)
			}
		})
	}
}
