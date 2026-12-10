//go:build linux || darwin

package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/goccy/go-linux/internal/ocitest"
)

func TestSaveKeepsTheExistingImageWhenAWriteFails(t *testing.T) {
	const limit = 1024
	const limited = "GOLINUX_TEST_SAVE_WITH_LIMIT"
	if os.Getenv(limited) == "1" {
		// Limit only the child, and make a write past the limit return EFBIG.
		signal.Ignore(syscall.SIGXFSZ)
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: limit, Max: limit}); err != nil {
			t.Fatal(err)
		}
		os.Exit(save(os.Args[3:]))
	}

	useTestCache(t)
	layout := ocitest.Layout(t, map[string]*ocitest.Image{"linux/arm64": ocitest.Small(t, ocitest.ARM64, "save fixture\n")})
	dir := t.TempDir()
	output := filepath.Join(dir, "image.erofs")
	if code, _, stderr := command(t, "", "save", "-o", output, layout); code != 0 {
		t.Fatalf("initial save: exit %d: %s", code, stderr)
	}
	before, err := os.ReadFile(output)
	if err != nil || len(before) <= limit {
		t.Fatalf("initial image: %d bytes, %v", len(before), err)
	}

	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSaveKeepsTheExistingImageWhenAWriteFails$", "--", "-o", output, layout)
	cmd.Env = append(os.Environ(), limited+"=1")
	log, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(log), syscall.EFBIG.Error()) {
		t.Fatalf("save with file size limit: %v: %s", err, log)
	}
	after, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("failed overwrite changed the existing image: %d bytes before, %d after: %v", len(before), len(after), err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(output) {
		t.Fatalf("failed overwrite left other files: %v, %v", entries, err)
	}
}

func TestSavePreservesTheOutputPermissions(t *testing.T) {
	useTestCache(t)
	layout := ocitest.Layout(t, map[string]*ocitest.Image{"linux/arm64": ocitest.Small(t, ocitest.ARM64, "save fixture\n")})
	dir := t.TempDir()
	output := filepath.Join(dir, "image.erofs")
	control := filepath.Join(dir, "control")
	if err := os.WriteFile(control, nil, 0o666); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(control)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []os.FileMode{stat.Mode().Perm(), 0o640} {
		if i != 0 {
			if err := os.Chmod(output, want); err != nil {
				t.Fatal(err)
			}
		}
		if code, _, stderr := command(t, "", "save", "-o", output, layout); code != 0 {
			t.Fatalf("save: exit %d: %s", code, stderr)
		}
		info, err := os.Stat(output)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("output permissions = %04o, want %04o", got, want)
		}
	}
}

func TestSaveDoesNotReplaceASymlink(t *testing.T) {
	useTestCache(t)
	layout := ocitest.Layout(t, map[string]*ocitest.Image{"linux/arm64": ocitest.Small(t, ocitest.ARM64, "save fixture\n")})
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	output := filepath.Join(dir, "image.erofs")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, output); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := command(t, "", "save", "-o", output, layout); code != 1 || !strings.Contains(stderr, "not a regular file") {
		t.Fatalf("save to a symlink: exit %d: %s", code, stderr)
	}
	if got, err := os.Readlink(output); err != nil || got != target {
		t.Errorf("output link points to %q: %v", got, err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "keep" {
		t.Errorf("target contents = %q: %v", data, err)
	}
}
