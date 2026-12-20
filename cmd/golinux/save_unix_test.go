//go:build linux || darwin

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/goccy/go-linux/internal/ocitest"
	"github.com/goccy/go-linux/oci"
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

func TestSaveUpdatesTheTargetOfASymlink(t *testing.T) {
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
	if code, _, stderr := command(t, "", "save", "-o", output, layout); code != 0 || stderr != "" {
		t.Fatalf("save to a symlink: exit %d: %s", code, stderr)
	}
	if got, err := os.Readlink(output); err != nil || got != target {
		t.Errorf("output link points to %q: %v", got, err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oci.Read(bytes.NewReader(data)); err != nil {
		t.Fatalf("the link target is not a saved image: %v", err)
	}
}

func TestSaveDoesNotOverwriteAnUnwritableFile(t *testing.T) {
	useTestCache(t)
	layout := ocitest.Layout(t, map[string]*ocitest.Image{"linux/arm64": ocitest.Small(t, ocitest.ARM64, "save fixture\n")})
	output := filepath.Join(t.TempDir(), "image.erofs")
	if err := os.WriteFile(output, []byte("keep"), 0o444); err != nil {
		t.Fatal(err)
	}
	if file, err := os.OpenFile(output, os.O_WRONLY, 0); err == nil {
		closing(file)
		t.Skip("the current user can write to read-only files")
	} else if !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	if code, _, stderr := command(t, "", "save", "-o", output, layout); code != 1 || !strings.Contains(stderr, syscall.EACCES.Error()) {
		t.Fatalf("save to a read-only file: exit %d: %s", code, stderr)
	}
	if data, err := os.ReadFile(output); err != nil || string(data) != "keep" {
		t.Fatalf("output contents = %q: %v", data, err)
	}
}

func TestSaveKeepsRedirectedStandardOutputOpen(t *testing.T) {
	useTestCache(t)
	layout := ocitest.Layout(t, map[string]*ocitest.Image{"linux/arm64": ocitest.Small(t, ocitest.ARM64, "save fixture\n")})
	output, err := os.Create(filepath.Join(t.TempDir(), "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	defer closing(output)
	cmd := exec.CommandContext(t.Context(), os.Args[0], "save", "-o", "/dev/stdout", layout)
	cmd.Env = append(os.Environ(), asCommand+"=1")
	cmd.Stdout = output
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("save to redirected standard output: %v: %s", err, stderr.String())
	}
	if _, err := oci.Read(output); err != nil {
		t.Fatalf("the original output descriptor did not receive an image: %v", err)
	}
}

func TestSaveWritesToSpecialFiles(t *testing.T) {
	useTestCache(t)
	layout := ocitest.Layout(t, map[string]*ocitest.Image{"linux/arm64": ocitest.Small(t, ocitest.ARM64, "save fixture\n")})
	if code, stdout, stderr := command(t, "", "save", "-o", "/dev/null", layout); code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("save to /dev/null: exit %d: %s", code, stderr)
	}
	code, stdout, stderr := command(t, "", "save", "-o", "/dev/stdout", layout)
	if code != 0 || stderr != "" {
		t.Fatalf("save to /dev/stdout: exit %d: %s", code, stderr)
	}
	if _, err := oci.Read(strings.NewReader(stdout)); err != nil {
		t.Fatalf("standard output is not a saved image: %v", err)
	}

	fifo := filepath.Join(t.TempDir(), "image.pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer closing(reader)
	// Keep a writer open until the command exits so the reader cannot see EOF early.
	writer, err := os.OpenFile(fifo, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if writer != nil {
			closing(writer)
		}
	}()
	type result struct {
		data []byte
		err  error
	}
	read := make(chan result, 1)
	go func() {
		data, err := io.ReadAll(reader)
		read <- result{data, err}
	}()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "save", "-o", fifo, layout)
	cmd.Env = append(os.Environ(), asCommand+"=1")
	log, runErr := cmd.CombinedOutput()
	closeErr := writer.Close()
	writer = nil
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	if runErr != nil {
		t.Fatalf("save to FIFO: %v: %s", runErr, log)
	}
	got := <-read
	if got.err != nil {
		t.Fatal(got.err)
	}
	if got := string(got.data); got != stdout {
		t.Error("the FIFO did not receive the same image as standard output")
	}
	if info, err := os.Lstat(fifo); err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("output is no longer a FIFO: %v, %v", info, err)
	}
}
