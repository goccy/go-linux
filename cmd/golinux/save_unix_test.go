//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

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

func TestSaveSyncsTheTemporaryFileBeforeReplacingTheOutput(t *testing.T) {
	useTestCache(t)
	layout := ocitest.Layout(t, map[string]*ocitest.Image{"linux/arm64": ocitest.Small(t, ocitest.ARM64, "save fixture\n")})
	dir := t.TempDir()
	output := filepath.Join(dir, "image.erofs")
	if err := os.WriteFile(output, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	saved := saveSyncFile
	t.Cleanup(func() { saveSyncFile = saved })
	var synced []string
	saveSyncFile = func(file *os.File) error {
		synced = append(synced, file.Name())
		if data, err := os.ReadFile(output); err != nil || string(data) != "keep" {
			t.Errorf("output while syncing = %q, %v; want the old file", data, err)
		}
		return saved(file)
	}
	if code, stdout, stderr := call(t, "", func() int { return save([]string{"-o", output, layout}) }); code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("save: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if len(synced) != 1 {
		t.Fatalf("synced %d files, want 1: %q", len(synced), synced)
	}
	if name := filepath.Base(synced[0]); !strings.HasPrefix(name, ".golinux-save-") || !strings.HasSuffix(name, ".part") {
		t.Errorf("synced file %q is not the temporary file", name)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oci.Read(bytes.NewReader(data)); err != nil {
		t.Fatalf("output is not the new image: %v", err)
	}
}

func TestSaveKeepsTheExistingImageWhenASyncFails(t *testing.T) {
	useTestCache(t)
	layout := ocitest.Layout(t, map[string]*ocitest.Image{"linux/arm64": ocitest.Small(t, ocitest.ARM64, "save fixture\n")})
	dir := t.TempDir()
	output := filepath.Join(dir, "image.erofs")
	if err := os.WriteFile(output, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	errSync := errors.New("sync failed")
	saved := saveSyncFile
	t.Cleanup(func() { saveSyncFile = saved })
	saveSyncFile = func(*os.File) error { return errSync }
	code, stdout, stderr := call(t, "", func() int { return save([]string{"-o", output, layout}) })
	if code != 1 || stdout != "" || !strings.Contains(stderr, errSync.Error()) {
		t.Fatalf("save with a failed sync: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if data, err := os.ReadFile(output); err != nil || string(data) != "keep" {
		t.Fatalf("output after failed sync = %q, %v; want the old file", data, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(output) {
		t.Fatalf("failed sync left other files: %v, %v", entries, err)
	}
}

func TestSaveSyncsTheOutputDirectory(t *testing.T) {
	useTestCache(t)
	layout := ocitest.Layout(t, map[string]*ocitest.Image{"linux/arm64": ocitest.Small(t, ocitest.ARM64, "save fixture\n")})
	dir := t.TempDir()
	output := filepath.Join(dir, "image.erofs")
	if err := os.WriteFile(output, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Error(err)
		}
	})
	if d, err := os.Open(dir); err == nil {
		closing(d)
		t.Skip("the current user can open a directory without read permission")
	}
	code, stdout, stderr := call(t, "", func() int { return save([]string{"-o", output, layout}) })
	if code != 1 || stdout != "" || !strings.Contains(stderr, os.ErrPermission.Error()) {
		t.Fatalf("save without directory read permission: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oci.Read(bytes.NewReader(data)); err != nil {
		t.Fatalf("output after directory sync failure is not the new image: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(output) {
		t.Fatalf("failed directory sync left other files: %v, %v", entries, err)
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
	// Open both ends in blocking mode, in separate processes so either
	// open can be interrupted if the other process fails to reach it.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	reader := exec.CommandContext(ctx, "cat", fifo)
	var data, readLog bytes.Buffer
	reader.Stdout, reader.Stderr = &data, &readLog
	if err := reader.Start(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, os.Args[0], "save", "-o", fifo, layout)
	cmd.Env = append(os.Environ(), asCommand+"=1")
	log, writeErr := cmd.CombinedOutput()
	if writeErr != nil {
		cancel()
	}
	readErr := reader.Wait()
	if writeErr != nil || readErr != nil {
		t.Fatalf("save to FIFO: writer: %v: %s; reader: %v: %s", writeErr, log, readErr, readLog.String())
	}
	if data.String() != stdout {
		t.Error("the FIFO did not receive the same image as standard output")
	}
	if info, err := os.Lstat(fifo); err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("output is no longer a FIFO: %v, %v", info, err)
	}
}
