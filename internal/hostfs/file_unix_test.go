//go:build linux || darwin

package hostfs

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/goccy/go-linux/internal/p9"
)

// TestOpenFileFollowsSymlinkAndRefusesSpecialFiles pins that OpenFile
// follows a symbolic link at open time (as docker does for bind
// sources), refuses FIFOs, and never follows a symbolic link put in the
// file's place afterwards.
func TestOpenFileFollowsSymlinkAndRefusesSpecialFiles(t *testing.T) {
	root := t.TempDir()
	writeHostFile(t, root, "real.txt", "real\n", 0o644)
	writeHostFile(t, root, "secret.txt", "secret\n", 0o644)
	link := filepath.Join(root, "link.txt")
	if err := os.Symlink(filepath.Join(root, "real.txt"), link); err != nil {
		t.Fatal(err)
	}
	f, err := OpenFile(link)
	if err != nil {
		t.Fatalf("OpenFile(symlink): %v", err)
	}
	closeAtEnd(t, f)

	// Replacing the target with a symbolic link afterwards is refused.
	realPath := filepath.Join(root, "real.txt")
	if err := os.Remove(realPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "secret.txt"), realPath); err != nil {
		t.Fatal(err)
	}
	fsys := f.FS()
	if _, err := fsys.Stat(filePath); err == nil {
		t.Error("Stat followed a replacement symlink")
	} else {
		wantErrno(t, "Stat replacement symlink", err, p9.ELOOP)
	}
	if opened, err := fsys.Open(filePath, p9.OpenFlags{Read: true}); err == nil {
		closeNow(t, opened)
		t.Error("Open followed a replacement symlink")
	} else {
		wantErrno(t, "Open replacement symlink", err, p9.ELOOP)
	}
	mode := uint32(0o600)
	wantErrno(t, "SetAttr replacement symlink", fsys.SetAttr(filePath, p9.SetAttr{Mode: &mode}), p9.ELOOP)

	// FIFOs are refused without blocking.
	fifo := filepath.Join(root, "pipe")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	if opened, err := OpenFile(fifo); err == nil {
		closeNow(t, opened)
		t.Error("OpenFile(fifo) succeeded")
	} else {
		wantErrno(t, "OpenFile FIFO", err, p9.EINVAL)
	}
}
