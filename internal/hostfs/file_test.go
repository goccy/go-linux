package hostfs

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/goccy/go-linux/internal/p9"
)

func openTestFile(t *testing.T, name, content string, perm fs.FileMode) (*File, string, string) {
	t.Helper()
	root := t.TempDir()
	writeHostFile(t, root, name, content, perm)
	path := filepath.Join(root, name)
	f, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	closeAtEnd(t, f)
	return f, root, path
}

// TestOpenFileRefusesMissingAndDirectory pins that OpenFile fails for
// a path that is not there or is a directory.
func TestOpenFileRefusesMissingAndDirectory(t *testing.T) {
	root := t.TempDir()
	if _, err := OpenFile(filepath.Join(root, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing file: %v", err)
	}
	if f, err := OpenFile(root); err == nil {
		closeNow(t, f)
		t.Error("a directory opened as a file")
	} else {
		wantErrno(t, "directory opened as file", err, p9.EISDIR)
	}
}

// TestFileIOFSExposesOnlyTheFile pins that File.Open satisfies io/fs.FS
// for FileEntry alone and never exposes sibling files.
func TestFileIOFSExposesOnlyTheFile(t *testing.T) {
	f, root, _ := openTestFile(t, "target.txt", "target\n", 0o644)
	writeHostFile(t, root, "sibling.txt", "secret\n", 0o644)

	got, err := fs.ReadFile(f, FileEntry)
	if err != nil || string(got) != "target\n" {
		t.Fatalf("ReadFile(%q): %q, %v", FileEntry, got, err)
	}
	for _, name := range []string{"sibling.txt", "target.txt", "."} {
		if opened, err := f.Open(name); err == nil {
			closeNow(t, opened)
			t.Errorf("Open(%q) succeeded", name)
		} else if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("Open(%q): %v, want fs.ErrNotExist", name, err)
		}
	}
	if opened, err := f.Open("../escape"); err == nil {
		closeNow(t, opened)
		t.Error("Open(../escape) succeeded")
	} else if !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("Open(../escape): %v, want fs.ErrInvalid", err)
	}
}

// TestFileP9ReadsWritesAndIsolatesSiblings pins the 9p view of a single
// host file: only FileEntry is visible, changes reach the host file,
// and directory mutations and sibling lookups are refused.
func TestFileP9ReadsWritesAndIsolatesSiblings(t *testing.T) {
	f, root, path := openTestFile(t, "target.txt", "hello\n", 0o644)
	writeHostFile(t, root, "sibling.txt", "host secret\n", 0o644)
	fsys := f.FS()

	rootAttr, err := fsys.Stat("/")
	if err != nil || rootAttr.Type != p9.TypeDir || rootAttr.Mode != 0o555 {
		t.Fatalf("Stat(/): %+v, %v", rootAttr, err)
	}
	fileAttr, err := fsys.Stat(filePath)
	if err != nil || fileAttr.Type != p9.TypeFile || fileAttr.Size != 6 || fileAttr.Mode != guestPerm(0o644) {
		t.Fatalf("Stat(%s): %+v, %v", filePath, fileAttr, err)
	}
	if _, err := fsys.Stat("/sibling.txt"); err == nil {
		t.Error("Stat(/sibling.txt) succeeded")
	} else {
		wantErrno(t, "Stat sibling", err, p9.ENOENT)
	}

	entries, err := fsys.ReadDir("/")
	if err != nil || len(entries) != 1 || entries[0].Name != FileEntry || entries[0].Type != p9.TypeFile {
		t.Fatalf("ReadDir(/): %+v, %v", entries, err)
	}
	if _, err := fsys.ReadDir(filePath); err == nil {
		t.Error("ReadDir on file succeeded")
	} else {
		wantErrno(t, "ReadDir file", err, p9.ENOTDIR)
	}
	if _, err := fsys.ReadDir("/other"); err == nil {
		t.Error("ReadDir on missing path succeeded")
	} else {
		wantErrno(t, "ReadDir missing", err, p9.ENOENT)
	}

	// Open for reading and writing.
	if opened, err := fsys.Open("/", p9.OpenFlags{Read: true}); err == nil {
		closeNow(t, opened)
		t.Error("Open(/) succeeded")
	} else {
		wantErrno(t, "Open /", err, p9.EISDIR)
	}
	if opened, err := fsys.Open("/sibling.txt", p9.OpenFlags{Read: true}); err == nil {
		closeNow(t, opened)
		t.Error("Open(/sibling.txt) succeeded")
	} else {
		wantErrno(t, "Open sibling", err, p9.ENOENT)
	}
	h, err := fsys.Open(filePath, p9.OpenFlags{Read: true, Write: true, Truncate: true})
	if err != nil {
		t.Fatalf("Open(%s): %v", filePath, err)
	}
	if _, err := h.WriteAt([]byte("updated\n"), 0); err != nil {
		closeNow(t, h)
		t.Fatalf("WriteAt: %v", err)
	}
	buf := make([]byte, 32)
	n, err := h.ReadAt(buf, 0)
	if (err != nil && !errors.Is(err, io.EOF)) || string(buf[:n]) != "updated\n" {
		closeNow(t, h)
		t.Fatalf("ReadAt: %q, %v", buf[:n], err)
	}
	if err := h.Sync(); err != nil {
		closeNow(t, h)
		t.Fatalf("Sync: %v", err)
	}
	if err := h.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := hostContent(t, root, "target.txt"); got != "updated\n" {
		t.Errorf("host content %q, want %q", got, "updated\n")
	}

	// SetAttr updates mode, size and times on the file, and refuses root or missing paths.
	wantMode := uint32(0o600)
	wantSize := uint64(3)
	wantTime := time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)
	if err := fsys.SetAttr(filePath, p9.SetAttr{Mode: &wantMode, Size: &wantSize, ATime: &wantTime, MTime: &wantTime}); err != nil {
		t.Fatalf("SetAttr: %v", err)
	}
	if got := hostContent(t, root, "target.txt"); got != "upd" {
		t.Errorf("truncated host content %q, want %q", got, "upd")
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != hostPerm(0o600) {
		t.Errorf("host mode %v, %v; want %v", fi.Mode(), err, hostPerm(0o600))
	}
	wantErrno(t, "SetAttr /", fsys.SetAttr("/", p9.SetAttr{Mode: &wantMode}), p9.EROFS)
	wantErrno(t, "SetAttr missing", fsys.SetAttr("/other", p9.SetAttr{Mode: &wantMode}), p9.ENOENT)

	// Directory mutations and readlink are refused.
	if created, err := fsys.Create("/new", 0o644); err == nil {
		closeNow(t, created)
		t.Error("Create succeeded")
	} else {
		wantErrno(t, "Create", err, p9.EROFS)
	}
	wantErrno(t, "Mkdir", fsys.Mkdir("/sub", 0o755), p9.EROFS)
	wantErrno(t, "Symlink", fsys.Symlink("/link", "target"), p9.EROFS)
	wantErrno(t, "Remove", fsys.Remove(filePath, false), p9.EROFS)
	wantErrno(t, "Rename", fsys.Rename(filePath, "/moved"), p9.EROFS)
	wantErrno(t, "Link", fsys.Link(filePath, "/hard"), p9.EROFS)
	if _, err := fsys.Readlink(filePath); err == nil {
		t.Error("Readlink(file) succeeded")
	} else {
		wantErrno(t, "Readlink file", err, p9.EINVAL)
	}
	if _, err := fsys.Readlink("/missing"); err == nil {
		t.Error("Readlink(missing) succeeded")
	} else {
		wantErrno(t, "Readlink missing", err, p9.ENOENT)
	}

	if _, err := fsys.StatFS(); err != nil {
		t.Errorf("StatFS: %v", err)
	}

	// If the host replaces the file with a directory, access is refused.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if entries, err := fsys.ReadDir("/"); err != nil || len(entries) != 0 {
		t.Errorf("ReadDir after host removal: %+v, %v", entries, err)
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := fsys.Stat(filePath); err == nil {
		t.Error("Stat succeeded after replacement with a directory")
	} else {
		wantErrno(t, "Stat replaced with dir", err, p9.EPERM)
	}
	if _, err := fsys.ReadDir("/"); err == nil {
		t.Error("ReadDir succeeded after replacement with a directory")
	} else {
		wantErrno(t, "ReadDir replaced with dir", err, p9.EPERM)
	}
	if opened, err := f.Open(FileEntry); err == nil {
		closeNow(t, opened)
		t.Error("io/fs Open succeeded after replacement with a directory")
	}
}
