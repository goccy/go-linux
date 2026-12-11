package oci

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

// A file of the cache is replaced, and removed, while another process
// has it open: one that runs a machine on an image, or reads a record,
// while another converts the image again or removes it. The open file
// is still read as it was.
func TestOpenFileIsReplacedAndRemoved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "image")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := openRemovable(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	})
	part := filepath.Join(dir, "image.part")
	if err := os.WriteFile(part, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(part, path); err != nil {
		t.Fatalf("replacing an open file: %v", err)
	}
	if got, err := readRecord(path); err != nil || string(got) != "new" {
		t.Errorf("the replaced file: %q, %v", got, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("removing a file that is open: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("the removed file: %v", err)
	}
	if got, err := io.ReadAll(f); err != nil || string(got) != "old" {
		t.Errorf("the open file after its replacement: %q, %v", got, err)
	}
}
