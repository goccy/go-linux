package oci

import (
	"os"
	"path/filepath"
)

// openRemovable opens a file that Remove can remove while it is open:
// os.Open's files cannot be removed on Windows until they are closed,
// those opened in an os.Root can.
func openRemovable(path string) (*os.File, error) {
	return os.OpenInRoot(filepath.Dir(path), filepath.Base(path))
}
