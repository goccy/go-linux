package oci

import (
	"errors"
	"os"
	"path/filepath"
)

// openRemovable opens a file that Remove can remove, and replaceFile
// replace, while it is open: os.Open's files cannot be removed or
// replaced on Windows until they are closed, those opened in an os.Root
// can (they are opened for deletion to be shared).
func openRemovable(path string) (*os.File, error) {
	return os.OpenInRoot(filepath.Dir(path), filepath.Base(path))
}

// replaceFile gives the file at from the name to, in the same
// directory, replacing a file of that name even while it is open:
// os.Rename cannot replace an open file on Windows, a rename in an
// os.Root can (it asks for POSIX semantics).
func replaceFile(from, to string) error {
	root, err := os.OpenRoot(filepath.Dir(to))
	if err != nil {
		return err
	}
	return errors.Join(root.Rename(filepath.Base(from), filepath.Base(to)), root.Close())
}
