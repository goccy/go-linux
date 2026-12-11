//go:build !windows

package oci

import "os"

// openRemovable opens a file that Remove can remove, and replaceFile
// replace, while it is open, as any open file can be here.
func openRemovable(path string) (*os.File, error) { return os.Open(path) }

// replaceFile gives the file at from the name to, in the same
// directory, replacing a file of that name even while it is open.
func replaceFile(from, to string) error { return os.Rename(from, to) }
