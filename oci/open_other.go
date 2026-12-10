//go:build !windows

package oci

import "os"

// openRemovable opens a file that Remove can remove while it is open,
// as any open file can be here.
func openRemovable(path string) (*os.File, error) { return os.Open(path) }
