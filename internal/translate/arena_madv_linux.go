//go:build arm64 || amd64

package translate

import "syscall"

// release drops the pages of b at once: read again, they are zeros.
func release(b []byte) { syscall.Madvise(b, syscall.MADV_DONTNEED) } //nolint:errcheck // advice: memory left is no fault
