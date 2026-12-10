//go:build !unix

package kernel_test

// closeReleasesMemory: a kernel's memory is the Go heap's, which the
// garbage collector gives back once the kernel is closed and let go.
const closeReleasesMemory = false
